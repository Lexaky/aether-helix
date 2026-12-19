package whitelist

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"lukechampine.com/blake3"
	"proto-lab/pkg/aether/observatory"
)

// =============================================================================
// PROTOTYPE 7A: HELIX-CENPUSH (PETS 2023 — PUSH NOTIFICATION CONTROL PLANE)
//
// Inspired by PushProxy / CenPush (Xue & Ensafi, FOCI/PETS 2023):
//   - Packs fresh rendezvous/bootstrap descriptors (SFU room links, TURN creds,
//     rotated CensorLess FaaS URLs, Slipstream NS domains) into <= 3,500 bytes —
//     fitting inside ONE single RuStore Push / VK Push / HMS / FCM push payload!
//   - Security: Ed25519 signature (prevents forgery even if PSK leaks!) + ephemeral
//     X25519 + PSK-bound BLAKE3-KDF + ChaCha20-Poly1305 AEAD + monotonic epoch &
//     +-300s timestamp anti-replay enforcement!
// =============================================================================

const (
	CenPushMaxBytes        = 3500 // Safe below 4096B RuStore / VK Push / FCM data payload cap
	cenPushMagic           = "CPH1"
	cenPushMaxClockSkewSec = 300
)

// RendezvousUpdate carries fresh zero-VPS whitelist carrier parameters pushed to the phone.
type RendezvousUpdate struct {
	Epoch          uint64   `json:"epoch"`
	IssuedUnix     int64    `json:"issued_unix"`
	SFUPlatform    string   `json:"sfu_platform,omitempty"` // vk_calls | telemost | wb_stream | dion | bitrix24
	SFURoomURL     string   `json:"sfu_room_url,omitempty"`
	TURNServer     string   `json:"turn_server,omitempty"`
	TURNUser       string   `json:"turn_user,omitempty"`
	TURNPass       string   `json:"turn_pass,omitempty"`
	CensorLessURLs []string `json:"censorless_urls,omitempty"`
	SlipstreamZone string   `json:"slipstream_zone,omitempty"`
	IMAPTag        string   `json:"imap_tag,omitempty"`
	StorageURL     string   `json:"storage_url,omitempty"`
}

// DeriveCenPushIdentity deterministically derives an Ed25519 signing keypair from a seed/PSK.
func DeriveCenPushIdentity(seed []byte) (ed25519.PublicKey, ed25519.PrivateKey) {
	h := blake3.Sum256(append([]byte("helix-cenpush-ed25519-v1:"), seed...))
	priv := ed25519.NewKeyFromSeed(h[:])
	return priv.Public().(ed25519.PublicKey), priv
}

// SealCenPushBeacon signs and encrypts a RendezvousUpdate into a compact base64url string
// guaranteed <= CenPushMaxBytes for delivery through RuStore Push / VK Push / HMS / FCM.
// Wire layout: [4B "CPH1"][32B ephX25519Pub][12B nonce][64B Ed25519Sig][AEAD ciphertext...]
func SealCenPushBeacon(upd RendezvousUpdate, psk string, signPriv ed25519.PrivateKey, recipientX25519Pub []byte) (string, error) {
	if upd.IssuedUnix == 0 {
		upd.IssuedUnix = time.Now().Unix()
	}
	plain, err := json.Marshal(upd)
	if err != nil {
		return "", err
	}
	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	var shared []byte
	if len(recipientX25519Pub) == 32 {
		rpub, err := ecdh.X25519().NewPublicKey(recipientX25519Pub)
		if err != nil {
			return "", err
		}
		shared, err = ephPriv.ECDH(rpub)
		if err != nil {
			return "", err
		}
	}
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	aeadKey := deriveCenPushAEADKey(psk, shared, ephPriv.PublicKey().Bytes(), nonce[:])
	aead, err := chacha20poly1305.New(aeadKey[:])
	if err != nil {
		return "", err
	}

	aad := make([]byte, 4+32+12)
	copy(aad[0:4], cenPushMagic)
	copy(aad[4:36], ephPriv.PublicKey().Bytes())
	copy(aad[36:48], nonce[:])
	ct := aead.Seal(nil, nonce[:], plain, aad)

	// Sign (aad || ct) with Ed25519 so an attacker with a leaked PSK still cannot forge beacons!
	sigInput := append(append([]byte(nil), aad...), ct...)
	sig := ed25519.Sign(signPriv, sigInput)

	wire := make([]byte, 0, len(aad)+len(sig)+len(ct))
	wire = append(wire, aad...)
	wire = append(wire, sig...)
	wire = append(wire, ct...)
	b64 := base64.RawURLEncoding.EncodeToString(wire)
	if len(b64) > CenPushMaxBytes {
		return "", fmt.Errorf("cenpush beacon %dB exceeds %dB push payload cap", len(b64), CenPushMaxBytes)
	}
	return b64, nil
}

// CenPushVerifier validates incoming push beacons with strict signature, timestamp, and monotonic epoch checks.
type CenPushVerifier struct {
	psk         string
	signPub     ed25519.PublicKey
	recvPriv    *ecdh.PrivateKey
	mu          sync.Mutex
	lastEpoch   uint64
}

func NewCenPushVerifier(psk string, signPub ed25519.PublicKey, recvPriv *ecdh.PrivateKey) *CenPushVerifier {
	return &CenPushVerifier{psk: psk, signPub: signPub, recvPriv: recvPriv}
}

func (v *CenPushVerifier) OpenBeacon(b64 string, now time.Time) (RendezvousUpdate, error) {
	if len(b64) > CenPushMaxBytes {
		return RendezvousUpdate{}, errors.New("cenpush beacon exceeds max length")
	}
	wire, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		return RendezvousUpdate{}, fmt.Errorf("cenpush base64: %w", err)
	}
	const minLen = 4 + 32 + 12 + ed25519.SignatureSize + chacha20poly1305.Overhead
	if len(wire) < minLen || string(wire[0:4]) != cenPushMagic {
		return RendezvousUpdate{}, errors.New("cenpush invalid header")
	}
	aad := wire[0:48]
	ephPubBytes := wire[4:36]
	nonce := wire[36:48]
	sig := wire[48 : 48+ed25519.SignatureSize]
	ct := wire[48+ed25519.SignatureSize:]

	// 1. Verify Ed25519 signature BEFORE decrypting (prevents oracle/DoS!)
	sigInput := make([]byte, len(aad)+len(ct))
	copy(sigInput, aad)
	copy(sigInput[len(aad):], ct)
	if !ed25519.Verify(v.signPub, sigInput, sig) {
		return RendezvousUpdate{}, errors.New("cenpush signature verification failed")
	}

	var shared []byte
	if v.recvPriv != nil {
		epub, err := ecdh.X25519().NewPublicKey(ephPubBytes)
		if err != nil {
			return RendezvousUpdate{}, err
		}
		shared, err = v.recvPriv.ECDH(epub)
		if err != nil {
			return RendezvousUpdate{}, err
		}
	}
	aeadKey := deriveCenPushAEADKey(v.psk, shared, ephPubBytes, nonce)
	aead, err := chacha20poly1305.New(aeadKey[:])
	if err != nil {
		return RendezvousUpdate{}, err
	}
	plain, err := aead.Open(nil, nonce, ct, aad)
	if err != nil {
		return RendezvousUpdate{}, fmt.Errorf("cenpush decrypt: %w", err)
	}
	var upd RendezvousUpdate
	if err := json.Unmarshal(plain, &upd); err != nil {
		return RendezvousUpdate{}, err
	}
	// 2. Enforce anti-replay timestamp & strict monotonic epoch
	skew := now.Unix() - upd.IssuedUnix
	if skew < -cenPushMaxClockSkewSec || skew > cenPushMaxClockSkewSec {
		return RendezvousUpdate{}, fmt.Errorf("cenpush beacon expired (skew=%ds)", skew)
	}
	v.mu.Lock()
	if upd.Epoch <= v.lastEpoch {
		v.mu.Unlock()
		return RendezvousUpdate{}, fmt.Errorf("cenpush replay rejected (epoch %d <= %d)", upd.Epoch, v.lastEpoch)
	}
	v.lastEpoch = upd.Epoch
	v.mu.Unlock()
	return upd, nil
}

func deriveCenPushAEADKey(psk string, ecdhShared, ephPub, nonce []byte) [32]byte {
	k := blake3.Sum256([]byte("helix-cenpush-kdf-v1:" + psk))
	h := blake3.New(32, k[:])
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], uint32(len(ecdhShared)))
	_, _ = h.Write(lb[:])
	_, _ = h.Write(ecdhShared)
	_, _ = h.Write(ephPub)
	_, _ = h.Write(nonce)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// SendRuStorePush dispatches a sealed CenPush beacon through RuStore Push (VK Push API)
// or any compatible JSON push endpoint.
func SendRuStorePush(ctx context.Context, endpointURL, serviceToken, deviceToken, sealedBeacon string) error {
	payload := map[string]any{
		"message": map[string]any{
			"token": deviceToken,
			"data": map[string]string{
				"sync_payload": sealedBeacon,
			},
		},
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpointURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if serviceToken != "" {
		req.Header.Set("Authorization", "Bearer "+serviceToken)
	}
	cli := &http.Client{Timeout: 8 * time.Second}
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("push send failed: HTTP %d", resp.StatusCode)
	}
	return nil
}

// =============================================================================
// PROTOTYPE 7B: UNIFIED WHITELIST ORCHESTRATOR (CUSUM-AWARE MULTI-CARRIER FAILOVER)
// =============================================================================

type CarrierCandidate struct {
	Name     string
	Priority int // Lower = tried first (1=Direct, 2=TURN, 3=SFU-DC, 4=SFU-VP8, 5=CensorLess, 6=Storage, 7=IMAP, 8=Slipstream)
	Dial     func(ctx context.Context) (net.Conn, error)
}

type carrierHealth struct {
	cand       CarrierCandidate
	cusum      *observatory.CUSUMDetector
	ewmaRTTMs  float64
	failures   int
	cooldownTo time.Time
	successes  int64
}

// WhitelistOrchestrator selects the fastest healthy zero-VPS whitelist carrier,
// tracks live degradation using N25 CUSUM change-point detection, and automatically
// fails over down the priority ladder whenever a whitelist filter tightens.
type WhitelistOrchestrator struct {
	mu         sync.Mutex
	carriers   []*carrierHealth
	activeName atomic.Value
	Failovers  atomic.Int64
}

func NewWhitelistOrchestrator(candidates []CarrierCandidate) *WhitelistOrchestrator {
	o := &WhitelistOrchestrator{}
	cfg := observatory.DefaultCUSUMConfig()
	cfg.DownwardThreshold = 4.5 // Fast ~2-3 consecutive failure alarm for interactive carrier failover
	for _, c := range candidates {
		det, _ := observatory.NewCUSUMDetector(cfg)
		o.carriers = append(o.carriers, &carrierHealth{
			cand:  c,
			cusum: det,
		})
	}
	o.activeName.Store("none")
	return o
}

func (o *WhitelistOrchestrator) ActiveCarrier() string {
	v, _ := o.activeName.Load().(string)
	return v
}

// DialBest tries carriers in priority order (skipping cooled-down / CUSUM-alarmed legs unless all failed).
func (o *WhitelistOrchestrator) DialBest(ctx context.Context) (net.Conn, string, error) {
	o.mu.Lock()
	order := make([]*carrierHealth, len(o.carriers))
	copy(order, o.carriers)
	o.mu.Unlock()

	// Sort by Priority ascending, pushing cooled-down carriers to the back
	now := time.Now()
	for i := 0; i < len(order); i++ {
		for j := i + 1; j < len(order); j++ {
			o.mu.Lock()
			cdI := now.Before(order[i].cooldownTo)
			cdJ := now.Before(order[j].cooldownTo)
			o.mu.Unlock()
			if (cdI && !cdJ) || (cdI == cdJ && order[j].cand.Priority < order[i].cand.Priority) {
				order[i], order[j] = order[j], order[i]
			}
		}
	}

	var lastErr error
	prev := o.ActiveCarrier()
	for _, ch := range order {
		t0 := time.Now()
		conn, err := ch.cand.Dial(ctx)
		rttMs := float64(time.Since(t0).Microseconds()) / 1000.0
		o.mu.Lock()
		if err == nil {
			ch.failures = 0
			ch.successes++
			ch.cooldownTo = time.Time{}
			if ch.ewmaRTTMs == 0 {
				ch.ewmaRTTMs = rttMs
			} else {
				ch.ewmaRTTMs = ch.ewmaRTTMs*0.7 + rttMs*0.3
			}
			ch.cusum.Update(true) // healthy probe outcome
			o.mu.Unlock()
			if prev != "none" && prev != ch.cand.Name {
				o.Failovers.Add(1)
			}
			o.activeName.Store(ch.cand.Name)
			return conn, ch.cand.Name, nil
		}
		lastErr = err
		ch.failures++
		upd := ch.cusum.Update(false)
		if upd.DownwardAlarm || ch.failures >= 2 {
			ch.cooldownTo = time.Now().Add(30 * time.Second)
		}
		o.mu.Unlock()
	}
	if lastErr == nil {
		lastErr = errors.New("no whitelist carriers registered")
	}
	return nil, "", lastErr
}

// ReportDegradation feeds runtime pass/fail outcomes into Page's Bernoulli CUSUM for a carrier.
func (o *WhitelistOrchestrator) ReportDegradation(carrierName string, pass bool) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, ch := range o.carriers {
		if ch.cand.Name == carrierName {
			upd := ch.cusum.Update(pass)
			if upd.DownwardAlarm {
				ch.cooldownTo = time.Now().Add(45 * time.Second)
				return true
			}
		}
	}
	return false
}
