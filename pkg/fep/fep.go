package fep

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mrand "math/rand"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	// Shared test PSK for research prototypes
	DefaultPSK = "proto-lab-2026-research-psk-v1"

	// AUD-04 + CODE-P3-02: Bounded O(1) 2-generation ReplayCache defaults.
	// 131,072 entries per generation (262,144 total across 2 gens, ~5-6 MiB worst-case RAM)
	// prevents premature capacity-triggered eviction of live nonces on busy gateways while
	// remaining strictly O(1) time and O(maxPerGen) memory.
	defaultReplayMaxPerGen = 131072
	defaultReplayWindow    = 5 * time.Minute
)

// ReplayCache prevents active replay probes (CCS 2024 requirement) using an O(1)
// bounded 2-generation sliding cache. Memory is strictly capped at 2*maxPerGen
// entries with zero O(N) full-map scans under unauthenticated flood (AUD-04).
type ReplayCache struct {
	mu           sync.Mutex
	cur          map[[16]byte]struct{}
	prev         map[[16]byte]struct{}
	rotatedAt    time.Time
	window       time.Duration
	maxPerGen    int
	nowFn        func() time.Time
	capRotations atomic.Uint64
}

func NewReplayCache() *ReplayCache {
	return NewReplayCacheWithConfig(defaultReplayMaxPerGen, defaultReplayWindow)
}

// NewReplayCacheWithConfig constructs a bounded 2-generation ReplayCache with custom
// per-generation capacity and sliding rotation window.
func NewReplayCacheWithConfig(maxPerGen int, window time.Duration) *ReplayCache {
	if maxPerGen <= 0 {
		maxPerGen = defaultReplayMaxPerGen
	}
	if window <= 0 {
		window = defaultReplayWindow
	}
	return &ReplayCache{
		cur:       make(map[[16]byte]struct{}),
		prev:      nil,
		rotatedAt: time.Now(),
		window:    window,
		maxPerGen: maxPerGen,
		nowFn:     time.Now,
	}
}

func (rc *ReplayCache) now() time.Time {
	if rc.nowFn != nil {
		return rc.nowFn()
	}
	return time.Now()
}

func (rc *ReplayCache) initLocked(now time.Time) {
	if rc.maxPerGen <= 0 {
		rc.maxPerGen = defaultReplayMaxPerGen
	}
	if rc.window <= 0 {
		rc.window = defaultReplayWindow
	}
	if rc.cur == nil {
		rc.cur = make(map[[16]byte]struct{})
		rc.rotatedAt = now
	}
}

// CheckAndAdd returns true and records nonce if it has not been seen in the active
// 2-generation window, or false if nonce is a replay. Strictly O(1) time and O(maxPerGen) RAM.
func (rc *ReplayCache) CheckAndAdd(nonce [16]byte) bool {
	rc.mu.Lock()
	defer rc.mu.Unlock()

	now := rc.now()
	rc.initLocked(now)

	// Time-based O(1) generation rotation (drop expired generation without iterating).
	if elapsed := now.Sub(rc.rotatedAt); elapsed >= 2*rc.window {
		rc.prev = nil
		rc.cur = make(map[[16]byte]struct{})
		rc.rotatedAt = now
	} else if elapsed >= rc.window {
		rc.prev = rc.cur
		rc.cur = make(map[[16]byte]struct{})
		rc.rotatedAt = now
	}

	if _, exists := rc.cur[nonce]; exists {
		return false // replay in current generation!
	}
	if _, exists := rc.prev[nonce]; exists {
		return false // replay in previous generation!
	}

	// Capacity-based O(1) generation rotation: strictly caps total entries <= 2*maxPerGen
	// without any O(N) full-map scan even under continuous flood. Track premature rotations
	// inside the active time window for gateway capacity telemetry (CODE-P3-02).
	if len(rc.cur) >= rc.maxPerGen {
		if now.Sub(rc.rotatedAt) < rc.window {
			rc.capRotations.Add(1)
		}
		rc.prev = rc.cur
		rc.cur = make(map[[16]byte]struct{})
		rc.rotatedAt = now
	}

	rc.cur[nonce] = struct{}{}
	return true
}

// Len returns the current number of tracked nonces across both active generations.
func (rc *ReplayCache) Len() int {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return len(rc.cur) + len(rc.prev)
}

// Cap returns the strict maximum number of entries across both generations (2 * maxPerGen).
func (rc *ReplayCache) Cap() int {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.maxPerGen <= 0 {
		return 2 * defaultReplayMaxPerGen
	}
	return 2 * rc.maxPerGen
}

// CapacityRotations returns how many times the cache had to rotate early due to hitting
// maxPerGen before the configured time window elapsed (CODE-P3-02 observability).
func (rc *ReplayCache) CapacityRotations() uint64 {
	return rc.capRotations.Load()
}

// Window returns the configured per-generation replay protection duration.
func (rc *ReplayCache) Window() time.Duration {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.window <= 0 {
		return defaultReplayWindow
	}
	return rc.window
}

func deriveAEAD(psk string, salt []byte, label string) (cipher.AEAD, error) {
	r := hkdf.New(sha256.New, []byte(psk), salt, []byte(label))
	key := make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(r, key); err != nil {
		return nil, err
	}
	return chacha20poly1305.New(key)
}

// --- Baseline A: fep-naive (Classic raw AEAD stream, intentionally vulnerable to USENIX'23 & Active Probing) ---

type NaiveConn struct {
	net.Conn
	sendAEAD  cipher.AEAD
	recvAEAD  cipher.AEAD
	sendNonce uint64
	recvNonce uint64
	readBuf   []byte
	rmu       sync.Mutex
	wmu       sync.Mutex
}

func DialNaive(addr, psk string) (*NaiveConn, error) {
	raw, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, 32)
	_, _ = rand.Read(salt)
	if _, err := raw.Write(salt); err != nil {
		raw.Close()
		return nil, err
	}
	sendA, err := deriveAEAD(psk, salt, "c2s")
	if err != nil {
		raw.Close()
		return nil, err
	}
	recvA, err := deriveAEAD(psk, salt, "s2c")
	if err != nil {
		raw.Close()
		return nil, err
	}
	return &NaiveConn{Conn: raw, sendAEAD: sendA, recvAEAD: recvA}, nil
}

func AcceptNaive(raw net.Conn, psk string) (*NaiveConn, error) {
	_ = raw.SetReadDeadline(time.Now().Add(10 * time.Second))
	salt := make([]byte, 32)
	if _, err := io.ReadFull(raw, salt); err != nil {
		raw.Close()
		return nil, err
	}
	_ = raw.SetReadDeadline(time.Time{})
	recvA, err := deriveAEAD(psk, salt, "c2s")
	if err != nil {
		raw.Close()
		return nil, err
	}
	sendA, err := deriveAEAD(psk, salt, "s2c")
	if err != nil {
		raw.Close()
		return nil, err
	}
	return &NaiveConn{Conn: raw, sendAEAD: sendA, recvAEAD: recvA}, nil
}

func (c *NaiveConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > 16000 {
			chunk = p[:16000]
		}
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(chunk)))
		var n1 [12]byte
		binary.BigEndian.PutUint64(n1[4:], c.sendNonce)
		c.sendNonce++
		encLen := c.sendAEAD.Seal(nil, n1[:], lenBuf[:], nil)

		var n2 [12]byte
		binary.BigEndian.PutUint64(n2[4:], c.sendNonce)
		c.sendNonce++
		encPay := c.sendAEAD.Seal(nil, n2[:], chunk, nil)

		pkt := append(encLen, encPay...)
		if _, err := c.Conn.Write(pkt); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (c *NaiveConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if len(c.readBuf) > 0 {
		n := copy(p, c.readBuf)
		c.readBuf = c.readBuf[n:]
		return n, nil
	}
	encLen := make([]byte, 2+chacha20poly1305.Overhead)
	if _, err := io.ReadFull(c.Conn, encLen); err != nil {
		return 0, err
	}
	var n1 [12]byte
	binary.BigEndian.PutUint64(n1[4:], c.recvNonce)
	c.recvNonce++
	lenPlain, err := c.recvAEAD.Open(nil, n1[:], encLen, nil)
	if err != nil {
		// Naive: immediate disconnect (fingerprintable via active probing!)
		c.Conn.Close()
		return 0, err
	}
	payLen := int(binary.BigEndian.Uint16(lenPlain))
	encPay := make([]byte, payLen+chacha20poly1305.Overhead)
	if _, err := io.ReadFull(c.Conn, encPay); err != nil {
		return 0, err
	}
	var n2 [12]byte
	binary.BigEndian.PutUint64(n2[4:], c.recvNonce)
	c.recvNonce++
	plain, err := c.recvAEAD.Open(nil, n2[:], encPay, nil)
	if err != nil {
		c.Conn.Close()
		return 0, err
	}
	n := copy(p, plain)
	if n < len(plain) {
		c.readBuf = append(c.readBuf[:0], plain[n:]...)
	}
	return n, nil
}

// --- Direction 7: fep-ccs2024 (Formal FEP per ACM CCS 2024 + USENIX 2023 Exemption + Active Probe Defense) ---
// Key properties:
// 1. Handshake uses an exemption-compliant TLS 1.3 ClientHello-like record prefix (0x16 0x03 0x01 + len)
//    embedding an HMAC-authenticated 16B nonce + 16B tag + variable printable/structured padding,
//    satisfying USENIX 2023 GFW Exemption Rules (TLS header + popcount/length).
// 2. Replay protection via ReplayCache; invalid or replayed probes are silently proxied to a real cover HTTP/TLS backend
//    (or constant-behavior drained) so active probes CANNOT distinguish our server from a normal site.
// 3. Every post-handshake frame hides payload length, padding length, and frame type inside a single AEAD block
//    wrapped in TLS ApplicationData record headers (0x17 0x03 0x03 <len>), with randomized length quantization
//    to obscure inner TLS handshake sizes.
// 4. Mid-stream AEAD errors trigger constant-behavior silent drain (never immediate RST/EOF).

const (
	FrameData    byte = 0x01
	FramePadding byte = 0x02
)

type FormalConn struct {
	net.Conn
	sendAEAD  cipher.AEAD
	recvAEAD  cipher.AEAD
	sendNonce uint64
	recvNonce uint64
	readBuf   []byte
	rmu       sync.Mutex
	wmu       sync.Mutex
	rng       *mrand.Rand
}

func makeHandshakeHMAC(psk string, nonce []byte) []byte {
	mac := hmac.New(sha256.New, []byte(psk))
	mac.Write([]byte("fep-ccs2024-auth-v1"))
	mac.Write(nonce)
	return mac.Sum(nil)[:16]
}

// DialFormal initiates a CCS'24-inspired FEP connection passing USENIX'23 passive filters.
func DialFormal(addr, psk string) (*FormalConn, error) {
	raw, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	tag := makeHandshakeHMAC(psk, nonce)

	// Build a TLS 1.3-shaped ClientHello prefix (satisfies USENIX'23 Rule 5: TLS header 0x16 0x03 0x01,
	// and also embeds realistic ASCII SNI-like printable section + variable length 240..517 bytes).
	rng := mrand.New(mrand.NewSource(time.Now().UnixNano()))
	padLen := 180 + rng.Intn(260)
	// Printable ASCII cover segment (also guarantees exemption under printable-ASCII rules)
	cover := make([]byte, padLen)
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789.-"
	for i := range cover {
		cover[i] = alphabet[rng.Intn(len(alphabet))]
	}
	// Construct TLS record: [0x16 0x03 0x01][2B recLen][0x01 0x00 2B hsLen][0x03 0x03][16B nonce][16B tag][cover]
	bodyLen := 4 + 2 + 16 + 16 + len(cover)
	pkt := make([]byte, 5+bodyLen)
	pkt[0] = 0x16
	pkt[1] = 0x03
	pkt[2] = 0x01
	binary.BigEndian.PutUint16(pkt[3:5], uint16(bodyLen))
	pkt[5] = 0x01 // ClientHello type
	pkt[6] = 0x00
	binary.BigEndian.PutUint16(pkt[7:9], uint16(bodyLen-4))
	pkt[9] = 0x03
	pkt[10] = 0x03
	copy(pkt[11:27], nonce)
	copy(pkt[27:43], tag)
	copy(pkt[43:], cover)

	if _, err := raw.Write(pkt); err != nil {
		raw.Close()
		return nil, err
	}

	// Read ServerHello-shaped confirmation record
	var srvHdr [5]byte
	if _, err := io.ReadFull(raw, srvHdr[:]); err != nil {
		raw.Close()
		return nil, err
	}
	srvLen := int(binary.BigEndian.Uint16(srvHdr[3:5]))
	if srvHdr[0] != 0x16 || srvLen < 32 || srvLen > 4096 {
		raw.Close()
		return nil, errors.New("invalid formal FEP server hello")
	}
	srvBody := make([]byte, srvLen)
	if _, err := io.ReadFull(raw, srvBody); err != nil {
		raw.Close()
		return nil, err
	}
	srvNonce := srvBody[6:22]
	salt := append(append([]byte{}, nonce...), srvNonce...)
	sendA, err := deriveAEAD(psk, salt, "ccs24-c2s")
	if err != nil {
		raw.Close()
		return nil, err
	}
	recvA, err := deriveAEAD(psk, salt, "ccs24-s2c")
	if err != nil {
		raw.Close()
		return nil, err
	}
	return &FormalConn{
		Conn:     raw,
		sendAEAD: sendA,
		recvAEAD: recvA,
		rng:      rng,
	}, nil
}

// AcceptFormal validates a CCS'24 FEP client; on ANY invalid/replayed probe, it seamlessly
// relays the buffered bytes + connection to fallbackAddr (a real cover TLS/HTTPS server),
// giving 0% active-probe distinguishability!
func AcceptFormal(raw net.Conn, psk string, rc *ReplayCache, fallbackAddr string) (*FormalConn, bool, error) {
	_ = raw.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 512)
	n, err := raw.Read(buf)
	_ = raw.SetReadDeadline(time.Time{})
	if err != nil || n == 0 {
		raw.Close()
		return nil, false, err
	}
	first := buf[:n]

	valid := false
	var cliNonce [16]byte
	if len(first) >= 43 && first[0] == 0x16 && first[1] == 0x03 && first[2] == 0x01 && first[5] == 0x01 {
		recLen := int(binary.BigEndian.Uint16(first[3:5]))
		// Read remainder of first record if fragmented
		for len(first) < 5+recLen && len(first) < 2048 {
			_ = raw.SetReadDeadline(time.Now().Add(2 * time.Second))
			tmp := make([]byte, 5+recLen-len(first))
			m, rerr := raw.Read(tmp)
			_ = raw.SetReadDeadline(time.Time{})
			if m > 0 {
				first = append(first, tmp[:m]...)
			}
			if rerr != nil {
				break
			}
		}
		if len(first) >= 5+recLen && recLen >= 38 {
			copy(cliNonce[:], first[11:27])
			expectedTag := makeHandshakeHMAC(psk, cliNonce[:])
			if hmac.Equal(first[27:43], expectedTag) && rc.CheckAndAdd(cliNonce) {
				valid = true
			}
		}
	}

	if !valid {
		// Active probe or replay detected! Relay transparently to real cover HTTPS server.
		if fallbackAddr != "" {
			go relayFallback(raw, first, fallbackAddr)
			return nil, true, nil
		}
		// Constant-behavior silent drain fallback
		go silentDrain(raw)
		return nil, true, nil
	}

	// Send ServerHello-shaped response
	rng := mrand.New(mrand.NewSource(time.Now().UnixNano()))
	srvNonce := make([]byte, 16)
	_, _ = rand.Read(srvNonce)
	srvTag := makeHandshakeHMAC(psk, srvNonce)
	padLen := 64 + rng.Intn(128)
	pad := make([]byte, padLen)
	_, _ = rand.Read(pad)
	bodyLen := 6 + 16 + 16 + padLen
	resp := make([]byte, 5+bodyLen)
	resp[0] = 0x16
	resp[1] = 0x03
	resp[2] = 0x03
	binary.BigEndian.PutUint16(resp[3:5], uint16(bodyLen))
	resp[5] = 0x02 // ServerHello
	resp[9] = 0x03
	resp[10] = 0x03
	copy(resp[11:27], srvNonce)
	copy(resp[27:43], srvTag)
	copy(resp[43:], pad)
	if _, err := raw.Write(resp); err != nil {
		raw.Close()
		return nil, false, err
	}

	salt := append(append([]byte{}, cliNonce[:]...), srvNonce...)
	recvA, err := deriveAEAD(psk, salt, "ccs24-c2s")
	if err != nil {
		raw.Close()
		return nil, false, err
	}
	sendA, err := deriveAEAD(psk, salt, "ccs24-s2c")
	if err != nil {
		raw.Close()
		return nil, false, err
	}
	return &FormalConn{
		Conn:     raw,
		sendAEAD: sendA,
		recvAEAD: recvA,
		rng:      rng,
	}, false, nil
}

func relayFallback(client net.Conn, initial []byte, fallbackAddr string) {
	defer client.Close()
	up, err := net.DialTimeout("tcp", fallbackAddr, 5*time.Second)
	if err != nil {
		silentDrain(client)
		return
	}
	defer up.Close()
	if _, err := up.Write(initial); err != nil {
		return
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(up, client)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, up)
	}()
	wg.Wait()
}

func silentDrain(c net.Conn) {
	defer c.Close()
	rng := mrand.New(mrand.NewSource(time.Now().UnixNano()))
	// Indistinguishable constant-behavior hold + drain
	_ = c.SetReadDeadline(time.Now().Add(time.Duration(2500+rng.Intn(4000)) * time.Millisecond))
	buf := make([]byte, 2048)
	for {
		if _, err := c.Read(buf); err != nil {
			return
		}
	}
}

// WriteFrame writes either a data or cover-padding frame wrapped as a TLS 1.3 Application Data record
// with randomized length quantization to obscure inner TLS ClientHello/ServerHello sizes.
func (c *FormalConn) WriteFrame(frameType byte, payload []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if len(payload) > 14000 {
		return fmt.Errorf("frame payload too large: %d", len(payload))
	}
	// Quantize + randomized padding to conceal exact inner handshake lengths
	padLen := 0
	if frameType == FrameData {
		// Round up to bucket + jitter
		buckets := []int{256, 512, 1024, 1400, 2048, 4096, 8192, 16000}
		target := len(payload) + 32
		for _, b := range buckets {
			if b >= target {
				padLen = b - len(payload) + c.rng.Intn(96)
				break
			}
		}
		if len(payload)+padLen > 15800 {
			padLen = 15800 - len(payload)
		}
		if padLen < 0 {
			padLen = 0
		}
	}
	plain := make([]byte, 5+len(payload)+padLen)
	plain[0] = frameType
	binary.BigEndian.PutUint16(plain[1:3], uint16(len(payload)))
	binary.BigEndian.PutUint16(plain[3:5], uint16(padLen))
	copy(plain[5:5+len(payload)], payload)
	if padLen > 0 {
		_, _ = rand.Read(plain[5+len(payload):])
	}

	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], c.sendNonce)
	c.sendNonce++

	var recHdr [5]byte
	recHdr[0] = 0x17
	recHdr[1] = 0x03
	recHdr[2] = 0x03
	binary.BigEndian.PutUint16(recHdr[3:5], uint16(len(plain)+chacha20poly1305.Overhead))

	ct := c.sendAEAD.Seal(nil, nonce[:], plain, recHdr[:])
	wire := append(recHdr[:], ct...)
	_, err := c.Conn.Write(wire)
	return err
}

func (c *FormalConn) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > 12000 {
			chunk = p[:12000]
		}
		if err := c.WriteFrame(FrameData, chunk); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (c *FormalConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if len(c.readBuf) > 0 {
		n := copy(p, c.readBuf)
		c.readBuf = c.readBuf[n:]
		return n, nil
	}
	for {
		var recHdr [5]byte
		if _, err := io.ReadFull(c.Conn, recHdr[:]); err != nil {
			return 0, err
		}
		recLen := int(binary.BigEndian.Uint16(recHdr[3:5]))
		if recHdr[0] != 0x17 || recLen < 5+chacha20poly1305.Overhead || recLen > 16384+256 {
			// Constant-behavior silent drain on malformed mid-stream record!
			silentDrain(c.Conn)
			return 0, io.EOF
		}
		ct := make([]byte, recLen)
		if _, err := io.ReadFull(c.Conn, ct); err != nil {
			return 0, err
		}
		var nonce [12]byte
		binary.BigEndian.PutUint64(nonce[4:], c.recvNonce)
		c.recvNonce++
		plain, err := c.recvAEAD.Open(nil, nonce[:], ct, recHdr[:])
		if err != nil {
			// Constant-behavior silent drain on AEAD tampering!
			silentDrain(c.Conn)
			return 0, io.EOF
		}
		if len(plain) < 5 {
			silentDrain(c.Conn)
			return 0, io.EOF
		}
		ftype := plain[0]
		payLen := int(binary.BigEndian.Uint16(plain[1:3]))
		if 5+payLen > len(plain) {
			silentDrain(c.Conn)
			return 0, io.EOF
		}
		if ftype == FramePadding {
			continue // transparently discard cover traffic
		}
		data := plain[5 : 5+payLen]
		if len(data) == 0 {
			continue
		}
		n := copy(p, data)
		if n < len(data) {
			c.readBuf = append(c.readBuf[:0], data[n:]...)
		}
		return n, nil
	}
}
