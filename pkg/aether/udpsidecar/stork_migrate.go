package udpsidecar

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"proto-lab/pkg/aether/conflux"
)

// =============================================================================
// Helix v8.1 P1.3: Stork-Style Connection Migration (arXiv:2610.06179)
//   Handshake (Stage 2 XHTTP CDN / Stage 3 RU-Bridge) -> Direct UDP-Sidecar!
//
// When a censor blocks direct TCP/TLS handshakes to the Exit-VPS (requiring
// Stage 2 CDN XHTTP or Stage 3 RU-Bridge ZTB v2 to bootstrap the E2E HLX9
// session), established/stateless UDP flows often remain reachable directly.
//
// Protocol flow (1 RTT, zero extra bridge traffic after migration):
//   1. Exit-VPS emits a compact `MigrationOffer` inside the E2E authenticated
//      Conflux control channel (`conflux.CmdUDPMigrate = 0x0F`).
//   2. Client opens a direct UDP socket to `offer.DirectAddr()` using keys
//      derived from the E2E HLX9 SessionMaster (which neither CDN nor RU-Bridge
//      possesses!), sends optional CPS warmup + `pktMigrateProbe` carrying
//      `offer.Nonce` (QUIC PATH_CHALLENGE equivalent).
//   3. Exit-VPS authenticates LWO + AEAD + anti-replay, binds client's direct
//      UDP endpoint, and replies `pktMigrateOK` echoing `offer.Nonce`.
//   4. Client verifies constant-time nonce match -> activates direct UDP
//      datagram fast-path + direct BulkStream offload (saving ~99% Bridge/CDN
//      bandwidth while keeping TCP/Bridge alive silently as instant fallback!).
// =============================================================================

const (
	migrationOfferVersion byte = 1
	migrationNonceLen          = 16
	migrationMaxHostLen        = 128
	migrationTimeout           = 450 * time.Millisecond
)

// MigrationOffer is sent by Exit-VPS inside E2E HLX9 (CmdUDPMigrate) to invite
// a bridged/CDN client to migrate high-volume UDP/Bulk traffic directly to Exit-VPS.
type MigrationOffer struct {
	DirectHost  string
	DirectPort  uint16
	Flags       byte
	ExpiresUnix int64
	Nonce       [migrationNonceLen]byte
}

// NewMigrationOffer creates a fresh time-bounded Stork migration offer with a random 128-bit challenge nonce.
func NewMigrationOffer(directHost string, directPort uint16, ttl time.Duration) (MigrationOffer, error) {
	if directHost == "" || len(directHost) > migrationMaxHostLen || directPort == 0 {
		return MigrationOffer{}, errors.New("stork: invalid direct UDP endpoint")
	}
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	var offer MigrationOffer
	offer.DirectHost = directHost
	offer.DirectPort = directPort
	offer.ExpiresUnix = time.Now().Add(ttl).Unix()
	if _, err := rand.Read(offer.Nonce[:]); err != nil {
		return MigrationOffer{}, err
	}
	return offer, nil
}

// DirectAddr returns "host:port" suitable for net.DialUDP.
func (o MigrationOffer) DirectAddr() string {
	return net.JoinHostPort(o.DirectHost, strconv.Itoa(int(o.DirectPort)))
}

// ValidateMigrationOffer verifies a presented Stork migration challenge nonce against
// a server-issued MigrationOffer's Nonce and ExpiresUnix timestamp in constant time.
func ValidateMigrationOffer(offer MigrationOffer, presentedNonce []byte, now time.Time) error {
	if offer.ExpiresUnix <= 0 || now.Unix() > offer.ExpiresUnix {
		return errors.New("stork: migration offer expired")
	}
	if len(presentedNonce) != migrationNonceLen {
		return errors.New("stork: invalid migration challenge nonce length")
	}
	if subtle.ConstantTimeCompare(presentedNonce, offer.Nonce[:]) != 1 {
		return errors.New("stork: migration challenge nonce mismatch")
	}
	return nil
}

// Marshal encodes MigrationOffer into a compact binary payload (29 + len(DirectHost) bytes).
func (o MigrationOffer) Marshal() ([]byte, error) {
	if o.DirectHost == "" || len(o.DirectHost) > migrationMaxHostLen || o.DirectPort == 0 {
		return nil, errors.New("stork: invalid migration offer")
	}
	out := make([]byte, 1+2+1+8+migrationNonceLen+1+len(o.DirectHost))
	out[0] = migrationOfferVersion
	binary.BigEndian.PutUint16(out[1:3], o.DirectPort)
	out[3] = o.Flags
	binary.BigEndian.PutUint64(out[4:12], uint64(o.ExpiresUnix))
	copy(out[12:12+migrationNonceLen], o.Nonce[:])
	out[12+migrationNonceLen] = byte(len(o.DirectHost))
	copy(out[13+migrationNonceLen:], o.DirectHost)
	return out, nil
}

// UnmarshalMigrationOffer decodes and validates a wire MigrationOffer payload.
func UnmarshalMigrationOffer(raw []byte) (MigrationOffer, error) {
	minLen := 1 + 2 + 1 + 8 + migrationNonceLen + 1
	if len(raw) < minLen {
		return MigrationOffer{}, errors.New("stork: truncated migration offer")
	}
	if raw[0] != migrationOfferVersion {
		return MigrationOffer{}, fmt.Errorf("stork: unsupported offer version %d", raw[0])
	}
	port := binary.BigEndian.Uint16(raw[1:3])
	flags := raw[3]
	exp := int64(binary.BigEndian.Uint64(raw[4:12]))
	var nonce [migrationNonceLen]byte
	copy(nonce[:], raw[12:12+migrationNonceLen])
	hostLen := int(raw[12+migrationNonceLen])
	if hostLen == 0 || hostLen > migrationMaxHostLen || len(raw) < minLen+hostLen || port == 0 {
		return MigrationOffer{}, errors.New("stork: malformed host/port in migration offer")
	}
	host := string(raw[minLen : minLen+hostLen])
	return MigrationOffer{
		DirectHost:  host,
		DirectPort:  port,
		Flags:       flags,
		ExpiresUnix: exp,
		Nonce:       nonce,
	}, nil
}

// ValidateMigrationPath performs a 1-RTT Stork PATH_CHALLENGE / PATH_RESPONSE over the
// direct UDP path using the 128-bit offer nonce and marks the client as migrated on match!
func (c *Client) ValidateMigrationPath(ctx context.Context, nonce [migrationNonceLen]byte) (time.Duration, error) {
	if c == nil {
		return 0, ErrUDPBlocked
	}
	pid := c.probeSeq.Add(1)
	ch := make(chan []byte, 1)
	c.migrateMu.Lock()
	c.migrateWait[pid] = ch
	c.migrateMu.Unlock()
	defer func() {
		c.migrateMu.Lock()
		delete(c.migrateWait, pid)
		c.migrateMu.Unlock()
	}()

	t0 := time.Now()
	if err := c.sendPacket(pktMigrateProbe, 0, pid, nonce[:], true); err != nil {
		return 0, err
	}

	timer := time.NewTimer(migrationTimeout)
	defer timer.Stop()
	select {
	case echoed := <-ch:
		if len(echoed) != migrationNonceLen || subtle.ConstantTimeCompare(echoed, nonce[:]) != 1 {
			return 0, errors.New("stork: migration challenge nonce mismatch")
		}
		rtt := time.Since(t0)
		c.rttUs.Store(rtt.Microseconds())
		c.healthy.Store(true)
		c.migrated.Store(true)
		return rtt, nil
	case <-timer.C:
		return 0, ErrUDPBlocked
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-c.closed:
		return 0, errors.New("stork: udp sidecar closed")
	}
}

// Migrated reports whether this UDP-Sidecar client completed a Stork direct-UDP migration.
func (c *Client) Migrated() bool {
	if c == nil {
		return false
	}
	return c.migrated.Load()
}

// AttachMigratedClient executes the full Stork connection migration from a bridged/CDN
// Conflux session directly onto Exit-VPS UDP-Sidecar in 1 RTT.
// If the direct UDP path is blocked by TSPU, it closes cleanly and returns ErrUDPBlocked
// while leaving the underlying Stage 2/3 Conflux session 100% undisturbed!
func AttachMigratedClient(ctx context.Context, offer MigrationOffer, sess *conflux.Session, opts ClientOptions) (*Client, time.Duration, error) {
	if offer.ExpiresUnix > 0 && time.Now().Unix() > offer.ExpiresUnix {
		return nil, 0, errors.New("stork: migration offer expired")
	}
	cli, err := AttachClient(ctx, offer.DirectAddr(), sess, opts)
	if err != nil {
		return nil, 0, err
	}
	rtt, err := cli.ValidateMigrationPath(ctx, offer.Nonce)
	if err != nil {
		_ = cli.Close()
		return nil, 0, err
	}
	return cli, rtt, nil
}
