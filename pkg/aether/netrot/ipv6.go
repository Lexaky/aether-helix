// Package netrot implements Approach N23: IPv6 /64 Ephemeral Endpoint Rotation,
// Spot-Instance Churn Pool Management, and IPv6 Censorship Granularity Classification
// (/128 vs /64 vs /48) for Aether-Helix v6.0.
package netrot

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"time"
)

// RotationMode selects RFC 4941/8981 random or RFC 7217 deterministic HMAC IID generation.
type RotationMode uint8

const (
	ModeRandomRFC4941        RotationMode = iota // Cryptographically random 64-bit IID (RFC 4941/8981)
	ModeDeterministicRFC7217                     // Semantically opaque HMAC-SHA256 IID (RFC 7217)
)

const (
	rfc7217Domain   = "netrot:rfc7217:v1"
	maxIIDGenTries  = 64
	defaultPortHint = 443
)

var (
	ErrInvalidPrefix64     = errors.New("netrot: prefix must be a valid IPv6 /64")
	ErrMissingSecretKey    = errors.New("netrot: RFC 7217 deterministic mode requires a non-empty secret key")
	ErrIIDGenerationFailed = errors.New("netrot: failed to generate non-reserved interface ID")
	ErrNoHealthyInstance   = errors.New("netrot: no healthy spot instance available")
	ErrInstanceNotFound    = errors.New("netrot: spot instance not found")
	ErrDuplicateInstance   = errors.New("netrot: duplicate spot instance ID")
)

// SessionEndpoint describes an ephemeral per-session IPv6 endpoint inside a /64 prefix.
type SessionEndpoint struct {
	SessionID string
	Prefix    netip.Prefix
	Addr      netip.Addr
	Port      uint16
	IssuedAt  time.Time
	ExpiresAt time.Time
}

// RotatorConfig configures an IPv6Rotator for a single /64 prefix.
type RotatorConfig struct {
	Prefix        netip.Prefix
	Mode          RotationMode
	SecretKey     []byte // Required for ModeDeterministicRFC7217; auto-generated if empty in random mode
	InterfaceName string // Optional RFC 7217 Net_Iface discriminator (e.g. "eth0")
	// RandReader optionally overrides crypto/rand.Reader for deterministic testing.
	RandReader io.Reader
}

// IPv6Rotator generates RFC 4941 / RFC 7217 compliant ephemeral IPv6 addresses
// within an assigned /64 prefix while avoiding all reserved anycast and special IIDs.
type IPv6Rotator struct {
	prefix     netip.Prefix
	prefixHi   [8]byte
	mode       RotationMode
	secretKey  []byte
	ifaceName  string
	randReader io.Reader
}

// NewIPv6Rotator constructs a validated IPv6 /64 ephemeral address generator.
func NewIPv6Rotator(cfg RotatorConfig) (*IPv6Rotator, error) {
	if !cfg.Prefix.IsValid() || !cfg.Prefix.Addr().Is6() || cfg.Prefix.Addr().Is4In6() || cfg.Prefix.Bits() != 64 {
		return nil, ErrInvalidPrefix64
	}
	masked := cfg.Prefix.Masked()
	raw := masked.Addr().As16()
	var hi [8]byte
	copy(hi[:], raw[:8])

	if cfg.Mode == ModeDeterministicRFC7217 && len(cfg.SecretKey) == 0 {
		return nil, ErrMissingSecretKey
	}

	rr := cfg.RandReader
	if rr == nil {
		rr = rand.Reader
	}
	iface := cfg.InterfaceName
	if iface == "" {
		iface = "aether0"
	}

	return &IPv6Rotator{
		prefix:     masked,
		prefixHi:   hi,
		mode:       cfg.Mode,
		secretKey:  append([]byte(nil), cfg.SecretKey...),
		ifaceName:  iface,
		randReader: rr,
	}, nil
}

// Prefix returns the masked /64 IPv6 prefix owned by this rotator.
func (r *IPv6Rotator) Prefix() netip.Prefix {
	return r.prefix
}

// Mode returns the configured IID generation mode.
func (r *IPv6Rotator) Mode() RotationMode {
	return r.mode
}

// IsReservedIID reports whether a 64-bit IPv6 Interface Identifier falls into an
// IANA/RFC reserved range that must be avoided (RFC 4291, RFC 2526, RFC 5214, RFC 5453, RFC 7217).
func IsReservedIID(iid [8]byte) bool {
	// 1. Subnet-Router Anycast: 0000:0000:0000:0000 (RFC 4291 Section 2.6.1)
	if iid == ([8]byte{}) {
		return true
	}

	// 2. Reserved IPv6 Subnet Anycast Addresses (RFC 2526):
	//    FDFF:FFFF:FFFF:FF80 through FDFF:FFFF:FFFF:FFFF (includes MIPv6 Home-Agents FE)
	if iid[0] == 0xFD && iid[1] == 0xFF && iid[2] == 0xFF && iid[3] == 0xFF &&
		iid[4] == 0xFF && iid[5] == 0xFF && iid[6] == 0xFF && iid[7] >= 0x80 {
		return true
	}

	// 3. General/All-ones Subnet Anycast range:
	//    FFFF:FFFF:FFFF:FF80 through FFFF:FFFF:FFFF:FFFF
	if iid[0] == 0xFF && iid[1] == 0xFF && iid[2] == 0xFF && iid[3] == 0xFF &&
		iid[4] == 0xFF && iid[5] == 0xFF && iid[6] == 0xFF && iid[7] >= 0x80 {
		return true
	}

	// 4. Reserved IANA Ethernet Block (VRRP, Proxy Mobile, etc., RFC 5453):
	//    0200:5EFF:FE00:0000 through 0200:5EFF:FEFF:FFFF
	if iid[0] == 0x02 && iid[1] == 0x00 && iid[2] == 0x5E && iid[3] == 0xFF && iid[4] == 0xFE {
		return true
	}

	// 5. ISATAP Interface Identifiers (RFC 5214):
	//    0000:5EFE:xxxx:xxxx and 0200:5EFE:xxxx:xxxx
	if (iid[0] == 0x00 || iid[0] == 0x02) && iid[1] == 0x00 && iid[2] == 0x5E && iid[3] == 0xFE {
		return true
	}

	return false
}

// composeAddr combines the /64 prefix high 64 bits with a 64-bit IID.
func (r *IPv6Rotator) composeAddr(iid [8]byte) netip.Addr {
	var full [16]byte
	copy(full[:8], r.prefixHi[:])
	copy(full[8:], iid[:])
	return netip.AddrFrom16(full)
}

// GenerateRandom creates a cryptographically random ephemeral IPv6 address inside
// the /64 prefix following RFC 4941 / RFC 8981 (clears u and g bits, skips reserved IIDs).
func (r *IPv6Rotator) GenerateRandom() (netip.Addr, error) {
	for attempt := 0; attempt < maxIIDGenTries; attempt++ {
		var iid [8]byte
		if _, err := io.ReadFull(r.randReader, iid[:]); err != nil {
			return netip.Addr{}, fmt.Errorf("netrot: read random IID: %w", err)
		}
		// Clear universal/local (u, bit 6 -> 0x02) and group (g, bit 7 -> 0x01) bits per RFC 4941.
		iid[0] &^= 0x03
		if IsReservedIID(iid) {
			continue
		}
		return r.composeAddr(iid), nil
	}
	return netip.Addr{}, ErrIIDGenerationFailed
}

// GenerateDeterministic creates a semantically opaque RFC 7217 ephemeral IPv6 address
// using HMAC-SHA256 over (prefix, interface, sessionID, dadCounter).
// If a candidate IID falls in a reserved range, dadCounter is incremented automatically.
func (r *IPv6Rotator) GenerateDeterministic(sessionID string, dadCounter uint32) (netip.Addr, error) {
	if len(r.secretKey) == 0 {
		return netip.Addr{}, ErrMissingSecretKey
	}
	for attempt := uint32(0); attempt < maxIIDGenTries; attempt++ {
		ctr := dadCounter + attempt
		mac := hmac.New(sha256.New, r.secretKey)
		mac.Write([]byte(rfc7217Domain))
		mac.Write(r.prefixHi[:])
		mac.Write([]byte(r.ifaceName))
		mac.Write([]byte{0})
		mac.Write([]byte(sessionID))
		var cbuf [4]byte
		binary.BigEndian.PutUint32(cbuf[:], ctr)
		mac.Write(cbuf[:])
		sum := mac.Sum(nil)

		var iid [8]byte
		copy(iid[:], sum[:8])
		// Clear u and g bits for clean unicast locally-scoped IID semantics.
		iid[0] &^= 0x03
		if IsReservedIID(iid) {
			continue
		}
		return r.composeAddr(iid), nil
	}
	return netip.Addr{}, ErrIIDGenerationFailed
}

// GenerateSessionAddr generates an IPv6 address inside the /64 using the rotator's active mode.
func (r *IPv6Rotator) GenerateSessionAddr(sessionID string) (netip.Addr, error) {
	if r.mode == ModeDeterministicRFC7217 {
		return r.GenerateDeterministic(sessionID, 0)
	}
	return r.GenerateRandom()
}

// NextSessionEndpoint generates a SessionEndpoint with an ephemeral IPv6 address inside /64.
func (r *IPv6Rotator) NextSessionEndpoint(sessionID string, port uint16, ttl time.Duration, now time.Time) (SessionEndpoint, error) {
	addr, err := r.GenerateSessionAddr(sessionID)
	if err != nil {
		return SessionEndpoint{}, err
	}
	if port == 0 {
		port = defaultPortHint
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return SessionEndpoint{
		SessionID: sessionID,
		Prefix:    r.prefix,
		Addr:      addr,
		Port:      port,
		IssuedAt:  now,
		ExpiresAt: now.Add(ttl),
	}, nil
}
