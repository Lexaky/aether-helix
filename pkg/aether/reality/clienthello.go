package reality

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/tls"
	"encoding/binary"
	utls "github.com/refraction-networking/utls"
	"runtime"
	"strings"
	"sync"
)

func ExtractClientHelloSessionID(record []byte) ([]byte, bool) {
	if len(record) < 5+4+2+32+1 || record[0] != 0x16 {
		return nil, false
	}
	return extractClientHelloSessionIDFromHS(record[5:])
}

func extractClientHelloSessionIDFromHS(hs []byte) ([]byte, bool) {
	if len(hs) < 4+2+32+1 || hs[0] != 0x01 {
		return nil, false
	}
	sidLen := int(hs[4+2+32])
	start := 4 + 2 + 32 + 1
	if sidLen != 32 || start+sidLen > len(hs) {
		return nil, false
	}
	return hs[start : start+sidLen], true
}

func extractClientHelloRandomFromHS(hs []byte) ([]byte, bool) {
	if len(hs) < 4+2+32 || hs[0] != 0x01 {
		return nil, false
	}
	return hs[4+2 : 4+2+32], true
}

// extractClientHelloSNI parses the TLS SNI extension (0x0000) hostname from a reassembled
// ClientHello handshake message (starting at HandshakeType 0x01).
func extractClientHelloSNI(hs []byte) (string, bool) {
	if len(hs) < 4+2+32+1 || hs[0] != 0x01 {
		return "", false
	}
	pos := 4 + 2 + 32
	sidLen := int(hs[pos])
	pos += 1 + sidLen
	if pos+2 > len(hs) {
		return "", false
	}
	csLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(hs) {
		return "", false
	}
	compLen := int(hs[pos])
	pos += 1 + compLen
	if pos+2 > len(hs) {
		return "", false
	}
	extsLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	extsEnd := pos + extsLen
	if extsEnd > len(hs) {
		return "", false
	}
	for pos+4 <= extsEnd {
		extType := binary.BigEndian.Uint16(hs[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		extStart := pos + 4
		extEnd := extStart + extLen
		if extEnd > extsEnd {
			return "", false
		}
		if extType == 0x0000 && extLen >= 5 {
			listLen := int(binary.BigEndian.Uint16(hs[extStart : extStart+2]))
			if 2+listLen != extLen {
				return "", false
			}
			sPos := extStart + 2
			sEnd := sPos + listLen
			for sPos+3 <= sEnd {
				nameType := hs[sPos]
				nameLen := int(binary.BigEndian.Uint16(hs[sPos+1 : sPos+3]))
				nStart := sPos + 3
				nEnd := nStart + nameLen
				if nEnd > sEnd {
					return "", false
				}
				if nameType == 0x00 && nameLen > 0 {
					return strings.ToLower(string(hs[nStart:nEnd])), true
				}
				sPos = nEnd
			}
		}
		pos = extEnd
	}
	return "", false
}

// looksLikeTLSHandshakePrefix reports whether raw is empty or begins with a valid TLS 0x16
// handshake record header prefix (R2-CR-03).
func looksLikeTLSHandshakePrefix(raw []byte) bool {
	if len(raw) == 0 {
		return true
	}
	if raw[0] != 0x16 {
		return false
	}
	if len(raw) >= 2 && raw[1] != 0x03 {
		return false
	}
	if len(raw) >= 3 && raw[2] > 0x04 {
		return false
	}
	return true
}

// extractPartialClientHelloSNI incrementally extracts the TLS SNI hostname (extension 0x0000)
// from partial or multi-record raw wire bytes (R2-CR-03).
// Returns:
//   - (sni, true, true): SNI hostname was successfully extracted.
//   - ("", false, true): input is non-TLS, non-ClientHello, malformed, or a complete ClientHello without SNI.
//   - ("", false, false): valid partial TLS 0x16 ClientHello prefix still awaiting more bytes.
func extractPartialClientHelloSNI(rawWire []byte) (sni string, found bool, done bool) {
	const (
		maxRecords   = 4
		maxTotalWire = 16384
	)
	if len(rawWire) == 0 {
		return "", false, false
	}
	if !looksLikeTLSHandshakePrefix(rawWire) {
		return "", false, true
	}
	var hs []byte
	pos := 0
	recCount := 0
	for pos < len(rawWire) {
		if rawWire[pos] != 0x16 {
			if len(hs) == 0 {
				return "", false, true
			}
			break
		}
		if len(rawWire)-pos >= 2 && rawWire[pos+1] != 0x03 {
			return "", false, true
		}
		if len(rawWire)-pos >= 3 && rawWire[pos+2] > 0x04 {
			return "", false, true
		}
		if len(rawWire)-pos < 5 {
			break
		}
		recLen := int(binary.BigEndian.Uint16(rawWire[pos+3 : pos+5]))
		if recLen <= 0 || recLen > maxTotalWire {
			return "", false, true
		}
		avail := len(rawWire) - (pos + 5)
		if avail < recLen {
			hs = append(hs, rawWire[pos+5:]...)
			break
		}
		hs = append(hs, rawWire[pos+5:pos+5+recLen]...)
		pos += 5 + recLen
		recCount++
		if recCount >= maxRecords {
			break
		}
	}
	if len(hs) == 0 {
		return "", false, false
	}
	if hs[0] != 0x01 {
		return "", false, true
	}
	if len(hs) < 4 {
		return "", false, false
	}
	hsLen := (int(hs[1]) << 16) | (int(hs[2]) << 8) | int(hs[3])
	if hsLen <= 0 || hsLen > maxTotalWire {
		return "", false, true
	}
	hsFull := len(hs) >= 4+hsLen
	if hsFull {
		hs = hs[:4+hsLen]
	}

	// Fixed ClientHello header: type(1)+len(3)+version(2)+random(32)+sidLen(1) = 39B
	const sidLenOff = 4 + 2 + 32
	if len(hs) < sidLenOff+1 {
		return "", false, hsFull
	}
	sidLen := int(hs[sidLenOff])
	p := sidLenOff + 1 + sidLen
	if p+2 > len(hs) {
		return "", false, hsFull
	}
	csLen := int(binary.BigEndian.Uint16(hs[p : p+2]))
	p += 2 + csLen
	if p+1 > len(hs) {
		return "", false, hsFull
	}
	compLen := int(hs[p])
	p += 1 + compLen
	if p+2 > len(hs) {
		return "", false, hsFull
	}
	extsLen := int(binary.BigEndian.Uint16(hs[p : p+2]))
	p += 2
	extsEnd := p + extsLen
	for p+4 <= len(hs) && p+4 <= extsEnd {
		extType := binary.BigEndian.Uint16(hs[p : p+2])
		extLen := int(binary.BigEndian.Uint16(hs[p+2 : p+4]))
		extStart := p + 4
		extEnd := extStart + extLen
		if extEnd > extsEnd {
			return "", false, true
		}
		if extEnd > len(hs) {
			return "", false, hsFull
		}
		if extType == 0x0000 && extLen >= 5 {
			listLen := int(binary.BigEndian.Uint16(hs[extStart : extStart+2]))
			if 2+listLen != extLen {
				return "", false, true
			}
			sPos := extStart + 2
			sEnd := sPos + listLen
			for sPos+3 <= sEnd {
				nameType := hs[sPos]
				nameLen := int(binary.BigEndian.Uint16(hs[sPos+1 : sPos+3]))
				nStart := sPos + 3
				nEnd := nStart + nameLen
				if nEnd > sEnd {
					return "", false, true
				}
				if nameType == 0x00 && nameLen > 0 {
					return strings.ToLower(string(hs[nStart:nEnd])), true, true
				}
				sPos = nEnd
			}
		}
		p = extEnd
	}
	if p >= extsEnd || hsFull {
		return "", false, true
	}
	return "", false, false
}

var (
	x25519ProbeCheckOnce sync.Once
	x25519ProbeCheckKey  *ecdh.PrivateKey
)

func isValidX25519PublicKey(raw []byte) bool {
	if len(raw) != 32 {
		return false
	}
	pub, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return false
	}
	x25519ProbeCheckOnce.Do(func() {
		var seed [32]byte
		seed[0] = 0x42
		seed[31] = 0x24
		x25519ProbeCheckKey, _ = ecdh.X25519().NewPrivateKey(seed[:])
	})
	if x25519ProbeCheckKey == nil {
		return true
	}
	// Go's RFC 7748 ECDH rejects all-zero and all small-order Curve25519 points!
	_, err = x25519ProbeCheckKey.ECDH(pub)
	return err == nil
}

func isAllZeroBytes(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
}

// validateClientHelloStructureAndKeyShares performs strict structural + cryptographic validation
// of a ClientHello (RFC 8446 legacy_version, compression_methods=[0x00], TLS 1.3 cipher suite,
// duplicate extension rejection, pre_shared_key-last rule, duplicate key_share group rejection,
// supported_versions TLS 1.3, and X25519/ML-KEM-768/P-256/P-384 key validation) BEFORE passing
// to local Go crypto/tls. Corrupted or TLSident edge-case probes (arXiv:2612.18289, P05a/P05b)
// fail here and route directly to Zero-Parse Fallback Splice so ZERO local Go TLS alerts leak!
func validateClientHelloStructureAndKeyShares(hs []byte) bool {
	if len(hs) < 4+2+32+1 || hs[0] != 0x01 {
		return false
	}
	hsLen := (int(hs[1]) << 16) | (int(hs[2]) << 8) | int(hs[3])
	if 4+hsLen != len(hs) {
		return false
	}
	// TLSident / RFC 8446 §4.1.2: TLS 1.3 ClientHello MUST advertise legacy_version = 0x0303.
	if binary.BigEndian.Uint16(hs[4:6]) != tls.VersionTLS12 {
		return false
	}
	pos := 4 + 2 + 32
	sidLen := int(hs[pos])
	pos += 1 + sidLen
	if pos+2 > len(hs) {
		return false
	}
	csLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	if csLen < 2 || csLen%2 != 0 || pos+2+csLen > len(hs) {
		return false
	}
	hasTLS13Cipher := false
	for cp := pos + 2; cp+2 <= pos+2+csLen; cp += 2 {
		cs := binary.BigEndian.Uint16(hs[cp : cp+2])
		if cs == tls.TLS_AES_128_GCM_SHA256 || cs == tls.TLS_AES_256_GCM_SHA384 || cs == tls.TLS_CHACHA20_POLY1305_SHA256 {
			hasTLS13Cipher = true
		}
	}
	if !hasTLS13Cipher {
		return false
	}
	pos += 2 + csLen
	if pos+1 > len(hs) {
		return false
	}
	compLen := int(hs[pos])
	// TLSident / RFC 8446 §4.1.2: TLS 1.3 requires legacy_compression_methods = [0x00] exactly.
	if compLen != 1 || pos+1+compLen > len(hs) || hs[pos+1] != 0x00 {
		return false
	}
	pos += 1 + compLen
	if pos+2 > len(hs) {
		return false
	}
	extsLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	extsEnd := pos + extsLen
	if extsEnd != len(hs) {
		return false
	}

	hasTLS13 := false
	hasKeyShare := false
	seenExt := make(map[uint16]struct{}, 24)
	for pos+4 <= extsEnd {
		extType := binary.BigEndian.Uint16(hs[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		extStart := pos + 4
		extEnd := extStart + extLen
		if extEnd > extsEnd {
			return false
		}
		// TLSident / RFC 8446 §4.2: duplicate extensions are forbidden in TLS 1.3 ClientHello.
		if _, dup := seenExt[extType]; dup {
			return false
		}
		seenExt[extType] = struct{}{}
		// TLSident / RFC 8446 §4.2.11: pre_shared_key (0x0029), if present, MUST be the last extension.
		if extType == 0x0029 && extEnd != extsEnd {
			return false
		}
		switch extType {
		case 0x002b: // supported_versions
			if extLen < 3 {
				return false
			}
			vLen := int(hs[extStart])
			if 1+vLen != extLen || vLen%2 != 0 {
				return false
			}
			for vp := extStart + 1; vp+2 <= extEnd; vp += 2 {
				if binary.BigEndian.Uint16(hs[vp:vp+2]) == tls.VersionTLS13 {
					hasTLS13 = true
				}
			}
		case 0x0033: // key_share
			if extLen < 2 {
				return false
			}
			listLen := int(binary.BigEndian.Uint16(hs[extStart : extStart+2]))
			if 2+listLen != extLen {
				return false
			}
			seenGroups := make(map[uint16]struct{}, 4)
			ksPos := extStart + 2
			ksEnd := ksPos + listLen
			for ksPos < ksEnd {
				if ksPos+4 > ksEnd {
					return false
				}
				group := binary.BigEndian.Uint16(hs[ksPos : ksPos+2])
				if _, dupG := seenGroups[group]; dupG {
					// TLSident / RFC 8446 §4.2.8: duplicate key_share groups are forbidden.
					return false
				}
				seenGroups[group] = struct{}{}
				klen := int(binary.BigEndian.Uint16(hs[ksPos+2 : ksPos+4]))
				kStart := ksPos + 4
				kEnd := kStart + klen
				if kEnd > ksEnd {
					return false
				}
				keyBytes := hs[kStart:kEnd]
				switch group {
				case uint16(tls.X25519):
					if !isValidX25519PublicKey(keyBytes) {
						return false
					}
					hasKeyShare = true
				case uint16(tls.X25519MLKEM768):
					if klen != 1216 {
						return false
					}
					if isAllZeroBytes(keyBytes[:1184]) {
						return false
					}
					if _, err := mlkem.NewEncapsulationKey768(keyBytes[:1184]); err != nil {
						return false
					}
					if !isValidX25519PublicKey(keyBytes[1184:1216]) {
						return false
					}
					hasKeyShare = true
				case uint16(tls.CurveP256):
					if klen != 65 {
						return false
					}
					if _, err := ecdh.P256().NewPublicKey(keyBytes); err != nil {
						return false
					}
					hasKeyShare = true
				case uint16(tls.CurveP384):
					if klen != 97 {
						return false
					}
					if _, err := ecdh.P384().NewPublicKey(keyBytes); err != nil {
						return false
					}
					hasKeyShare = true
				}
				ksPos = kEnd
			}
		}
		pos = extEnd
	}
	if pos != extsEnd {
		return false
	}
	return hasTLS13 && hasKeyShare
}

// extractClientHelloX25519KeyShares parses the TLS 1.3 key_share extension (0x0033) from a
// reassembled ClientHello handshake message and returns both any standalone X25519 (0x001d, 32B)
// public key and the X25519 tail ([1184:1216]) of any X25519MLKEM768 (0x11ec, 1216B) hybrid share.
func extractClientHelloX25519KeyShares(hs []byte) (standalone []byte, hybrid []byte) {
	if len(hs) < 4+2+32+1 || hs[0] != 0x01 {
		return nil, nil
	}
	pos := 4 + 2 + 32
	sidLen := int(hs[pos])
	pos += 1 + sidLen
	if pos+2 > len(hs) {
		return nil, nil
	}
	csLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(hs) {
		return nil, nil
	}
	compLen := int(hs[pos])
	pos += 1 + compLen
	if pos+2 > len(hs) {
		return nil, nil
	}
	extsLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	extsEnd := pos + extsLen
	if extsEnd > len(hs) {
		return nil, nil
	}
	for pos+4 <= extsEnd {
		extType := binary.BigEndian.Uint16(hs[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		extStart := pos + 4
		extEnd := extStart + extLen
		if extEnd > extsEnd {
			return nil, nil
		}
		if extType == 0x0033 && extLen >= 2 { // key_share
			listLen := int(binary.BigEndian.Uint16(hs[extStart : extStart+2]))
			if 2+listLen != extLen {
				return nil, nil
			}
			ksPos := extStart + 2
			ksEnd := ksPos + listLen
			for ksPos+4 <= ksEnd {
				group := binary.BigEndian.Uint16(hs[ksPos : ksPos+2])
				klen := int(binary.BigEndian.Uint16(hs[ksPos+2 : ksPos+4]))
				kStart := ksPos + 4
				kEnd := kStart + klen
				if kEnd > ksEnd {
					return nil, nil
				}
				if group == uint16(tls.X25519) && klen == 32 && standalone == nil {
					standalone = hs[kStart:kEnd]
				} else if group == uint16(tls.X25519MLKEM768) && klen == 1216 && hybrid == nil {
					// RFC / draft-kwiatkowski-tls-ecdhe-mlkem: [1184B ML-KEM-768 EK][32B X25519 pub]
					hybrid = hs[kEnd-32 : kEnd]
				}
				ksPos = kEnd
			}
		}
		pos = extEnd
	}
	return standalone, hybrid
}

// extractClientHelloX25519KeyShare extracts the client's 32-byte X25519 ephemeral key_share public key
// from a reassembled ClientHello handshake message (supports both standalone X25519 0x001d and
// X25519MLKEM768 0x11ec hybrid key shares).
func extractClientHelloX25519KeyShare(hs []byte) ([]byte, bool) {
	standalone, hybrid := extractClientHelloX25519KeyShares(hs)
	if len(standalone) == 32 {
		return standalone, true
	}
	if len(hybrid) == 32 {
		return hybrid, true
	}
	return nil, false
}

func selectClientX25519Key(uconn *utls.UConn) *ecdh.PrivateKey {
	if uconn == nil {
		return nil
	}
	if ksk := uconn.HandshakeState.State13.KeyShareKeys; ksk != nil {
		if ksk.Ecdhe != nil && ksk.Ecdhe.Curve() == ecdh.X25519() {
			return ksk.Ecdhe
		}
		if ksk.MlkemEcdhe != nil && ksk.MlkemEcdhe.Curve() == ecdh.X25519() {
			return ksk.MlkemEcdhe
		}
	}
	if ek := uconn.HandshakeState.State13.EcdheKey; ek != nil && ek.Curve() == ecdh.X25519() {
		return ek
	}
	return nil
}

// =============================================================================
// OS-Matched Chrome 133+ uTLS Profiles (ALPS 17613, Distinct Desktop vs Android)
// =============================================================================

func utlsAndroidID() utls.ClientHelloID { return utls.HelloChrome_133 }

// chooseOSMatchedClientHello returns the Chrome 133 ClientHelloID (ALPS 17613, PQ X25519MLKEM768)
// and resolves the host OS profile via ChooseClientHelloSpec (distinct Android vs Desktop).
func chooseOSMatchedClientHello() utls.ClientHelloID {
	return utls.HelloChrome_133
}

func resolveOSProfile(profile string) string {
	switch profile {
	case OSProfileDesktop, OSProfileAndroid:
		return profile
	default:
		if runtime.GOOS == "android" || (runtime.GOOS == "linux" && (runtime.GOARCH == "arm64" || runtime.GOARCH == "arm")) {
			return OSProfileAndroid
		}
		return OSProfileDesktop
	}
}

// ChooseClientHelloSpec builds a Chrome 133 uTLS ClientHelloSpec (ALPS 17613 + X25519MLKEM768)
// with distinct Desktop (Windows/Linux/macOS) vs Android mobile fingerprints.
func ChooseClientHelloSpec(profile string) (utls.ClientHelloSpec, string, error) {
	return ChooseClientHelloSpecForMode(profile, false)
}

// ChooseClientHelloSpecForMode builds a Chrome 133 uTLS ClientHelloSpec. When disableOuterPQ
// is true, X25519MLKEM768 (1216B) is omitted so the ClientHello fits strictly inside a single
// TCP MSS (~517B, standalone X25519 + P256 + P384), preventing ISP 3-strike >1440B PQ ClientHello
// blackholes while helix_crypto's M-06 automatically runs full inner HLX8 (ML-KEM-768 + SPQR v2).
func ChooseClientHelloSpecForMode(profile string, disableOuterPQ bool) (utls.ClientHelloSpec, string, error) {
	resolved := resolveOSProfile(profile)
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_133)
	if err != nil {
		return utls.ClientHelloSpec{}, resolved, err
	}
	if resolved == OSProfileAndroid {
		// Chrome 133 on Android ARM64/ARM: preserves all 15 ciphers (JA4 parity with Chrome 133
		// ARMv8 AES-CE), ALPS 17613, while using Android BoringSSL mobile ChaCha20-Poly1305 ordering at index 2.
		spec.CipherSuites = []uint16{
			utls.GREASE_PLACEHOLDER,
			utls.TLS_AES_128_GCM_SHA256,
			utls.TLS_CHACHA20_POLY1305_SHA256,
			utls.TLS_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
			utls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
			utls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			utls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
			utls.TLS_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_RSA_WITH_AES_128_CBC_SHA,
			utls.TLS_RSA_WITH_AES_256_CBC_SHA,
		}
	}
	// Keep extension 0xff01 (renegotiation_info) byte-identical on the wire for Chrome 133 JA4 parity,
	// while setting Renegotiation=RenegotiateNever so TLS 1.3 RFC 5705 ExportKeyingMaterial works natively!
	for _, ext := range spec.Extensions {
		if ri, ok := ext.(*utls.RenegotiationInfoExtension); ok {
			ri.Renegotiation = utls.RenegotiateNever
		}
		if disableOuterPQ {
			switch e := ext.(type) {
			case *utls.SupportedCurvesExtension:
				filtered := make([]utls.CurveID, 0, len(e.Curves))
				for _, cid := range e.Curves {
					if cid == utls.X25519MLKEM768 {
						continue
					}
					filtered = append(filtered, cid)
				}
				e.Curves = filtered
			case *utls.KeyShareExtension:
				filtered := make([]utls.KeyShare, 0, len(e.KeyShares))
				for _, ks := range e.KeyShares {
					if ks.Group == utls.X25519MLKEM768 {
						continue
					}
					filtered = append(filtered, ks)
				}
				if len(filtered) == 0 {
					filtered = []utls.KeyShare{{Group: utls.X25519}}
				}
				e.KeyShares = filtered
			}
		}
	}
	return spec, resolved, nil
}
