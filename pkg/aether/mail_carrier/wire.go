package mail_carrier

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"lukechampine.com/blake3"
)

const (
	envMagic0 = 'A'
	envMagic1 = 'M'
	envMagic2 = '1'
	envVer    = 0x01

	// v2 masked envelope magic (XOR-masked with per-draft 8B random nonce + BLAKE3 keystream;
	// eliminates cleartext "AM1\x01" / Base64 "QU0xAQ" wire fingerprint per TR-17).
	envV2Magic0   = 'A'
	envV2Magic1   = 'M'
	envV2Magic2   = '2'
	envV2Ver      = 0x02
	envV2NonceLen = 8

	FlagSYN  uint8 = 0x01
	FlagDATA uint8 = 0x02
	FlagFIN  uint8 = 0x04

	envHeaderSize        = 4 + 1 + 8 + 8 + 8 + 4 // 33 bytes
	envMACSize           = 16
	maxEnvelopePayload   = 2 * 1024 * 1024 // Hard DoS cap BEFORE allocating payload buffer
	maxMIMECodedBytes    = 4 * 1024 * 1024 // Hard cap on raw MIME body read
	maxEnvelopeClockSkew = 5 * time.Minute // TR-07: ±5m envelope timestamp freshness window
)

var (
	errMalformedEnvelope = errors.New("mail_carrier: malformed envelope")
	errOversizedEnvelope = errors.New("mail_carrier: envelope payload exceeds limit")
	errEnvelopeAuth      = errors.New("mail_carrier: envelope MAC authentication failed")
	errStaleEnvelope     = errors.New("mail_carrier: envelope timestamp outside freshness window")
)

type envelope struct {
	Flags     uint8
	ConnID    [8]byte
	Seq       uint64
	Timestamp int64
	Payload   []byte
}

func deriveDirKey(psk, channel, dir string) [32]byte {
	h := blake3.New(32, nil)
	_, _ = h.Write([]byte("aether-mail-draft-v1:"))
	writeLenPrefixed(h, []byte(psk))
	writeLenPrefixed(h, []byte(sanitizeChannel(channel)))
	writeLenPrefixed(h, []byte(dir))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func writeLenPrefixed(h *blake3.Hasher, b []byte) {
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], uint32(len(b)))
	_, _ = h.Write(lb[:])
	_, _ = h.Write(b)
}

// subjectTagPrefix returns a short, PSK-bound Subject prefix so unrelated user drafts
// in a shared Drafts mailbox are never touched or parsed.
func subjectTagPrefix(key [32]byte, dir string) string {
	h := blake3.New(32, key[:])
	_, _ = h.Write([]byte("subject-prefix-v1:"))
	_, _ = h.Write([]byte(dir))
	return "Draft " + hex.EncodeToString(h.Sum(nil)[:5])
}

func formatDraftSubject(prefix string, connID [8]byte, seq uint64) string {
	return fmt.Sprintf("%s-%s-%010d", prefix, hex.EncodeToString(connID[:4]), seq)
}

func deriveHeaderMask(key [32]byte, nonce []byte) [envHeaderSize]byte {
	h := blake3.New(envHeaderSize, key[:])
	_, _ = h.Write([]byte("aether-mail-hdr-mask-v2:"))
	_, _ = h.Write(nonce[:envV2NonceLen])
	var mask [envHeaderSize]byte
	copy(mask[:], h.Sum(nil))
	return mask
}

// isEnvelopeTimestampFresh validates ts against now within ±maxSkew, rejecting ts <= 0
// and safely guarding against signed int64 MinInt64 subtraction wraparound (TR-07).
func isEnvelopeTimestampFresh(ts int64, now time.Time, maxSkew time.Duration) bool {
	if ts <= 0 {
		return false
	}
	skewSec := int64(maxSkew / time.Second)
	if skewSec <= 0 {
		skewSec = int64(maxEnvelopeClockSkew / time.Second)
	}
	diff := now.Unix() - ts
	return diff >= -skewSec && diff <= skewSec
}

func encodeEnvelope(key [32]byte, env envelope) ([]byte, error) {
	if len(env.Payload) > maxEnvelopePayload {
		return nil, errOversizedEnvelope
	}
	if env.Timestamp == 0 {
		env.Timestamp = time.Now().Unix()
	}
	total := envV2NonceLen + envHeaderSize + len(env.Payload) + envMACSize
	buf := make([]byte, total)
	if _, err := rand.Read(buf[:envV2NonceLen]); err != nil {
		return nil, err
	}
	var hdr [envHeaderSize]byte
	hdr[0] = envV2Magic0
	hdr[1] = envV2Magic1
	hdr[2] = envV2Magic2
	hdr[3] = envV2Ver
	hdr[4] = env.Flags
	copy(hdr[5:13], env.ConnID[:])
	binary.BigEndian.PutUint64(hdr[13:21], env.Seq)
	binary.BigEndian.PutUint64(hdr[21:29], uint64(env.Timestamp))
	binary.BigEndian.PutUint32(hdr[29:33], uint32(len(env.Payload)))

	mask := deriveHeaderMask(key, buf[:envV2NonceLen])
	for i := 0; i < envHeaderSize; i++ {
		buf[envV2NonceLen+i] = hdr[i] ^ mask[i]
	}
	payStart := envV2NonceLen + envHeaderSize
	copy(buf[payStart:payStart+len(env.Payload)], env.Payload)

	mac := blake3.New(32, key[:])
	_, _ = mac.Write([]byte("am2:"))
	_, _ = mac.Write(buf[:payStart+len(env.Payload)])
	copy(buf[payStart+len(env.Payload):], mac.Sum(nil)[:envMACSize])
	return buf, nil
}

func decodeEnvelope(key [32]byte, raw []byte) (envelope, error) {
	if len(raw) < envHeaderSize+envMACSize {
		return envelope{}, errMalformedEnvelope
	}
	// Backward-compatible legacy v1 cleartext header ("AM1\x01") support.
	if raw[0] == envMagic0 && raw[1] == envMagic1 && raw[2] == envMagic2 && raw[3] == envVer {
		payLen := binary.BigEndian.Uint32(raw[29:33])
		if payLen > maxEnvelopePayload {
			return envelope{}, errOversizedEnvelope
		}
		wantLen := envHeaderSize + int(payLen) + envMACSize
		if len(raw) != wantLen {
			return envelope{}, errMalformedEnvelope
		}
		mac := blake3.New(32, key[:])
		_, _ = mac.Write(raw[:envHeaderSize+int(payLen)])
		expected := mac.Sum(nil)[:envMACSize]
		got := raw[envHeaderSize+int(payLen):]
		if subtle.ConstantTimeCompare(got, expected) != 1 {
			return envelope{}, errEnvelopeAuth
		}
		var out envelope
		out.Flags = raw[4]
		copy(out.ConnID[:], raw[5:13])
		out.Seq = binary.BigEndian.Uint64(raw[13:21])
		out.Timestamp = int64(binary.BigEndian.Uint64(raw[21:29]))
		if payLen > 0 {
			out.Payload = make([]byte, payLen)
			copy(out.Payload, raw[envHeaderSize:envHeaderSize+int(payLen)])
		}
		return out, nil
	}

	// v2 masked envelope: [8B nonce][33B masked header][payload][16B MAC]
	if len(raw) < envV2NonceLen+envHeaderSize+envMACSize {
		return envelope{}, errMalformedEnvelope
	}
	bodyEnd := len(raw) - envMACSize
	if bodyEnd-(envV2NonceLen+envHeaderSize) > maxEnvelopePayload {
		return envelope{}, errOversizedEnvelope
	}
	mac := blake3.New(32, key[:])
	_, _ = mac.Write([]byte("am2:"))
	_, _ = mac.Write(raw[:bodyEnd])
	expected := mac.Sum(nil)[:envMACSize]
	got := raw[bodyEnd:]
	if subtle.ConstantTimeCompare(got, expected) != 1 {
		return envelope{}, errEnvelopeAuth
	}

	mask := deriveHeaderMask(key, raw[:envV2NonceLen])
	var hdr [envHeaderSize]byte
	for i := 0; i < envHeaderSize; i++ {
		hdr[i] = raw[envV2NonceLen+i] ^ mask[i]
	}
	if hdr[0] != envV2Magic0 || hdr[1] != envV2Magic1 || hdr[2] != envV2Magic2 || hdr[3] != envV2Ver {
		return envelope{}, errMalformedEnvelope
	}
	payLen := binary.BigEndian.Uint32(hdr[29:33])
	if payLen > maxEnvelopePayload {
		return envelope{}, errOversizedEnvelope
	}
	payStart := envV2NonceLen + envHeaderSize
	if int(payLen) != bodyEnd-payStart {
		return envelope{}, errMalformedEnvelope
	}

	var out envelope
	out.Flags = hdr[4]
	copy(out.ConnID[:], hdr[5:13])
	out.Seq = binary.BigEndian.Uint64(hdr[13:21])
	out.Timestamp = int64(binary.BigEndian.Uint64(hdr[21:29]))
	if payLen > 0 {
		out.Payload = make([]byte, payLen)
		copy(out.Payload, raw[payStart:payStart+int(payLen)])
	}
	return out, nil
}

// encodeDraftMIME wraps raw authenticated envelope bytes into a strict RFC 5322 / RFC 2045
// draft message with 76-character Base64 lines so no IMAP server ever wraps or rejects lines.
func encodeDraftMIME(username, subject string, envBytes []byte) []byte {
	addr := strings.TrimSpace(username)
	if addr == "" || !strings.Contains(addr, "@") {
		addr = "drafts@localhost"
	}
	domain := "localhost"
	if at := strings.LastIndexByte(addr, '@'); at >= 0 && at+1 < len(addr) {
		domain = addr[at+1:]
	}
	var midRand [8]byte
	_, _ = rand.Read(midRand[:])
	msgID := fmt.Sprintf("<%s.%d@%s>", hex.EncodeToString(midRand[:]), time.Now().UnixNano(), domain)

	b64Len := base64.StdEncoding.EncodedLen(len(envBytes))
	b64Buf := make([]byte, b64Len)
	base64.StdEncoding.Encode(b64Buf, envBytes)

	const lineWidth = 76
	numLines := (b64Len + lineWidth - 1) / lineWidth

	var out bytes.Buffer
	out.Grow(256 + b64Len + numLines*2)
	fmt.Fprintf(&out, "From: <%s>\r\n", addr)
	fmt.Fprintf(&out, "To: <%s>\r\n", addr)
	fmt.Fprintf(&out, "Date: %s\r\n", time.Now().UTC().Format(time.RFC1123Z))
	fmt.Fprintf(&out, "Subject: %s\r\n", subject)
	fmt.Fprintf(&out, "Message-ID: %s\r\n", msgID)
	out.WriteString("MIME-Version: 1.0\r\n")
	out.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	out.WriteString("Content-Transfer-Encoding: base64\r\n")
	out.WriteString("\r\n")
	for off := 0; off < b64Len; off += lineWidth {
		end := off + lineWidth
		if end > b64Len {
			end = b64Len
		}
		out.Write(b64Buf[off:end])
		out.WriteString("\r\n")
	}
	return out.Bytes()
}

// decodeDraftMIME extracts and Base64-decodes the body of an RFC 5322 draft message.
func decodeDraftMIME(raw []byte) ([]byte, bool) {
	if len(raw) == 0 || len(raw) > maxMIMECodedBytes {
		return nil, false
	}
	bodyIdx := bytes.Index(raw, []byte("\r\n\r\n"))
	sepLen := 4
	if bodyIdx < 0 {
		bodyIdx = bytes.Index(raw, []byte("\n\n"))
		sepLen = 2
	}
	if bodyIdx < 0 {
		return nil, false
	}
	body := raw[bodyIdx+sepLen:]
	// Compact whitespace (\r, \n, space, tab) out of RFC 2045 wrapped base64.
	clean := make([]byte, 0, len(body))
	for _, b := range body {
		if b == '\r' || b == '\n' || b == ' ' || b == '\t' {
			continue
		}
		clean = append(clean, b)
	}
	if len(clean) == 0 {
		return nil, false
	}
	decoded := make([]byte, base64.StdEncoding.DecodedLen(len(clean)))
	n, err := base64.StdEncoding.Decode(decoded, clean)
	if err != nil {
		return nil, false
	}
	return decoded[:n], true
}
