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

	FlagSYN  uint8 = 0x01
	FlagDATA uint8 = 0x02
	FlagFIN  uint8 = 0x04

	envHeaderSize      = 4 + 1 + 8 + 8 + 8 + 4 // 33 bytes
	envMACSize         = 16
	maxEnvelopePayload = 2 * 1024 * 1024 // Hard DoS cap BEFORE allocating payload buffer
	maxMIMECodedBytes  = 4 * 1024 * 1024 // Hard cap on raw MIME body read
)

var (
	errMalformedEnvelope = errors.New("mail_carrier: malformed envelope")
	errOversizedEnvelope = errors.New("mail_carrier: envelope payload exceeds limit")
	errEnvelopeAuth      = errors.New("mail_carrier: envelope MAC authentication failed")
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

func encodeEnvelope(key [32]byte, env envelope) ([]byte, error) {
	if len(env.Payload) > maxEnvelopePayload {
		return nil, errOversizedEnvelope
	}
	if env.Timestamp == 0 {
		env.Timestamp = time.Now().Unix()
	}
	total := envHeaderSize + len(env.Payload) + envMACSize
	buf := make([]byte, total)
	buf[0] = envMagic0
	buf[1] = envMagic1
	buf[2] = envMagic2
	buf[3] = envVer
	buf[4] = env.Flags
	copy(buf[5:13], env.ConnID[:])
	binary.BigEndian.PutUint64(buf[13:21], env.Seq)
	binary.BigEndian.PutUint64(buf[21:29], uint64(env.Timestamp))
	binary.BigEndian.PutUint32(buf[29:33], uint32(len(env.Payload)))
	copy(buf[33:33+len(env.Payload)], env.Payload)

	mac := blake3.New(32, key[:])
	_, _ = mac.Write(buf[:33+len(env.Payload)])
	copy(buf[33+len(env.Payload):], mac.Sum(nil)[:envMACSize])
	return buf, nil
}

func decodeEnvelope(key [32]byte, raw []byte) (envelope, error) {
	if len(raw) < envHeaderSize+envMACSize {
		return envelope{}, errMalformedEnvelope
	}
	if raw[0] != envMagic0 || raw[1] != envMagic1 || raw[2] != envMagic2 || raw[3] != envVer {
		return envelope{}, errMalformedEnvelope
	}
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
