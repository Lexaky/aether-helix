package main
import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"time"
	dtls "github.com/pion/dtls/v3"
)
func main() {
	srvUDP, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	defer srvUDP.Close()
	capCh := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 4096)
		_ = srvUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := srvUDP.ReadFromUDP(buf)
		if err == nil { capCh <- append([]byte(nil), buf[:n]...) } else { capCh <- nil }
	}()
	cliUDP, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	defer cliUDP.Close()
	c, err := dtls.Client(cliUDP, srvUDP.LocalAddr(), &dtls.Config{
		InsecureSkipVerify: true,
		SRTPProtectionProfiles: []dtls.SRTPProtectionProfile{dtls.SRTP_AEAD_AES_128_GCM, dtls.SRTP_AES128_CM_HMAC_SHA1_80},
	})
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
		_ = c.HandshakeContext(ctx)
		cancel()
		_ = c.Close()
	}
	raw := <-capCh
	fmt.Printf("H7 Pion DTLS ClientHello len=%dB\n", len(raw))
	if len(raw) < 64 { return }
	fmt.Printf("  RecordVer=0x%02x%02x ClientVer=0x%02x%02x\n", raw[1], raw[2], raw[25], raw[26])
	p := 25 + 2 + 32
	p += 1 + int(raw[p])
	p += 1 + int(raw[p])
	csLen := int(binary.BigEndian.Uint16(raw[p : p+2]))
	p += 2
	var css []string
	grease := false
	for i := 0; i < csLen && p+2 <= len(raw); i += 2 {
		v := binary.BigEndian.Uint16(raw[p : p+2])
		css = append(css, fmt.Sprintf("0x%04x", v))
		if (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff) { grease = true }
		p += 2
	}
	p += 1 + int(raw[p])
	extTotal := int(binary.BigEndian.Uint16(raw[p : p+2]))
	p += 2
	end := p + extTotal
	var exts []string
	for p+4 <= end && p+4 <= len(raw) {
		et := binary.BigEndian.Uint16(raw[p : p+2])
		el := int(binary.BigEndian.Uint16(raw[p+2 : p+4]))
		exts = append(exts, fmt.Sprintf("0x%04x", et))
		if (et&0x0f0f) == 0x0a0a && (et>>8) == (et&0xff) { grease = true }
		p += 4 + el
	}
	fmt.Printf("  CipherSuites (%d): %v\n", len(css), css)
	fmt.Printf("  Extensions   (%d): %v\n", len(exts), exts)
	fmt.Printf("  HasGREASE=%v (Chrome 131 WebRTC BoringSSL ALWAYS sends GREASE + 15+ suites + 0x0017 EMS + 0x000e use_srtp + 0xff01 reneg_info!)\n", grease)
}
