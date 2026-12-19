package main
import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"time"
	utls "github.com/refraction-networking/utls"
)
func runUTLS(addr, sni string, cid utls.ClientHelloID, read24k bool) string {
	pat := make([]byte, 8)
	for i := 0; i < 8; i++ {
		raw, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil { pat[i] = 'D'; continue }
		_ = raw.SetDeadline(time.Now().Add(3*time.Second))
		uc := utls.UClient(raw, &utls.Config{ServerName: sni, InsecureSkipVerify: true}, cid)
		if err := uc.Handshake(); err != nil { pat[i] = 'F'; raw.Close(); continue }
		if read24k {
			buf := make([]byte, 24576)
			n, _ := io.ReadFull(uc, buf)
			if n < 16384 { pat[i] = 'C'; raw.Close(); continue }
		}
		pat[i] = 'P'
		raw.Close()
		time.Sleep(100 * time.Millisecond)
	}
	return string(pat)
}
func runStd(addr, sni string, read24k bool) string {
	pat := make([]byte, 8)
	for i := 0; i < 8; i++ {
		raw, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil { pat[i] = 'D'; continue }
		_ = raw.SetDeadline(time.Now().Add(3*time.Second))
		tc := tls.Client(raw, &tls.Config{ServerName: sni, InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
		if err := tc.Handshake(); err != nil { pat[i] = 'F'; raw.Close(); continue }
		if read24k {
			buf := make([]byte, 24576)
			n, _ := io.ReadFull(tc, buf)
			if n < 16384 { pat[i] = 'C'; raw.Close(); continue }
		}
		pat[i] = 'P'
		raw.Close()
		time.Sleep(100 * time.Millisecond)
	}
	return string(pat)
}
func main() {
	fmt.Println("C8  :18450 uTLS Chrome_120 (517B, NO-PQ) + 24KB      :", runUTLS("2.26.137.58:18450", "github.com", utls.HelloChrome_120, true))
	fmt.Println("C9  :18451 uTLS Chrome_Auto (1715B, PQ)  HS ONLY     :", runUTLS("2.26.137.58:18451", "github.com", utls.HelloChrome_Auto, false))
	fmt.Println("C10 :18452 Go stdlib TLS 1.3 (PQ MLKEM)  + 24KB      :", runStd("2.26.137.58:18452", "github.com", true))
	fmt.Println("C11 :18453 uTLS Chrome_131 (PQ MLKEM)    + 24KB      :", runUTLS("2.26.137.58:18453", "github.com", utls.HelloChrome_131, true))
	fmt.Println("C12 :18454 uTLS Firefox_120 (NO-PQ)      + 24KB      :", runUTLS("2.26.137.58:18454", "github.com", utls.HelloFirefox_120, true))
}
