package netutil

import (
	"net/netip"
	"testing"
)

func FuzzParseDNSResponseIPs(f *testing.F) {
	qA, _ := BuildDNSQuery("example.org", 1)
	qAAAA, _ := BuildDNSQuery("example.org", 28)
	if len(qA) >= 12 {
		respA := buildLocalDNSAnswer(qA, [4]byte{203, 0, 113, 10})
		f.Add(qA, respA)
		if len(respA) > 4 {
			f.Add(qA, respA[:len(respA)-3])
		}
	}
	if len(qAAAA) >= 12 {
		v6 := netip.MustParseAddr("2606:4700:4700::1111").As16()
		respAAAA := buildLocalDNSAnswerMulti(qAAAA, nil, [][16]byte{v6})
		f.Add(qAAAA, respAAAA)
	}
	// Empty, truncated, compression-pointer loop, oversized ANCOUNT
	f.Add([]byte{}, []byte{})
	f.Add(make([]byte, 12), []byte{0x00, 0x00, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0xc0, 0x0c})
	f.Add(make([]byte, 12), []byte{0x12, 0x34, 0x81, 0x80, 0x00, 0x00, 0xff, 0xff, 0, 0, 0, 0})

	f.Fuzz(func(t *testing.T, query, resp []byte) {
		ips, err := ParseDNSResponseIPs(resp)
		if err == nil && len(ips) == 0 {
			t.Fatalf("ParseDNSResponseIPs returned nil error with 0 IPs")
		}
		_ = ValidateWireDNSResponse(query, resp)
	})
}
