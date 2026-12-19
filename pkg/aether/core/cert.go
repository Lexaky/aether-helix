package core

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// generateSelfSignedCert creates an ECDSA P-256 TLS certificate for server startup
// without importing legacy proto-lab/pkg/common. When keyPath is non-empty, the ECDSA
// private key is persisted (mode 0600) so the SPKI certpin remains identical across
// server restarts and VPS reboots.
func generateSelfSignedCert(host string) (tls.Certificate, error) {
	return loadOrCreateSelfSignedCert(host, "")
}

func loadOrCreateSelfSignedCert(host, keyPath string) (tls.Certificate, error) {
	var priv *ecdsa.PrivateKey
	keyPath = strings.TrimSpace(keyPath)
	if keyPath != "" {
		if raw, err := os.ReadFile(keyPath); err == nil {
			if parsed, perr := x509.ParsePKCS8PrivateKey(raw); perr == nil {
				if ec, ok := parsed.(*ecdsa.PrivateKey); ok {
					priv = ec
				}
			}
		}
	}
	if priv == nil {
		var err error
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return tls.Certificate{}, err
		}
		if keyPath != "" {
			if derKey, merr := x509.MarshalPKCS8PrivateKey(priv); merr == nil {
				if err := os.MkdirAll(filepath.Dir(keyPath), 0700); err == nil {
					_ = os.WriteFile(keyPath, derKey, 0600)
				}
			}
		}
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, nil
}

// certSHA256Pin returns the SHA-256 digest of the leaf DER certificate.
func certSHA256Pin(cert tls.Certificate) [32]byte {
	if len(cert.Certificate) == 0 {
		return [32]byte{}
	}
	return sha256.Sum256(cert.Certificate[0])
}

// loadOrCreateRSASigningKey loads or generates a persistent RSA-2048 signing key (PKCS#8, mode 0600)
// so Reality certpin stays identical across restarts and 6-12h parity refreshes even on RSA donors.
func loadOrCreateRSASigningKey(keyPath string) (*rsa.PrivateKey, error) {
	keyPath = strings.TrimSpace(keyPath)
	if keyPath == "" {
		return nil, nil
	}
	if raw, err := os.ReadFile(keyPath); err == nil {
		if parsed, perr := x509.ParsePKCS8PrivateKey(raw); perr == nil {
			if rk, ok := parsed.(*rsa.PrivateKey); ok {
				return rk, nil
			}
		}
	}
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	if derKey, merr := x509.MarshalPKCS8PrivateKey(rk); merr == nil {
		if err := os.MkdirAll(filepath.Dir(keyPath), 0700); err == nil {
			_ = os.WriteFile(keyPath, derKey, 0600)
		}
	}
	return rk, nil
}

// loadOrCreateServerSeed loads a 32-byte server static identity seed from path (mode 0600),
// creating a new cryptographically random seed if the file does not yet exist.
func loadOrCreateServerSeed(path string) ([]byte, error) {
	path = strings.TrimSpace(path)
	if path != "" {
		if raw, err := os.ReadFile(path); err == nil {
			if len(raw) == 32 {
				return raw, nil
			}
			if decoded, derr := DecodeKey32(string(raw)); derr == nil && len(decoded) == 32 {
				return decoded, nil
			}
			return nil, fmt.Errorf("invalid identity key file %s", path)
		}
	}
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	if path != "" {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err == nil {
			_ = os.WriteFile(path, []byte(EncodeKey32(seed)+"\n"), 0600)
		}
	}
	return seed, nil
}
