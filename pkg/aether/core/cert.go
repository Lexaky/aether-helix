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
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"proto-lab/pkg/aether/reality"
)

func rejectSymlinkKeyPath(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink key path %s", path)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("key path %s is not a regular file", path)
	}
	return nil
}

func readPrivateKeyFile(path string) ([]byte, bool, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, false, fmt.Errorf("refusing symlink key path %s", path)
	}
	if !fi.Mode().IsRegular() {
		return nil, false, fmt.Errorf("key path %s is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		if cerr := f.Chmod(0o600); cerr != nil {
			return nil, false, fmt.Errorf("tighten permissions on %s: %w", path, cerr)
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

func writePrivateKeyFileAtomic(path string, data []byte) error {
	if err := rejectSymlinkKeyPath(path); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".aether-key-*")
	if err != nil {
		return fmt.Errorf("create temp key file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(0o600); err != nil {
			cleanup()
			return fmt.Errorf("chmod temp key file: %w", err)
		}
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("write temp key file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync temp key file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("close temp key file: %w", err)
	}
	if err := rejectSymlinkKeyPath(path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("persist key file %s: %w", path, err)
	}
	return nil
}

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
		raw, exists, err := readPrivateKeyFile(keyPath)
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("read tls key %s: %w", keyPath, err)
		}
		if exists {
			parsed, perr := x509.ParsePKCS8PrivateKey(raw)
			if perr != nil {
				return tls.Certificate{}, fmt.Errorf("parse tls key %s: %w", keyPath, perr)
			}
			ec, ok := parsed.(*ecdsa.PrivateKey)
			if !ok {
				return tls.Certificate{}, fmt.Errorf("tls key %s is not an ECDSA key", keyPath)
			}
			priv = ec
		}
	}
	if priv == nil {
		var err error
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return tls.Certificate{}, err
		}
		if keyPath != "" {
			derKey, merr := x509.MarshalPKCS8PrivateKey(priv)
			if merr != nil {
				return tls.Certificate{}, fmt.Errorf("marshal tls key: %w", merr)
			}
			if werr := writePrivateKeyFileAtomic(keyPath, derKey); werr != nil {
				return tls.Certificate{}, werr
			}
		}
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate cert serial: %w", err)
	}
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

// certSPKIPinSHA256 returns the SHA-256 digest of the leaf certificate's SubjectPublicKeyInfo (SPKI),
// matching reality.CertSPKIPinSHA256 and surviving parity cert re-generation / restarts (CO-07).
func certSPKIPinSHA256(cert tls.Certificate) ([32]byte, error) {
	var out [32]byte
	pinHex, err := reality.CertSPKIPinSHA256(cert)
	if err != nil {
		return out, err
	}
	b, err := DecodeKey32(pinHex)
	if err != nil || len(b) != 32 {
		return out, fmt.Errorf("invalid SPKI pin %q", pinHex)
	}
	copy(out[:], b)
	return out, nil
}

// pubKeySPKIPinSHA256 returns the SHA-256 digest of a public key's SubjectPublicKeyInfo (SPKI).
func pubKeySPKIPinSHA256(pub any) ([32]byte, error) {
	var out [32]byte
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return out, err
	}
	return sha256.Sum256(spki), nil
}

// loadOrCreateRSASigningKey loads or generates a persistent RSA-2048 signing key (PKCS#8, mode 0600)
// so Reality certpin stays identical across restarts and 6-12h parity refreshes even on RSA donors.
func loadOrCreateRSASigningKey(keyPath string) (*rsa.PrivateKey, error) {
	keyPath = strings.TrimSpace(keyPath)
	if keyPath == "" {
		return nil, nil
	}
	raw, exists, err := readPrivateKeyFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read rsa key %s: %w", keyPath, err)
	}
	if exists {
		parsed, perr := x509.ParsePKCS8PrivateKey(raw)
		if perr != nil {
			return nil, fmt.Errorf("parse rsa key %s: %w", keyPath, perr)
		}
		rk, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("rsa key %s is not an RSA key", keyPath)
		}
		return rk, nil
	}
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	derKey, merr := x509.MarshalPKCS8PrivateKey(rk)
	if merr != nil {
		return nil, fmt.Errorf("marshal rsa key: %w", merr)
	}
	if werr := writePrivateKeyFileAtomic(keyPath, derKey); werr != nil {
		return nil, werr
	}
	return rk, nil
}

// LoadOrCreateServerSeed loads a 32-byte server static identity seed from path (mode 0600),
// creating a new cryptographically random seed if the file does not yet exist (CO-11).
func LoadOrCreateServerSeed(path string) ([]byte, error) {
	return loadOrCreateServerSeed(path)
}

// loadOrCreateServerSeed loads a 32-byte server static identity seed from path (mode 0600),
// creating a new cryptographically random seed if the file does not yet exist.
func loadOrCreateServerSeed(path string) ([]byte, error) {
	path = strings.TrimSpace(path)
	if path != "" {
		raw, exists, err := readPrivateKeyFile(path)
		if err != nil {
			return nil, fmt.Errorf("read identity key %s: %w", path, err)
		}
		if exists {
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
		if werr := writePrivateKeyFileAtomic(path, []byte(EncodeKey32(seed)+"\n")); werr != nil {
			return nil, werr
		}
	}
	return seed, nil
}
