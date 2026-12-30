//go:build windows

package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const dpapiSecretPrefix = "dpapi:v1:"

var (
	dpapiEntropyBytes         = []byte("aether-helix-config-dpapi-v1")
	dpapiSysProxyEntropyBytes = []byte("aether-helix-sysproxy-backup-dpapi-v1")
)

func makeDataBlob(b []byte) *windows.DataBlob {
	if len(b) == 0 {
		return &windows.DataBlob{}
	}
	return &windows.DataBlob{
		Size: uint32(len(b)),
		Data: &b[0],
	}
}

func copyAndFreeDataBlob(blob *windows.DataBlob) []byte {
	if blob == nil || blob.Data == nil {
		return nil
	}
	defer func() {
		_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(blob.Data)))
	}()
	if blob.Size == 0 {
		return nil
	}
	out := make([]byte, blob.Size)
	src := unsafe.Slice(blob.Data, blob.Size)
	copy(out, src)
	// Zero DPAPI plaintext buffer before LocalFree.
	for i := range src {
		src[i] = 0
	}
	return out
}

func sealBytesAtRest(plain, entropyBytes []byte) (string, error) {
	inBytes := append([]byte(nil), plain...)
	inBlob := makeDataBlob(inBytes)
	entropy := makeDataBlob(entropyBytes)
	var outBlob windows.DataBlob
	err := windows.CryptProtectData(
		inBlob,
		nil,
		entropy,
		0,
		nil,
		windows.CRYPTPROTECT_UI_FORBIDDEN,
		&outBlob,
	)
	for i := range inBytes {
		inBytes[i] = 0
	}
	if err != nil {
		return "", fmt.Errorf("DPAPI CryptProtectData: %w", err)
	}
	cipherBytes := copyAndFreeDataBlob(&outBlob)
	if len(cipherBytes) == 0 {
		return "", errors.New("DPAPI CryptProtectData returned empty blob")
	}
	return dpapiSecretPrefix + base64.StdEncoding.EncodeToString(cipherBytes), nil
}

func unsealBytesAtRest(stored string, entropyBytes []byte) ([]byte, error) {
	if !strings.HasPrefix(stored, dpapiSecretPrefix) {
		return nil, errors.New("missing DPAPI envelope prefix")
	}
	raw, berr := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, dpapiSecretPrefix))
	if berr != nil {
		return nil, fmt.Errorf("decode DPAPI secret base64: %w", berr)
	}
	if len(raw) == 0 {
		return nil, errors.New("empty DPAPI ciphertext")
	}
	inBlob := makeDataBlob(raw)
	entropy := makeDataBlob(entropyBytes)
	var outBlob windows.DataBlob
	err := windows.CryptUnprotectData(
		inBlob,
		nil,
		entropy,
		0,
		nil,
		windows.CRYPTPROTECT_UI_FORBIDDEN,
		&outBlob,
	)
	if err != nil {
		return nil, fmt.Errorf("DPAPI CryptUnprotectData: %w", err)
	}
	return copyAndFreeDataBlob(&outBlob), nil
}

// sealSecretAtRest encrypts a secret string using Windows DPAPI (per-user scope, UI forbidden)
// and prefixes it with "dpapi:v1:" so secrets are never stored in cleartext on disk (CL-05).
func sealSecretAtRest(plain string) (string, error) {
	if plain == "" || strings.HasPrefix(plain, dpapiSecretPrefix) {
		return plain, nil
	}
	return sealBytesAtRest([]byte(plain), dpapiEntropyBytes)
}

// unsealSecretAtRest decrypts a "dpapi:v1:" secret back to plaintext.
// For legacy unencrypted configs, it returns (stored, true, nil) so the caller can
// transparently migrate the file to DPAPI-sealed storage on Windows (CL-05).
func unsealSecretAtRest(stored string) (plain string, wasPlaintext bool, err error) {
	if stored == "" {
		return "", false, nil
	}
	if !strings.HasPrefix(stored, dpapiSecretPrefix) {
		return stored, true, nil
	}
	ptBytes, err := unsealBytesAtRest(stored, dpapiEntropyBytes)
	if err != nil {
		return "", false, err
	}
	res := string(ptBytes)
	for i := range ptBytes {
		ptBytes[i] = 0
	}
	return res, false, nil
}

// sealSysProxyBackupBytes authenticates and seals sysproxy_backup.json with per-user Windows DPAPI
// so another local user cannot plant a forged proxy/PAC backup for startup restore (R2-CO-08).
func sealSysProxyBackupBytes(raw []byte) (string, error) {
	return sealBytesAtRest(raw, dpapiSysProxyEntropyBytes)
}

func unsealSysProxyBackupBytes(sealed string) ([]byte, error) {
	return unsealBytesAtRest(sealed, dpapiSysProxyEntropyBytes)
}
