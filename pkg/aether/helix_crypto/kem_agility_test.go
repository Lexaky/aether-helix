package helix_crypto

import (
	"errors"
	"testing"
)

// registerKEMProviderForTesting is strictly test-only (compiled exclusively into _test binaries)
// so production binaries have zero code path to bypass HQCPreFIPS207Frozen.
func registerKEMProviderForTesting(t testing.TB, p PQKEMProvider) error {
	t.Helper()
	return registerKEMProviderInternal(p)
}

type mockFrozenHybridHQCProvider struct {
	mockHQC128Provider
}

func (mockFrozenHybridHQCProvider) SuiteID() KEMSuiteID { return KEMSuiteHybridMLKEM768HQC128 }
func (mockFrozenHybridHQCProvider) Name() string        { return "ML-KEM-768+HQC-128-MockTest" }

func TestKEMSuiteHQC128FailClosedFrozen(t *testing.T) {
	if !HQCPreFIPS207Frozen {
		t.Fatal("HQCPreFIPS207Frozen must be true pending finalized NIST FIPS 207 parameters")
	}

	// 1. Out of the box, both HQC-128 (0x03) and Hybrid ML-KEM-768+HQC-128 (0x04) fail closed.
	for _, suite := range []KEMSuiteID{KEMSuiteHQC128, KEMSuiteHybridMLKEM768HQC128} {
		if _, err := GetKEMProvider(suite); !errors.Is(err, ErrKEMProviderNotRegistered) {
			t.Fatalf("GetKEMProvider(0x%02x): got err=%v, want ErrKEMProviderNotRegistered", byte(suite), err)
		}
		if _, err := NewSPQRBraidWithSuite(true, suite); !errors.Is(err, ErrKEMProviderNotRegistered) {
			t.Fatalf("NewSPQRBraidWithSuite(0x%02x): got err=%v, want ErrKEMProviderNotRegistered", byte(suite), err)
		}
	}

	// 2. Production RegisterKEMProvider rejects both HQC suites fail-closed with ErrHQCFrozenPreFIPS207.
	if err := RegisterKEMProvider(mockHQC128Provider{}); !errors.Is(err, ErrHQCFrozenPreFIPS207) {
		t.Fatalf("RegisterKEMProvider(HQC128): got err=%v, want ErrHQCFrozenPreFIPS207", err)
	}
	if err := RegisterKEMProvider(mockFrozenHybridHQCProvider{}); !errors.Is(err, ErrHQCFrozenPreFIPS207) {
		t.Fatalf("RegisterKEMProvider(HybridMLKEM768HQC128): got err=%v, want ErrHQCFrozenPreFIPS207", err)
	}

	// Both suites must remain unregistered after rejected production registration attempts.
	for _, suite := range []KEMSuiteID{KEMSuiteHQC128, KEMSuiteHybridMLKEM768HQC128} {
		if _, err := GetKEMProvider(suite); !errors.Is(err, ErrKEMProviderNotRegistered) {
			t.Fatalf("GetKEMProvider(0x%02x) after rejected register: got err=%v, want ErrKEMProviderNotRegistered", byte(suite), err)
		}
	}

	// 3. ListKEMSuites reports built-in ML-KEM suites as Registered=true and HQC suites as Registered=false.
	byID := make(map[KEMSuiteID]KEMSuiteInfo)
	for _, info := range ListKEMSuites() {
		byID[info.ID] = info
	}
	for _, suite := range []KEMSuiteID{KEMSuiteMLKEM768, KEMSuiteMLKEM1024, KEMSuiteHybridMLKEM768MLKEM1024} {
		info, ok := byID[suite]
		if !ok || !info.Registered {
			t.Fatalf("expected built-in suite 0x%02x to be listed with Registered=true, got ok=%v info=%+v", byte(suite), ok, info)
		}
	}
	for _, suite := range []KEMSuiteID{KEMSuiteHQC128, KEMSuiteHybridMLKEM768HQC128} {
		info, ok := byID[suite]
		if !ok {
			t.Fatalf("expected frozen HQC suite 0x%02x to appear in ListKEMSuites", byte(suite))
		}
		if info.Registered {
			t.Fatalf("expected frozen HQC suite 0x%02x Registered=false, got %+v", byte(suite), info)
		}
	}

	// 4. Test-only registration helper still allows mock combiner plumbing tests and cleans up cleanly.
	if err := registerKEMProviderForTesting(t, mockHQC128Provider{}); err != nil {
		t.Fatalf("registerKEMProviderForTesting(HQC128): %v", err)
	}
	t.Cleanup(func() { UnregisterKEMProvider(KEMSuiteHQC128) })

	if p, err := GetKEMProvider(KEMSuiteHybridMLKEM768HQC128); err != nil || p == nil {
		t.Fatalf("expected test-registered hybrid HQC combiner to resolve, got p=%v err=%v", p, err)
	}
	UnregisterKEMProvider(KEMSuiteHQC128)
	for _, suite := range []KEMSuiteID{KEMSuiteHQC128, KEMSuiteHybridMLKEM768HQC128} {
		if _, err := GetKEMProvider(suite); !errors.Is(err, ErrKEMProviderNotRegistered) {
			t.Fatalf("GetKEMProvider(0x%02x) after Unregister: got err=%v, want ErrKEMProviderNotRegistered", byte(suite), err)
		}
	}
}
