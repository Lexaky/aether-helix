//go:build windows

package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// buildOwnerOnlySecurityDescriptor constructs an absolute Windows SECURITY_DESCRIPTOR
// with PROTECTED_DACL (inheritance blocked) granting GENERIC_ALL strictly to the
// current process user SID and LocalSystem (CL-05).
func buildOwnerOnlySecurityDescriptor() (*windows.SECURITY_DESCRIPTOR, *windows.ACL, error) {
	tokUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, nil, fmt.Errorf("get current process user SID: %w", err)
	}
	sysSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, nil, fmt.Errorf("create SYSTEM SID: %w", err)
	}

	entries := []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(tokUser.User.Sid),
			},
		},
	}
	if !windows.EqualSid(tokUser.User.Sid, sysSID) {
		entries = append(entries, windows.EXPLICIT_ACCESS{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(sysSID),
			},
		})
	}

	dacl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("build owner-only ACL: %w", err)
	}
	sd, err := windows.NewSecurityDescriptor()
	if err != nil {
		return nil, nil, fmt.Errorf("new security descriptor: %w", err)
	}
	if err := sd.SetDACL(dacl, true, false); err != nil {
		return nil, nil, fmt.Errorf("set DACL: %w", err)
	}
	if err := sd.SetControl(windows.SE_DACL_PROTECTED, windows.SE_DACL_PROTECTED); err != nil {
		return nil, nil, fmt.Errorf("set PROTECTED_DACL: %w", err)
	}
	return sd, dacl, nil
}

// setOwnerOnlyACL applies a non-inherited PROTECTED_DACL granting GENERIC_ALL strictly
// to the current user SID and SYSTEM on path (file or directory) (CL-05).
func setOwnerOnlyACL(path string) error {
	if path == "" {
		return nil
	}
	_, dacl, err := buildOwnerOnlySecurityDescriptor()
	if err != nil {
		return err
	}
	err = windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
	if err != nil {
		return fmt.Errorf("SetNamedSecurityInfo(%s): %w", path, err)
	}
	return nil
}

// createPrivateTempFile creates a uniquely named temp file inside dir with an explicit
// owner-only+SYSTEM PROTECTED_DACL SECURITY_ATTRIBUTES at CreateFile time so zero
// inherited-ACL race window exists before rename (CL-05).
func createPrivateTempFile(dir, prefix string) (*os.File, error) {
	sd, _, err := buildOwnerOnlySecurityDescriptor()
	if err != nil {
		return nil, err
	}
	sa := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
		InheritHandle:      0,
	}

	var rnd [8]byte
	for attempt := 0; attempt < 16; attempt++ {
		if _, rerr := rand.Read(rnd[:]); rerr != nil {
			return nil, rerr
		}
		name := filepath.Join(dir, prefix+hex.EncodeToString(rnd[:])+".tmp")
		namePtr, perr := windows.UTF16PtrFromString(name)
		if perr != nil {
			return nil, perr
		}
		h, cerr := windows.CreateFile(
			namePtr,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			0,
			&sa,
			windows.CREATE_NEW,
			windows.FILE_ATTRIBUTE_NORMAL,
			0,
		)
		if cerr != nil {
			if cerr == windows.ERROR_FILE_EXISTS || cerr == windows.ERROR_ALREADY_EXISTS {
				continue
			}
			return nil, fmt.Errorf("CreateFile(%s): %w", name, cerr)
		}
		return os.NewFile(uintptr(h), name), nil
	}
	return nil, fmt.Errorf("createPrivateTempFile: exhausted unique names in %s", dir)
}

// isUnsafeToLockDir prevents applying a restrictive PROTECTED_DACL to system/root directories
// if a user passes e.g. -config C:\aether-config.json or %USERPROFILE%\aether-config.json.
func isUnsafeToLockDir(dir string) bool {
	clean := filepath.Clean(dir)
	vol := filepath.VolumeName(clean)
	if clean == vol+`\` || clean == vol || clean == `\` || clean == "." {
		return true
	}
	for _, envKey := range []string{
		"SystemRoot", "WINDIR", "ProgramFiles", "ProgramFiles(x86)",
		"USERPROFILE", "LOCALAPPDATA", "APPDATA", "TEMP", "TMP", "PUBLIC",
	} {
		if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
			if strings.EqualFold(filepath.Clean(v), clean) {
				return true
			}
		}
	}
	return false
}

// isOwnedByCurrentUserOrSystem verifies that path's NTFS owner SID matches the current process
// user SID, current process default owner SID (for elevated admin tokens), or LocalSystem (R2-CO-08).
func isOwnedByCurrentUserOrSystem(path string) bool {
	sd, err := windows.GetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION,
	)
	if err != nil {
		return false
	}
	ownerSID, _, err := sd.Owner()
	if err != nil || ownerSID == nil {
		return false
	}
	tok := windows.GetCurrentProcessToken()
	if tokUser, err := tok.GetTokenUser(); err == nil && tokUser != nil && tokUser.User.Sid != nil {
		if windows.EqualSid(ownerSID, tokUser.User.Sid) {
			return true
		}
	}
	var needed uint32
	_ = windows.GetTokenInformation(tok, windows.TokenOwner, nil, 0, &needed)
	if needed >= uint32(unsafe.Sizeof((*windows.SID)(nil))) {
		buf := make([]byte, needed)
		if err := windows.GetTokenInformation(tok, windows.TokenOwner, &buf[0], needed, &needed); err == nil {
			ownerPtr := *(**windows.SID)(unsafe.Pointer(&buf[0]))
			if ownerPtr != nil && windows.EqualSid(ownerSID, ownerPtr) {
				return true
			}
		}
	}
	if sysSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid); err == nil && windows.EqualSid(ownerSID, sysSID) {
		return true
	}
	return false
}

// ensurePrivateDir creates dir if absent and always applies an owner-only+SYSTEM PROTECTED_DACL
// (even on pre-existing Aether/portable directories, skipping only OS/root directories) (CL-05 / R2-CO-08).
func ensurePrivateDir(dir string) error {
	if dir == "" || dir == "." {
		return nil
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if !isUnsafeToLockDir(dir) {
		_ = setOwnerOnlyACL(dir)
	}
	return nil
}
