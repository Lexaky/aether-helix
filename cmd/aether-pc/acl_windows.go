//go:build windows

package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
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

// ensurePrivateDir creates dir if absent and applies an owner-only+SYSTEM PROTECTED_DACL
// when it is a dedicated Aether state directory (CL-05).
func ensurePrivateDir(dir string) error {
	if dir == "" || dir == "." {
		return nil
	}
	existed := false
	if st, err := os.Stat(dir); err == nil && st.IsDir() {
		existed = true
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if !existed {
		_ = setOwnerOnlyACL(dir)
	}
	return nil
}
