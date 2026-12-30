//go:build windows

package main

import (
	"errors"
	"runtime"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	cfUnicodeText = 13
	gmemMoveable  = 0x0002
)

var (
	user32DLL         = windows.NewLazySystemDLL("user32.dll")
	kernel32DLL       = windows.NewLazySystemDLL("kernel32.dll")
	procOpenClip      = user32DLL.NewProc("OpenClipboard")
	procCloseClip     = user32DLL.NewProc("CloseClipboard")
	procEmptyClip     = user32DLL.NewProc("EmptyClipboard")
	procGetClipData           = user32DLL.NewProc("GetClipboardData")
	procSetClipData           = user32DLL.NewProc("SetClipboardData")
	procRegisterClipboardFmtW = user32DLL.NewProc("RegisterClipboardFormatW")
	procGlobalAlloc           = kernel32DLL.NewProc("GlobalAlloc")
	procGlobalFree    = kernel32DLL.NewProc("GlobalFree")
	procGlobalLock    = kernel32DLL.NewProc("GlobalLock")
	procGlobalUnlock  = kernel32DLL.NewProc("GlobalUnlock")
	procGlobalSize    = kernel32DLL.NewProc("GlobalSize")
	procRtlMoveMemory = kernel32DLL.NewProc("RtlMoveMemory")
	procSetOutCP      = kernel32DLL.NewProc("SetConsoleOutputCP")
	procSetInCP       = kernel32DLL.NewProc("SetConsoleCP")
	procSetTitleW     = kernel32DLL.NewProc("SetConsoleTitleW")
)

// initWindowsConsole switches console I/O to UTF-8, enables Virtual Terminal ANSI rendering
// (for crisp 24-bit colors and Unicode box drawing in both Windows Terminal and conhost/PowerShell),
// and sets a descriptive window title.
func initWindowsConsole(title string) {
	_, _, _ = procSetOutCP.Call(65001)
	_, _, _ = procSetInCP.Call(65001)
	if title != "" {
		if ptr, err := syscall.UTF16PtrFromString(title); err == nil {
			_, _, _ = procSetTitleW.Call(uintptr(unsafe.Pointer(ptr)))
		}
	}
	if h, err := windows.GetStdHandle(windows.STD_OUTPUT_HANDLE); err == nil && h != 0 && h != windows.InvalidHandle {
		var mode uint32
		if windows.GetConsoleMode(h, &mode) == nil {
			_ = windows.SetConsoleMode(h, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING|windows.ENABLE_PROCESSED_OUTPUT)
		}
	}
}

func openClipboardWithRetry() error {
	for i := 0; i < 4; i++ {
		r, _, err := procOpenClip.Call(0)
		if r != 0 {
			return nil
		}
		if i == 3 {
			if err != nil && err != syscall.Errno(0) {
				return err
			}
			return errors.New("не удалось открыть буфер обмена Windows")
		}
		time.Sleep(15 * time.Millisecond)
	}
	return errors.New("не удалось открыть буфер обмена Windows")
}

// readClipboardText reads plain UTF-16 text from the Windows clipboard.
// Locks the goroutine to a single OS thread because Win32 OpenClipboard/CloseClipboard
// require strict thread affinity (M-14 / Code-F-07).
func readClipboardText() (string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if err := openClipboardWithRetry(); err != nil {
		return "", err
	}
	defer procCloseClip.Call()

	h, _, err := procGetClipData.Call(cfUnicodeText)
	if h == 0 {
		if err != nil && err != syscall.Errno(0) {
			return "", err
		}
		return "", errors.New("буфер обмена пуст или не содержит текст")
	}
	sizeBytes, _, _ := procGlobalSize.Call(h)
	if sizeBytes < 2 || sizeBytes > 4*1024*1024 {
		return "", errors.New("некорректный размер текста в буфере обмена")
	}
	ptr, _, err := procGlobalLock.Call(h)
	if ptr == 0 {
		if err != nil && err != syscall.Errno(0) {
			return "", err
		}
		return "", errors.New("ошибка чтения памяти буфера обмена")
	}
	defer procGlobalUnlock.Call(h)

	maxUnits := int(sizeBytes / 2)
	raw := make([]uint16, maxUnits)
	_, _, _ = procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&raw[0])), ptr, uintptr(maxUnits*2))
	n := 0
	for n < len(raw) && raw[n] != 0 {
		n++
	}
	return string(utf16.Decode(raw[:n])), nil
}

// registerClipboardFormat registers a named Win32 clipboard format (e.g.
// CanIncludeInClipboardHistory / ExcludeClipboardContentFromMonitorProcessing, CL-07).
func registerClipboardFormat(name string) uintptr {
	ptr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0
	}
	fmtID, _, _ := procRegisterClipboardFmtW.Call(uintptr(unsafe.Pointer(ptr)))
	return fmtID
}

// allocClipboardDWORD allocates a moveable 4-byte HGLOBAL containing a DWORD value.
func allocClipboardDWORD(val uint32) uintptr {
	hMem, _, _ := procGlobalAlloc.Call(gmemMoveable, 4)
	if hMem == 0 {
		return 0
	}
	ptr, _, _ := procGlobalLock.Call(hMem)
	if ptr == 0 {
		_, _, _ = procGlobalFree.Call(hMem)
		return 0
	}
	_, _, _ = procRtlMoveMemory.Call(ptr, uintptr(unsafe.Pointer(&val)), 4)
	_, _, _ = procGlobalUnlock.Call(hMem)
	return hMem
}

// setSensitiveClipboardMarkers attaches Windows 10/11 privacy formats so copied secrets
// (aether:// URIs containing PSK) are excluded from Clipboard History (Win+V),
// Cloud Clipboard Sync, and clipboard monitor tools (CL-07).
func setSensitiveClipboardMarkers() {
	for _, fmtName := range []string{
		"CanIncludeInClipboardHistory",
		"ExcludeClipboardContentFromMonitorProcessing",
	} {
		fmtID := registerClipboardFormat(fmtName)
		if fmtID == 0 {
			continue
		}
		hZero := allocClipboardDWORD(0)
		if hZero == 0 {
			continue
		}
		r, _, _ := procSetClipData.Call(fmtID, hZero)
		if r == 0 {
			_, _, _ = procGlobalFree.Call(hZero)
		}
	}
}

// writeClipboardText writes plain UTF-16 text to the Windows clipboard and marks it sensitive
// (excluding it from Windows Clipboard History and Cloud Sync, CL-07).
// Allocates and populates the HGLOBAL buffer BEFORE calling OpenClipboard/EmptyClipboard
// and locks OS thread affinity so allocation failures never wipe the user's clipboard
// and CloseClipboard always runs on the owning OS thread (M-14 / Code-F-07).
func writeClipboardText(text string) error {
	units := utf16.Encode([]rune(text))
	units = append(units, 0)
	byteLen := uintptr(len(units) * 2)

	hMem, _, err := procGlobalAlloc.Call(gmemMoveable, byteLen)
	if hMem == 0 {
		if err != nil && err != syscall.Errno(0) {
			return err
		}
		return errors.New("GlobalAlloc failed")
	}
	ptr, _, err := procGlobalLock.Call(hMem)
	if ptr == 0 {
		_, _, _ = procGlobalFree.Call(hMem)
		if err != nil && err != syscall.Errno(0) {
			return err
		}
		return errors.New("GlobalLock failed")
	}
	_, _, _ = procRtlMoveMemory.Call(ptr, uintptr(unsafe.Pointer(&units[0])), byteLen)
	_, _, _ = procGlobalUnlock.Call(hMem)

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if err := openClipboardWithRetry(); err != nil {
		_, _, _ = procGlobalFree.Call(hMem)
		return err
	}
	defer procCloseClip.Call()

	rEmpty, _, emptyErr := procEmptyClip.Call()
	if rEmpty == 0 {
		_, _, _ = procGlobalFree.Call(hMem)
		if emptyErr != nil && emptyErr != syscall.Errno(0) {
			return emptyErr
		}
		return errors.New("EmptyClipboard failed")
	}

	r, _, err := procSetClipData.Call(cfUnicodeText, hMem)
	if r == 0 {
		_, _, _ = procGlobalFree.Call(hMem)
		if err != nil && err != syscall.Errno(0) {
			return err
		}
		return errors.New("SetClipboardData failed")
	}
	// Ownership of hMem transferred to Windows clipboard on success.
	// Attach Windows Clipboard History & Monitor exclusion markers (DWORD 0, CL-07).
	setSensitiveClipboardMarkers()
	return nil
}
