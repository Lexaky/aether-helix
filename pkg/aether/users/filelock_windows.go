//go:build windows

package users

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func openFileWithShareDelete(path string, access, creation uint32) (*os.File, error) {
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("users: refusing symlink %s", path)
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	// R2-CR-08: Include FILE_SHARE_DELETE alongside READ|WRITE so concurrent MoveFileEx
	// atomic revocations NEVER fail with ERROR_SHARING_VIOLATION while readers hold a handle!
	const shareAll = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	h, err := windows.CreateFile(p, access, shareAll, nil, creation, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

func openUsersFileForRead(path string) (*os.File, error) {
	return openFileWithShareDelete(path, windows.GENERIC_READ, windows.OPEN_EXISTING)
}

func acquireFileLockWithFlags(path string, flags uint32) (func(), error) {
	lockPath := path + ".lock"
	if dir := filepath.Dir(lockPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("users: mkdir lock dir %s: %w", dir, err)
		}
	}
	f, err := openFileWithShareDelete(lockPath, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.OPEN_ALWAYS)
	if err != nil {
		return nil, fmt.Errorf("users: open lock %s: %w", lockPath, err)
	}
	var ol windows.Overlapped
	if err := windows.LockFileEx(windows.Handle(f.Fd()), flags, 0, 1, 0, &ol); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("users: LockFileEx %s: %w", lockPath, err)
	}
	return func() {
		var uol windows.Overlapped
		_ = windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, &uol)
		_ = f.Close()
	}, nil
}

func acquireFileLock(path string) (func(), error) {
	return acquireFileLockWithFlags(path, windows.LOCKFILE_EXCLUSIVE_LOCK)
}

func acquireSharedFileLock(path string) (func(), error) {
	return acquireFileLockWithFlags(path, 0)
}

func preserveFileOwner(srcPath, dstPath string) {}

func atomicReplaceFile(tmpPath, dstPath string) error {
	fromPtr, err := windows.UTF16PtrFromString(tmpPath)
	if err != nil {
		return err
	}
	toPtr, err := windows.UTF16PtrFromString(dstPath)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(fromPtr, toPtr, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}
