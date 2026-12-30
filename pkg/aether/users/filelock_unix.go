//go:build unix

package users

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func acquireFileLock(path string) (func(), error) {
	lockPath := path + ".lock"
	if dir := filepath.Dir(lockPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("users: mkdir lock dir %s: %w", dir, err)
		}
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("users: open lock %s: %w", lockPath, err)
	}
	_ = f.Chmod(0o600)
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("users: flock %s: %w", lockPath, err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

func preserveFileOwner(srcPath, dstPath string) {
	st, err := os.Stat(srcPath)
	if err != nil {
		return
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		_ = os.Chown(dstPath, int(sys.Uid), int(sys.Gid))
	}
}

func atomicReplaceFile(tmpPath, dstPath string) error {
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return err
	}
	if d, err := os.Open(filepath.Dir(dstPath)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
