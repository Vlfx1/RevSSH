//go:build windows

package registry

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
	"time"
	"unsafe"
)

var (
	kernel32DLL      = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx   = kernel32DLL.NewProc("LockFileEx")
	procUnlockFileEx = kernel32DLL.NewProc("UnlockFileEx")
)

const (
	lockfileFailImmediately = 0x00000001
	lockfileExclusiveLock   = 0x00000002
)

// openLockFileNoFollow rejects symlinks via os.Lstat and re-verifies the opened
// handle with f.Stat + os.SameFile to rule out lstat/open races.
func openLockFileNoFollow(path string, mode fs.FileMode) (*os.File, error) {
	lst, err := os.Lstat(path)
	if err == nil {
		if lst.Mode()&fs.ModeSymlink != 0 || !lst.Mode().IsRegular() {
			return nil, fmt.Errorf("lock file %s is a symlink or non-regular file", path)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("lstat lock file %s: %w", path, err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, mode)
	if err != nil {
		return nil, fmt.Errorf("open lock file %s: %w", path, err)
	}
	fst, err := f.Stat()
	if err != nil || !fst.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("lock file %s failed regular-file fstat", path)
	}
	if lst != nil && !os.SameFile(lst, fst) {
		_ = f.Close()
		return nil, fmt.Errorf("lock file %s identity changed between lstat and open", path)
	}
	return f, nil
}

func lockFileExclusiveFD(path string, mode fs.FileMode, timeout time.Duration) (*os.File, func() error, error) {
	f, err := openLockFileNoFollow(path, mode)
	if err != nil {
		return nil, nil, err
	}
	ov := new(syscall.Overlapped)
	deadline := time.Now().Add(timeout)
	for {
		r1, _, callErr := procLockFileEx.Call(
			f.Fd(),
			uintptr(lockfileFailImmediately|lockfileExclusiveLock),
			0,
			1,
			0,
			uintptr(unsafe.Pointer(ov)),
		)
		if r1 != 0 {
			break
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			return nil, nil, fmt.Errorf("timed out acquiring lock %s after %s (last err=%v)", path, timeout, callErr)
		}
		time.Sleep(15 * time.Millisecond)
	}
	relOV := new(syscall.Overlapped)
	return f, func() error {
		r1, _, callErr := procUnlockFileEx.Call(
			f.Fd(),
			0,
			1,
			0,
			uintptr(unsafe.Pointer(relOV)),
		)
		closeErr := f.Close()
		if r1 == 0 {
			return fmt.Errorf("UnlockFileEx %s failed: %v", path, callErr)
		}
		return closeErr
	}, nil
}

func lockFileExclusive(path string, mode fs.FileMode, timeout time.Duration) (func() error, error) {
	_, release, err := lockFileExclusiveFD(path, mode, timeout)
	return release, err
}
