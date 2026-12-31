//go:build !windows

package registry

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
	"time"
)

// openLockFileNoFollow opens a lock file with O_NOFOLLOW and verifies via fstat
// that it is a regular file. Returned *os.File must only be mutated via fd ops.
func openLockFileNoFollow(path string, mode fs.FileMode) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, uint32(mode.Perm()))
	if err != nil {
		return nil, fmt.Errorf("open lock file %s (O_NOFOLLOW): %w", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("wrap lock file fd for %s failed", path)
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("lock file %s is not a regular file (fstat)", path)
	}
	return f, nil
}

// lockFileExclusiveFD acquires the exclusive flock and returns the locked
// verified regular-file handle plus its release function.
func lockFileExclusiveFD(path string, mode fs.FileMode, timeout time.Duration) (*os.File, func() error, error) {
	f, err := openLockFileNoFollow(path, mode)
	if err != nil {
		return nil, nil, err
	}
	deadline := time.Now().Add(timeout)
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EAGAIN && err != syscall.EINTR {
			_ = f.Close()
			return nil, nil, fmt.Errorf("flock %s: %w", path, err)
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			return nil, nil, fmt.Errorf("timed out acquiring lock %s after %s", path, timeout)
		}
		time.Sleep(15 * time.Millisecond)
	}
	return f, func() error {
		unlockErr := syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		closeErr := f.Close()
		if unlockErr != nil {
			return unlockErr
		}
		return closeErr
	}, nil
}

func lockFileExclusive(path string, mode fs.FileMode, timeout time.Duration) (func() error, error) {
	_, release, err := lockFileExclusiveFD(path, mode, timeout)
	return release, err
}
