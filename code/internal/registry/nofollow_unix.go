//go:build !windows

package registry

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"syscall"
)

// readRegularFileNoFollow opens with O_NOFOLLOW, verifies fstat is a regular
// file (rejecting symlinks, /dev/zero, FIFOs and directories), and reads at most
// maxBytes+1 bytes to enforce a hard size cap. Missing file returns ErrNotExist.
func readRegularFileNoFollow(path string, maxBytes int64) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("refusing symlink at %s (O_NOFOLLOW ELOOP)", path)
		}
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("wrap fd for %s failed", path)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("fstat %s: %w", path, err)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing non-regular file at %s (mode=%v)", path, st.Mode())
	}
	if maxBytes > 0 && st.Size() > maxBytes {
		return nil, fmt.Errorf("file %s exceeds size cap (%d > %d bytes)", path, st.Size(), maxBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if maxBytes > 0 && int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("file %s exceeds read limit %d bytes", path, maxBytes)
	}
	return raw, nil
}

// lstatCheckNoSymlinkRegular rejects symlinks and non-regular targets on disk
// without opening or following them (used before atomic rename overwrite).
func lstatCheckNoSymlinkRegular(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if st.Mode()&fs.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return fmt.Errorf("refusing symlink or non-regular file at %s", path)
	}
	return nil
}
