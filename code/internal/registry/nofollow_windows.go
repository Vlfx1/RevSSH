//go:build windows

package registry

import (
	"fmt"
	"io"
	"io/fs"
	"os"
)

func readRegularFileNoFollow(path string, maxBytes int64) ([]byte, error) {
	lst, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if lst.Mode()&fs.ModeSymlink != 0 || !lst.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing symlink or non-regular file at %s", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fst, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("fstat %s: %w", path, err)
	}
	if !fst.Mode().IsRegular() || !os.SameFile(lst, fst) {
		return nil, fmt.Errorf("file %s identity/type changed or not regular", path)
	}
	if maxBytes > 0 && fst.Size() > maxBytes {
		return nil, fmt.Errorf("file %s exceeds size cap (%d > %d bytes)", path, fst.Size(), maxBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if maxBytes > 0 && int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("file %s exceeds read limit %d bytes", path, maxBytes)
	}
	return raw, nil
}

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
