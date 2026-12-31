package registry

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

type atomicOpts struct {
	mode          fs.FileMode
	preserveMode  bool   // if target exists, keep its permission bits
	preserveOwner bool   // if target exists, keep its uid/gid on POSIX
	defaultGroup  string // group name applied when creating a brand-new file
}

func randSuffix() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d", os.Getpid())
	}
	return hex.EncodeToString(b[:])
}

// writeFileAtomic writes data to a same-directory O_CREATE|O_EXCL temp file,
// fsyncs, applies explicit chmod (avoiding umask / CreateTemp permission drift),
// renames over the target, and fsyncs the parent directory.
// On any failure before rename the old target file is left untouched.
func writeFileAtomic(target string, data []byte, opts atomicOpts) error {
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return fmt.Errorf("ensure dir %s: %w", dir, err)
	}

	mode := opts.mode
	var keepUID, keepGID = -1, -1
	if st, err := os.Stat(target); err == nil {
		if opts.preserveMode {
			mode = st.Mode().Perm()
		}
		if opts.preserveOwner {
			if uid, gid, ok := fileOwner(st); ok {
				keepUID, keepGID = uid, gid
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("stat target %s: %w", target, err)
	} else if opts.defaultGroup != "" {
		if gid, err := groupGID(opts.defaultGroup); err == nil && gid > 0 {
			keepGID = gid
		}
	}

	var f *os.File
	var tmpPath string
	var openErr error
	for i := 0; i < 5; i++ {
		tmpPath = filepath.Join(dir, fmt.Sprintf(".%s.%s.tmp", filepath.Base(target), randSuffix()))
		f, openErr = os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if openErr == nil {
			break
		}
	}
	if openErr != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, openErr)
	}

	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(tmpPath)
	}

	if _, err := f.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("write temp %s: %w", tmpPath, err)
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("fsync temp %s: %w", tmpPath, err)
	}
	if err := applyFileMeta(f, keepUID, keepGID); err != nil {
		cleanup()
		return fmt.Errorf("apply owner meta on %s: %w", tmpPath, err)
	}
	if err := f.Chmod(mode); err != nil {
		cleanup()
		return fmt.Errorf("chmod temp %s to %04o: %w", tmpPath, mode, err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, target); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("rename %s -> %s: %w", tmpPath, target, err)
	}
	if err := syncDir(dir); err != nil {
		return fmt.Errorf("fsync dir %s: %w", dir, err)
	}
	return nil
}
