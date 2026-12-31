package client

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

var (
	errInstanceLocked    = errors.New("another revssh-client instance holds the device lock")
	errLockAccessDenied  = errors.New("instance lock access denied")
	errLockFileIsSymlink = errors.New("lock file is a symlink or reparse point")
)

type lockMetadata struct {
	PID         int    `json:"pid"`
	StartedAt   int64  `json:"started_at_unix_nano"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

type instanceLock struct {
	file     *os.File
	path     string
	metadata lockMetadata
}

func instanceFingerprint(keyPath string) (string, error) {
	pub, err := readPublicKeyFile(keyPath + ".pub")
	if err != nil {
		return "", fmt.Errorf("read device public key for instance lock: %w", err)
	}
	return pub.Fingerprint, nil
}

func fingerprintHash(fingerprint string) string {
	sum := sha256.Sum256([]byte(fingerprint))
	return hex.EncodeToString(sum[:16])
}

func instanceLockPath(dataDir, fingerprint string) string {
	return filepath.Join(dataDir, "state", "locks", fingerprintHash(fingerprint)+".lock")
}

// instanceLockPathForOptions uses the fixed managed state directory as the
// canonical lock location whenever a managed installation root exists (or is
// inaccessible, which must fail closed rather than fall back to a second lock
// file). Only a truly absent managed root falls back to the portable data dir.
func instanceLockPathForOptions(opts *commonOptions, fingerprint string) string {
	primary := instanceLockPath(opts.dataDir, fingerprint)
	managedDir := managedDataDirFunc()
	if managedDir == "" {
		return primary
	}
	alt := instanceLockPath(managedDir, fingerprint)
	if filepath.Clean(alt) == filepath.Clean(primary) {
		return primary
	}
	if _, err := os.Lstat(managedDir); err == nil || !os.IsNotExist(err) {
		return alt
	}
	return primary
}

// acquireInstanceLock takes a non-blocking cross-session exclusive lock keyed
// by the device public-key fingerprint. It covers run, --as-service and
// --foreground equally.
func acquireInstanceLock(opts *commonOptions) (*instanceLock, error) {
	fingerprint, err := instanceFingerprint(opts.keyPath)
	if err != nil {
		return nil, err
	}
	path := instanceLockPathForOptions(opts, fingerprint)
	if err := rejectReparsePath(path); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create instance lock directory: %w", err)
	}
	if st, err := os.Lstat(path); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return nil, errLockFileIsSymlink
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	writable := true
	if err != nil && errors.Is(err, os.ErrPermission) {
		// A managed lock file is owner-read-only after service install; the
		// SYSTEM service holds it read-write, while a foreground user can still
		// open it read-only and take a LockFileEx/flock exclusive lock.
		f, err = os.OpenFile(path, os.O_RDONLY, 0)
		writable = false
	}
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return nil, fmt.Errorf("%w: %s", errLockAccessDenied, path)
		}
		return nil, fmt.Errorf("open instance lock %s: %w", path, err)
	}
	acquired, err := lockFileExclusiveNB(f)
	if err != nil {
		f.Close()
		if errors.Is(err, errLockAccessDenied) || errors.Is(err, os.ErrPermission) {
			return nil, fmt.Errorf("%w: %s", errLockAccessDenied, path)
		}
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	if !acquired {
		meta := readLockMetadata(path)
		f.Close()
		if meta.PID > 0 {
			return nil, fmt.Errorf("%w (pid %d, started %s)", errInstanceLocked, meta.PID, time.Unix(0, meta.StartedAt).Format(time.RFC3339))
		}
		return nil, errInstanceLocked
	}
	meta := lockMetadata{PID: os.Getpid(), StartedAt: time.Now().UnixNano(), Fingerprint: fingerprint}
	if writable {
		data, _ := json.Marshal(meta)
		_ = f.Truncate(0)
		_, _ = f.Seek(0, 0)
		if _, err := f.Write(data); err != nil {
			f.Close()
			return nil, fmt.Errorf("write instance lock metadata: %w", err)
		}
	}
	return &instanceLock{file: f, path: path, metadata: meta}, nil
}

func (l *instanceLock) Release() error {
	if l == nil || l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	return err
}

func readLockMetadata(path string) lockMetadata {
	var meta lockMetadata
	data, err := os.ReadFile(path)
	if err != nil {
		return meta
	}
	_ = json.Unmarshal(data, &meta)
	return meta
}

// probeInstanceLock reports whether another process currently holds the lock.
func probeInstanceLock(path string) (bool, error) {
	if _, err := os.Lstat(path); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		if errors.Is(err, os.ErrPermission) {
			return false, fmt.Errorf("%w: %s", errLockAccessDenied, path)
		}
		return false, err
	}
	if err := rejectReparsePath(path); err != nil {
		return false, err
	}
	open := func(flag int) (*os.File, error) {
		return os.OpenFile(path, flag, 0)
	}
	f, err := open(os.O_RDWR)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			f, err = open(os.O_RDONLY)
		}
		if err != nil {
			if errors.Is(err, os.ErrPermission) {
				return false, fmt.Errorf("%w: %s", errLockAccessDenied, path)
			}
			return false, err
		}
	}
	defer f.Close()
	acquired, err := lockFileExclusiveNB(f)
	if err != nil {
		if errors.Is(err, errLockAccessDenied) || errors.Is(err, os.ErrPermission) {
			return false, fmt.Errorf("%w: %s", errLockAccessDenied, path)
		}
		return false, err
	}
	return !acquired, nil
}

func probeInstanceLockForOptions(paths servicePaths, opts *commonOptions) (bool, error) {
	if opts == nil {
		return false, nil
	}
	if opts.dataDir == "" && paths.DataDir != "" {
		cp := *opts
		cp.dataDir = paths.DataDir
		opts = &cp
	}
	fingerprint, err := instanceFingerprint(opts.keyPath)
	if err != nil {
		return false, fmt.Errorf("read device public key for lock probe: %w", err)
	}
	lockPath := instanceLockPathForOptions(opts, fingerprint)
	return probeInstanceLock(lockPath)
}
