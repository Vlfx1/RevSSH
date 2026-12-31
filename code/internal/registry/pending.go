package registry

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"revssh/internal/contract"
)

var (
	ErrBlacklisted = errors.New("fingerprint is blacklisted")
	ErrRateLimited = errors.New("enrollment rate limit exceeded")
	ErrPendingCap  = errors.New("pending queue capacity limit reached")
)

// spoolMaxFileBytes caps any single spool entry / rate-state file read (16 KiB).
const spoolMaxFileBytes int64 = 16 * 1024

type rateState struct {
	Events []string `json:"events"`
}

// lockSpool acquires the spool directory lock with O_NOFOLLOW (Linux) /
// Lstat+SameFile anti-symlink (Windows). All permission/ownership adjustments
// are applied exclusively via file-descriptor operations (f.Chmod / f.Chown)
// on the verified regular lock file — never via path-based os.Chmod/os.Chown
// inside a tunnel-r-writable directory.
func (s *Store) lockSpool() (func() error, error) {
	p := s.Paths.Resolve()
	if err := os.MkdirAll(p.PendingDir, 0700); err != nil {
		return nil, fmt.Errorf("ensure pending spool dir: %w", err)
	}
	lockPath := filepath.Join(p.PendingDir, ".spool.lock")
	lf, release, err := lockFileExclusiveFD(lockPath, 0660, 5*time.Second)
	if err != nil {
		return nil, err
	}
	// Best-effort fd-level ownership/permission alignment so tunnel-r can open
	// a root-created lock file; never follow symlinks via path.
	_ = chownFileToUser(lf, TunnelUserName)
	_ = lf.Chmod(0660)
	return release, nil
}

// readSpoolEntry reads and parses a single spool .json file safely (no symlink
// follow, regular file only, <=16KiB). Missing file returns (zero, false, nil).
func readSpoolEntry(path string) (PendingEntry, bool, error) {
	raw, err := readRegularFileNoFollow(path, spoolMaxFileBytes)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return PendingEntry{}, false, nil
		}
		return PendingEntry{}, false, err
	}
	var pe PendingEntry
	if err := json.Unmarshal(raw, &pe); err != nil {
		return PendingEntry{}, true, fmt.Errorf("invalid spool JSON at %s: %w", filepath.Base(path), err)
	}
	return pe, true, nil
}

// writeSpoolFileAtomic refuses symlink/non-regular targets (lstat) and writes
// via O_EXCL random temp file + rename with fd-level chmod 0600 and fresh
// ownership (never inheriting owner from a pre-existing target).
func writeSpoolFileAtomic(path string, data []byte) error {
	if err := lstatCheckNoSymlinkRegular(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return writeFileAtomic(path, data, atomicOpts{
		mode:          0600,
		preserveMode:  false,
		preserveOwner: false,
	})
}

// cleanExpiredLocked removes expired regular spool entries and returns an
// error immediately on encountering symlinks/non-regular/oversized files so
// callers fail closed rather than silently ignoring unsafe spool contents.
func (s *Store) cleanExpiredLocked(ttlSeconds int, now time.Time) error {
	dir := s.Paths.Resolve().PendingDir
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	for _, de := range entries {
		name := de.Name()
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".json") {
			continue
		}
		full := filepath.Join(dir, name)
		// Inspect entry metadata without following symlinks.
		st, lerr := os.Lstat(full)
		if lerr != nil {
			if errors.Is(lerr, fs.ErrNotExist) {
				continue
			}
			return lerr
		}
		if st.Mode()&fs.ModeSymlink != 0 || !st.Mode().IsRegular() {
			return fmt.Errorf("refusing symlink or non-regular spool entry %s", name)
		}
		pe, ok, rerr := readSpoolEntry(full)
		if rerr != nil || !ok {
			if rerr != nil {
				return fmt.Errorf("spool cleanup refused entry %s: %w", name, rerr)
			}
			continue
		}
		created, perr := time.Parse(time.RFC3339, pe.CreatedAt)
		if perr != nil || now.Sub(created) >= time.Duration(ttlSeconds)*time.Second {
			if err := os.Remove(full); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("remove expired spool entry %s: %w", name, err)
			}
		}
	}
	return nil
}

func countSpoolFiles(dir string) int {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	n := 0
	for _, de := range entries {
		name := de.Name()
		if !de.IsDir() && !strings.HasPrefix(name, ".") && strings.HasSuffix(name, ".json") {
			n++
		}
	}
	return n
}

func (s *Store) loadRateStateLocked(now time.Time) []string {
	dir := s.Paths.Resolve().PendingDir
	raw, err := readRegularFileNoFollow(filepath.Join(dir, ".rate.json"), spoolMaxFileBytes)
	if err != nil {
		return nil
	}
	var rs rateState
	if err := json.Unmarshal(raw, &rs); err != nil {
		return nil
	}
	cutoff := now.Add(-time.Minute)
	out := make([]string, 0, len(rs.Events))
	for _, ts := range rs.Events {
		t, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil {
			continue
		}
		if t.After(cutoff) {
			out = append(out, ts)
		}
	}
	return out
}

func (s *Store) saveRateStateLocked(now time.Time, events []string) error {
	dir := s.Paths.Resolve().PendingDir
	raw, err := json.Marshal(rateState{Events: events})
	if err != nil {
		return err
	}
	return writeSpoolFileAtomic(filepath.Join(dir, ".rate.json"), raw)
}

// Enroll validates blacklist status, spool rate limit and capacity, and writes
// one spool file per key fingerprint. Re-enrolling an already-pending fingerprint
// refreshes its timestamps without consuming new capacity or rate quota.
func (s *Store) Enroll(cfg Config, key contract.Ed25519PublicKey) (PendingEntry, bool, error) {
	rateLimit, capLimit, ttlSec := ConfigLimits(cfg)
	now := s.now()
	p := s.Paths.Resolve()

	release, err := s.lockSpool()
	if err != nil {
		return PendingEntry{}, false, err
	}
	defer func() { _ = release() }()

	if err := s.cleanExpiredLocked(ttlSec, now); err != nil {
		return PendingEntry{}, false, err
	}

	blSet, err := ReadBlacklistSet(p.Blacklist)
	if err != nil {
		return PendingEntry{}, false, err // fail closed on unreadable blacklist
	}
	if blSet[key.Fingerprint] {
		return PendingEntry{}, false, ErrBlacklisted
	}

	filePath := filepath.Join(p.PendingDir, key.FingerprintHex+".json")
	nowStr := now.UTC().Format(time.RFC3339)

	if prev, exists, rerr := readSpoolEntry(filePath); rerr != nil {
		return PendingEntry{}, false, rerr
	} else if exists && prev.Fingerprint == key.Fingerprint {
		created := prev.CreatedAt
		if _, perr := time.Parse(time.RFC3339, created); perr != nil {
			created = nowStr
		}
		pe := PendingEntry{
			Fingerprint: key.Fingerprint,
			Pubkey:      key.Base64,
			State:       StatePending,
			CreatedAt:   created,
			UpdatedAt:   nowStr,
		}
		data, merr := json.Marshal(pe)
		if merr != nil {
			return PendingEntry{}, false, merr
		}
		if werr := writeSpoolFileAtomic(filePath, data); werr != nil {
			return PendingEntry{}, false, werr
		}
		// Close TOCTOU race with concurrent root-side reject/revoke.
		if blNow, berr := ReadBlacklistSet(p.Blacklist); berr == nil && blNow[key.Fingerprint] {
			_ = os.Remove(filePath)
			return PendingEntry{}, false, ErrBlacklisted
		}
		return pe, false, nil
	}

	events := s.loadRateStateLocked(now)
	if len(events) >= rateLimit {
		return PendingEntry{}, false, ErrRateLimited
	}
	if countSpoolFiles(p.PendingDir) >= capLimit {
		return PendingEntry{}, false, ErrPendingCap
	}

	pe := PendingEntry{
		Fingerprint: key.Fingerprint,
		Pubkey:      key.Base64,
		State:       StatePending,
		CreatedAt:   nowStr,
		UpdatedAt:   nowStr,
	}
	data, err := json.Marshal(pe)
	if err != nil {
		return PendingEntry{}, false, err
	}
	if err := writeSpoolFileAtomic(filePath, data); err != nil {
		return PendingEntry{}, false, err
	}
	events = append(events, now.UTC().Format(time.RFC3339Nano))
	if err := s.saveRateStateLocked(now, events); err != nil {
		_ = os.Remove(filePath)
		return PendingEntry{}, false, err
	}
	if blNow, berr := ReadBlacklistSet(p.Blacklist); berr == nil && blNow[key.Fingerprint] {
		_ = os.Remove(filePath)
		return PendingEntry{}, false, ErrBlacklisted
	}
	return pe, true, nil
}

// ListPending returns non-expired, structurally verified pending entries in
// deterministic order. Pure read: creates no files; refuses symlinks/non-regular
// or oversized entries with an error (fail closed).
func (s *Store) ListPending(cfg Config) ([]PendingEntry, error) {
	_, _, ttlSec := ConfigLimits(cfg)
	now := s.now()
	dir := s.Paths.Resolve().PendingDir
	files, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return []PendingEntry{}, nil
		}
		return nil, fmt.Errorf("read pending dir: %w", err)
	}
	out := make([]PendingEntry, 0, len(files))
	for _, de := range files {
		name := de.Name()
		// Only skip dot-files (lock/rate state) and non-.json names; directories,
		// symlinks and special files ending in .json must reach readSpoolEntry and
		// be refused explicitly rather than silently ignored.
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".json") {
			continue
		}
		full := filepath.Join(dir, name)
		pe, ok, rerr := readSpoolEntry(full)
		if rerr != nil {
			return nil, fmt.Errorf("pending list refused unsafe entry %s: %w", name, rerr)
		}
		if !ok {
			continue
		}
		key, err := contract.ParseEd25519PublicKey(pe.Pubkey)
		if err != nil {
			continue
		}
		stem := strings.TrimSuffix(name, ".json")
		if !strings.EqualFold(stem, key.FingerprintHex) || pe.Fingerprint != key.Fingerprint {
			continue
		}
		created, err := time.Parse(time.RFC3339, pe.CreatedAt)
		if err != nil || now.Sub(created) >= time.Duration(ttlSec)*time.Second {
			continue
		}
		pe.State = StatePending
		out = append(out, pe)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt < out[j].CreatedAt
		}
		return out[i].Fingerprint < out[j].Fingerprint
	})
	return out, nil
}

// CleanExpiredPending removes expired spool entries under the spool lock and
// fails closed if any entry or the lock file is a symlink / non-regular file.
func (s *Store) CleanExpiredPending(cfg Config) error {
	_, _, ttlSec := ConfigLimits(cfg)
	p := s.Paths.Resolve()
	if _, err := os.Stat(p.PendingDir); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	release, err := s.lockSpool()
	if err != nil {
		return err
	}
	defer func() { _ = release() }()
	return s.cleanExpiredLocked(ttlSec, s.now())
}

// RemovePending deletes the spool file matching a fingerprint or hex string.
// Refuses symlinks/non-regular targets; missing entries/dir are a clean no-op.
func (s *Store) RemovePending(fpOrHex string) error {
	hexStr, err := ResolveFingerprintHex(fpOrHex)
	if err != nil {
		return err
	}
	p := s.Paths.Resolve()
	if _, err := os.Stat(p.PendingDir); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	release, err := s.lockSpool()
	if err != nil {
		return err
	}
	defer func() { _ = release() }()
	filePath := filepath.Join(p.PendingDir, hexStr+".json")
	st, lerr := os.Lstat(filePath)
	if lerr != nil {
		if errors.Is(lerr, fs.ErrNotExist) {
			return nil
		}
		return lerr
	}
	if st.Mode()&fs.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return fmt.Errorf("refusing to remove symlink or non-regular spool path %s", filePath)
	}
	if err := os.Remove(filePath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove pending %s: %w", filePath, err)
	}
	return nil
}

// FindPending locates one pending entry matching fpOrHex (SHA256: or hex).
func (s *Store) FindPending(cfg Config, fpOrHex string) (PendingEntry, bool, error) {
	hexStr, err := ResolveFingerprintHex(fpOrHex)
	if err != nil {
		return PendingEntry{}, false, err
	}
	list, err := s.ListPending(cfg)
	if err != nil {
		return PendingEntry{}, false, err
	}
	for _, pe := range list {
		key, kerr := contract.ParseEd25519PublicKey(pe.Pubkey)
		if kerr == nil && strings.EqualFold(key.FingerprintHex, hexStr) {
			return pe, true, nil
		}
	}
	return PendingEntry{}, false, nil
}
