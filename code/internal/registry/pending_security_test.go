package registry

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// trySymlink creates a file symlink; skips test only when OS lacks privilege.
func trySymlink(t *testing.T, oldname, newname string) {
	t.Helper()
	if err := os.Symlink(oldname, newname); err != nil {
		t.Skipf("symlink creation not permitted in this environment: %v", err)
	}
}

func assertSensitiveUnchanged(t *testing.T, path, wantContent string, wantPerm fs.FileMode) {
	t.Helper()
	st, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("sensitive target missing (unexpected deletion): %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read sensitive target: %v", err)
	}
	if string(got) != wantContent {
		t.Fatalf("SENSITIVE TARGET MODIFIED: got %q want %q", got, wantContent)
	}
	if st.Mode().Perm() != wantPerm {
		t.Fatalf("SENSITIVE TARGET PERM CHANGED: got %v want %v", st.Mode().Perm(), wantPerm)
	}
}

func TestSpoolLockSymlinkPrivilegeEscalationRefused(t *testing.T) {
	st := newTempStore(t)
	// Outside sensitive file owned by test runner with distinctive content and mode.
	sensitive := filepath.Join(t.TempDir(), "sensitive_root_file.txt")
	if err := os.WriteFile(sensitive, []byte("SENSITIVE-CONTENT-DO-NOT-TOUCH"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sensitive, 0644); err != nil {
		t.Fatal(err)
	}
	stBefore, _ := os.Stat(sensitive)

	if err := os.MkdirAll(st.Paths.PendingDir, 0700); err != nil {
		t.Fatal(err)
	}
	lockLink := filepath.Join(st.Paths.PendingDir, ".spool.lock")
	trySymlink(t, sensitive, lockLink)

	// RemovePending, CleanExpiredPending, and Enroll must ALL refuse (lockSpool fails O_NOFOLLOW / Lstat).
	k := makeTestKey(t)
	if err := st.RemovePending(k.Fingerprint); err == nil {
		t.Fatal("RemovePending succeeded with symlink .spool.lock (expected safe refusal)")
	}
	if err := st.CleanExpiredPending(Config{}); err == nil {
		t.Fatal("CleanExpiredPending succeeded with symlink .spool.lock (expected safe refusal)")
	}
	if _, _, err := st.Enroll(Config{}, k); err == nil {
		t.Fatal("Enroll succeeded with symlink .spool.lock (expected safe refusal)")
	}

	// Sensitive target content and permissions unchanged; symlink still intact.
	assertSensitiveUnchanged(t, sensitive, "SENSITIVE-CONTENT-DO-NOT-TOUCH", stBefore.Mode().Perm())
	lst, err := os.Lstat(lockLink)
	if err != nil || lst.Mode()&fs.ModeSymlink == 0 {
		t.Fatalf(".spool.lock symlink was removed/replaced unexpectedly: %v", err)
	}
}

func TestSpoolEntrySymlinkAndOversizeRefused(t *testing.T) {
	st := newTempStore(t)
	k := makeTestKey(t)
	sensitive := filepath.Join(t.TempDir(), "outside_secret.json")
	sensitiveContent := `{"fingerprint":"` + k.Fingerprint + `","secret":"TOP-SECRET-OUTSIDE"}`
	if err := os.WriteFile(sensitive, []byte(sensitiveContent), 0644); err != nil {
		t.Fatal(err)
	}
	stBefore, _ := os.Stat(sensitive)

	if err := os.MkdirAll(st.Paths.PendingDir, 0700); err != nil {
		t.Fatal(err)
	}
	entryLink := filepath.Join(st.Paths.PendingDir, k.FingerprintHex+".json")
	trySymlink(t, sensitive, entryLink)

	// ListPending must safely refuse (return error, never leak sensitive file content).
	if out, err := st.ListPending(Config{}); err == nil {
		t.Fatalf("ListPending returned entries %+v through symlink instead of refusing", out)
	}
	// CleanExpiredPending must safely refuse.
	if err := st.CleanExpiredPending(Config{}); err == nil {
		t.Fatal("CleanExpiredPending succeeded on symlink entry")
	}
	// RemovePending must safely refuse and not follow/remove target.
	if err := st.RemovePending(k.Fingerprint); err == nil {
		t.Fatal("RemovePending succeeded on symlink entry (expected refusal)")
	}
	// Enroll refresh on symlink entry must refuse.
	if _, _, err := st.Enroll(Config{}, k); err == nil {
		t.Fatal("Enroll refreshed a symlink spool entry (expected refusal)")
	}

	assertSensitiveUnchanged(t, sensitive, sensitiveContent, stBefore.Mode().Perm())

	// Now replace symlink with an OVERSIZED regular file (>16KiB): must fail on size cap without OOM.
	if err := os.Remove(entryLink); err != nil {
		t.Fatal(err)
	}
	huge := make([]byte, 64*1024)
	for i := range huge {
		huge[i] = 'x'
	}
	if err := os.WriteFile(entryLink, huge, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ListPending(Config{}); err == nil || !strings.Contains(err.Error(), "size") && !strings.Contains(err.Error(), "limit") {
		t.Fatalf("oversized spool entry not rejected on size cap: err=%v", err)
	}
	if err := st.CleanExpiredPending(Config{}); err == nil {
		t.Fatal("CleanExpiredPending accepted oversized non-expiring entry")
	}
	// RemovePending on a regular oversized file is safe to remove (regular file, no target escape) — leave file or clean temp dir.
	_ = st.CleanExpiredPending(Config{})
}

func TestSpoolNonRegularAndSymlinkCrossPlatformDirAsLock(t *testing.T) {
	// Cross-platform non-regular test requiring zero symlink privileges:
	// .spool.lock as a directory -> fstat IsRegular()==false -> safe refusal.
	st := newTempStore(t)
	if err := os.MkdirAll(filepath.Join(st.Paths.PendingDir, ".spool.lock"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := st.CleanExpiredPending(Config{}); err == nil {
		t.Fatal("directory as .spool.lock was not refused by fstat regular check")
	}

	// Directory named <hex>.json (non-regular .json entry) -> ListPending/CleanExpiredPending refuse.
	st2 := newTempStore(t)
	k := makeTestKey(t)
	dirEntry := filepath.Join(st2.Paths.PendingDir, k.FingerprintHex+".json")
	if err := os.MkdirAll(dirEntry, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := st2.ListPending(Config{}); err == nil {
		t.Fatal("directory named <hex>.json was not refused by ListPending")
	}
	if err := st2.CleanExpiredPending(Config{}); err == nil {
		t.Fatal("directory named <hex>.json was not refused by CleanExpiredPending")
	}
	if err := st2.RemovePending(k.Fingerprint); err == nil {
		t.Fatal("RemovePending removed/refused non-regular .json improperly: expected refusal")
	}
	// Directory itself must still exist (not deleted).
	if _, err := os.Stat(dirEntry); err != nil {
		t.Fatal("non-regular spool entry was deleted despite refusal requirement")
	}
}

func TestReadRegularFileNoFollowLimitBoundary(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "small.txt")
	if err := os.WriteFile(p, []byte("0123456789"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := readRegularFileNoFollow(p, 10)
	if err != nil || !bytes.Equal(got, []byte("0123456789")) {
		t.Fatalf("exact-limit read failed: %q %v", got, err)
	}
	if _, err := readRegularFileNoFollow(p, 9); err == nil {
		t.Fatal("readRegularFileNoFollow accepted file larger than maxBytes")
	}
	if _, err := readRegularFileNoFollow(p, 0); err != nil && !errors.Is(err, fs.ErrNotExist) {
		// maxBytes=0 convention: treat <=0 as unlimited or reject? Our code only caps when maxBytes>0.
		t.Logf("maxBytes=0 behavior: %v", err)
	}
}

func TestValidateSHA256FingerprintStrict(t *testing.T) {
	valid := makeTestKey(t).Fingerprint
	if err := ValidateSHA256Fingerprint(valid); err != nil {
		t.Fatalf("valid fingerprint rejected: %v", err)
	}
	b64part := strings.TrimPrefix(valid, "SHA256:")
	invalid := []string{
		"", "SHA256:", "SHA256:short", "sha256:" + b64part,
		valid + "=", valid + "A", valid[:len(valid)-1], valid + "\n", valid + " ", " " + valid,
		"SHA256:!" + b64part[1:],
		"SHA256:" + strings.Repeat("A", 42) + "=", // '=' padding forbidden in RawStd form
	}
	for _, fp := range invalid {
		if err := ValidateSHA256Fingerprint(fp); err == nil {
			t.Fatalf("invalid fingerprint accepted: %q", fp)
		}
	}
}
