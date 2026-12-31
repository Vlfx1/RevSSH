//go:build windows

package client

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestWindowsFileWriteMaskCoversDeleteChildAndGenericAll(t *testing.T) {
	if windowsFileWriteMask&0x40 == 0 {
		t.Fatalf("windowsFileWriteMask missing FILE_DELETE_CHILD (0x40): 0x%x", windowsFileWriteMask)
	}
	if windowsFileWriteMask&0x10000000 == 0 {
		t.Fatalf("windowsFileWriteMask missing GENERIC_ALL (0x10000000): 0x%x", windowsFileWriteMask)
	}
}

func runICACLSTest(t *testing.T, icacls string, args ...string) string {
	t.Helper()
	cmd := exec.Command(icacls, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("icacls %v failed: %v: %s", args, err, out)
	}
	return string(out)
}

// TestWindowsPrivateKeyACLWhitelistRedGreen is the red/green anchor for the
// P1-1 ACL false-green fix:
//   - simulate the old tighten sequence (no /reset) on a file with an explicit
//     third-party ACE (BUILTIN\Users S-1-5-32-545:(R)): icacls output has no
//     "(I)" so the old check would return ok=true (false green);
//   - the new check must return ok=false because the SID whitelist rejects it;
//   - protectPrivateKey must converge to exactly the 3 whitelist ACEs and
//     checkPrivateKeyProtection must then return ok=true;
//   - downgrading a whitelist ACE's mask must also be rejected.
func TestWindowsPrivateKeyACLWhitelistRedGreen(t *testing.T) {
	icacls, err := findICACLS()
	if err != nil {
		t.Fatalf("findICACLS: %v", err)
	}
	principal, err := currentWindowsPrincipal()
	if err != nil {
		t.Fatalf("currentWindowsPrincipal: %v", err)
	}
	ownerSID, err := currentUserSID()
	if err != nil {
		t.Fatalf("currentUserSID: %v", err)
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "dirty key with spaces")
	if err := os.WriteFile(keyPath, []byte("dummy private key\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Inject a third-party explicit ACE (BUILTIN\Users read).
	runICACLSTest(t, icacls, keyPath, "/grant", "*S-1-5-32-545:(R)")

	// Simulate the old protect sequence without /reset. It removes inherited
	// ACEs and grants the three principals, but leaves the explicit Users ACE.
	oldOut := runICACLSTest(t, icacls, keyPath,
		"/inheritance:r",
		"/grant:r", principal+":F",
		"/grant:r", "*S-1-5-18:F",
		"/grant:r", "*S-1-5-32-544:F",
	)
	if strings.Contains(oldOut, "(I)") {
		t.Fatalf("test setup: old sequence unexpectedly left inherited ACE:\n%s", oldOut)
	}
	entries, protected, err := inspectFileDACL(keyPath)
	if err != nil {
		t.Fatalf("inspectFileDACL dirty: %v", err)
	}
	if !protected {
		t.Fatalf("test setup: dirty DACL should be protected after /inheritance:r")
	}
	foundUsers := false
	for _, e := range entries {
		if strings.EqualFold(e.Sid, "S-1-5-32-545") {
			foundUsers = true
		}
	}
	if !foundUsers {
		t.Fatalf("test setup: explicit Users ACE missing; entries=%+v icacls=%s", entries, oldOut)
	}
	t.Logf("old-logic anchor: icacls output has no (I), so old check would return ok=true; dirty SIDs=%v", entries)

	ok, detail, err := checkPrivateKeyProtection(keyPath, ownerSID)
	if err != nil {
		t.Fatalf("checkPrivateKeyProtection dirty: %v", err)
	}
	if ok {
		t.Fatalf("new check accepted dirty ACL containing S-1-5-32-545 (false green): %s", detail)
	}
	t.Logf("new check rejects dirty ACL: %s", detail)

	if err := protectPrivateKey(keyPath, ownerSID); err != nil {
		t.Fatalf("protectPrivateKey: %v", err)
	}
	ok, detail, err = checkPrivateKeyProtection(keyPath, ownerSID)
	if err != nil {
		t.Fatalf("checkPrivateKeyProtection after protect: %v", err)
	}
	if !ok {
		t.Fatalf("checkPrivateKeyProtection after protect = false: %s", detail)
	}
	entries, protected, err = inspectFileDACL(keyPath)
	if err != nil {
		t.Fatalf("inspectFileDACL after protect: %v", err)
	}
	if !protected || len(entries) != 3 {
		t.Fatalf("after protect: protected=%v entries=%+v (want 3)", protected, entries)
	}
	allowed := map[string]bool{"S-1-5-18": true, "S-1-5-32-544": true}
	userSID, err := currentUserSID()
	if err != nil {
		t.Fatalf("currentUserSID: %v", err)
	}
	allowed[strings.ToUpper(userSID)] = true
	for _, e := range entries {
		sid := strings.ToUpper(e.Sid)
		if sid == "S-1-5-32-545" {
			t.Fatalf("third-party Users ACE survived protectPrivateKey: %+v", entries)
		}
		if !allowed[sid] {
			t.Fatalf("unexpected SID %s after protectPrivateKey", e.Sid)
		}
		if e.AceFlags != 0 || e.Mask&windowsFileAllAccess != windowsFileAllAccess {
			t.Fatalf("unexpected ACE %+v after protectPrivateKey", e)
		}
	}
	t.Logf("new check accepts converged ACL: %s; entries=%+v", detail, entries)

	// Missing full access on a whitelist SID must be rejected.
	runICACLSTest(t, icacls, keyPath, "/grant:r", "*S-1-5-18:(R)")
	ok, detail, err = checkPrivateKeyProtection(keyPath, ownerSID)
	if err != nil {
		t.Fatalf("checkPrivateKeyProtection downgraded: %v", err)
	}
	if ok {
		t.Fatalf("checkPrivateKeyProtection accepted downgraded SYSTEM ACE: %s", detail)
	}
	t.Logf("new check rejects downgraded ACE: %s", detail)
	if err := protectPrivateKey(keyPath, ownerSID); err != nil {
		t.Fatalf("protectPrivateKey restore: %v", err)
	}
	if ok, detail, err = checkPrivateKeyProtection(keyPath, ownerSID); err != nil || !ok {
		t.Fatalf("restore check = %v, %q, %v", ok, detail, err)
	}
}

func TestWindowsParameterizedACLThreeAndTwoSID(t *testing.T) {
	icacls, err := findICACLS()
	if err != nil {
		t.Fatalf("findICACLS: %v", err)
	}
	ownerSID, err := currentUserSID()
	if err != nil {
		t.Fatalf("currentUserSID: %v", err)
	}
	dir := t.TempDir()
	threeSIDKey := filepath.Join(dir, "three-sid-key")
	if err := os.WriteFile(threeSIDKey, []byte("dummy private key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := protectPrivateKey(threeSIDKey, ownerSID); err != nil {
		t.Fatalf("protect 3-SID key: %v", err)
	}
	if ok, detail, err := checkPrivateKeyProtection(threeSIDKey, ownerSID); err != nil || !ok {
		t.Fatalf("3-SID key with explicit owner SID = %v, %q, %v", ok, detail, err)
	}
	entries, _, err := inspectFileDACL(threeSIDKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatalf("3-SID key ACE count = %d, want 3: %+v", len(entries), entries)
	}

	twoSIDKey := filepath.Join(dir, "two-sid-key")
	if err := os.WriteFile(twoSIDKey, []byte("dummy private key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := protectPrivateKey(twoSIDKey, ""); err != nil {
		t.Fatalf("protect service 2-SID key: %v", err)
	}
	if ok, detail, err := checkPrivateKeyProtection(twoSIDKey, ""); err != nil || !ok {
		t.Fatalf("service 2-SID key check = %v, %q, %v", ok, detail, err)
	}
	entries, _, err = inspectFileDACL(twoSIDKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("service 2-SID key ACE count = %d, want 2: %+v", len(entries), entries)
	}
	// Explicit parameterization: a 2-SID service key is not accepted as a
	// user key (would allow a user SID), and vice versa.
	if ok, _, _ := checkPrivateKeyProtection(twoSIDKey, ownerSID); ok {
		t.Fatalf("2-SID key unexpectedly passed 3-SID owner check (ACL check not parameterized)")
	}
	if ok, _, _ := checkPrivateKeyProtection(threeSIDKey, ""); ok {
		t.Fatalf("3-SID key unexpectedly passed 2-SID service check")
	}

	// Missing SYSTEM ACE must fail (red anchor for the SYSTEM whitelist).
	missingSys := filepath.Join(dir, "missing-system")
	if err := os.WriteFile(missingSys, []byte("dummy"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := protectPrivateKey(missingSys, ownerSID); err != nil {
		t.Fatal(err)
	}
	runICACLSTest(t, icacls, missingSys, "/remove:g", "*S-1-5-18")
	if ok, detail, err := checkPrivateKeyProtection(missingSys, ownerSID); err != nil || ok {
		t.Fatalf("key without SYSTEM ACE accepted: ok=%v detail=%q err=%v", ok, detail, err)
	}
}

func resetWindowsACLTree(t *testing.T, root string) {
	t.Helper()
	icacls, err := findICACLS()
	if err != nil {
		return
	}
	_ = exec.Command(icacls, root, "/reset", "/T", "/C").Run()
}

func TestWindowsManagedACLRejectsUsersOrOwnerWriteAndReparse(t *testing.T) {
	icacls, err := findICACLS()
	if err != nil {
		t.Fatalf("findICACLS: %v", err)
	}
	ownerSID, err := currentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	t.Cleanup(func() { resetWindowsACLTree(t, dir) })
	managedDir := filepath.Join(dir, "managed")
	if err := os.MkdirAll(managedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(managedDir, "client.json")
	if err := os.WriteFile(cfgPath, []byte(`{"host":"example.test"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := protectManagedPath(cfgPath, false, ownerSID); err != nil {
		t.Fatalf("protectManagedPath file: %v", err)
	}
	if err := protectManagedPath(managedDir, true, ownerSID); err != nil {
		t.Fatalf("protectManagedPath dir: %v", err)
	}
	dirEntries, _, err := inspectFileDACL(managedDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range dirEntries {
		sid := strings.ToUpper(e.Sid)
		if (sid == "S-1-5-18" || sid == "S-1-5-32-544") && e.AceFlags != windowsObjectInheritFlags {
			t.Fatalf("managed dir privileged ACE %s flags=0x%02x, want OI|CI (0x03) for inheritance", e.Sid, e.AceFlags)
		}
	}
	if ok, detail, err := checkManagedPathACL(managedDir, true, ownerSID); err != nil || !ok {
		t.Fatalf("managed dir ACL check = %v, %q, %v", ok, detail, err)
	}
	if ok, detail, err := checkManagedPathACL(cfgPath, false, ownerSID); err != nil || !ok {
		t.Fatalf("managed file ACL check = %v, %q, %v", ok, detail, err)
	}

	// Users write must be rejected.
	runICACLSTest(t, icacls, cfgPath, "/grant", "*S-1-5-32-545:(W)")
	if ok, detail, err := checkManagedPathACL(cfgPath, false, ownerSID); err != nil || ok {
		t.Fatalf("managed config with Users write accepted: ok=%v detail=%q err=%v", ok, detail, err)
	}
	if err := protectManagedPath(cfgPath, false, ownerSID); err != nil {
		t.Fatalf("protectManagedPath restore: %v", err)
	}
	if ok, detail, err := checkManagedPathACL(cfgPath, false, ownerSID); err != nil || !ok {
		t.Fatalf("managed config restore check = %v, %q, %v", ok, detail, err)
	}

	// Owner write must be rejected (owner is read-only at most).
	runICACLSTest(t, icacls, cfgPath, "/grant", "*"+ownerSID+":(W)")
	if ok, detail, err := checkManagedPathACL(cfgPath, false, ownerSID); err != nil || ok {
		t.Fatalf("managed config with owner write accepted: ok=%v detail=%q err=%v", ok, detail, err)
	}
	if err := protectManagedPath(cfgPath, false, ownerSID); err != nil {
		t.Fatalf("protectManagedPath restore2: %v", err)
	}

	// known_hosts must reject Users write but accept current owner write.
	kh := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(kh, []byte("example.test ssh-ed25519 x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, detail, err := checkKnownHostsNotWritableByOthers(kh, ownerSID); err != nil || !ok {
		t.Fatalf("known_hosts default check = %v, %q, %v", ok, detail, err)
	}
	runICACLSTest(t, icacls, kh, "/grant", "*S-1-5-32-545:(W)")
	if ok, detail, err := checkKnownHostsNotWritableByOthers(kh, ownerSID); err != nil || ok {
		t.Fatalf("known_hosts with Users write accepted: ok=%v detail=%q err=%v", ok, detail, err)
	}

	// Symlink/reparse rejection (skip if this non-elevated test cannot create one).
	target := filepath.Join(dir, "real-key")
	if err := os.WriteFile(target, []byte("dummy"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := protectPrivateKey(target, ownerSID); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link-key")
	if err := os.Symlink(target, link); err != nil {
		t.Logf("symlink creation not permitted in this environment (%v); reparse check still covered by rejectReparsePath", err)
	} else {
		if ok, detail, err := checkPrivateKeyProtection(link, ownerSID); err != nil || ok {
			t.Fatalf("symlink key accepted: ok=%v detail=%q err=%v", ok, detail, err)
		}
		if err := protectPrivateKey(link, ownerSID); err == nil {
			t.Fatalf("protectPrivateKey followed a symlink")
		}
		if ok, detail, err := checkManagedPathACL(link, false, ownerSID); err != nil || ok {
			t.Fatalf("symlink managed path accepted: ok=%v detail=%q err=%v", ok, detail, err)
		}
	}
}
