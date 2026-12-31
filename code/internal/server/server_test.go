package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"

	"revssh/internal/contract"
	"revssh/internal/gate"
	"revssh/internal/registry"
	"revssh/internal/sshconfig"
)

func serverTestKey(t *testing.T) contract.Ed25519PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blob := make([]byte, 0, contract.Ed25519WireSize)
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(contract.Ed25519KeyType)))
	blob = append(blob, n[:]...)
	blob = append(blob, contract.Ed25519KeyType...)
	binary.BigEndian.PutUint32(n[:], uint32(len(pub)))
	blob = append(blob, n[:]...)
	blob = append(blob, pub...)
	b64 := base64.StdEncoding.EncodeToString(blob)
	k, err := contract.ParseEd25519PublicKey(b64)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

type cliFixture struct {
	dir           string
	paths         registry.Paths
	mainConfig    string
	managedConfig string
	mainRaw       string
	fleet         contract.Ed25519PublicKey
	activeRevokes []string
	activeMu      sync.Mutex
}

func newCLIFixture(t *testing.T) *cliFixture {
	t.Helper()
	dir := t.TempDir()
	paths := registry.Paths{
		Config:     filepath.Join(dir, "config.json"),
		Registry:   filepath.Join(dir, "registry.json"),
		Blacklist:  filepath.Join(dir, "blacklist_fps.txt"),
		PendingDir: filepath.Join(dir, "spool"),
	}
	mainCfg := filepath.Join(dir, ".ssh", "config")
	managed := filepath.Join(dir, ".ssh", "config.d", "revssh.conf")
	fleet := serverTestKey(t)

	cfgRaw, _ := json.Marshal(registry.Config{FleetPubkeys: []string{fleet.Base64}})
	if err := os.WriteFile(paths.Config, cfgRaw, 0644); err != nil {
		t.Fatal(err)
	}
	mainRaw := "Include " + filepath.ToSlash(managed) + "\nHost *\n"
	if err := os.MkdirAll(filepath.Dir(mainCfg), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mainCfg, []byte(mainRaw), 0600); err != nil {
		t.Fatal(err)
	}
	st := registry.NewStore(paths)
	if err := st.Update(func(r *registry.Registry) (bool, error) { return true, nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := sshconfig.SyncManaged(mainCfg, managed, nil); err != nil {
		t.Fatal(err)
	}

	f := &cliFixture{
		dir: dir, paths: paths, mainConfig: mainCfg, managedConfig: managed,
		mainRaw: mainRaw, fleet: fleet,
	}
	return f
}

func (f *cliFixture) opts() Options {
	return Options{
		Paths: f.paths, SSHConfig: f.mainConfig, Managed: f.managedConfig,
		ActiveRevoke: func(slotIP string) error {
			f.activeMu.Lock()
			f.activeRevokes = append(f.activeRevokes, slotIP)
			f.activeMu.Unlock()
			return nil
		},
	}
}

func (f *cliFixture) run(args ...string) (int, string, string) {
	var out, errB bytes.Buffer
	o := f.opts()
	o.Out = &out
	o.Err = &errB
	basePathFlags := []string{
		"--config", f.paths.Config,
		"--registry", f.paths.Registry,
		"--blacklist-file", f.paths.Blacklist,
		"--pending-dir", f.paths.PendingDir,
		"--ssh-config", f.mainConfig,
		"--managed-ssh-config", f.managedConfig,
	}
	argv := []string{"revssh"}
	if len(args) > 0 {
		argv = append(argv, args[0])
		argv = append(argv, basePathFlags...)
		argv = append(argv, args[1:]...)
	} else {
		argv = append(argv, basePathFlags...)
	}
	code := RunServerWithOptions(argv, o)
	return code, out.String(), errB.String()
}

func (f *cliFixture) enroll(t *testing.T, key contract.Ed25519PublicKey) (int, string) {
	t.Helper()
	var out, errB bytes.Buffer
	goOpts := gate.Options{
		Paths: f.paths, Out: &out, Err: &errB,
		Getenv: func(k string) string {
			if k == "SSH_ORIGINAL_COMMAND" {
				return "enroll ssh-ed25519 " + key.Base64
			}
			return ""
		},
	}
	code := gate.RunGateWithOptions(gate.GateShell, []string{"/usr/local/libexec/revssh-shell", "-c", "revssh-gate enroll"}, goOpts)
	return code, out.String()
}

func (f *cliFixture) akcLine(key contract.Ed25519PublicKey) string {
	return gate.EvaluateAKC("tunnel-r", key.Fingerprint, "ssh-ed25519", key.Base64, gate.Options{Paths: f.paths})
}

func decodeJSONList(t *testing.T, s string, v any) {
	t.Helper()
	if err := json.Unmarshal([]byte(s), v); err != nil {
		t.Fatalf("invalid JSON output %q: %v", s, err)
	}
}

func TestEndToEndLifecycleWithGate(t *testing.T) {
	f := newCLIFixture(t)

	// Fresh state: doctor, pending, ls all exit 0 with empty lists.
	if code, out, errS := f.run("doctor", "--json"); code != 0 || !strings.Contains(out, `"ok":true`) {
		t.Fatalf("fresh doctor failed: code=%d out=%s err=%s", code, out, errS)
	}
	if code, out, _ := f.run("pending", "--json"); code != 0 || strings.TrimSpace(out) != "[]" {
		t.Fatalf("initial pending not []: code=%d out=%q", code, out)
	}
	if code, out, _ := f.run("ls", "--json"); code != 0 || strings.TrimSpace(out) != "[]" {
		t.Fatalf("initial ls not []: code=%d out=%q", code, out)
	}

	// 1) Enroll keyA twice via real gate shell -> pending dedup to exactly 1.
	keyA := serverTestKey(t)
	if c, _ := f.enroll(t, keyA); c != 0 {
		t.Fatal("enroll keyA failed")
	}
	if c, _ := f.enroll(t, keyA); c != 0 {
		t.Fatal("re-enroll keyA failed")
	}
	var pendList []registry.PendingEntry
	code, out, _ := f.run("pending", "--json")
	if code != 0 {
		t.Fatalf("pending failed: %d", code)
	}
	decodeJSONList(t, out, &pendList)
	if len(pendList) != 1 {
		t.Fatalf("pending count = %d, want 1 after duplicate enroll", len(pendList))
	}

	// Fleet key cannot tunnel while unapproved; device key cannot tunnel while pending.
	if l := f.akcLine(keyA); l != "" {
		t.Fatalf("pending key got AKC line before approval: %s", l)
	}
	if l := f.akcLine(f.fleet); !strings.Contains(l, `command="revssh-gate enroll"`) || strings.Contains(l, "permitlisten") {
		t.Fatalf("fleet key AKC line wrong: %s", l)
	}

	// 2) Approve with positional fp first + flags after (interspersed).
	code, out, errS := f.run("approve", keyA.Fingerprint, "--alias", "alpha", "--user", "pcuser", "--tag", "win,desk", "--tag", "prod", "--json")
	if code != 0 {
		t.Fatalf("approve failed: code=%d err=%s", code, errS)
	}
	var devA registry.Device
	decodeJSONList(t, out, &devA)
	if devA.Alias != "alpha" || devA.Slot != "127.0.1.1" || devA.Port != 2222 || devA.SSHUser != "pcuser" || len(devA.Tags) != 3 {
		t.Fatalf("approved device fields unexpected: %+v", devA)
	}

	// Pending cleared, ls shows 1, managed config updated, main config unchanged, AKC now authorizes.
	if _, pout, _ := f.run("pending", "--json"); strings.TrimSpace(pout) != "[]" {
		t.Fatalf("pending not empty after approve: %s", pout)
	}
	managedBytes, _ := os.ReadFile(f.managedConfig)
	if !strings.Contains(string(managedBytes), "Host alpha\n") || !strings.Contains(string(managedBytes), "HostName 127.0.1.1\n") || !strings.Contains(string(managedBytes), "User pcuser\n") {
		t.Fatalf("managed config missing expected directives:\n%s", managedBytes)
	}
	mainAfter, _ := os.ReadFile(f.mainConfig)
	if string(mainAfter) != f.mainRaw {
		t.Fatalf("user main config modified! %q", string(mainAfter))
	}
	wantAKC := `restrict,port-forwarding,permitlisten="127.0.1.1:2222",command="revssh-gate get-slot 127.0.1.1:2222" ssh-ed25519 ` + keyA.Base64
	if l := f.akcLine(keyA); l != wantAKC {
		t.Fatalf("post-approve AKC mismatch:\ngot  %s\nwant %s", l, wantAKC)
	}

	// Duplicate alias approval rejected with non-zero exit.
	keyDup := serverTestKey(t)
	f.enroll(t, keyDup)
	if code, _, _ := f.run("approve", keyDup.Fingerprint, "--alias", "alpha"); code == 0 {
		t.Fatal("duplicate alias approval succeeded")
	}
	// Nonexistent fingerprint approval rejected with non-zero exit.
	if code, _, _ := f.run("approve", serverTestKey(t).Fingerprint, "--alias", "ghost"); code == 0 {
		t.Fatal("approving non-pending fingerprint succeeded")
	}

	// 3) set with rename + slot change triggers ActiveRevoke on OLD slot.
	f.activeRevokes = nil
	code, out, errS = f.run("set", "alpha", "--rename", "alpha2", "--slot", "127.0.1.8", "--user", "bob", "--target-port", "8022", "--json")
	if code != 0 {
		t.Fatalf("set failed: %s %s", out, errS)
	}
	if len(f.activeRevokes) != 1 || f.activeRevokes[0] != "127.0.1.1" {
		t.Fatalf("set --slot active revoke calls = %v, want [127.0.1.1]", f.activeRevokes)
	}
	managedBytes, _ = os.ReadFile(f.managedConfig)
	if !strings.Contains(string(managedBytes), "Host alpha2\n") || !strings.Contains(string(managedBytes), "HostName 127.0.1.8\n") || strings.Contains(string(managedBytes), "Host alpha\n") {
		t.Fatalf("managed config after rename/slot wrong:\n%s", managedBytes)
	}

	// set non-slot field must NOT trigger ActiveRevoke.
	f.activeRevokes = nil
	if code, _, errS := f.run("set", "alpha2", "--user", "carol"); code != 0 || len(f.activeRevokes) != 0 {
		t.Fatalf("set --user triggered active revoke or failed: code=%d revokes=%v err=%s", code, f.activeRevokes, errS)
	}

	// 4) Second device approved and rejected device blacklisted (V-3-4 loop).
	keyB := serverTestKey(t)
	keyC := serverTestKey(t)
	f.enroll(t, keyB)
	f.enroll(t, keyC)
	if code, _, errS := f.run("approve", keyC.Fingerprint, "--alias", "beta", "--json"); code != 0 {
		t.Fatalf("approve beta failed: %s", errS)
	}

	// reject keyB -> enters blacklist, spool removed, re-enroll refused by gate shell.
	code, _, errS = f.run("reject", keyB.Fingerprint, "--json")
	if code != 0 {
		t.Fatalf("reject failed: %s", errS)
	}
	if c, _ := f.enroll(t, keyB); c == 0 {
		t.Fatal("blacklisted fingerprint was re-enrolled successfully (V-3-4 violation)")
	}
	{
		_, pout, _ := f.run("pending", "--json")
		var pAfter []registry.PendingEntry
		decodeJSONList(t, pout, &pAfter)
		// keyDup from earlier duplicate-alias test is legitimately still pending;
		// keyB (blacklisted) must NOT be present.
		if len(pAfter) != 1 || pAfter[0].Fingerprint != keyDup.Fingerprint {
			t.Fatalf("pending after blacklisted re-enroll unexpected (must be only keyDup): %s", pout)
		}
	}
	blRaw, _ := os.ReadFile(f.paths.Blacklist)
	if !strings.Contains(string(blRaw), keyB.Fingerprint) {
		t.Fatalf("blacklist_fps.txt missing rejected fingerprint: %q", string(blRaw))
	}
	// Blacklisted fingerprint cannot be approved either.
	if code, _, _ := f.run("approve", keyB.Fingerprint, "--alias", "sneaky"); code == 0 {
		t.Fatal("blacklisted fingerprint approved")
	}

	// 5) Revoke alpha2: actively disconnects 127.0.1.8, blacklists, removes from ls & config, beta unaffected.
	f.activeRevokes = nil
	code, out, errS = f.run("revoke", "alpha2", "--json")
	if code != 0 {
		t.Fatalf("revoke failed: code=%d out=%s err=%s", code, out, errS)
	}
	if len(f.activeRevokes) != 1 || f.activeRevokes[0] != "127.0.1.8" {
		t.Fatalf("revoke active revoke calls = %v, want [127.0.1.8]", f.activeRevokes)
	}
	if l := f.akcLine(keyA); l != "" {
		t.Fatalf("revoked key still gets AKC tunnel line: %s", l)
	}
	if l := f.akcLine(keyC); !strings.Contains(l, "permitlisten=\"127.0.1.1:2222\"") {
		t.Fatalf("other approved device lost AKC line after revoke of alpha2: %s", l)
	}
	managedBytes, _ = os.ReadFile(f.managedConfig)
	if strings.Contains(string(managedBytes), "Host alpha2\n") || !strings.Contains(string(managedBytes), "Host beta\n") {
		t.Fatalf("managed config after revoke wrong:\n%s", managedBytes)
	}
	if c, _ := f.enroll(t, keyA); c == 0 {
		t.Fatal("revoked (blacklisted) device re-enrolled into pending")
	}
	// Revoking nonexistent / already-revoked alias exits non-zero.
	if code, _, _ := f.run("revoke", "alpha2"); code == 0 {
		t.Fatal("revoking nonexistent device returned exit 0")
	}
}

func TestMissingIncludeAndRenderFailurePreserveFiles(t *testing.T) {
	f := newCLIFixture(t)
	keyA := serverTestKey(t)
	f.enroll(t, keyA)
	regBefore, _ := os.ReadFile(f.paths.Registry)
	managedBefore, _ := os.ReadFile(f.managedConfig)
	mStBefore, _ := os.Stat(f.managedConfig)

	// Remove Include from main config -> approve, set, sync-config must fail non-zero and change nothing.
	_ = os.WriteFile(f.mainConfig, []byte("Host *\n    User root\n"), 0600)

	if code, _, errS := f.run("approve", keyA.Fingerprint, "--alias", "alpha"); code == 0 || !strings.Contains(errS, "Include") {
		t.Fatalf("approve without Include did not fail clearly: code=%d err=%s", code, errS)
	}
	if code, _, _ := f.run("sync-config"); code == 0 {
		t.Fatal("sync-config without Include returned exit 0")
	}
	if code, _, _ := f.run("doctor"); code == 0 {
		t.Fatal("doctor without Include returned exit 0")
	}

	regAfter, _ := os.ReadFile(f.paths.Registry)
	mAfter, _ := os.ReadFile(f.managedConfig)
	mStAfter, _ := os.Stat(f.managedConfig)
	if !bytes.Equal(regBefore, regAfter) {
		t.Fatal("registry.json changed on failed approve (missing Include)")
	}
	if !bytes.Equal(managedBefore, mAfter) {
		t.Fatal("managed fragment changed on failed preflight (missing Include)")
	}
	if mStBefore.Mode().Perm() != mStAfter.Mode().Perm() {
		t.Fatalf("managed file mode changed on failure: %v -> %v", mStBefore.Mode().Perm(), mStAfter.Mode().Perm())
	}

	// Restore Include, approve alpha, then break Include and test set also preserves files.
	_ = os.WriteFile(f.mainConfig, []byte(f.mainRaw), 0600)
	if code, _, errS := f.run("approve", keyA.Fingerprint, "--alias", "alpha"); code != 0 {
		t.Fatalf("approve after restoring Include failed: %s", errS)
	}
	regBeforeSet, _ := os.ReadFile(f.paths.Registry)
	mBeforeSet, _ := os.ReadFile(f.managedConfig)
	_ = os.WriteFile(f.mainConfig, []byte("Host *\n"), 0600)
	if code, _, _ := f.run("set", "alpha", "--slot", "127.0.1.20"); code == 0 {
		t.Fatal("set succeeded with missing Include")
	}
	regAfterSet, _ := os.ReadFile(f.paths.Registry)
	mAfterSet, _ := os.ReadFile(f.managedConfig)
	if !bytes.Equal(regBeforeSet, regAfterSet) || !bytes.Equal(mBeforeSet, mAfterSet) {
		t.Fatal("set modified files despite missing Include preflight failure")
	}
}

func TestCorruptRegistryCLIFailClosedRedAnchor(t *testing.T) {
	f := newCLIFixture(t)
	keyA := serverTestKey(t)
	f.enroll(t, keyA)
	corrupt := []byte("{\"version\":1,\"devices\":[{broken-json")
	if err := os.WriteFile(f.paths.Registry, corrupt, 0640); err != nil {
		t.Fatal(err)
	}

	// Note: `pending` per P-3 reads only the physically-separated pending spool
	// and never needs registry.json; it must NOT touch corrupt registry.json.
	if code, _, _ := f.run("pending"); code != 0 {
		t.Fatal("pending (spool-only read) should still work and exit 0")
	}
	commands := [][]string{
		{"ls"},
		{"approve", keyA.Fingerprint, "--alias", "x"},
		{"reject", keyA.Fingerprint},
		{"revoke", "alpha"},
		{"set", "alpha", "--user", "bob"},
		{"status"},
		{"sync-config"},
		{"doctor"},
	}
	for _, args := range commands {
		code, _, _ := f.run(args...)
		if code == 0 {
			t.Fatalf("subcommand %v succeeded on corrupt registry.json (must fail non-zero)", args[0])
		}
		after, _ := os.ReadFile(f.paths.Registry)
		if !bytes.Equal(after, corrupt) {
			t.Fatalf("subcommand %v overwrote corrupt registry.json!", args[0])
		}
	}
	// Pending spool was never approved/modified by corrupt CLI calls.
	pend, _ := registry.NewStore(f.paths).ListPending(registry.Config{})
	if len(pend) != 1 {
		t.Fatalf("pending spool changed by failed CLI calls: %d", len(pend))
	}
}

func TestExecCommandLineValidationAndExitCodes(t *testing.T) {
	f := newCLIFixture(t)

	// Unknown / missing subcommands and bad flags -> non-zero (discard usage printouts).
	if code := RunServerWithOptions([]string{"revssh"}, Options{Out: io.Discard, Err: io.Discard}); code == 0 {
		t.Fatal("bare revssh returned exit 0")
	}
	if code := RunServerWithOptions([]string{"revssh", "bogus-cmd"}, Options{Out: io.Discard, Err: io.Discard}); code == 0 {
		t.Fatal("unknown subcommand returned exit 0")
	}
	for _, badArgs := range [][]string{
		{"ls", "--bogus-flag"},
		{"approve"},
		{"reject"},
		{"revoke"},
		{"set", "alpha"},
		{"exec", "--all"},
		{"exec", "--hosts", "missing-alias", "--", "hostname"},
	} {
		if code, _, _ := f.run(badArgs...); code == 0 {
			t.Fatalf("expected non-zero exit for %v", badArgs)
		}
	}
	// help exits 0.
	if code := RunServerWithOptions([]string{"revssh", "--help"}, Options{Out: io.Discard, Err: io.Discard}); code != 0 {
		t.Fatal("revssh --help did not exit 0")
	}
	if code, _, _ := f.run("ls", "-h"); code != 0 {
		t.Fatal("revssh ls -h did not exit 0")
	}

	// P-1 zero third-party dependencies asserted on linked binary module info
	// (cwd-independent, works for `go test` and standalone `go test -c` binaries).
	if bi, ok := debug.ReadBuildInfo(); ok {
		if bi.Main.Path != "revssh" {
			t.Fatalf("unexpected main module path %q (want revssh)", bi.Main.Path)
		}
		if len(bi.Deps) != 0 {
			deps := make([]string, 0, len(bi.Deps))
			for _, d := range bi.Deps {
				deps = append(deps, d.Path)
			}
			t.Fatalf("third-party module dependencies present (violates P-1): %v", deps)
		}
	}
}

func TestReorderArgsInterspersed(t *testing.T) {
	fs, _ := newCLIFlags("test", Options{})
	alias := fs.String("alias", "", "")
	b := fs.Bool("all", false, "")
	_ = b
	args := []string{"SHA256:abc", "--alias", "pc", "extra1", "--all", "--", "remote", "-x"}
	got := reorderArgs(fs, args)
	if err := fs.Parse(got); err != nil {
		t.Fatal(err)
	}
	if *alias != "pc" || !*b {
		t.Fatalf("flags not parsed: alias=%q all=%v", *alias, *b)
	}
	wantPos := []string{"SHA256:abc", "extra1", "remote", "-x"}
	gotPos := fs.Args()
	if len(gotPos) != len(wantPos) {
		t.Fatalf("positionals = %v, want %v", gotPos, wantPos)
	}
	for i := range wantPos {
		if gotPos[i] != wantPos[i] {
			t.Fatalf("positionals[%d] = %q, want %q", i, gotPos[i], wantPos[i])
		}
	}
}

// TestRevSSHMockSSHHelper is not a unit test by itself; it runs as a child process
// simulating native ssh for real os/exec integration tests on Windows & Linux.
func TestRevSSHMockSSHHelper(t *testing.T) {
	if os.Getenv("REVSSH_MOCK_SSH_HELPER") != "1" {
		return
	}
	args := os.Args
	sep := -1
	for i, a := range args {
		if a == "--" {
			sep = i
			break
		}
	}
	if sep < 0 {
		os.Exit(99)
	}
	sshArgs := args[sep+1:]
	host := ""
	remoteCmd := make([]string, 0)
	for i := 0; i < len(sshArgs); i++ {
		if sshArgs[i] == "-o" || sshArgs[i] == "-F" {
			i++ // skip option value (-o Opt or -F config file)
			continue
		}
		if host == "" {
			host = sshArgs[i]
			continue
		}
		remoteCmd = append(remoteCmd, sshArgs[i])
	}

	switch host {
	case "alpha":
		fmt.Fprint(os.Stdout, "OUT["+strings.Join(remoteCmd, "|")+"]")
		os.Exit(0)
	case "beta":
		time.Sleep(20 * time.Second) // must be killed by caller ctx timeout
		os.Exit(0)
	default:
		fmt.Fprint(os.Stderr, "simulated failure")
		os.Exit(7)
	}
}

func seedDevicesForProbe(t *testing.T, f *cliFixture, tagsA []string) {
	t.Helper()
	kA, kB, kC := serverTestKey(t), serverTestKey(t), serverTestKey(t)
	st := registry.NewStore(f.paths)
	if err := st.Update(func(r *registry.Registry) (bool, error) {
		r.Devices = append(r.Devices,
			registry.Device{Alias: "alpha", Fingerprint: kA.Fingerprint, Pubkey: kA.Base64, Slot: "127.0.1.1", Port: 2222, TargetPort: 22, Tags: tagsA, State: registry.StateApproved, CreatedAt: "t", UpdatedAt: "t"},
			registry.Device{Alias: "beta", Fingerprint: kB.Fingerprint, Pubkey: kB.Base64, Slot: "127.0.1.2", Port: 2222, TargetPort: 22, Tags: []string{"web"}, State: registry.StateApproved, CreatedAt: "t", UpdatedAt: "t"},
			registry.Device{Alias: "gamma", Fingerprint: kC.Fingerprint, Pubkey: kC.Base64, Slot: "127.0.1.3", Port: 2222, TargetPort: 22, State: registry.StateApproved, CreatedAt: "t", UpdatedAt: "t"},
		)
		return true, nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestExecWithRealSubprocessTimeoutIsolation(t *testing.T) {
	f := newCLIFixture(t)
	seedDevicesForProbe(t, f, []string{"web"})

	t.Setenv("REVSSH_MOCK_SSH_HELPER", "1")
	o := f.opts()
	o.SSHBin = os.Args[0]
	o.SSHExtraArg = []string{"-test.run=^TestRevSSHMockSSHHelper$", "--"}
	o.ActiveRevoke = func(string) error { return nil }

	start := time.Now()
	code, out, errStr := runServerWithOpts([]string{"revssh", "exec", "--tag", "web", "--timeout", "400ms", "--json", "--", "echo", "hello world"}, o)
	elapsed := time.Since(start)
	if elapsed > 5*time.Second {
		t.Fatalf("exec took %s (timeout isolation failed; beta sleeps 20s)", elapsed)
	}
	if code == 0 {
		t.Fatal("exec with timed-out beta returned exit 0")
	}
	var parsed struct {
		OK      bool         `json:"ok"`
		Results []execResult `json:"results"`
	}
	decodeJSONList(t, out, &parsed)
	if parsed.OK || len(parsed.Results) != 2 {
		t.Fatalf("unexpected exec JSON: %+v (stderr=%s)", parsed, errStr)
	}
	byAlias := map[string]execResult{}
	for _, r := range parsed.Results {
		byAlias[r.Alias] = r
	}
	if r, ok := byAlias["alpha"]; !ok || r.ExitCode != 0 || !strings.Contains(r.Stdout, "echo|hello world") {
		t.Fatalf("online device alpha output missing/wrong: %+v", byAlias)
	}
	if r, ok := byAlias["beta"]; !ok || !r.TimedOut {
		t.Fatalf("beta should be marked timed_out: %+v", byAlias)
	}
	if _, ranGamma := byAlias["gamma"]; ranGamma {
		t.Fatal("gamma (no matching tag 'web') was executed")
	}
}

func runServerWithOpts(argv []string, o Options) (int, string, string) {
	var out, errB bytes.Buffer
	o.Out = &out
	o.Err = &errB
	return RunServerWithOptions(argv, o), out.String(), errB.String()
}

func TestExecMockArgsAndSelectors(t *testing.T) {
	f := newCLIFixture(t)
	seedDevicesForProbe(t, f, []string{"ops"})

	var mu sync.Mutex
	seenArgv := make(map[string][]string)
	var order []string
	o := f.opts()
	o.RunSSH = func(ctx context.Context, argv []string) (string, string, int, error) {
		mu.Lock()
		defer mu.Unlock()
		// Host is right after "-o ConnectTimeout=5".
		host := ""
		for i := 0; i < len(argv)-1; i++ {
			if argv[i] == "-o" || argv[i] == "-F" {
				i++
				continue
			}
			host = argv[i]
			break
		}
		seenArgv[host] = append([]string(nil), argv...)
		order = append(order, host)
		return "done:" + host, "", 0, nil
	}

	// Positional target selector (comma list) + command with spaces preserved as one argv item.
	code, out, errS := runServerWithOpts([]string{"revssh", "exec", "gamma,alpha", "--json", "--timeout", "2", "--", "echo hello world"}, o)
	if code != 0 {
		t.Fatalf("exec positional failed: %s %s", out, errS)
	}
	argvA := seenArgv["alpha"]
	joined := strings.Join(argvA, "\x00")
	if !strings.Contains(joined, "-o\x00BatchMode=yes") || !strings.Contains(joined, "-o\x00ConnectTimeout=5") {
		t.Fatalf("exec did not pass BatchMode=yes / ConnectTimeout=5 to native ssh: %q", argvA)
	}
	if len(argvA) < 2 || argvA[0] != "-F" || argvA[1] != f.mainConfig {
		t.Fatalf("exec must pass -F %s at front of ssh argv (P2-1): %q", f.mainConfig, argvA)
	}
	last := argvA[len(argvA)-1]
	if last != "echo hello world" {
		t.Fatalf("command with spaces was truncated/split: last argv = %q (full %q)", last, argvA)
	}
	if _, ranBeta := seenArgv["beta"]; ranBeta {
		t.Fatal("beta ran when not selected")
	}
	if len(order) != 2 {
		t.Fatalf("expected 2 hosts executed, got %v", order)
	}
}

func TestStatusThreeStatesAndTimeout(t *testing.T) {
	f := newCLIFixture(t)
	seedDevicesForProbe(t, f, nil)

	// 1) Injected RunSSH test verifying state mapping & no SSH probe on non-listener.
	var sshCalledFor []string
	var mu sync.Mutex
	o := f.opts()
	o.ProbeListen = func(addr string, timeout time.Duration) bool {
		// alpha & beta listening; gamma not listening.
		return strings.HasPrefix(addr, "127.0.1.1:") || strings.HasPrefix(addr, "127.0.1.2:")
	}
	o.RunSSH = func(ctx context.Context, argv []string) (string, string, int, error) {
		host := argv[len(argv)-2]
		mu.Lock()
		sshCalledFor = append(sshCalledFor, host)
		mu.Unlock()
		if host == "alpha" {
			return "ok", "", 0, nil
		}
		// beta hangs until ctx cancelled.
		<-ctx.Done()
		return "", "", -1, ctx.Err()
	}

	start := time.Now()
	code, out, errS := runServerWithOpts([]string{"revssh", "status", "--json", "--timeout", "300ms"}, o)
	elapsed := time.Since(start)
	if code != 0 {
		t.Fatalf("status returned non-zero (%d) even though probe itself ran cleanly: %s", code, errS)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("status blocked too long: %s", elapsed)
	}
	var sOut struct {
		Devices   []statusResult `json:"devices"`
		Offline   int            `json:"offline"`
		Listening int            `json:"listening"`
		Reachable int            `json:"reachable"`
	}
	decodeJSONList(t, out, &sOut)
	if sOut.Reachable != 1 || sOut.Listening != 1 || sOut.Offline != 1 {
		t.Fatalf("status summary wrong: %+v", sOut)
	}
	for _, h := range sshCalledFor {
		if h == "gamma" {
			t.Fatal("status ran ssh against non-listening gamma instead of short-circuiting offline")
		}
	}

	// 2) Real subprocess ssh helper: alpha reachable, beta listening (ssh fails exit 7 / hangs), gamma offline.
	t.Setenv("REVSSH_MOCK_SSH_HELPER", "1")
	o2 := f.opts()
	o2.ProbeListen = func(addr string, timeout time.Duration) bool {
		return !strings.HasPrefix(addr, "127.0.1.3:")
	}
	o2.SSHBin = os.Args[0]
	o2.SSHExtraArg = []string{"-test.run=^TestRevSSHMockSSHHelper$", "--"}
	code2, out2, errS2 := runServerWithOpts([]string{"revssh", "status", "--json", "--timeout", "500ms"}, o2)
	if code2 != 0 {
		t.Fatalf("status with helper failed: %d %s", code2, errS2)
	}
	var sOut2 struct {
		Devices []statusResult `json:"devices"`
	}
	decodeJSONList(t, out2, &sOut2)
	states := map[string]string{}
	for _, r := range sOut2.Devices {
		states[r.Alias] = r.State
	}
	// alpha via helper exits 0 -> reachable; beta hangs 20s (killed at 500ms) -> listening; gamma listen=false -> offline.
	if states["alpha"] != "reachable" || states["beta"] != "listening" || states["gamma"] != "offline" {
		t.Fatalf("real subprocess status states unexpected: %+v", states)
	}
}

func TestPathOverrideDerivationDefaults(t *testing.T) {
	// When only --registry and --ssh-config are overridden, derived blacklist,
	// spool, lock and managed fragment must all live beside overrides (never touch /var or ~/.ssh).
	dir := t.TempDir()
	regPath := filepath.Join(dir, "custom", "myreg.json")
	mainSSH := filepath.Join(dir, "home", "config")
	_ = os.MkdirAll(filepath.Dir(mainSSH), 0700)
	_ = os.WriteFile(mainSSH, []byte("Include ~/.ssh/config.d/revssh.conf\n"), 0600)
	// Write absolute Include too so HasInclude matches regardless of HOME.
	_ = os.WriteFile(mainSSH, []byte("Include "+filepath.ToSlash(filepath.Join(dir, "home", "config.d", "revssh.conf"))+"\n"), 0600)

	// Persist initial empty registry at custom path via Store.Update (exercises derived lock/bak).
	st := registry.NewStore(registry.Paths{Registry: regPath})
	if err := st.Update(func(r *registry.Registry) (bool, error) { return true, nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "custom", "myreg.lock")); err != nil {
		t.Fatalf("derived .lock missing beside custom registry: %v", err)
	}

	var outB bytes.Buffer
	o := Options{Out: &outB}
	code := RunServerWithOptions([]string{"revssh", "ls", "--registry", regPath, "--ssh-config", mainSSH, "--json"}, o)
	if code != 0 || strings.TrimSpace(outB.String()) != "[]" {
		t.Fatalf("ls with only --registry override failed: code=%d out=%s", code, outB.String())
	}
}
