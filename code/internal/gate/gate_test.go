package gate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"revssh/internal/contract"
	"revssh/internal/registry"
)

func genKey(t *testing.T) contract.Ed25519PublicKey {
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

type gateFixture struct {
	dir   string
	opts  Options
	st    *registry.Store
	fleet contract.Ed25519PublicKey
	devA  contract.Ed25519PublicKey
	devB  contract.Ed25519PublicKey
}

func newGateFixture(t *testing.T) *gateFixture {
	t.Helper()
	dir := t.TempDir()
	paths := registry.Paths{
		Config:     filepath.Join(dir, "config.json"),
		Registry:   filepath.Join(dir, "registry.json"),
		Blacklist:  filepath.Join(dir, "blacklist_fps.txt"),
		PendingDir: filepath.Join(dir, "spool"),
	}
	fleet, a, b := genKey(t), genKey(t), genKey(t)
	cfg := registry.Config{FleetPubkeys: []string{fleet.Base64}}
	cfgRaw, _ := json.Marshal(cfg)
	if err := os.WriteFile(paths.Config, cfgRaw, 0644); err != nil {
		t.Fatal(err)
	}
	st := registry.NewStore(paths)
	if err := st.Update(func(r *registry.Registry) (bool, error) {
		r.Devices = append(r.Devices, registry.Device{
			Alias: "alpha", Fingerprint: a.Fingerprint, Pubkey: a.Base64,
			Slot: "127.0.1.5", Port: 2222, TargetPort: 22, State: registry.StateApproved,
			CreatedAt: "2026-12-25T22:00:00Z", UpdatedAt: "2026-12-25T22:00:00Z",
		})
		return true, nil
	}); err != nil {
		t.Fatal(err)
	}
	var outBuf, errBuf bytes.Buffer
	env := map[string]string{}
	opts := Options{
		Paths: paths,
		Out:   &outBuf,
		Err:   &errBuf,
		Getenv: func(k string) string {
			return env[k]
		},
		Now: time.Now,
	}
	_ = env
	return &gateFixture{dir: dir, opts: opts, st: st, fleet: fleet, devA: a, devB: b}
}

func (f *gateFixture) runShell(t *testing.T, origCmd string, argv ...string) (int, string, string) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	o := f.opts
	o.Out = &outBuf
	o.Err = &errBuf
	o.Getenv = func(k string) string {
		if k == "SSH_ORIGINAL_COMMAND" {
			return origCmd
		}
		return ""
	}
	code := RunGateWithOptions(GateShell, argv, o)
	return code, outBuf.String(), errBuf.String()
}

func (f *gateFixture) runAKC(t *testing.T, u, fp, kt, kb64 string) (int, string) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	o := f.opts
	o.Out = &outBuf
	o.Err = &errBuf
	argv := []string{"/usr/local/bin/revssh", "akc", u, fp, kt, kb64}
	code := RunGateWithOptions(GateAKC, argv, o)
	return code, outBuf.String()
}

func snapshotDir(t *testing.T, root string) map[string]string {
	t.Helper()
	snap := make(map[string]string)
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		b, rerr := os.ReadFile(p)
		if rerr == nil {
			snap[rel] = string(b)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

func TestAKCFleetAndApprovedExactLines(t *testing.T) {
	f := newGateFixture(t)

	fleetLine := EvaluateAKC("tunnel-r", f.fleet.Fingerprint, "ssh-ed25519", f.fleet.Base64, f.opts)
	wantFleet := fmt.Sprintf(`restrict,command="revssh-gate enroll" ssh-ed25519 %s`, f.fleet.Base64)
	if fleetLine != wantFleet {
		t.Fatalf("fleet AKC line mismatch:\ngot  %q\nwant %q", fleetLine, wantFleet)
	}
	if strings.Contains(fleetLine, "permitlisten") || strings.Contains(fleetLine, "port-forwarding") {
		t.Fatalf("enrollment key line must NOT carry port-forwarding/permitlisten: %s", fleetLine)
	}

	devLine := EvaluateAKC("tunnel-r", f.devA.Fingerprint, "ssh-ed25519", f.devA.Base64, f.opts)
	wantDev := fmt.Sprintf(`restrict,port-forwarding,permitlisten="127.0.1.5:2222",command="revssh-gate get-slot 127.0.1.5:2222" ssh-ed25519 %s`, f.devA.Base64)
	if devLine != wantDev {
		t.Fatalf("approved AKC line mismatch:\ngot  %q\nwant %q", devLine, wantDev)
	}

	code, out := f.runAKC(t, "tunnel-r", f.devA.Fingerprint, "ssh-ed25519", f.devA.Base64)
	if code != 0 || out != wantDev+"\n" {
		t.Fatalf("runAKC wrapper got code=%d out=%q", code, out)
	}
}

func TestAKCFailClosedZeroWritesAndNegatives(t *testing.T) {
	f := newGateFixture(t)
	// Add devB to spool and check snapshot invariance across 20 random public probes.
	if _, _, err := f.st.Enroll(registry.Config{}, f.devB); err != nil {
		t.Fatal(err)
	}
	beforeSnap := snapshotDir(t, f.dir)

	// 20 random public keys must all fail closed with exit 0 and zero output.
	for i := 0; i < 20; i++ {
		rk := genKey(t)
		code, out := f.runAKC(t, "tunnel-r", rk.Fingerprint, "ssh-ed25519", rk.Base64)
		if code != 0 || out != "" {
			t.Fatalf("random key %d got code=%d out=%q (want exit 0 empty)", i, code, out)
		}
	}

	// Wrong user / key type / mismatched fingerprint / malformed blobs.
	cases := [][4]string{
		{"root", f.devA.Fingerprint, "ssh-ed25519", f.devA.Base64},
		{"tunnel", f.devA.Fingerprint, "ssh-ed25519", f.devA.Base64},
		{"tunnel-r", f.devA.Fingerprint, "ssh-rsa", f.devA.Base64},
		{"tunnel-r", f.fleet.Fingerprint, "ssh-ed25519", f.devA.Base64}, // fp mismatch
		{"tunnel-r", "SHA256:tampered", "ssh-ed25519", f.devA.Base64},
		{"tunnel-r", f.devA.Fingerprint, "ssh-ed25519", "not-base64"},
		{"tunnel-r", f.devA.Fingerprint, "ssh-ed25519", f.devA.Base64 + "="},
		{"tunnel-r", f.devA.Fingerprint, "ssh-ed25519", "restrict " + f.devA.Base64},
		{"tunnel-r", f.devA.Fingerprint, "ssh-ed25519", f.devA.Base64 + "\n"},
	}
	for i, c := range cases {
		code, out := f.runAKC(t, c[0], c[1], c[2], c[3])
		if code != 0 || out != "" {
			t.Fatalf("negative case %d got code=%d out=%q (want exit 0 empty)", i, code, out)
		}
	}

	// Wrong AKC argv arity also exit 0 empty.
	var outBuf bytes.Buffer
	o := f.opts
	o.Out = &outBuf
	if code := RunGateWithOptions(GateAKC, []string{"revssh", "akc", "tunnel-r"}, o); code != 0 || outBuf.Len() != 0 {
		t.Fatalf("short akc argv must exit 0 empty, got code=%d out=%q", code, outBuf.String())
	}

	afterSnap := snapshotDir(t, f.dir)
	if len(beforeSnap) != len(afterSnap) {
		t.Fatalf("akc created files on disk: before=%d after=%d", len(beforeSnap), len(afterSnap))
	}
	for k, v := range beforeSnap {
		if afterSnap[k] != v {
			t.Fatalf("akc modified file %s (zero-write-side-effect violated)", k)
		}
	}
}

func TestAKCBlacklistStateAndCorruptionRedAnchors(t *testing.T) {
	t.Run("blacklist overrides approved device entry", func(t *testing.T) {
		f := newGateFixture(t)
		if err := f.st.Update(func(r *registry.Registry) (bool, error) {
			// Simulate inconsistent/manual state: still listed in devices but blacklisted.
			r.Blacklist = append(r.Blacklist, registry.BlacklistEntry{Fingerprint: f.devA.Fingerprint})
			return true, nil
		}); err != nil {
			t.Fatal(err)
		}
		if got := EvaluateAKC("tunnel-r", f.devA.Fingerprint, "ssh-ed25519", f.devA.Base64, f.opts); got != "" {
			t.Fatalf("blacklisted key got AKC line: %s", got)
		}
	})

	t.Run("non-approved state never emitted", func(t *testing.T) {
		f := newGateFixture(t)
		// Write raw JSON bypassing ValidateRegistry to test akc's own defense-in-depth.
		reg := registry.Registry{
			Version: registry.RegistrySchemaVersion,
			Devices: []registry.Device{{
				Alias: "alpha", Fingerprint: f.devA.Fingerprint, Pubkey: f.devA.Base64,
				Slot: "127.0.1.5", Port: 2222, State: "pending",
			}},
		}
		raw, _ := json.Marshal(reg)
		_ = os.WriteFile(f.opts.Paths.Registry, raw, 0644)
		if got := EvaluateAKC("tunnel-r", f.devA.Fingerprint, "ssh-ed25519", f.devA.Base64, f.opts); got != "" {
			t.Fatalf("non-approved state got AKC line: %s", got)
		}
	})

	t.Run("malicious slot strings never enter options", func(t *testing.T) {
		for _, badSlot := range []string{"0.0.0.0", "127.0.1.0", "127.0.1.255", "127.0.1.5:2222", `127.0.1.5",permitlisten="0.0.0.0:2222`, "10.0.0.1", ""} {
			f := newGateFixture(t)
			reg := registry.Registry{
				Version: registry.RegistrySchemaVersion,
				Devices: []registry.Device{{
					Alias: "alpha", Fingerprint: f.devA.Fingerprint, Pubkey: f.devA.Base64,
					Slot: badSlot, Port: 2222, State: registry.StateApproved,
				}},
			}
			raw, _ := json.Marshal(reg)
			_ = os.WriteFile(f.opts.Paths.Registry, raw, 0644)
			if got := EvaluateAKC("tunnel-r", f.devA.Fingerprint, "ssh-ed25519", f.devA.Base64, f.opts); got != "" {
				t.Fatalf("bad slot %q produced AKC line: %s", badSlot, got)
			}
		}
	})

	t.Run("corrupt registry fail-closed red anchor", func(t *testing.T) {
		f := newGateFixture(t)
		_ = os.WriteFile(f.opts.Paths.Registry, []byte(`{"version":1,"devices":[`), 0644)
		code, out := f.runAKC(t, "tunnel-r", f.devA.Fingerprint, "ssh-ed25519", f.devA.Base64)
		if code != 0 || out != "" {
			t.Fatalf("corrupt registry akc got code=%d out=%q (want exit 0 empty)", code, out)
		}
	})

	t.Run("corrupt config fail-closed red anchor", func(t *testing.T) {
		f := newGateFixture(t)
		_ = os.WriteFile(f.opts.Paths.Config, []byte(`{broken`), 0644)
		// Even an otherwise-valid approved device must be denied if config exists but corrupt.
		if got := EvaluateAKC("tunnel-r", f.devA.Fingerprint, "ssh-ed25519", f.devA.Base64, f.opts); got != "" {
			t.Fatalf("corrupt config did not fail closed for approved device: %s", got)
		}
	})

	t.Run("fleet key never gets tunnel options even if listed approved", func(t *testing.T) {
		f := newGateFixture(t)
		if err := f.st.Update(func(r *registry.Registry) (bool, error) {
			r.Devices = append(r.Devices, registry.Device{
				Alias: "fleetdup", Fingerprint: f.fleet.Fingerprint, Pubkey: f.fleet.Base64,
				Slot: "127.0.1.99", Port: 2222, TargetPort: 22, State: registry.StateApproved,
				CreatedAt: "t", UpdatedAt: "t",
			})
			return true, nil
		}); err != nil {
			t.Fatal(err)
		}
		got := EvaluateAKC("tunnel-r", f.fleet.Fingerprint, "ssh-ed25519", f.fleet.Base64, f.opts)
		if strings.Contains(got, "permitlisten") {
			t.Fatalf("fleet key was granted tunnel permitlisten: %s", got)
		}
	})
}

func TestShellStrictArgvAndEnrollWhitelist(t *testing.T) {
	f := newGateFixture(t)

	// Strict argv checks: only len==3 && args[1]=="-c" accepted.
	badArgvs := [][]string{
		{"/usr/local/libexec/revssh-shell"},
		{"/usr/local/libexec/revssh-shell", "-c"},
		{"/usr/local/libexec/revssh-shell", "-c", "revssh-gate enroll", "extra"},
		{"/usr/local/libexec/revssh-shell", "-x", "revssh-gate enroll"},
		{"/usr/local/libexec/revssh-shell", "-c", "revssh-gate enroll && id"},
	}
	for i, argv := range badArgvs {
		code, out, _ := f.runShell(t, "enroll ssh-ed25519 "+f.devB.Base64, argv...)
		if code == 0 || out != "" {
			t.Fatalf("bad argv %d accepted: code=%d out=%q", i, code, out)
		}
	}

	// Positive enroll via shell writes spool and prints PENDING <fp>.
	code, out, errStr := f.runShell(t, "enroll ssh-ed25519 "+f.devB.Base64,
		"/usr/local/libexec/revssh-shell", "-c", "revssh-gate enroll")
	wantOut := "PENDING " + f.devB.Fingerprint + "\n"
	if code != 0 || out != wantOut {
		t.Fatalf("enroll failed: code=%d out=%q stderr=%q want %q", code, out, errStr, wantOut)
	}
	pending, err := f.st.ListPending(registry.Config{})
	if err != nil || len(pending) != 1 || pending[0].Fingerprint != f.devB.Fingerprint {
		t.Fatalf("spool after enroll = %+v err=%v", pending, err)
	}

	// Injection / malformed enroll commands must all be rejected without adding entries.
	badOrig := []string{
		"",
		"sh",
		"enroll",
		"enroll ssh-ed25519 " + f.fleet.Base64 + " extra",
		"enroll  ssh-ed25519 " + f.fleet.Base64,       // double space
		"enroll\tssh-ed25519 " + f.fleet.Base64,       // tab
		"enroll ssh-ed25519 " + f.fleet.Base64 + "\n", // newline
		"enroll ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAB",
		"-oProxyCommand=touch enroll ssh-ed25519 " + f.fleet.Base64,
		"enroll ssh-ed25519 not_valid_base64!!",
		"enroll ssh-ed25519 " + f.fleet.Base64 + ";id",
	}
	for i, orig := range badOrig {
		c, o, _ := f.runShell(t, orig, "/usr/local/libexec/revssh-shell", "-c", "revssh-gate enroll")
		if c == 0 || o != "" {
			t.Fatalf("bad enroll original command %d accepted: code=%d out=%q", i, c, o)
		}
	}
	pending, _ = f.st.ListPending(registry.Config{})
	if len(pending) != 1 {
		t.Fatalf("rejected enroll modified spool: count=%d (want 1)", len(pending))
	}

	// Enrolled-but-unapproved key must NOT be able to run get-slot command line trick
	// nor arbitrary commands.
	for _, cmd := range []string{
		"revssh-gate get-slot 0.0.0.0:2222",
		"revssh-gate get-slot 127.0.1.0:2222",
		"revssh-gate get-slot 127.0.1.255:2222",
		"revssh-gate get-slot 127.0.1.1:22",
		"revssh-gate get-slot 127.0.1.1:2222 ",
		"revssh-gate get-slot 127.0.1.1:2222 extra",
		"revssh-gate get-slot",
		"revssh-gate enroll extra",
		"sh", "bash", "id", "sftp", "scp -f /etc/shadow", "",
	} {
		c, o, e := f.runShell(t, cmd, "/usr/local/libexec/revssh-shell", "-c", cmd)
		if c == 0 || o != "" || !strings.Contains(e, "command denied") {
			t.Fatalf("command %q not cleanly denied: code=%d out=%q err=%q", cmd, c, o, e)
		}
	}
}

func TestShellGetSlotAndEnrollBlacklist(t *testing.T) {
	t.Run("get-slot static binding without reading registry", func(t *testing.T) {
		f := newGateFixture(t)
		// Remove registry.json entirely: get-slot must STILL work because tunnel-r
		// does not read registry.json and slot is statically bound by AKC.
		if err := os.Remove(f.opts.Paths.Registry); err != nil {
			t.Fatal(err)
		}
		c, out, errStr := f.runShell(t, "get-slot", "/usr/local/libexec/revssh-shell", "-c", "revssh-gate get-slot 127.0.1.77:2222")
		if c != 0 || out != "127.0.1.77:2222\n" {
			t.Fatalf("get-slot failed: code=%d out=%q err=%q", c, out, errStr)
		}
		// Empty SSH_ORIGINAL_COMMAND also allowed per spec.
		c2, out2, _ := f.runShell(t, "", "/usr/local/libexec/revssh-shell", "-c", "revssh-gate get-slot 127.0.1.77:2222")
		if c2 != 0 || out2 != "127.0.1.77:2222\n" {
			t.Fatalf("get-slot with empty orig failed: code=%d out=%q", c2, out2)
		}
		// Client trying to run arbitrary remote command while forced command is get-slot must be denied.
		for _, orig := range []string{"id", "sh", "get-slot; id", "get-slot extra", "cat /etc/passwd"} {
			c3, out3, _ := f.runShell(t, orig, "/usr/local/libexec/revssh-shell", "-c", "revssh-gate get-slot 127.0.1.77:2222")
			if c3 == 0 || out3 != "" {
				t.Fatalf("get-slot with malicious orig %q allowed: code=%d out=%q", orig, c3, out3)
			}
		}
	})

	t.Run("blacklisted fingerprint cannot re-enroll", func(t *testing.T) {
		f := newGateFixture(t)
		if err := registry.WriteBlacklistSet(f.opts.Paths.Blacklist, []string{f.devB.Fingerprint}); err != nil {
			t.Fatal(err)
		}
		c, out, errStr := f.runShell(t, "enroll ssh-ed25519 "+f.devB.Base64, "/usr/local/libexec/revssh-shell", "-c", "revssh-gate enroll")
		if c == 0 || out != "" || !strings.Contains(errStr, "blacklist") {
			t.Fatalf("blacklisted enroll allowed: code=%d out=%q err=%q", c, out, errStr)
		}
		pending, _ := f.st.ListPending(registry.Config{})
		if len(pending) != 0 {
			t.Fatalf("blacklisted key entered pending: %+v", pending)
		}
	})
}

func TestEnrollRateAndCapViaShellExitCodes(t *testing.T) {
	f := newGateFixture(t)
	// config.json controls limits when readable (in unit tests readable).
	cfg := registry.Config{FleetPubkeys: []string{f.fleet.Base64}, EnrollmentRateLimitPerMin: 1, PendingCap: 2}
	raw, _ := json.Marshal(cfg)
	_ = os.WriteFile(f.opts.Paths.Config, raw, 0644)

	c1, c2 := genKey(t), genKey(t)
	code1, _, _ := f.runShell(t, "enroll ssh-ed25519 "+c1.Base64, "/usr/local/libexec/revssh-shell", "-c", "revssh-gate enroll")
	code2, out2, err2 := f.runShell(t, "enroll ssh-ed25519 "+c2.Base64, "/usr/local/libexec/revssh-shell", "-c", "revssh-gate enroll")
	if code1 != 0 {
		t.Fatalf("first enroll failed: %d", code1)
	}
	if code2 == 0 || out2 != "" || !strings.Contains(err2, "rate limit") {
		t.Fatalf("rate limit not enforced via shell exit code: code=%d out=%q err=%q", code2, out2, err2)
	}
}

func TestFleetPubkeyFormatToleranceWithoutBlastRadius(t *testing.T) {
	f := newGateFixture(t)
	// Include a prefixed valid entry and a garbage entry: prefixed one matches
	// as fleet key, garbage entry never matches and does NOT break approved keys.
	cfg := registry.Config{FleetPubkeys: []string{"ssh-ed25519 " + f.fleet.Base64, "garbage-entry"}}
	raw, _ := json.Marshal(cfg)
	_ = os.WriteFile(f.opts.Paths.Config, raw, 0644)

	if got := EvaluateAKC("tunnel-r", f.fleet.Fingerprint, "ssh-ed25519", f.fleet.Base64, f.opts); !strings.Contains(got, `command="revssh-gate enroll"`) {
		t.Fatalf("prefixed fleet entry did not match as enroll key: %s", got)
	}
	if got := EvaluateAKC("tunnel-r", f.devA.Fingerprint, "ssh-ed25519", f.devA.Base64, f.opts); !strings.Contains(got, "permitlisten") {
		t.Fatalf("garbage extra fleet entry broke approved device auth: %s", got)
	}
}
