package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"revssh/internal/contract"
	"revssh/internal/registry"
)

func kindRunCLI(f *cliFixture, o Options, args ...string) (int, string, string) {
	base := []string{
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
		argv = append(argv, base...)
		argv = append(argv, args[1:]...)
	} else {
		argv = append(argv, base...)
	}
	return runServerWithOpts(argv, o)
}

func seedKindDevice(t *testing.T, f *cliFixture, alias, slot, kind string, targetPort int, tags ...string) registry.Device {
	t.Helper()
	k := serverTestKey(t)
	if tags == nil {
		tags = []string{}
	}
	d := registry.Device{
		Alias: alias, Fingerprint: k.Fingerprint, Pubkey: k.Base64,
		Slot: slot, Port: registry.TunnelListenPort, TargetPort: targetPort,
		Tags: tags, State: registry.StateApproved,
		CreatedAt: "2026-12-29T00:00:00Z", UpdatedAt: "2026-12-29T00:00:00Z",
		Kind: kind,
	}
	st := registry.NewStore(f.paths)
	if err := st.Update(func(r *registry.Registry) (bool, error) {
		r.Devices = append(r.Devices, d)
		return true, nil
	}); err != nil {
		t.Fatalf("seed device %s: %v", alias, err)
	}
	return d
}

func approveKindDevice(t *testing.T, f *cliFixture, alias string, extra ...string) (contract.Ed25519PublicKey, registry.Device) {
	t.Helper()
	key := serverTestKey(t)
	if c, out := f.enroll(t, key); c != 0 {
		t.Fatalf("enroll failed: code=%d out=%s", c, out)
	}
	args := append([]string{"approve", key.Fingerprint, "--alias", alias}, extra...)
	code, out, errS := f.run(args...)
	if code != 0 {
		t.Fatalf("approve %v failed: code=%d out=%s err=%s", args, code, out, errS)
	}
	reg, _, err := registry.NewStore(f.paths).LoadRegistrySnapshot()
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range reg.Devices {
		if d.Alias == alias {
			return key, d
		}
	}
	t.Fatalf("approved device %q not in registry", alias)
	return key, registry.Device{}
}

func loadOneKindDevice(t *testing.T, f *cliFixture, alias string) registry.Device {
	t.Helper()
	reg, _, err := registry.NewStore(f.paths).LoadRegistrySnapshot()
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range reg.Devices {
		if strings.EqualFold(d.Alias, alias) {
			return d
		}
	}
	t.Fatalf("device %q not found", alias)
	return registry.Device{}
}

func readManagedFragment(t *testing.T, f *cliFixture) string {
	t.Helper()
	b, err := os.ReadFile(f.managedConfig)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func mustReadFileString(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestKindApproveADBDefaultsTargetPort5555AndExcludedFromSSHConf(t *testing.T) {
	f := newCLIFixture(t)
	_, d := approveKindDevice(t, f, "phone", "--kind", "adb")
	if d.Kind != registry.KindADB || d.TargetPort != 5555 || d.Port != 2222 {
		t.Fatalf("adb approve defaults wrong: Kind=%q TargetPort=%d Port=%d", d.Kind, d.TargetPort, d.Port)
	}
	if d.SSHUser != "" || d.IdentityFile != "" {
		t.Fatalf("adb approve set ssh fields: %+v", d)
	}
	if got := readManagedFragment(t, f); strings.Contains(got, "phone") || strings.Contains(got, d.Slot) {
		t.Fatalf("adb device leaked into revssh.conf: %s", got)
	}
	rawDisk := mustReadFileString(t, f.paths.Registry)
	if !strings.Contains(rawDisk, `"kind": "adb"`) || !strings.Contains(rawDisk, `"target_port": 5555`) {
		t.Fatalf("registry.json missing kind/target_port persistence: %s", rawDisk)
	}
}

func TestKindApproveDefaultSSHAndJSONOutput(t *testing.T) {
	f := newCLIFixture(t)
	key := serverTestKey(t)
	if c, _ := f.enroll(t, key); c != 0 {
		t.Fatal("enroll failed")
	}
	code, out, errS := f.run("approve", key.Fingerprint, "--alias", "pc2", "--json")
	if code != 0 {
		t.Fatalf("approve --json failed: %d %s", code, errS)
	}
	var got registry.Device
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if got.Kind != registry.KindSSH || registry.EffectiveKind(got.Kind) != registry.KindSSH || got.TargetPort != 22 {
		t.Fatalf("ssh default kind/port wrong: %+v", got)
	}
	if frag := readManagedFragment(t, f); !strings.Contains(frag, "Host pc2\n") {
		t.Fatalf("ssh device missing from revssh.conf: %s", frag)
	}
}

func TestKindApproveADBExplicitTargetPortAndJSONKind(t *testing.T) {
	f := newCLIFixture(t)
	key := serverTestKey(t)
	if c, _ := f.enroll(t, key); c != 0 {
		t.Fatal("enroll failed")
	}
	code, out, errS := f.run("approve", key.Fingerprint, "--alias", "pad", "--kind", "adb", "--target-port", "43210", "--tag", "mobile", "--json")
	if code != 0 {
		t.Fatalf("approve adb explicit target-port failed: %d %s", code, errS)
	}
	var got registry.Device
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if got.Kind != registry.KindADB || got.TargetPort != 43210 || strings.Join(got.Tags, ",") != "mobile" {
		t.Fatalf("explicit adb fields wrong: %+v", got)
	}
}

func TestKindApproveInvalidKindFailsClosedWithoutConsumingPending(t *testing.T) {
	for _, bad := range []string{"ADB", "SSH", "http", "tcp", " ssh"} {
		t.Run(bad, func(t *testing.T) {
			f := newCLIFixture(t)
			key := serverTestKey(t)
			if c, _ := f.enroll(t, key); c != 0 {
				t.Fatal("enroll failed")
			}
			fragBefore := readManagedFragment(t, f)
			code, _, errS := f.run("approve", key.Fingerprint, "--alias", "x1", "--kind", bad)
			if code == 0 {
				t.Fatalf("approve accepted invalid kind %q", bad)
			}
			if !strings.Contains(errS, "kind") {
				t.Fatalf("error message does not mention kind: %s", errS)
			}
			reg, _, err := registry.NewStore(f.paths).LoadRegistrySnapshot()
			if err != nil || len(reg.Devices) != 0 {
				t.Fatalf("registry modified on invalid kind: %+v err=%v", reg, err)
			}
			pcode, pout, _ := f.run("pending", "--json")
			if pcode != 0 || !strings.Contains(pout, key.Fingerprint) {
				t.Fatalf("pending entry consumed on failed approve: %s", pout)
			}
			if readManagedFragment(t, f) != fragBefore {
				t.Fatal("revssh.conf changed on failed approve")
			}
		})
	}
}

func TestKindApproveADBRejectsNonEmptyUserAndIdentity(t *testing.T) {
	f := newCLIFixture(t)
	for i, extra := range [][]string{
		{"--user", "shell"},
		{"--identity", "/tmp/k"},
	} {
		key := serverTestKey(t)
		if c, _ := f.enroll(t, key); c != 0 {
			t.Fatal("enroll failed")
		}
		args2 := []string{"approve", key.Fingerprint, "--alias", fmt.Sprintf("ph%d", i), "--kind", "adb"}
		args2 = append(args2, extra...)
		if code, _, _ := f.run(args2...); code == 0 {
			t.Fatalf("approve --kind adb accepted %v", extra)
		}
	}
	_, d := approveKindDevice(t, f, "okphone", "--kind", "adb", "--user", "", "--identity", "")
	if d.SSHUser != "" || d.IdentityFile != "" {
		t.Fatalf("explicit empty user/identity not kept empty: %+v", d)
	}
}

func TestKindLegacyPCManagedConfBytesAndAKCUnchangedAfterADBApprove(t *testing.T) {
	f := newCLIFixture(t)
	pcKey := serverTestKey(t)
	st := registry.NewStore(f.paths)
	if err := st.Update(func(r *registry.Registry) (bool, error) {
		r.Devices = append(r.Devices, registry.Device{
			Alias: "pc", Fingerprint: pcKey.Fingerprint, Pubkey: pcKey.Base64,
			Slot: "127.0.1.1", Port: 2222, SSHUser: "Administrator", TargetPort: 22,
			IdentityFile: "/root/.ssh/pc_key", Tags: []string{"windows"},
			State: registry.StateApproved, CreatedAt: "t0", UpdatedAt: "t1",
			// Kind intentionally left "" like on-disk legacy rows.
		})
		return true, nil
	}); err != nil {
		t.Fatal(err)
	}
	if code, _, errS := f.run("sync-config"); code != 0 {
		t.Fatalf("sync-config failed: %s", errS)
	}
	goldenBefore := readManagedFragment(t, f)
	if !strings.Contains(goldenBefore, "    User Administrator\n    IdentityFile /root/.ssh/pc_key\n") {
		t.Fatalf("pc golden block missing expected fields: %s", goldenBefore)
	}

	adbKey, adbDev := approveKindDevice(t, f, "phone", "--kind", "adb")
	approveKindDevice(t, f, "phone2", "--kind", "adb", "--target-port", "6666")
	if after := readManagedFragment(t, f); after != goldenBefore {
		t.Fatalf("revssh.conf changed after approving kind=adb devices:\nbefore:\n%s\nafter:\n%s", goldenBefore, after)
	}
	// AKC for adb device must still emit exact permitlisten shape (deploy_smoke.sh check 21).
	adbPub := adbDev.Pubkey
	wantAKC := "restrict,port-forwarding,permitlisten=\"" + adbDev.Slot + ":2222\",command=\"revssh-gate get-slot " + adbDev.Slot + ":2222\" ssh-ed25519 " + adbPub
	akcGot := f.akcLine(adbKey)
	if akcGot != wantAKC {
		t.Fatalf("AKC line for kind=adb changed:\ngot  %s\nwant %s", akcGot, wantAKC)
	}
}

func TestKindLSAndListAliasesOutputNormalizedKind(t *testing.T) {
	f := newCLIFixture(t)
	seedKindDevice(t, f, "pc", "127.0.1.1", "", 22) // legacy omitted kind
	seedKindDevice(t, f, "srv", "127.0.1.2", registry.KindSSH, 22)
	seedKindDevice(t, f, "phone", "127.0.1.3", registry.KindADB, 5555)

	lsJSONOut := ""
	lsTextOut := ""
	for _, sub := range []string{"ls", "list"} {
		code, jout, errS := f.run(sub, "--json")
		if code != 0 {
			t.Fatalf("%s --json failed: %s", sub, errS)
		}
		var devs []registry.Device
		decodeJSONList(t, jout, &devs)
		if len(devs) != 3 {
			t.Fatalf("%s --json got %d devices", sub, len(devs))
		}
		kinds := map[string]string{}
		for _, d := range devs {
			kinds[d.Alias] = d.Kind
		}
		if kinds["pc"] != "ssh" || kinds["srv"] != "ssh" || kinds["phone"] != "adb" {
			t.Fatalf("%s --json kinds wrong: %v (raw=%s)", sub, kinds, jout)
		}
		if strings.Count(jout, `"kind":"ssh"`) != 2 || strings.Count(jout, `"kind":"adb"`) != 1 {
			t.Fatalf("%s --json must emit explicit kind on every entry: %s", sub, jout)
		}
		if sub == "ls" {
			lsJSONOut = jout
		} else if jout != lsJSONOut {
			t.Fatalf("list --json output differs from ls --json:\n%s\n%s", jout, lsJSONOut)
		}

		tcode, tout, terr := f.run(sub)
		if tcode != 0 {
			t.Fatalf("%s text failed: %s", sub, terr)
		}
		lines := strings.Split(strings.TrimSpace(tout), "\n")
		if len(lines) != 3 {
			t.Fatalf("%s text line count = %d", sub, len(lines))
		}
		for _, ln := range lines {
			if !strings.Contains(ln, "\tuser=") || !strings.Contains(ln, "\ttags=") || (!strings.HasSuffix(ln, "\tkind=ssh") && !strings.HasSuffix(ln, "\tkind=adb")) {
				t.Fatalf("%s text line column layout wrong: %q", sub, ln)
			}
		}
		if sub == "ls" {
			lsTextOut = tout
		} else if tout != lsTextOut {
			t.Fatalf("list text output differs from ls text:\n%s\n%s", tout, lsTextOut)
		}
	}
	before := mustReadFileString(t, f.paths.Registry)
	if code, _, _ := f.run("ls", "--json"); code != 0 {
		t.Fatal("ls failed")
	}
	if mustReadFileString(t, f.paths.Registry) != before {
		t.Fatal("ls --json rewrote registry.json")
	}
}

func TestKindSetKindAloneWorksClearsSSHFieldsAndRenders(t *testing.T) {
	f := newCLIFixture(t)
	_, d := approveKindDevice(t, f, "pc", "--user", "Administrator", "--identity", "/root/.ssh/pc_key")
	if d.Kind != registry.KindSSH {
		t.Fatalf("seed pc kind=%q", d.Kind)
	}
	code, _, errS := f.run("set", "pc", "--kind", "adb")
	if code != 0 {
		t.Fatalf("set --kind alone failed: %d %s", code, errS)
	}
	got := loadOneKindDevice(t, f, "pc")
	if got.Kind != registry.KindADB || got.SSHUser != "" || got.IdentityFile != "" {
		t.Fatalf("set --kind adb did not clear SSH fields: %+v", got)
	}
	if strings.Contains(readManagedFragment(t, f), "Host pc\n") {
		t.Fatal("adb pc still rendered in revssh.conf")
	}
	if code, _, errS := f.run("set", "pc", "--kind", "ssh"); code != 0 {
		t.Fatalf("set back to ssh failed: %s", errS)
	}
	got = loadOneKindDevice(t, f, "pc")
	if got.Kind != registry.KindSSH || !strings.Contains(readManagedFragment(t, f), "Host pc\n") {
		t.Fatalf("adb -> ssh switch failed to render: %+v\n%s", got, readManagedFragment(t, f))
	}
}

func TestKindSetOtherFlagsNeverOverwriteExistingKind(t *testing.T) {
	f := newCLIFixture(t)
	approveKindDevice(t, f, "phone", "--kind", "adb")
	if code, _, errS := f.run("set", "phone", "--note", "updated note"); code != 0 {
		t.Fatalf("set --note failed: %s", errS)
	}
	got := loadOneKindDevice(t, f, "phone")
	if got.Kind != registry.KindADB || got.Note != "updated note" || got.TargetPort != 5555 {
		t.Fatalf("set --note altered adb kind/defaults: %+v", got)
	}
	if code, _, errS := f.run("set", "phone", "--target-port", "61000"); code != 0 {
		t.Fatalf("set --target-port failed: %s", errS)
	}
	got = loadOneKindDevice(t, f, "phone")
	if got.Kind != registry.KindADB || got.TargetPort != 61000 {
		t.Fatalf("set --target-port overwrote kind: %+v", got)
	}
}

func TestKindSetADBUserIdentityConflictRejectedAtomically(t *testing.T) {
	f := newCLIFixture(t)
	approveKindDevice(t, f, "phone", "--kind", "adb")
	approveKindDevice(t, f, "pc") // ssh kind

	for _, args := range [][]string{
		{"set", "phone", "--user", "shell"},
		{"set", "phone", "--identity", "/tmp/id"},
		{"set", "pc", "--kind", "adb", "--user", "bob"},
		{"set", "pc", "--kind", "adb", "--identity", "/tmp/id"},
		{"set", "pc", "--kind", "ADB"},
		{"set", "phone", "--kind", "http"},
	} {
		regBefore := mustReadFileString(t, f.paths.Registry)
		if code, _, _ := f.run(args...); code == 0 {
			t.Fatalf("expected failure for %v", args)
		}
		if after := mustReadFileString(t, f.paths.Registry); after != regBefore {
			t.Fatalf("registry.json changed on rejected set %v", args)
		}
	}
	if loadOneKindDevice(t, f, "pc").Kind != registry.KindSSH || loadOneKindDevice(t, f, "phone").Kind != registry.KindADB {
		t.Fatal("kinds drifted after failed set attempts")
	}
}

func TestKindSetSwitchTargetPortNotSilentlyReset(t *testing.T) {
	f := newCLIFixture(t)
	approveKindDevice(t, f, "phone", "--kind", "adb")
	if code, _, errS := f.run("set", "phone", "--kind", "ssh"); code != 0 {
		t.Fatalf("set --kind ssh failed: %s", errS)
	}
	got := loadOneKindDevice(t, f, "phone")
	if got.Kind != registry.KindSSH || got.TargetPort != 5555 {
		t.Fatalf("switch kind silently reset unvisited target-port: %+v", got)
	}
}

func TestKindStatusADBUsesTCPOnlyNeverRunSSHOrADB(t *testing.T) {
	f := newCLIFixture(t)
	seedKindDevice(t, f, "pc", "127.0.1.1", "", 22)                    // legacy ssh
	seedKindDevice(t, f, "phone", "127.0.1.2", registry.KindADB, 5555) // adb up
	seedKindDevice(t, f, "pad", "127.0.1.3", registry.KindADB, 6666)   // adb offline

	var mu sync.Mutex
	sshHosts := []string{}
	probeAddrs := []string{}
	adbCalls := 0

	o := f.opts()
	o.ProbeListen = func(addr string, timeout time.Duration) bool {
		mu.Lock()
		probeAddrs = append(probeAddrs, addr)
		mu.Unlock()
		return !strings.HasPrefix(addr, "127.0.1.3:")
	}
	o.RunSSH = func(ctx context.Context, argv []string) (string, string, int, error) {
		mu.Lock()
		defer mu.Unlock()
		sshHosts = append(sshHosts, argv[len(argv)-2])
		return "ok", "", 0, nil
	}
	o.RunADB = func(ctx context.Context, argv, env []string, stdout, stderr io.Writer) (int, error) {
		mu.Lock()
		adbCalls++
		mu.Unlock()
		return 0, nil
	}

	code, jout, errS := kindRunCLI(f, o, "status", "--json", "--timeout", "1s")
	if code != 0 {
		t.Fatalf("status --json failed: %d %s", code, errS)
	}
	var res struct {
		Devices []statusResult `json:"devices"`
		Total   int            `json:"total"`
		Offline int            `json:"offline"`
		Listen  int            `json:"listening"`
		Reach   int            `json:"reachable"`
	}
	if err := json.Unmarshal([]byte(jout), &res); err != nil {
		t.Fatal(err)
	}
	byAlias := map[string]statusResult{}
	for _, r := range res.Devices {
		byAlias[r.Alias] = r
	}
	if byAlias["pc"].State != "reachable" || !byAlias["pc"].SSHOK || byAlias["pc"].Kind != "ssh" {
		t.Fatalf("pc status regressed: %+v", byAlias["pc"])
	}
	if byAlias["phone"].State != "listening" || byAlias["phone"].SSHOK || byAlias["phone"].Kind != "adb" || !strings.Contains(byAlias["phone"].Detail, "adb tcp listening") {
		t.Fatalf("phone (adb) status wrong: %+v", byAlias["phone"])
	}
	if byAlias["pad"].State != "offline" || byAlias["pad"].Kind != "adb" {
		t.Fatalf("pad (offline adb) status wrong: %+v", byAlias["pad"])
	}
	if res.Total != 3 || res.Reach != 1 || res.Listen != 1 || res.Offline != 1 {
		t.Fatalf("status summary wrong: %+v", res)
	}
	mu.Lock()
	if len(sshHosts) != 1 || sshHosts[0] != "pc" {
		t.Fatalf("RunSSH invoked for adb devices or wrong count: %v", sshHosts)
	}
	if adbCalls != 0 {
		t.Fatalf("status invoked RunADB %d times (forbidden)", adbCalls)
	}
	for _, a := range probeAddrs {
		if !strings.HasSuffix(a, ":2222") {
			t.Fatalf("status probed non-2222 port: %s", a)
		}
	}
	mu.Unlock()

	tcode, tout, _ := kindRunCLI(f, o, "status", "--timeout", "1s")
	if tcode != 0 || !strings.Contains(tout, "\tkind=adb") || !strings.Contains(tout, "total=3 offline=1 listening=1 reachable=1\n") {
		t.Fatalf("status text output wrong: %s", tout)
	}
}

func TestKindStatusADBProbesSlot2222NotTargetPort(t *testing.T) {
	f := newCLIFixture(t)
	seedKindDevice(t, f, "phone", "127.0.1.77", registry.KindADB, 43210)
	probed := ""
	o := f.opts()
	o.ProbeListen = func(addr string, timeout time.Duration) bool {
		probed = addr
		return true
	}
	o.RunSSH = func(ctx context.Context, argv []string) (string, string, int, error) {
		t.Errorf("RunSSH unexpectedly called: %v", argv)
		return "", "", 1, errors.New("unexpected ssh")
	}
	code, _, errS := kindRunCLI(f, o, "status", "--timeout", "1s")
	if code != 0 {
		t.Fatalf("status failed: %s", errS)
	}
	if probed != "127.0.1.77:2222" {
		t.Fatalf("probed address = %q, want 127.0.1.77:2222", probed)
	}
}

func TestKindExecAllAndTagExcludeKindADB(t *testing.T) {
	f := newCLIFixture(t)
	seedKindDevice(t, f, "pc", "127.0.1.1", "", 22, "fleet")
	seedKindDevice(t, f, "phone", "127.0.1.2", registry.KindADB, 5555, "fleet")
	seedKindDevice(t, f, "pad", "127.0.1.3", registry.KindADB, 5555, "tablet")

	var mu sync.Mutex
	hosts := []string{}
	o := f.opts()
	o.RunSSH = func(ctx context.Context, argv []string) (string, string, int, error) {
		mu.Lock()
		defer mu.Unlock()
		hosts = append(hosts, argv[len(argv)-2])
		return "ok", "", 0, nil
	}

	for _, args := range [][]string{
		{"exec", "--all", "--", "hostname"},
		{"exec", "all", "--", "hostname"},
		{"exec", "--tag", "fleet", "--", "hostname"},
	} {
		mu.Lock()
		hosts = hosts[:0]
		mu.Unlock()
		code, _, errS := kindRunCLI(f, o, args...)
		if code != 0 {
			t.Fatalf("exec %v failed: %s", args, errS)
		}
		mu.Lock()
		if len(hosts) != 1 || hosts[0] != "pc" {
			t.Fatalf("exec %v selected wrong hosts: %v (want only pc)", args, hosts)
		}
		mu.Unlock()
	}
}

func TestKindExecExplicitADBTargetsRejectedZeroRunSSHRedAnchor(t *testing.T) {
	f := newCLIFixture(t)
	seedKindDevice(t, f, "pc", "127.0.1.1", registry.KindSSH, 22)
	seedKindDevice(t, f, "phone", "127.0.1.2", registry.KindADB, 5555)

	cases := [][]string{
		{"exec", "phone", "--", "hostname"},
		{"exec", "PHONE", "--", "hostname"},
		{"exec", "phone,pc", "--", "hostname"},
		{"exec", "pc,phone", "--", "hostname"},
		{"exec", "--hosts", "phone", "--", "hostname"},
		{"exec", "--host", "phone", "--", "hostname"},
		{"exec", "--hosts", "pc,phone", "--", "hostname"},
		{"exec", "--all", "--hosts", "phone", "--", "hostname"},
	}
	for _, args := range cases {
		calls := 0
		o := f.opts()
		o.RunSSH = func(ctx context.Context, argv []string) (string, string, int, error) {
			calls++
			return "ok", "", 0, nil
		}
		code, _, errS := kindRunCLI(f, o, args...)
		if code == 0 {
			t.Fatalf("exec accepted explicit adb target: %v", args)
		}
		if !strings.Contains(errS, "use revssh adb") {
			t.Fatalf("exec rejection missing 'use revssh adb' hint for %v: %s", args, errS)
		}
		if calls != 0 {
			t.Fatalf("RED ANCHOR: exec %v invoked RunSSH %d times before failing", args, calls)
		}
	}
}

func TestKindExecExplicitSSHStillWorksAlongsideADBDevices(t *testing.T) {
	f := newCLIFixture(t)
	seedKindDevice(t, f, "pc", "127.0.1.1", registry.KindSSH, 22)
	seedKindDevice(t, f, "phone", "127.0.1.2", registry.KindADB, 5555)
	calls := 0
	o := f.opts()
	o.RunSSH = func(ctx context.Context, argv []string) (string, string, int, error) {
		calls++
		return "ok", "", 0, nil
	}
	code, _, errS := kindRunCLI(f, o, "exec", "pc", "--", "hostname")
	if code != 0 || calls != 1 {
		t.Fatalf("exec pc regressed with adb present: code=%d calls=%d err=%s", code, calls, errS)
	}
}

func TestKindDoctorValidatesKindWithoutPerDeviceProbe(t *testing.T) {
	f := newCLIFixture(t)
	seedKindDevice(t, f, "pc", "127.0.1.1", "", 22)
	seedKindDevice(t, f, "phone", "127.0.1.2", registry.KindADB, 5555)
	probeCalls, sshCalls := 0, 0
	o := f.opts()
	o.ProbeListen = func(addr string, timeout time.Duration) bool { probeCalls++; return true }
	o.RunSSH = func(ctx context.Context, argv []string) (string, string, int, error) {
		sshCalls++
		return "ok", "", 0, nil
	}

	if code, out, errS := kindRunCLI(f, o, "doctor", "--json"); code != 0 || !strings.Contains(out, `"ok":true`) {
		t.Fatalf("doctor failed on valid mixed registry: code=%d out=%s err=%s", code, out, errS)
	}
	if probeCalls != 0 || sshCalls != 0 {
		t.Fatalf("doctor performed per-device probes: tcp=%d ssh=%d", probeCalls, sshCalls)
	}

	// Inject invalid kind into raw registry.json -> doctor fails closed, still 0 probes.
	raw := mustReadFileString(t, f.paths.Registry)
	var doc map[string]any
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatal(err)
	}
	devs := doc["devices"].([]any)
	for _, dv := range devs {
		m := dv.(map[string]any)
		if m["alias"] == "phone" {
			m["kind"] = "http"
		}
	}
	badRaw, _ := json.Marshal(doc)
	if err := os.WriteFile(f.paths.Registry, badRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errS := kindRunCLI(f, o, "doctor")
	if code == 0 {
		t.Fatalf("doctor accepted registry with kind=http: out=%s err=%s", out, errS)
	}
	if probeCalls != 0 || sshCalls != 0 {
		t.Fatalf("doctor probed devices even on invalid kind: tcp=%d ssh=%d", probeCalls, sshCalls)
	}
}

func TestKindRevokeOnlyTargetSlotAndBestEffortADBDisconnectNeverBlocks(t *testing.T) {
	f := newCLIFixture(t)
	seedKindDevice(t, f, "pc", "127.0.1.1", registry.KindSSH, 22)
	seedKindDevice(t, f, "phoneA", "127.0.1.2", registry.KindADB, 5555)
	seedKindDevice(t, f, "phoneB", "127.0.1.3", registry.KindADB, 5555)

	fakeADB := filepath.Join(t.TempDir(), "adb-stub")
	if err := os.WriteFile(fakeADB, []byte("stub"), 0o755); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	disconnectArgs := [][]string{}
	revokeSlots := []string{}

	o := f.opts()
	o.ADBBin = fakeADB
	o.ActiveRevoke = func(slotIP string) error {
		mu.Lock()
		revokeSlots = append(revokeSlots, slotIP)
		mu.Unlock()
		return nil
	}
	o.RunADB = func(ctx context.Context, argv, env []string, stdout, stderr io.Writer) (int, error) {
		mu.Lock()
		disconnectArgs = append(disconnectArgs, append([]string(nil), argv...))
		mu.Unlock()
		// Simulate adb disconnect failing hard -> revoke must STILL succeed.
		_, _ = io.WriteString(stderr, "simulated disconnect failure")
		return 1, errors.New("exit status 1")
	}

	code, out, errS := kindRunCLI(f, o, "revoke", "phoneA")
	if code != 0 {
		t.Fatalf("revoke failed due to best-effort adb disconnect error: code=%d out=%s err=%s", code, out, errS)
	}
	mu.Lock()
	if len(revokeSlots) != 1 || revokeSlots[0] != "127.0.1.2" {
		t.Fatalf("ActiveRevoke called wrong slots: %v", revokeSlots)
	}
	if len(disconnectArgs) != 1 || len(disconnectArgs[0]) != 2 || disconnectArgs[0][0] != "disconnect" || disconnectArgs[0][1] != "127.0.1.2:2222" {
		t.Fatalf("adb disconnect argv wrong: %v", disconnectArgs)
	}
	mu.Unlock()
	if !strings.Contains(errS, "warning:") || !strings.Contains(errS, "adb disconnect") {
		t.Fatalf("expected best-effort warning on stderr, got: %s", errS)
	}
	// Other adb and pc survive; revoked phoneA gone from ls and rendered nowhere.
	lsCode, lsOut, _ := f.run("ls", "--json")
	if lsCode != 0 || strings.Contains(lsOut, `"alias":"phoneA"`) || strings.Contains(lsOut, `"alias": "phoneA"`) {
		t.Fatalf("ls after revoke wrong: code=%d out=%s", lsCode, lsOut)
	}
	if loadCountDevices(t, f) != 2 {
		t.Fatalf("expected 2 remaining devices, got %d", loadCountDevices(t, f))
	}
	frag := readManagedFragment(t, f)
	if !strings.Contains(frag, "Host pc\n") || strings.Contains(frag, "phoneB") {
		t.Fatalf("revssh.conf wrong after adb revoke: %s", frag)
	}
}

func loadCountDevices(t *testing.T, f *cliFixture) int {
	t.Helper()
	reg, _, err := registry.NewStore(f.paths).LoadRegistrySnapshot()
	if err != nil {
		t.Fatal(err)
	}
	return len(reg.Devices)
}

func TestKindRevokeWithoutADBBinarySkipsSilentlyAndStillSucceeds(t *testing.T) {
	f := newCLIFixture(t)
	seedKindDevice(t, f, "phoneA", "127.0.1.2", registry.KindADB, 5555)
	adbCalls := 0
	o := f.opts()
	o.ADBTrustedPath = filepath.Join(t.TempDir(), "no-such-adb")
	o.LookPathADB = func(file string) (string, error) { return "", errors.New("not found") }
	o.RunADB = func(ctx context.Context, argv, env []string, stdout, stderr io.Writer) (int, error) {
		adbCalls++
		return 1, errors.New("must not be called")
	}
	code, _, errS := kindRunCLI(f, o, "revoke", "phoneA")
	if code != 0 {
		t.Fatalf("revoke failed when adb binary missing: %d %s", code, errS)
	}
	if adbCalls != 0 {
		t.Fatalf("RunADB called %d times without adb binary", adbCalls)
	}
	if strings.Contains(errS, "best-effort adb disconnect") {
		t.Fatalf("missing adb binary should be silent skip, got warning: %s", errS)
	}
}

func TestKindSetSlotChangeAndKindSwitchBestEffortADBDisconnect(t *testing.T) {
	f := newCLIFixture(t)
	_, d := approveKindDevice(t, f, "phone", "--kind", "adb") // slot 127.0.1.1
	oldSlot := d.Slot

	fakeADB := filepath.Join(t.TempDir(), "adb-stub")
	if err := os.WriteFile(fakeADB, []byte("stub"), 0o755); err != nil {
		t.Fatal(err)
	}
	disconnects := []string{}
	failDisconnect := false
	o := f.opts()
	o.ADBBin = fakeADB
	o.RunADB = func(ctx context.Context, argv, env []string, stdout, stderr io.Writer) (int, error) {
		if len(argv) == 2 && argv[0] == "disconnect" {
			disconnects = append(disconnects, argv[1])
		}
		if failDisconnect {
			return 1, errors.New("injected disconnect fail")
		}
		return 0, nil
	}

	// 1) Note-only set: no kind/slot change -> no adb disconnect.
	disconnects = disconnects[:0]
	if code, _, errS := kindRunCLI(f, o, "set", "phone", "--note", "n1"); code != 0 {
		t.Fatalf("set --note failed: %s", errS)
	}
	if len(disconnects) != 0 {
		t.Fatalf("note-only set triggered adb disconnect: %v", disconnects)
	}

	// 2) Slot change -> disconnect OLD <slot>:2222 even if disconnect fails.
	disconnects = disconnects[:0]
	failDisconnect = true
	if code, _, errS := kindRunCLI(f, o, "set", "phone", "--slot", "127.0.1.90"); code != 0 {
		t.Fatalf("set --slot failed due to best-effort adb disconnect: %d %s", code, errS)
	}
	if len(disconnects) != 1 || disconnects[0] != net.JoinHostPort(oldSlot, "2222") {
		t.Fatalf("slot change disconnect target wrong: %v (want %s)", disconnects, oldSlot)
	}

	// 3) adb -> ssh kind switch -> disconnect current slot:2222 (even if fails).
	disconnects = disconnects[:0]
	if code, _, errS := kindRunCLI(f, o, "set", "phone", "--kind", "ssh"); code != 0 {
		t.Fatalf("set adb->ssh failed due to disconnect: %d %s", code, errS)
	}
	if len(disconnects) != 1 || disconnects[0] != "127.0.1.90:2222" {
		t.Fatalf("adb->ssh disconnect target wrong: %v", disconnects)
	}

	// 4) ssh -> ssh note set -> no disconnect.
	disconnects = disconnects[:0]
	failDisconnect = false
	if code, _, _ := kindRunCLI(f, o, "set", "phone", "--note", "n2"); code != 0 {
		t.Fatal("ssh note set failed")
	}
	if len(disconnects) != 0 {
		t.Fatalf("ssh->ssh note set triggered adb disconnect: %v", disconnects)
	}
}

func TestKindSyncConfigKeepsOnlySSHEntries(t *testing.T) {
	f := newCLIFixture(t)
	seedKindDevice(t, f, "pc", "127.0.1.1", "", 22)
	seedKindDevice(t, f, "phone", "127.0.1.2", registry.KindADB, 5555)
	// Hand-corrupt managed file then run sync-config to ensure adb is excluded.
	if err := os.WriteFile(f.managedConfig, []byte("Host stale\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errS := f.run("sync-config"); code != 0 {
		t.Fatalf("sync-config failed: %s", errS)
	}
	frag := readManagedFragment(t, f)
	if !strings.Contains(frag, "Host pc\n") || strings.Contains(frag, "phone") || strings.Contains(frag, "stale") {
		t.Fatalf("sync-config fragment wrong: %s", frag)
	}
	// sync-config JSON device count semantics unchanged (len of all approved).
	code, out, _ := f.run("sync-config", "--json")
	if code != 0 || !strings.Contains(out, `"devices":2`) {
		t.Fatalf("sync-config --json devices count changed: %d %s", code, out)
	}
}

func TestKindRevokeSSHSkipsBestEffortADBDisconnect(t *testing.T) {
	for _, tc := range []struct {
		name string
		kind string
	}{
		{name: "explicit-ssh", kind: registry.KindSSH},
		{name: "legacy-omitted-kind", kind: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCLIFixture(t)
			seedKindDevice(t, f, "pcssh", "127.0.1.40", tc.kind, 22)
			adbCalls := 0
			revokeSlots := []string{}
			o := f.opts()
			o.ADBBin = fakeADBExecutable(t) // adb binary present: guard must be by kind, not by missing adb
			o.ActiveRevoke = func(slotIP string) error {
				revokeSlots = append(revokeSlots, slotIP)
				return nil
			}
			o.RunADB = func(ctx context.Context, argv, env []string, stdout, stderr io.Writer) (int, error) {
				adbCalls++
				return 0, nil
			}
			code, _, errS := kindRunCLI(f, o, "revoke", "pcssh")
			if code != 0 {
				t.Fatalf("revoke ssh device failed: code=%d err=%s", code, errS)
			}
			if adbCalls != 0 {
				t.Fatalf("revoke kind=ssh must not invoke RunADB/adb disconnect, got %d calls", adbCalls)
			}
			if len(revokeSlots) != 1 || revokeSlots[0] != "127.0.1.40" {
				t.Fatalf("ActiveRevoke slots wrong: %v", revokeSlots)
			}
			if strings.Contains(errS, "adb disconnect") {
				t.Fatalf("unexpected adb disconnect warning on ssh revoke: %s", errS)
			}
		})
	}
}

func TestKindStatusHelpMentionsADBUsesTCPOnly(t *testing.T) {
	f := newCLIFixture(t)
	code, out, errS := kindRunCLI(f, f.opts(), "status", "-h")
	if code != contract.ExitOK {
		t.Fatalf("status -h exit=%d (want %d), err=%s", code, contract.ExitOK, errS)
	}
	if !strings.Contains(out, "Usage: revssh status") || !strings.Contains(out, "kind=adb uses TCP only") {
		t.Fatalf("status -h usage missing kind=adb TCP note:\n%s", out)
	}
}

func TestKindSetKindADBVisitedKeepsTargetPort(t *testing.T) {
	f := newCLIFixture(t)
	_, d := approveKindDevice(t, f, "pc", "--target-port", "2222") // ssh with non-default target_port
	if d.TargetPort != 2222 {
		t.Fatalf("seed target_port=%d", d.TargetPort)
	}
	// set --kind adb without --target-port must respect visited["target-port"] and keep 2222.
	if code, _, errS := f.run("set", "pc", "--kind", "adb"); code != 0 {
		t.Fatalf("set --kind adb failed: %s", errS)
	}
	got := loadOneKindDevice(t, f, "pc")
	if got.Kind != registry.KindADB || got.TargetPort != 2222 {
		t.Fatalf("set --kind adb silently changed unvisited target_port: Kind=%s TargetPort=%d", got.Kind, got.TargetPort)
	}
	// Explicit --target-port still updates it.
	if code, _, errS := f.run("set", "pc", "--target-port", "15555"); code != 0 {
		t.Fatalf("set --target-port failed: %s", errS)
	}
	got = loadOneKindDevice(t, f, "pc")
	if got.Kind != registry.KindADB || got.TargetPort != 15555 {
		t.Fatalf("explicit set --target-port failed: %+v", got)
	}
}
