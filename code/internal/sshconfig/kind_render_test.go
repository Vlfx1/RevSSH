package sshconfig

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"revssh/internal/registry"
)

const goldenPCOnly = `# Managed by revssh, DO NOT EDIT
Host pc
    HostName 127.0.1.1
    Port 2222
    HostKeyAlias revssh-pc
    StrictHostKeyChecking accept-new
    ServerAliveInterval 30
    ConnectTimeout 5
    User Administrator
    IdentityFile /root/.ssh/pc_key
`

func goldenPCDevice() registry.Device {
	return registry.Device{
		Alias: "pc", Slot: "127.0.1.1", Port: 2222, TargetPort: 22,
		SSHUser: "Administrator", IdentityFile: "/root/.ssh/pc_key",
		State: registry.StateApproved,
	}
}

func TestRenderKindADBSeparatedAndGoldenPCByteIdentical(t *testing.T) {
	pc := goldenPCDevice()
	onlyPC, err := Render([]registry.Device{pc})
	if err != nil {
		t.Fatal(err)
	}
	if string(onlyPC) != goldenPCOnly {
		t.Fatalf("single pc render golden mismatch:\ngot:\n%s\nwant:\n%s", onlyPC, goldenPCOnly)
	}

	// Same pc with explicit Kind="ssh" plus two kind=adb devices -> exact same bytes.
	pcExplicit := pc
	pcExplicit.Kind = registry.KindSSH
	adb1 := registry.Device{
		Alias: "phone", Kind: registry.KindADB, Slot: "127.0.1.2", Port: 2222, TargetPort: 5555,
		State: registry.StateApproved, Tags: []string{"mobile"},
	}
	adb2 := registry.Device{
		Alias: "pad", Kind: registry.KindADB, Slot: "127.0.1.3", Port: 2222, TargetPort: 43210,
		State: registry.StateApproved,
	}
	mixed, err := Render([]registry.Device{adb2, pcExplicit, adb1})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(mixed, []byte(goldenPCOnly)) {
		t.Fatalf("mixed kind render differs from pc golden bytes:\ngot:\n%s\nwant:\n%s", mixed, goldenPCOnly)
	}
}

func TestRenderExplicitKindSSHEquivalentToLegacyOmittedKind(t *testing.T) {
	d := goldenPCDevice()
	legacy, err := Render([]registry.Device{d})
	if err != nil {
		t.Fatal(err)
	}
	d.Kind = registry.KindSSH
	explicit, err := Render([]registry.Device{d})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(legacy, explicit) {
		t.Fatalf("Kind ssh vs omitted kind render differs:\n%s\n%s", legacy, explicit)
	}
}

func TestRenderOnlySSHDevicesSortedAmongADBAliases(t *testing.T) {
	mk := func(alias, slot, kind string) registry.Device {
		return registry.Device{Alias: alias, Slot: slot, Port: 2222, TargetPort: 22, State: registry.StateApproved, Kind: kind}
	}
	out, err := Render([]registry.Device{
		mk("zeta", "127.0.1.9", registry.KindSSH),
		mk("beta-phone", "127.0.1.50", registry.KindADB),
		mk("alpha", "127.0.1.8", registry.KindSSH),
	})
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	ia, iz := strings.Index(s, "Host alpha\n"), strings.Index(s, "Host zeta\n")
	if ia < 0 || iz < 0 || ia > iz {
		t.Fatalf("ssh aliases not sorted correctly: %s", s)
	}
	if strings.Contains(s, "beta-phone") || strings.Contains(s, "127.0.1.50") {
		t.Fatalf("adb device leaked into rendered ssh config: %s", s)
	}
}

func TestFindHostConflictsSkipsKindADBAndWarnsForSSHControl(t *testing.T) {
	mainRaw := []byte("Include ~/.ssh/config.d/revssh.conf\nHost phone\n    HostName 192.0.2.10\nHost PC\n")
	adbPhone := registry.Device{Alias: "phone", Kind: registry.KindADB, Slot: "127.0.1.2", Port: 2222, TargetPort: 5555, State: registry.StateApproved}
	sshPC := goldenPCDevice()

	warns := findHostConflicts("/tmp/main_config", mainRaw, []registry.Device{adbPhone, sshPC})
	for _, w := range warns {
		if strings.Contains(strings.ToLower(w), `"phone"`) {
			t.Fatalf("adb device alias produced false host conflict warning: %s", w)
		}
	}
	// pc matches `Host PC` case-insensitively -> ssh still warns (control proves test is not vacuous).
	foundPC := false
	for _, w := range warns {
		if strings.Contains(strings.ToLower(w), `"pc"`) {
			foundPC = true
		}
	}
	if !foundPC {
		t.Fatalf("ssh pc conflict control warning missing: %v", warns)
	}

	// Red-anchor sensitivity check: flipping phone to ssh (and removing conflict
	// for PC from input) MUST produce the warning that adb suppression hid.
	if w2 := findHostConflicts("/tmp/main_config", mainRaw, []registry.Device{func() registry.Device { d := adbPhone; d.Kind = registry.KindSSH; return d }()}); len(w2) != 1 {
		t.Fatalf("control with kind=ssh phone must warn exactly once, got %v", w2)
	}
}

func TestSyncManagedOnlyADBWritesHeaderOnlyAndCleanWarnings(t *testing.T) {
	dir := t.TempDir()
	mainP := filepath.Join(dir, "config")
	managedP := filepath.Join(dir, "config.d", "revssh.conf")
	mainBody := []byte("Include " + filepath.ToSlash(managedP) + "\nHost phone\n")
	if err := os.MkdirAll(filepath.Dir(mainP), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mainP, mainBody, 0o600); err != nil {
		t.Fatal(err)
	}
	devs := []registry.Device{{
		Alias: "phone", Kind: registry.KindADB, Slot: "127.0.1.2", Port: 2222, TargetPort: 5555, State: registry.StateApproved,
	}}
	warns, err := SyncManaged(mainP, managedP, devs)
	if err != nil {
		t.Fatalf("SyncManaged with only adb failed: %v", err)
	}
	if len(warns) != 0 {
		t.Fatalf("unexpected warnings for adb-only SyncManaged: %v", warns)
	}
	got, err := os.ReadFile(managedP)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != HeaderLine+"\n" {
		t.Fatalf("adb-only managed fragment = %q, want header only", got)
	}
	// Main config never modified.
	mainAfter, _ := os.ReadFile(mainP)
	if !bytes.Equal(mainAfter, mainBody) {
		t.Fatal("SyncManaged modified main ssh config")
	}
}

func TestRenderNeverEmitsUnknownKindIntoSSHConfig(t *testing.T) {
	// Render is fail-safe for ssh_config: any non-ssh effective kind is omitted,
	// while registry.ValidateDeviceFields separately rejects invalid kinds.
	d := registry.Device{Alias: "weird", Kind: "http", Slot: "127.0.1.20", Port: 2222, TargetPort: 22, State: registry.StateApproved}
	out, err := Render([]registry.Device{d})
	if err != nil {
		t.Fatalf("Render returned error on non-ssh kind: %v", err)
	}
	if strings.Contains(string(out), "weird") {
		t.Fatalf("non-ssh kind rendered into ssh config: %s", out)
	}
	if err := registry.ValidateDeviceFields(d); err == nil {
		t.Fatal("ValidateDeviceFields should reject kind=http")
	}
}
