package sshconfig

import (
	"bytes"
	"os"
	"path/filepath"
	"revssh/internal/registry"
	"strings"
	"testing"
)

func sampleDevices() []registry.Device {
	return []registry.Device{
		{
			Alias: "phone", Slot: "127.0.1.2", Port: 2222, TargetPort: 8022,
			SSHUser: "u0_a123", Tags: []string{"mobile"}, State: registry.StateApproved,
		},
		{
			Alias: "pc", Slot: "127.0.1.1", Port: 2222, TargetPort: 22,
			SSHUser: "Administrator", IdentityFile: "/root/.ssh/pc_key",
			State: registry.StateApproved,
		},
	}
}

func TestRenderGoldenSortedAndFormat(t *testing.T) {
	devs := sampleDevices()
	got, err := Render(devs)
	if err != nil {
		t.Fatal(err)
	}
	want := `# Managed by revssh, DO NOT EDIT
Host pc
    HostName 127.0.1.1
    Port 2222
    HostKeyAlias revssh-pc
    StrictHostKeyChecking accept-new
    ServerAliveInterval 30
    ConnectTimeout 5
    User Administrator
    IdentityFile /root/.ssh/pc_key
Host phone
    HostName 127.0.1.2
    Port 2222
    HostKeyAlias revssh-phone
    StrictHostKeyChecking accept-new
    ServerAliveInterval 30
    ConnectTimeout 5
    User u0_a123
`
	if string(got) != want {
		t.Fatalf("render mismatch:\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
	if bytes.HasPrefix(got, []byte{0xEF, 0xBB, 0xBF}) || strings.Contains(string(got), "\r") {
		t.Fatal("output contains BOM or CR")
	}
	// Input slice must not be mutated (sorting on copy).
	if devs[0].Alias != "phone" {
		t.Fatal("Render mutated caller slice order")
	}

	// Empty options omitted.
	minimal := []registry.Device{{Alias: "bare", Slot: "127.0.1.9", Port: 2222, TargetPort: 22, State: registry.StateApproved}}
	out, err := Render(minimal)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "User ") || strings.Contains(string(out), "IdentityFile") {
		t.Fatalf("empty optional fields should be omitted:\n%s", out)
	}

	// Empty devices list -> header only (valid ssh config).
	emptyOut, err := Render(nil)
	if err != nil || string(emptyOut) != HeaderLine+"\n" {
		t.Fatalf("empty render = %q, err=%v", emptyOut, err)
	}
}

func TestRenderInjectionRejectionRedAnchors(t *testing.T) {
	badDevices := []registry.Device{
		{Alias: "pc\nProxyJump evil", Slot: "127.0.1.1", Port: 2222, State: registry.StateApproved},
		{Alias: "bad alias", Slot: "127.0.1.1", Port: 2222, State: registry.StateApproved},
		{Alias: "pc", Slot: "0.0.0.0", Port: 2222, State: registry.StateApproved},
		{Alias: "pc", Slot: "127.0.1.1", Port: 2223, State: registry.StateApproved},
		{Alias: "pc", Slot: "127.0.1.1", Port: 2222, SSHUser: "root\n    User evil", State: registry.StateApproved},
		{Alias: "pc", Slot: "127.0.1.1", Port: 2222, SSHUser: "user with space", State: registry.StateApproved},
		{Alias: "pc", Slot: "127.0.1.1", Port: 2222, IdentityFile: "/k\nProxyCommand touch /tmp/pwn", State: registry.StateApproved},
		{Alias: "pc", Slot: "127.0.1.1", Port: 2222, IdentityFile: `a"b`, State: registry.StateApproved},
	}
	for i, d := range badDevices {
		out, err := Render([]registry.Device{d})
		if err == nil {
			t.Fatalf("case %d: injection/malformed device was rendered:\n%s", i, out)
		}
	}
}

func TestHasIncludeVariants(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	mainPath := filepath.Join(home, ".ssh", "config")
	managed := filepath.Join(home, ".ssh", "config.d", "revssh.conf")

	cases := []struct {
		name  string
		input string
		want  bool
	}{
		{"exact tilde", "Include ~/.ssh/config.d/revssh.conf\nHost *\n", true},
		{"case insensitive include", "include ~/.ssh/config.d/revssh.conf\n", true},
		{"glob config.d", "Include ~/.ssh/config.d/*.conf\n", true},
		{"glob star", "Include ~/.ssh/config.d/*\n", true},
		{"absolute", "Include " + filepath.ToSlash(managed) + "\n", true},
		{"leading whitespace", "   Include   ~/.ssh/config.d/revssh.conf\n", true},
		{"commented out", "#Include ~/.ssh/config.d/revssh.conf\n", false},
		{"unrelated include", "Include /etc/ssh/other.conf\n", false},
		{"no include", "Host *\n    User root\n", false},
		{"inline after hash", "Host *\n#  Include ~/.ssh/config.d/revssh.conf\n", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := HasInclude(mainPath, managed, []byte(tc.input)); got != tc.want {
				t.Fatalf("HasInclude(%q) = %v, want %v", tc.input, got, tc.want)
			}
		})
	}
}

func TestSyncManagedPreservesMainAndOnFailureKeepsOld(t *testing.T) {
	dir := t.TempDir()
	mainPath := filepath.Join(dir, "config")
	managed := filepath.Join(dir, "config.d", "revssh.conf")
	mainContent := "Include ~/.ssh/config.d/revssh.conf\nHost existing-user-host\n    User nobody\nHost pc\n    HostName 10.0.0.1\n"
	if err := os.WriteFile(mainPath, []byte(mainContent), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	// Home for ~/.ssh expansion is dir -> managed path should be under dir/.ssh/config.d.
	managed = filepath.Join(dir, ".ssh", "config.d", "revssh.conf")

	warns, err := SyncManaged(mainPath, managed, sampleDevices())
	if err != nil {
		t.Fatalf("SyncManaged failed: %v", err)
	}
	foundConflict := false
	for _, w := range warns {
		if strings.Contains(w, `"pc"`) {
			foundConflict = true
		}
	}
	if !foundConflict {
		t.Fatalf("expected same-name Host conflict warning for pc, got %v", warns)
	}

	// Main config byte-for-byte unchanged.
	afterMain, _ := os.ReadFile(mainPath)
	if string(afterMain) != mainContent {
		t.Fatalf("main config was modified!\n%s", afterMain)
	}

	// Capture managed bytes + mode; verify preservation across updates and on failures.
	mBefore, _ := os.ReadFile(managed)
	stBefore, _ := os.Stat(managed)
	if len(mBefore) == 0 {
		t.Fatal("managed file empty")
	}

	// Failure 1: missing Include in main config -> error, managed unchanged.
	badMain := filepath.Join(dir, "config-no-include")
	_ = os.WriteFile(badMain, []byte("Host *\n"), 0600)
	if _, err := SyncManaged(badMain, managed, sampleDevices()); err == nil {
		t.Fatal("SyncManaged succeeded without Include (expected fail-closed error)")
	}
	mAfterFail1, _ := os.ReadFile(managed)
	if !bytes.Equal(mAfterFail1, mBefore) {
		t.Fatal("managed file changed on missing-Include failure")
	}

	// Failure 2: main config missing entirely -> error, managed unchanged.
	if _, err := SyncManaged(filepath.Join(dir, "does-not-exist"), managed, sampleDevices()); err == nil {
		t.Fatal("SyncManaged succeeded when main config missing")
	}
	mAfterFail2, _ := os.ReadFile(managed)
	if !bytes.Equal(mAfterFail2, mBefore) {
		t.Fatal("managed file changed when main missing")
	}

	// Failure 3: render injection via invalid device -> error, managed unchanged.
	badDev := sampleDevices()
	badDev[0].SSHUser = "bad\nHost hack"
	if _, err := SyncManaged(mainPath, managed, badDev); err == nil {
		t.Fatal("SyncManaged succeeded on render failure injection")
	}
	mAfterFail3, _ := os.ReadFile(managed)
	if !bytes.Equal(mAfterFail3, mBefore) {
		t.Fatal("managed file changed on render failure")
	}

	stAfter, _ := os.Stat(managed)
	if stBefore.Mode().Perm() != stAfter.Mode().Perm() {
		t.Fatalf("managed file permission changed: %v -> %v", stBefore.Mode().Perm(), stAfter.Mode().Perm())
	}

	// Host * only must NOT trigger false same-name conflict warning.
	starMain := filepath.Join(dir, "star-config")
	_ = os.WriteFile(starMain, []byte("Include ~/.ssh/config.d/revssh.conf\nHost *\n"), 0600)
	wStar, err := SyncManaged(starMain, managed, sampleDevices())
	if err != nil || len(wStar) != 0 {
		t.Fatalf("Host * should not produce same-name conflict warnings: %v %v", wStar, err)
	}
}
