package client

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func testOptions(t *testing.T) commonOptions {
	t.Helper()
	o := defaultCommonOptions()
	o.host = "example.test"
	o.port = 2222
	o.user = "tunnel-r"
	o.keyPath = filepath.Join(t.TempDir(), "dir with space", "device key")
	o.fleetKeyPath = filepath.Join(t.TempDir(), "dir with space", "fleet key")
	o.knownHostsPath = filepath.Join(t.TempDir(), "known hosts file")
	return o
}

func TestBuildEnrollArgs(t *testing.T) {
	o := testOptions(t)
	const pub = "AAAAC3NzaC1lZDI1NTE5AAAAILkovDsxLwDOFN7UYMKsmJgS6xe81cQRuf3siwf/UHbJ"
	args := buildEnrollArgs(o, o.fleetKeyPath, pub)
	if got := argAfter(args, "-i"); got != o.fleetKeyPath {
		t.Fatalf("-i = %q, want fleet key with spaces %q", got, o.fleetKeyPath)
	}
	if !containsArg(args, "IdentitiesOnly=yes") || !containsArg(args, "BatchMode=yes") {
		t.Fatalf("missing required options: %#v", args)
	}
	wantOpts := map[string]bool{
		"IdentitiesOnly=yes":                     false,
		"BatchMode=yes":                          false,
		"StrictHostKeyChecking=yes":              false,
		"UserKnownHostsFile=" + o.knownHostsPath: false,
	}
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-o" {
			if _, ok := wantOpts[args[i+1]]; ok {
				wantOpts[args[i+1]] = true
			}
		}
	}
	for k, seen := range wantOpts {
		if !seen {
			t.Errorf("missing -o %s in %#v", k, args)
		}
	}
	if got := argAfter(args, "-p"); got != "2222" {
		t.Errorf("-p = %q, want 2222", got)
	}
	if args[len(args)-2] != "tunnel-r@example.test" {
		t.Errorf("destination = %q", args[len(args)-2])
	}
	if args[len(args)-1] != "enroll ssh-ed25519 "+pub {
		t.Errorf("command = %q", args[len(args)-1])
	}
	for _, a := range args {
		if strings.Contains(a, "StrictHostKeyChecking=no") {
			t.Fatalf("forbidden StrictHostKeyChecking=no in %#v", args)
		}
	}

	o.acceptNewHostKey = true
	args2 := buildEnrollArgs(o, o.fleetKeyPath, pub)
	if !containsArg(args2, "StrictHostKeyChecking=accept-new") {
		t.Fatalf("accept-new not set: %#v", args2)
	}
}

func TestBuildGetSlotArgs(t *testing.T) {
	o := testOptions(t)
	args := buildGetSlotArgs(o, o.keyPath)
	if args[0] != "-T" {
		t.Errorf("first arg = %q, want -T", args[0])
	}
	if !containsArg(args, "get-slot") {
		t.Errorf("missing get-slot in %#v", args)
	}
	if got := argAfter(args, "-i"); got != o.keyPath {
		t.Errorf("-i = %q, want %q", got, o.keyPath)
	}
	for _, a := range args {
		if strings.Contains(a, "StrictHostKeyChecking=no") {
			t.Fatalf("forbidden StrictHostKeyChecking=no in %#v", args)
		}
		if a == "-N" || a == "-R" {
			t.Fatalf("get-slot must not open a tunnel: %#v", args)
		}
	}
}

func TestBuildTunnelArgs(t *testing.T) {
	o := testOptions(t)
	args := buildTunnelArgs(o, o.keyPath, "127.0.1.7:2222", "127.0.0.1:22")
	if len(args) < 2 || args[0] != "-N" || args[1] != "-R" {
		t.Fatalf("tunnel must start with -N -R: %#v", args)
	}
	if args[2] != "127.0.1.7:2222:127.0.0.1:22" {
		t.Errorf("-R spec = %q", args[2])
	}
	for _, want := range []string{
		"ExitOnForwardFailure=yes",
		"ServerAliveInterval=15",
		"ServerAliveCountMax=3",
		"BatchMode=yes",
		"IdentitiesOnly=yes",
		"ConnectTimeout=10",
		"StrictHostKeyChecking=yes",
		"UserKnownHostsFile=" + o.knownHostsPath,
	} {
		if !containsArg(args, want) {
			t.Errorf("missing option %q in %#v", want, args)
		}
	}
	if got := argAfter(args, "-i"); got != o.keyPath {
		t.Errorf("-i = %q, want %q", got, o.keyPath)
	}
	if got := argAfter(args, "-p"); got != "2222" {
		t.Errorf("-p = %q, want 2222", got)
	}
	if args[len(args)-1] != "tunnel-r@example.test" {
		t.Errorf("destination = %q", args[len(args)-1])
	}
	for _, a := range args {
		if strings.Contains(a, "StrictHostKeyChecking=no") {
			t.Fatalf("forbidden StrictHostKeyChecking=no in %#v", args)
		}
	}

	// Local target for Termux must also be preserved exactly.
	args2 := buildTunnelArgs(o, o.keyPath, "127.0.1.7:2222", "127.0.0.1:8022")
	if args2[2] != "127.0.1.7:2222:127.0.0.1:8022" {
		t.Errorf("-R termux spec = %q", args2[2])
	}
}

func TestResolveSSHOverrideWithSpaces(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "dir with space")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "ssh with space.exe")
	if err := os.WriteFile(exe, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := resolveSSHPath(exe)
	if err != nil {
		t.Fatalf("resolveSSHPath: %v", err)
	}
	want, _ := filepath.Abs(exe)
	if got != want {
		t.Fatalf("resolved %q, want %q", got, want)
	}
}

func TestResolveSSHDefaultWindowsNativePreference(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-specific System32 preference test")
	}
	got, err := resolveSSHPath("")
	if err != nil {
		t.Fatalf("resolveSSHPath: %v", err)
	}
	lower := strings.ToLower(got)
	root := strings.ToLower(os.Getenv("SystemRoot"))
	if root == "" {
		root = `c:\windows`
	}
	native := root + `\system32\openssh\ssh.exe`
	if fileExistsRegular(native) {
		if lower != native {
			t.Fatalf("resolved %q, want native %q", got, native)
		}
	} else if !strings.Contains(lower, "ssh.exe") {
		t.Fatalf("unexpected fallback ssh path %q", got)
	}
}

func TestResolveSSHToolsWithMockVersion(t *testing.T) {
	helper := helperBinary(t)
	o := testOptions(t)
	o.sshBin = helper
	o.sshKeygenBin = helper
	tools, err := resolveSSHTools(context.Background(), o)
	if err != nil {
		t.Fatalf("resolveSSHTools: %v", err)
	}
	if tools.SSHPath != helper || tools.KeygenPath != helper {
		t.Fatalf("tools paths = %+v", tools)
	}
	if !strings.Contains(tools.SSHVersion, "OpenSSH_mock") {
		t.Fatalf("version = %q", tools.SSHVersion)
	}
}
