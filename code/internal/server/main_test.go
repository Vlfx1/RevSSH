package server

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"revssh/internal/contract"
	"revssh/internal/registry"
)

// captureMainOutput captures real process os.Stdout/os.Stderr written by Main
// (including gate.RunShell / gate.RunAKC / RunServer defaults). No t.Parallel in
// package tests, so swapping process streams is serialized and race-free.
func captureMainOutput(t *testing.T, fn func() int) (int, string, string) {
	t.Helper()
	oldOut, oldErr := os.Stdout, os.Stderr
	rOut, wOut, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe stdout: %v", err)
	}
	rErr, wErr, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe stderr: %v", err)
	}
	os.Stdout, os.Stderr = wOut, wErr
	outCh := make(chan string, 1)
	errCh := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(rOut)
		outCh <- string(b)
	}()
	go func() {
		b, _ := io.ReadAll(rErr)
		errCh <- string(b)
	}()

	defer func() {
		os.Stdout, os.Stderr = oldOut, oldErr
		_ = rOut.Close()
		_ = rErr.Close()
		_ = wOut.Close()
		_ = wErr.Close()
	}()

	code := fn()
	_ = wOut.Close()
	_ = wErr.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	return code, <-outCh, <-errCh
}

func TestServerMainShellRoutingAndExactStderr(t *testing.T) {
	// Positive: argv0 = revssh-shell -c get-slot with allowed SSH_ORIGINAL_COMMAND
	// (hermetic: get-slot static path reads no files).
	t.Setenv("SSH_ORIGINAL_COMMAND", "get-slot")
	for _, argv0 := range []string{"/usr/local/libexec/revssh-shell", "revssh-shell", "revssh-shell.exe", filepath.Join("C:", "x", "revssh-shell.exe")} {
		code, out, errS := captureMainOutput(t, func() int {
			return Main([]string{argv0, "-c", "revssh-gate get-slot 127.0.1.7:2222"})
		})
		if code != contract.ExitOK || out != "127.0.1.7:2222\n" || errS != "" {
			t.Fatalf("Main(%q -c get-slot) = code %d, out %q, err %q", argv0, code, out, errS)
		}
	}

	// Positive forced command args[2] with SSH_ORIGINAL_COMMAND=="revssh-gate get-slot ..." also allowed? Frozen rule: orig=="" or "get-slot".
	t.Setenv("SSH_ORIGINAL_COMMAND", "")
	code, out, errS := captureMainOutput(t, func() int {
		return Main([]string{"/usr/local/libexec/revssh-shell", "-c", "revssh-gate get-slot 127.0.1.254:2222"})
	})
	if code != contract.ExitOK || out != "127.0.1.254:2222\n" || errS != "" {
		t.Fatalf("Main empty orig get-slot = %d, %q, %q", code, out, errS)
	}

	// Negative: exact stderr must be "revssh-shell: command denied\n".
	t.Setenv("SSH_ORIGINAL_COMMAND", "id")
	negCases := [][]string{
		{"/usr/local/libexec/revssh-shell", "-c", "id"},
		{"/usr/local/libexec/revssh-shell", "ls"},
		{"/usr/local/libexec/revssh-shell"},
		{"/usr/local/libexec/revssh-shell", "-c"},
		{"/usr/local/libexec/revssh-shell", "client", "run"}, // shell argv0 wins over client token
	}
	for _, argv := range negCases {
		code, out, errOut := captureMainOutput(t, func() int { return Main(argv) })
		if code != contract.ExitError {
			t.Fatalf("Main(%v) code = %d, want ExitError(1)", argv, code)
		}
		if out != "" {
			t.Fatalf("Main(%v) unexpected stdout: %q", argv, out)
		}
		if errOut != "revssh-shell: command denied\n" {
			t.Fatalf("Main(%v) stderr = %q, want exact %q", argv, errOut, "revssh-shell: command denied\n")
		}
	}

	// Enroll forced command reaches gate runEnroll (rejected at parse stage before touching spool).
	t.Setenv("SSH_ORIGINAL_COMMAND", "not-a-valid-enroll-command")
	codeE, outE, errOutE := captureMainOutput(t, func() int {
		return Main([]string{"/usr/local/libexec/revssh-shell", "-c", "revssh-gate enroll"})
	})
	if codeE != contract.ExitError || outE != "" || errOutE != "revssh-shell: invalid enroll command\n" {
		t.Fatalf("Main shell enroll routing = %d, %q, %q", codeE, outE, errOutE)
	}
}

func TestServerMainAKCRoutingHermetic(t *testing.T) {
	// akc always returns ExitOK(0) with empty output on malformed/unmatched
	// inputs, whereas server management CLI returns ExitUsage(2) on "akc".
	// Wrong user rejects before touching disk -> hermetic on any host.
	t.Setenv("SSH_ORIGINAL_COMMAND", "")
	cases := [][]string{
		{"/usr/local/bin/revssh", "akc"},
		{"/usr/local/bin/revssh", "akc", "wrong-user", "SHA256:bad", "ssh-ed25519", "bad"},
		{"/usr/local/bin/revssh", "akc", "tunnel-r", "SHA256:bad", "ssh-ed25519", "not-base64"},
	}
	for _, argv := range cases {
		code, out, errOut := captureMainOutput(t, func() int { return Main(argv) })
		if code != contract.ExitOK || out != "" || errOut != "" {
			t.Fatalf("Main akc %v = code %d out %q err %q, want 0/empty/empty", argv, code, out, errOut)
		}
	}
}

func TestServerMainClientMigrationAndManagement(t *testing.T) {
	for _, argv := range [][]string{
		{"/usr/local/bin/revssh", "client"},
		{"/usr/local/bin/revssh", "client", "run", "--host", "example.test"},
		{"/usr/local/bin/revssh", "client", "init"},
	} {
		code, out, errOut := captureMainOutput(t, func() int { return Main(argv) })
		if code != contract.ExitUsage {
			t.Fatalf("Main(%v) code = %d, want ExitUsage(2)", argv, code)
		}
		if out != "" {
			t.Fatalf("Main(%v) wrote stdout: %q", argv, out)
		}
		if !strings.Contains(errOut, "revssh-client") || !strings.Contains(errOut, "client") {
			t.Fatalf("Main(%v) missing revssh-client migration hint: %q", argv, errOut)
		}
	}

	// Empty argv slice -> ExitUsage.
	code, _, errOut := captureMainOutput(t, func() int { return Main(nil) })
	if code != contract.ExitUsage || !strings.Contains(errOut, "revssh") {
		t.Fatalf("Main(nil) = %d, %q", code, errOut)
	}

	// Management subcommand passthrough: help on stdout exit 0; unknown exit 2.
	code, out, errOut := captureMainOutput(t, func() int { return Main([]string{"revssh", "help"}) })
	if code != contract.ExitOK || !strings.Contains(out, "Usage: revssh") || errOut != "" {
		t.Fatalf("Main revssh help = %d, out %q, err %q", code, out, errOut)
	}

	code, _, errOut = captureMainOutput(t, func() int { return Main([]string{"revssh", "no-such-server-cmd"}) })
	if code != contract.ExitUsage || !strings.Contains(errOut, "unknown subcommand") {
		t.Fatalf("Main unknown server sub = %d, err %q", code, errOut)
	}

	// Full os.Args (args[0] retained, subcommand at args[1]) management call.
	regP := filepath.Join(t.TempDir(), "reg.json")
	code, out, errOut = captureMainOutput(t, func() int {
		return Main([]string{"/usr/local/bin/revssh", "ls", "--registry", regP, "--json"})
	})
	if code != contract.ExitOK || errOut != "" {
		t.Fatalf("Main revssh ls --registry ... = %d, out %q, err %q", code, out, errOut)
	}
}

func TestServerParseSubFlagsConfigOptionalPaths(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfgSSH := filepath.Join(dir, "custom_ssh_config")
	cfgManaged := filepath.Join(dir, "custom_managed", "revssh.conf")
	writeMap := func(m map[string]any) {
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeMap(map[string]any{
		"fleet_pubkeys":           []string{},
		"ssh_config_path":         cfgSSH,
		"managed_ssh_config_path": cfgManaged,
	})

	o := (Options{Paths: registry.Paths{Config: cfgPath, Registry: filepath.Join(dir, "reg.json")}}).withDefaults()
	runParse := func(args []string, opts Options) (cliEnv, int) {
		fs, cf := newCLIFlags("ls", opts)
		return parseSubFlags(fs, cf, args, opts, "")
	}

	env, code := runParse([]string{"--config", cfgPath}, o)
	if code != -1 {
		t.Fatalf("parseSubFlags failed with code %d", code)
	}
	if env.sshMain != cfgSSH || env.sshManaged != cfgManaged {
		t.Fatalf("config optional SSH paths not applied: main=%q want %q, managed=%q want %q", env.sshMain, cfgSSH, env.sshManaged, cfgManaged)
	}

	// Explicit CLI flags override config.json.
	explicitMain := filepath.Join(dir, "flag_main")
	explicitManaged := filepath.Join(dir, "flag_managed.conf")
	envFlag, code := runParse([]string{
		"--config", cfgPath, "--ssh-config", explicitMain, "--managed-ssh-config", explicitManaged,
	}, o)
	if code != -1 || envFlag.sshMain != explicitMain || envFlag.sshManaged != explicitManaged {
		t.Fatalf("explicit flags did not win over config: main=%q managed=%q code=%d", envFlag.sshMain, envFlag.sshManaged, code)
	}

	// v0.1.0 config without optional fields keeps defaults untouched.
	writeMap(map[string]any{"fleet_pubkeys": []string{}})
	oLegacy := (Options{Paths: registry.Paths{Config: cfgPath, Registry: filepath.Join(dir, "reg.json")}, SSHConfig: "custom-default-ssh"}).withDefaults()
	envL, codeL := runParse([]string{"--config", cfgPath}, oLegacy)
	if codeL != -1 || envL.sshMain != "custom-default-ssh" {
		t.Fatalf("v0.1.0 config altered default ssh config path: %q code=%d", envL.sshMain, codeL)
	}
	wantManaged := filepath.Join(filepath.Dir(envL.sshMain), "config.d", "revssh.conf")
	if envL.sshManaged != wantManaged {
		t.Fatalf("default managed path derivation changed: got %q want %q", envL.sshManaged, wantManaged)
	}
}
