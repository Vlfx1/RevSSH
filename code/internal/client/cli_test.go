package client

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"revssh/internal/contract"
)

func captureCLI(t *testing.T) (*bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	oldOut, oldErr := cliOut, cliErr
	out := &bytes.Buffer{}
	errb := &bytes.Buffer{}
	cliOut, cliErr = out, errb
	t.Cleanup(func() {
		cliOut, cliErr = oldOut, oldErr
	})
	return out, errb
}

func TestClientCLIUsage(t *testing.T) {
	_, errb := captureCLI(t)
	if code := Main([]string{}); code != 2 {
		t.Fatalf("missing subcommand code = %d, want 2", code)
	}
	if !strings.Contains(errb.String(), "Usage:") {
		t.Fatalf("missing usage output: %q", errb.String())
	}
	out, _ := captureCLI(t)
	if code := Main([]string{"help"}); code != 0 {
		t.Fatalf("help code = %d, want 0", code)
	}
	if !strings.Contains(out.String(), "Commands:") {
		t.Fatalf("help output = %q", out.String())
	}
	_, errb = captureCLI(t)
	if code := Main([]string{"nope"}); code != 2 {
		t.Fatalf("unknown subcommand code = %d, want 2", code)
	}
	if !strings.Contains(errb.String(), "unknown subcommand") {
		t.Fatalf("unknown subcommand stderr = %q", errb.String())
	}
	_, _ = captureCLI(t)
	if code := Main([]string{"init", "--no-such-flag"}); code != 2 {
		t.Fatalf("bad flag code = %d, want 2", code)
	}
}

func TestClientCLIInitIdempotentAndProtected(t *testing.T) {
	sshPath, err := resolveSSHPath("")
	if err != nil {
		t.Skipf("native ssh unavailable: %v", err)
	}
	keygen, err := resolveKeygenPath("", sshPath)
	if err != nil {
		t.Skipf("native ssh-keygen unavailable: %v", err)
	}
	keyPath := filepath.Join(t.TempDir(), "key dir with space", "device key")
	out, errb := captureCLI(t)
	args := []string{"init", "--ssh-bin", sshPath, "--ssh-keygen-bin", keygen, "--key", keyPath}
	if code := Main(args); code != 0 {
		t.Fatalf("init code = %d, stderr=%s stdout=%s", code, errb.String(), out.String())
	}
	if !strings.Contains(out.String(), "created key:") || !strings.Contains(out.String(), "fingerprint: SHA256:") {
		t.Fatalf("init output = %q", out.String())
	}
	priv1, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read key: %v", err)
	}
	if _, err := os.Stat(keyPath + ".pub"); err != nil {
		t.Fatalf("pub key missing: %v", err)
	}

	out2, errb2 := captureCLI(t)
	if code := Main(args); code != 0 {
		t.Fatalf("second init code = %d, stderr=%s stdout=%s", code, errb2.String(), out2.String())
	}
	if !strings.Contains(out2.String(), "key already exists:") {
		t.Fatalf("second init output = %q", out2.String())
	}
	priv2, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(priv1, priv2) {
		t.Fatalf("init overwrote existing private key")
	}
	ok, detail, err := checkPrivateKeyProtection(keyPath, testOwnerSID(t))
	if err != nil || !ok {
		t.Fatalf("key protection check = %v, %q, %v", ok, detail, err)
	}

	// init with unexpected positional args is a usage error.
	_, _ = captureCLI(t)
	if code := Main([]string{"init", "extra"}); code != 2 {
		t.Fatalf("init extra arg code = %d, want 2", code)
	}
}

func setupEnrollFixture(t *testing.T) (helper, keyPath, fleetKey, knownHosts, logPath string) {
	t.Helper()
	helper = helperBinary(t)
	dir := filepath.Join(t.TempDir(), "dir with spaces")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	keyPath = filepath.Join(dir, "device key")
	if err := os.WriteFile(keyPath, []byte("dummy device private key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath+".pub", []byte("ssh-ed25519 "+testVectorPub+" device@test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fleetKey = filepath.Join(dir, "fleet key")
	if err := os.WriteFile(fleetKey, []byte("dummy fleet private key for mock ssh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	knownHosts = filepath.Join(dir, "known hosts")
	if err := os.WriteFile(knownHosts, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	logPath = filepath.Join(t.TempDir(), "mock.log")
	t.Setenv("REVSSH_MOCK_LOG", logPath)
	t.Setenv("REVSSH_MOCK_ENROLL_EXIT", "0")
	return
}

func TestClientCLIEnrollMockSSH(t *testing.T) {
	helper, keyPath, fleetKey, knownHosts, logPath := setupEnrollFixture(t)
	out, errb := captureCLI(t)
	args := []string{
		"enroll",
		"--ssh-bin", helper,
		"--ssh-keygen-bin", helper,
		"--host", "example.test",
		"--port", "2222",
		"--key", keyPath,
		"--fleet-key", fleetKey,
		"--known-hosts", knownHosts,
	}
	if code := Main(args); code != 0 {
		t.Fatalf("enroll code = %d, stderr=%s stdout=%s", code, errb.String(), out.String())
	}
	logs := readMockLog(t, logPath)
	if len(logs) != 1 {
		t.Fatalf("enroll invocations = %d, want 1", len(logs))
	}
	sshArgs := logs[0]
	if got := argAfter(sshArgs, "-i"); got != fleetKey {
		t.Fatalf("enroll -i = %q, want fleet key with spaces %q", got, fleetKey)
	}
	if !containsArg(sshArgs, "IdentitiesOnly=yes") || !containsArg(sshArgs, "BatchMode=yes") {
		t.Fatalf("missing safe options: %#v", sshArgs)
	}
	if !containsArg(sshArgs, "StrictHostKeyChecking=yes") {
		t.Fatalf("missing StrictHostKeyChecking=yes: %#v", sshArgs)
	}
	if !containsArg(sshArgs, "UserKnownHostsFile="+knownHosts) {
		t.Fatalf("known hosts path with spaces not preserved: %#v", sshArgs)
	}
	if got := argAfter(sshArgs, "-p"); got != "2222" {
		t.Fatalf("-p = %q", got)
	}
	if sshArgs[len(sshArgs)-2] != "tunnel-r@example.test" {
		t.Fatalf("destination = %q", sshArgs[len(sshArgs)-2])
	}
	if sshArgs[len(sshArgs)-1] != "enroll ssh-ed25519 "+testVectorPub {
		t.Fatalf("enroll command = %q", sshArgs[len(sshArgs)-1])
	}
	for _, a := range sshArgs {
		if strings.Contains(a, "StrictHostKeyChecking=no") {
			t.Fatalf("forbidden option in %#v", sshArgs)
		}
	}

	// Missing known_hosts without opt-in fails before invoking ssh.
	if err := os.Remove(knownHosts); err != nil {
		t.Fatal(err)
	}
	logPath2 := filepath.Join(t.TempDir(), "mock2.log")
	t.Setenv("REVSSH_MOCK_LOG", logPath2)
	_, errb = captureCLI(t)
	if code := Main(args); code != 1 {
		t.Fatalf("missing known_hosts code = %d, want 1", code)
	}
	if !strings.Contains(errb.String(), "--accept-new-host-key") {
		t.Fatalf("missing known_hosts error = %q", errb.String())
	}
	if _, err := os.Stat(logPath2); err == nil {
		t.Fatalf("ssh was invoked despite missing known_hosts")
	}

	// Explicit opt-in allows accept-new and creates the known_hosts parent.
	knownHosts = filepath.Join(t.TempDir(), "new dir", "known hosts")
	args2 := append([]string{}, args...)
	args2 = append(args2, "--accept-new-host-key")
	// replace --known-hosts value
	for i := 0; i+1 < len(args2); i++ {
		if args2[i] == "--known-hosts" {
			args2[i+1] = knownHosts
		}
	}
	out, errb = captureCLI(t)
	if code := Main(args2); code != 0 {
		t.Fatalf("accept-new enroll code = %d, stderr=%s stdout=%s", code, errb.String(), out.String())
	}
	logs2 := readMockLog(t, logPath2)
	if len(logs2) != 1 || !containsArg(logs2[0], "StrictHostKeyChecking=accept-new") {
		t.Fatalf("accept-new enroll args = %#v", logs2)
	}
	if st, err := os.Stat(filepath.Dir(knownHosts)); err != nil || !st.IsDir() {
		t.Fatalf("known_hosts parent was not created: %v", err)
	}

	// Non-zero ssh exit must fail the command and stream stderr.
	logPath3 := filepath.Join(t.TempDir(), "mock3.log")
	t.Setenv("REVSSH_MOCK_LOG", logPath3)
	t.Setenv("REVSSH_MOCK_ENROLL_EXIT", "255")
	t.Setenv("REVSSH_MOCK_ENROLL_STDERR", "Permission denied (publickey).\n")
	_, errb = captureCLI(t)
	if code := Main(args2); code != 1 {
		t.Fatalf("failing enroll code = %d, want 1", code)
	}
	if !strings.Contains(errb.String(), "Permission denied") {
		t.Fatalf("ssh stderr not surfaced: %q", errb.String())
	}
}

func TestClientCLIEnrollAutoGeneratesMissingKey(t *testing.T) {
	helper := helperBinary(t)
	dir := filepath.Join(t.TempDir(), "fresh device")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "keys", "device_ed25519")
	fleetKey := filepath.Join(dir, "fleet.key")
	knownHosts := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(fleetKey, []byte("dummy"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(knownHosts, []byte("example.test ssh-ed25519 "+testVectorPub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(t.TempDir(), "mock.log")
	t.Setenv("REVSSH_MOCK_LOG", logPath)
	t.Setenv("REVSSH_MOCK_ENROLL_EXIT", "0")
	out, errb := captureCLI(t)
	code := Main([]string{
		"enroll",
		"--ssh-bin", helper, "--ssh-keygen-bin", helper,
		"--host", "example.test", "--key", keyPath,
		"--fleet-key", fleetKey, "--known-hosts", knownHosts,
	})
	if code != 0 {
		t.Fatalf("auto-generating enroll code = %d, stderr=%s stdout=%s", code, errb.String(), out.String())
	}
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("device private key was not generated: %v", err)
	}
	if _, err := os.Stat(keyPath + ".pub"); err != nil {
		t.Fatalf("device public key was not generated: %v", err)
	}
	logs := readMockLog(t, logPath)
	foundEnroll := false
	for _, sshArgs := range logs {
		for _, a := range sshArgs {
			if strings.HasPrefix(a, "enroll ssh-ed25519 ") {
				foundEnroll = true
			}
		}
	}
	if !foundEnroll {
		t.Fatalf("enroll command not invoked after key generation: %#v", logs)
	}
}

func TestClientCLIEnrollMissingPub(t *testing.T) {
	helper := helperBinary(t)
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "device key")
	fleetKey := filepath.Join(dir, "fleet")
	knownHosts := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(keyPath, []byte("dummy private key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(fleetKey, []byte("dummy"), 0o600)
	_ = os.WriteFile(knownHosts, []byte(""), 0o600)
	logPath := filepath.Join(t.TempDir(), "mock.log")
	t.Setenv("REVSSH_MOCK_LOG", logPath)
	out, errb := captureCLI(t)
	code := Main([]string{
		"enroll",
		"--ssh-bin", helper, "--ssh-keygen-bin", helper,
		"--host", "example.test", "--key", keyPath,
		"--fleet-key", fleetKey, "--known-hosts", knownHosts,
	})
	if code != 0 {
		t.Fatalf("missing pub enroll code = %d, stderr=%s stdout=%s", code, errb.String(), out.String())
	}
	pub, err := readPublicKeyFile(keyPath + ".pub")
	if err != nil {
		t.Fatalf("derived public key unreadable: %v", err)
	}
	if pub.Base64 != testVectorPub {
		t.Fatalf("derived public key = %q, want test vector", pub.Base64)
	}
	logs := readMockLog(t, logPath)
	found := false
	for _, args := range logs {
		for _, a := range args {
			if a == "enroll ssh-ed25519 "+testVectorPub {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("derived pub key not used for enroll: %#v", logs)
	}
}

func setupDoctorFixture(t *testing.T) (helper, keyPath, knownHosts string) {
	t.Helper()
	helper = helperBinary(t)
	dir := filepath.Join(t.TempDir(), "doctor dir")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	keyPath = filepath.Join(dir, "device key")
	if err := os.WriteFile(keyPath, []byte("dummy private key for acl check\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath+".pub", []byte("ssh-ed25519 "+testVectorPub+" doctor@test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := protectPrivateKey(keyPath, testOwnerSID(t)); err != nil {
		t.Fatalf("protectPrivateKey fixture: %v", err)
	}
	knownHosts = filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(knownHosts, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	return
}

func TestClientCLIDoctor(t *testing.T) {
	helper, keyPath, knownHosts := setupDoctorFixture(t)
	localLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer localLn.Close()
	cloudLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cloudLn.Close()
	_, localPort, _ := net.SplitHostPort(localLn.Addr().String())
	_, cloudPort, _ := net.SplitHostPort(cloudLn.Addr().String())

	out, errb := captureCLI(t)
	code := Main([]string{
		"doctor",
		"--ssh-bin", helper,
		"--host", "127.0.0.1",
		"--port", cloudPort,
		"--key", keyPath,
		"--known-hosts", knownHosts,
		"--local-target", "127.0.0.1:" + localPort,
	})
	if code != 0 {
		t.Fatalf("doctor code = %d, stdout=%s stderr=%s", code, out.String(), errb.String())
	}
	text := out.String()
	for _, want := range []string{"[OK] ssh:", "OpenSSH_mock", "[OK] key:", "[OK] local-target:", "[OK] cloud:"} {
		if !strings.Contains(text, want) {
			t.Errorf("doctor output missing %q:\n%s", want, text)
		}
	}

	// Unreachable local target fails doctor with an actionable line.
	_ = localLn.Close()
	out, _ = captureCLI(t)
	code = Main([]string{
		"doctor",
		"--ssh-bin", helper,
		"--host", "127.0.0.1",
		"--port", cloudPort,
		"--key", keyPath,
		"--known-hosts", knownHosts,
		"--local-target", "127.0.0.1:" + localPort,
	})
	if code != 1 {
		t.Fatalf("doctor unreachable local code = %d, want 1\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), "[FAIL] local-target:") {
		t.Fatalf("doctor missing local-target failure:\n%s", out.String())
	}
}

func TestClientCLIRunValidation(t *testing.T) {
	helper := helperBinary(t)
	_, _ = captureCLI(t)
	if code := Main([]string{"run", "--host", "bad host", "--ssh-bin", helper}); code != 2 {
		t.Fatalf("run invalid host code = %d, want 2", code)
	}
	_, _ = captureCLI(t)
	if code := Main([]string{"run", "--host", "example.test", "--slot", "127.0.1.0", "--ssh-bin", helper}); code != 2 {
		t.Fatalf("run invalid slot code = %d, want 2", code)
	}
	_, _ = captureCLI(t)
	if code := Main([]string{"run", "--host", "example.test", "--local-target", "bad", "--ssh-bin", helper}); code != 2 {
		t.Fatalf("run invalid local target code = %d, want 2", code)
	}
	_, _ = captureCLI(t)
	keyPath := filepath.Join(t.TempDir(), "missing key")
	knownHosts := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(knownHosts, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := Main([]string{
		"run",
		"--host", "example.test",
		"--key", keyPath,
		"--known-hosts", knownHosts,
		"--ssh-bin", helper,
		"--ssh-keygen-bin", helper,
	}); code != 1 {
		t.Fatalf("run missing key code = %d, want 1", code)
	}
}

func TestClientCLIDoctorMissingKeyAndBadFlags(t *testing.T) {
	helper := helperBinary(t)
	out, _ := captureCLI(t)
	keyPath := filepath.Join(t.TempDir(), "nokey")
	code := Main([]string{
		"doctor",
		"--host", "127.0.0.1",
		"--port", "1",
		"--ssh-bin", helper,
		"--ssh-keygen-bin", helper,
		"--key", keyPath,
		"--local-target", "127.0.0.1:1",
	})
	if code != 1 {
		t.Fatalf("doctor missing key code = %d, want 1", code)
	}
	if !strings.Contains(out.String(), "[FAIL] key:") {
		t.Fatalf("doctor missing key output = %q", out.String())
	}

	_, _ = captureCLI(t)
	if code := Main([]string{"doctor", "--host", "bad host", "--ssh-bin", helper}); code != 2 {
		t.Fatalf("doctor invalid host code = %d, want 2", code)
	}
}

func joinedNeedle(parts ...string) string { return strings.Join(parts, "") }

func TestClientMainServerCommandsRejected(t *testing.T) {
	serverSubs := []string{
		"approve", "pending", "reject", "revoke", "set", "ls", "status", "exec",
		joinedNeedle("sync", "-config"), joinedNeedle("ak", "c"), joinedNeedle("revssh", "-shell"), "client",
	}
	for _, sub := range serverSubs {
		t.Run(sub, func(t *testing.T) {
			out, errb := captureCLI(t)
			code := Main([]string{sub, "anything", "--json"})
			if code != contract.ExitUsage {
				t.Fatalf("Main(%q) code = %d, want ExitUsage(2); stderr=%s", sub, code, errb.String())
			}
			if out.Len() != 0 {
				t.Fatalf("Main(%q) executed behavior on stdout: %q", sub, out.String())
			}
			if !strings.Contains(errb.String(), "revssh-client") || !strings.Contains(errb.String(), "unknown subcommand") {
				t.Fatalf("Main(%q) stderr missing revssh-client unknown-subcommand diagnostic: %q", sub, errb.String())
			}
		})
	}
}

func TestClientMainServiceUsageAndPreflight(t *testing.T) {
	out, errb := captureCLI(t)
	if code := Main([]string{"service"}); code != contract.ExitUsage {
		t.Fatalf("service with no subcommand code = %d, want ExitUsage(2)", code)
	}
	if out.Len() != 0 || !strings.Contains(errb.String(), "Usage: revssh-client service") || strings.Contains(errb.String(), "not implemented") {
		t.Fatalf("service usage output unexpected: out=%q err=%q", out.String(), errb.String())
	}
	_, errb = captureCLI(t)
	if code := Main([]string{"service", "bogus"}); code != contract.ExitUsage {
		t.Fatalf("service bogus code = %d, want ExitUsage(2); err=%s", code, errb.String())
	}
	_, errb = captureCLI(t)
	if code := Main([]string{"service", "install", "--host", "bad host"}); code != contract.ExitUsage {
		t.Fatalf("service install bad host code = %d, want ExitUsage(2); err=%s", code, errb.String())
	}
	dir := t.TempDir()
	_, errb = captureCLI(t)
	code := Main([]string{
		"service", "install", "--no-elevate",
		"--host", "example.test",
		"--key", filepath.Join(dir, "missing key"),
		"--known-hosts", filepath.Join(dir, "missing known_hosts"),
	})
	if code != contract.ExitError {
		t.Fatalf("service install preflight missing key code = %d, want ExitError(1); err=%s", code, errb.String())
	}
	if !strings.Contains(errb.String(), "preflight failed") {
		t.Fatalf("service install preflight error missing: %q", errb.String())
	}
}

func TestClientMainUsagePrefixAndForbiddenNeedles(t *testing.T) {
	for _, tc := range []struct {
		argv []string
		want int
	}{
		{argv: nil, want: contract.ExitUsage},
		{argv: []string{"help"}, want: contract.ExitOK},
		{argv: []string{"--help"}, want: contract.ExitOK},
	} {
		out, errb := captureCLI(t)
		if code := Main(tc.argv); code != tc.want {
			t.Fatalf("Main(%v) code = %d, want %d", tc.argv, code, tc.want)
		}
		text := out.String() + errb.String()
		if !strings.Contains(text, "Usage: revssh-client") || strings.Contains(text, "revssh client") {
			t.Fatalf("usage prefix not migrated to revssh-client:\n%s", text)
		}
		for _, needle := range []string{
			joinedNeedle("/etc/", "revssh"), joinedNeedle("/var/lib/", "revssh"), joinedNeedle("/var/spool/", "revssh"),
			joinedNeedle("revssh", "-shell"), joinedNeedle("revssh", "-gate"), joinedNeedle("blacklist", "_fps"), joinedNeedle("sync", "-config"),
			joinedNeedle("fleet", "_pubkeys"), joinedNeedle("pending", "_ttl_seconds"),
			joinedNeedle("revssh/internal/", "server"), joinedNeedle("revssh/internal/", "gate"),
			joinedNeedle("revssh/internal/", "registry"), joinedNeedle("revssh/internal/", "sshconfig"),
		} {
			if strings.Contains(text, needle) {
				t.Fatalf("usage text contains forbidden server needle %q:\n%s", needle, text)
			}
		}
	}
}
