package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"revssh/internal/contract"
	"revssh/internal/registry"
)

// TestRevsshADBHelperProcess is a real child-process stand-in for adb used with
// o.ADBBin = os.Args[0] and o.ADBExtraArg = ["-test.run=^TestRevsshADBHelperProcess$", "--"].
// Like TestRevSSHMockSSHHelper it returns immediately in normal test runs (no Skip).
func TestRevsshADBHelperProcess(t *testing.T) {
	if os.Getenv("REVSSH_T1_ADB_HELPER") != "1" {
		return
	}
	sep := -1
	for i, a := range os.Args {
		if a == "--" {
			sep = i
			break
		}
	}
	if sep < 0 || sep+1 > len(os.Args) {
		os.Exit(90)
	}
	args := os.Args[sep+1:]
	for _, k := range []string{"ADB_HOST", "ADB_SERVER_SOCKET", "ANDROID_ADB_SERVER_PORT"} {
		if _, ok := os.LookupEnv(k); ok {
			fmt.Fprintf(os.Stderr, "leaked env %s", k)
			os.Exit(91)
		}
	}
	if logPath := os.Getenv("REVSSH_T1_ADB_ARGV_LOG"); logPath != "" {
		line, _ := json.Marshal(args)
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = f.Write(append(line, '\n'))
			_ = f.Close()
		}
	}

	switch {
	case len(args) == 2 && args[0] == "connect":
		fmt.Fprintf(os.Stdout, "connected to %s\n", args[1])
		os.Exit(0)
	case len(args) == 3 && args[0] == "-s" && args[2] == "get-state":
		fmt.Fprint(os.Stdout, os.Getenv("REVSSH_T1_ADB_STATE"))
		os.Exit(0)
	default:
		exitCode := 7
		if v := os.Getenv("REVSSH_T1_ADB_EXIT"); v != "" {
			_, _ = fmt.Sscanf(v, "%d", &exitCode)
		}
		if os.Getenv("REVSSH_T1_ADB_MODE") == "binary" {
			payload := []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0xff, 0xfe, '\r', '\n', 0x00}
			_, _ = os.Stdout.Write(payload)
		} else {
			b, _ := json.Marshal(args)
			_, _ = os.Stdout.Write(b)
		}
		fmt.Fprint(os.Stderr, "helper-stderr-passthrough")
		os.Exit(exitCode)
	}
}

func fakeADBExecutable(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "fake-adb-bin")
	if err := os.WriteFile(p, []byte("test-stub"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

type adbCallLog struct {
	mu    sync.Mutex
	calls [][]string
	envs  [][]string
}

func (l *adbCallLog) add(argv, env []string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, append([]string(nil), argv...))
	l.envs = append(l.envs, append([]string(nil), env...))
	return len(l.calls) - 1
}

func (l *adbCallLog) snapshot() [][]string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([][]string, len(l.calls))
	for i, c := range l.calls {
		out[i] = append([]string(nil), c...)
	}
	return out
}

func (l *adbCallLog) len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.calls)
}

func TestRevsshADBHappyPathPureArgvAndSerial2222NotTargetPort(t *testing.T) {
	f := newCLIFixture(t)
	// TargetPort intentionally unusual so using TargetPort instead of 2222 fails loudly.
	seedKindDevice(t, f, "phone", "127.0.1.7", registry.KindADB, 43210)
	serial := "127.0.1.7:2222"

	log := &adbCallLog{}
	probeAddrs := []string{}
	o := f.opts()
	o.ADBBin = fakeADBExecutable(t)
	o.ProbeListen = func(addr string, timeout time.Duration) bool {
		probeAddrs = append(probeAddrs, addr)
		if timeout > 2*time.Second {
			t.Errorf("probeListen timeout exceeds 2s cap: %s", timeout)
		}
		return true
	}
	o.RunADB = func(ctx context.Context, argv, env []string, stdout, stderr io.Writer) (int, error) {
		idx := log.add(argv, env)
		switch idx {
		case 0:
			fmt.Fprint(stdout, "connected to "+serial+"\n")
			return 0, nil
		case 1:
			fmt.Fprint(stdout, "device\n")
			return 0, nil
		default:
			fmt.Fprint(stdout, "V2417A\n")
			return 0, nil
		}
	}

	code, out, errS := kindRunCLI(f, o, "adb", "phone", "--timeout", "5s", "--", "shell", "getprop", "ro.product.model")
	if code != 0 {
		t.Fatalf("revssh adb failed: code=%d out=%q err=%q", code, out, errS)
	}
	if out != "V2417A\n" {
		t.Fatalf("subcommand stdout polluted by connect banner: %q", out)
	}
	if len(probeAddrs) != 1 || probeAddrs[0] != serial {
		t.Fatalf("probeListen addresses = %v, want [%s]", probeAddrs, serial)
	}
	calls := log.snapshot()
	if len(calls) != 3 {
		t.Fatalf("expected 3 adb invocations (connect, get-state, subcommand), got %d: %v", len(calls), calls)
	}
	want0 := []string{"connect", serial}
	want1 := []string{"-s", serial, "get-state"}
	want2 := []string{"-s", serial, "shell", "getprop", "ro.product.model"}
	for i, want := range [][]string{want0, want1, want2} {
		if strings.Join(calls[i], "\x00") != strings.Join(want, "\x00") {
			t.Fatalf("call[%d] argv = %q, want %q", i, calls[i], want)
		}
	}
}

func TestRevsshADBRealSubprocessNoShellEnvSanitizedBinaryAndExitCode(t *testing.T) {
	f := newCLIFixture(t)
	seedKindDevice(t, f, "phone", "127.0.1.8", registry.KindADB, 5555)
	argvLog := filepath.Join(t.TempDir(), "argv-log.jsonl")

	t.Setenv("REVSSH_T1_ADB_HELPER", "1")
	t.Setenv("REVSSH_T1_ADB_STATE", "device\n")
	t.Setenv("REVSSH_T1_ADB_ARGV_LOG", argvLog)
	t.Setenv("ADB_HOST", "attacker-host")
	t.Setenv("ADB_SERVER_SOCKET", "tcp:attacker:5037")
	t.Setenv("ANDROID_ADB_SERVER_PORT", "65000")

	o := f.opts()
	o.ADBBin = os.Args[0] // test binary itself; RunADB intentionally nil -> real exec.CommandContext
	o.ADBExtraArg = []string{"-test.run=^TestRevsshADBHelperProcess$", "--"}
	o.RunADB = nil
	o.ProbeListen = func(addr string, timeout time.Duration) bool { return addr == "127.0.1.8:2222" }

	// 1) Shell-injection-looking argument must arrive literally with NO shell side effect.
	marker := filepath.Join(t.TempDir(), "shell-pwned-marker")
	injectArg := "; echo pwned > " + marker + "; & touch " + marker
	t.Setenv("REVSSH_T1_ADB_MODE", "text")
	code, out, errS := kindRunCLI(f, o, "adb", "phone", "--timeout", "10s", "--", "shell", "echo", injectArg)
	if code != 7 {
		t.Fatalf("expected real child exit code 7 passthrough, got code=%d out=%q err=%q", code, out, errS)
	}
	if !strings.Contains(errS, "helper-stderr-passthrough") {
		t.Fatalf("real child stderr not passed through: %q", errS)
	}
	var echoed []string
	if err := json.Unmarshal([]byte(out), &echoed); err != nil {
		t.Fatalf("child stdout not pure JSON argv echo: %q err=%v", out, err)
	}
	wantEcho := []string{"-s", "127.0.1.8:2222", "shell", "echo", injectArg}
	if strings.Join(echoed, "\x00") != strings.Join(wantEcho, "\x00") {
		t.Fatalf("child received altered argv:\ngot  %q\nwant %q", echoed, wantEcho)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("shell injection executed (marker exists err=%v)", err)
	}

	// 2) Binary screencap-like bytes must survive byte-for-byte via real pipes.
	t.Setenv("REVSSH_T1_ADB_MODE", "binary")
	bcode, bout, _ := kindRunCLI(f, o, "adb", "phone", "--timeout", "10s", "--", "exec-out", "screencap", "-p")
	wantBytes := []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0xff, 0xfe, '\r', '\n', 0x00}
	if bcode != 7 || bout != string(wantBytes) {
		t.Fatalf("binary stream corrupted or exit code wrong: code=%d got=%v want=%v", bcode, []byte(bout), wantBytes)
	}

	// 3) Verify child argv log on disk contains exact expected sequence for first run.
	rawLog, err := os.ReadFile(argvLog)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawLog)), "\n")
	if len(lines) != 6 { // 2 runs x (connect, get-state, subcmd)
		t.Fatalf("expected 6 child invocations logged, got %d: %s", len(lines), rawLog)
	}
	var first []string
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil || strings.Join(first, " ") != "connect 127.0.1.8:2222" {
		t.Fatalf("first child argv wrong: %s err=%v", lines[0], err)
	}
}

func TestRevsshADBMissingBinaryFailsClosedAndLSTatusDoctorUnaffected(t *testing.T) {
	f := newCLIFixture(t)
	seedKindDevice(t, f, "phone", "127.0.1.2", registry.KindADB, 5555)

	adbCalls, probeCalls := 0, 0
	o := f.opts()
	o.ADBTrustedPath = filepath.Join(t.TempDir(), "absent-trusted-adb")
	o.LookPathADB = func(file string) (string, error) { return "", exec.ErrNotFound }
	o.ProbeListen = func(addr string, timeout time.Duration) bool { probeCalls++; return true }
	o.RunADB = func(ctx context.Context, argv, env []string, stdout, stderr io.Writer) (int, error) {
		adbCalls++
		return 0, nil
	}

	code, _, errS := kindRunCLI(f, o, "adb", "phone", "--", "shell", "id")
	if code != contract.ExitError {
		t.Fatalf("missing adb must return ExitError(%d), got %d (err=%s)", contract.ExitError, code, errS)
	}
	for _, needle := range []string{"adb client not found", "--adb-bin", "platform-tools"} {
		if !strings.Contains(errS, needle) {
			t.Fatalf("missing adb guidance missing %q: %s", needle, errS)
		}
	}
	if adbCalls != 0 {
		t.Fatalf("RunADB called %d times when adb binary is missing", adbCalls)
	}
	if probeCalls != 0 {
		t.Fatalf("probeListen ran %d times before discovering adb missing", probeCalls)
	}

	// ls/list/status/doctor remain fully functional without adb binary.
	for _, args := range [][]string{
		{"ls", "--json"},
		{"list", "--json"},
		{"status", "--json"},
		{"doctor", "--json"},
	} {
		c, out, e := kindRunCLI(f, o, args...)
		if c != 0 {
			t.Fatalf("%v failed when adb binary missing: code=%d out=%s err=%s", args, c, out, e)
		}
	}
}

func TestRevsshADBExplicitBadADBBinDoesNotFallBackSilently(t *testing.T) {
	f := newCLIFixture(t)
	seedKindDevice(t, f, "phone", "127.0.1.2", registry.KindADB, 5555)
	adbCalls := 0
	o := f.opts()
	o.ADBBin = fakeADBExecutable(t) // a valid fallback exists via Options.ADBBin
	o.ProbeListen = func(addr string, timeout time.Duration) bool { return true }
	o.RunADB = func(ctx context.Context, argv, env []string, stdout, stderr io.Writer) (int, error) {
		adbCalls++
		return 0, nil
	}
	badPath := filepath.Join(t.TempDir(), "does-not-exist-adb")
	code, _, errS := kindRunCLI(f, o, "adb", "phone", "--adb-bin", badPath, "--", "shell", "id")
	if code != contract.ExitError || adbCalls != 0 {
		t.Fatalf("explicit bad --adb-bin silently fell back: code=%d calls=%d err=%s", code, adbCalls, errS)
	}
	if !strings.Contains(errS, "does not exist or is not an executable") {
		t.Fatalf("unclear explicit --adb-bin error: %s", errS)
	}
}

func TestResolveADBBinPrecedenceChain(t *testing.T) {
	flagBin := fakeADBExecutable(t)
	optBin := fakeADBExecutable(t)
	trustedBin := fakeADBExecutable(t)
	pathBin := fakeADBExecutable(t)

	o := Options{
		ADBBin:         optBin,
		ADBTrustedPath: trustedBin,
		LookPathADB:    func(file string) (string, error) { return pathBin, nil },
	}
	got, err := resolveADBBin(o, flagBin)
	if err != nil || got != flagBin {
		t.Fatalf("flag tier failed: got=%s err=%v", got, err)
	}
	got, err = resolveADBBin(o, "")
	if err != nil || got != optBin {
		t.Fatalf("Options.ADBBin tier failed: got=%s err=%v", got, err)
	}
	o.ADBBin = ""
	lookCalled := false
	o.LookPathADB = func(file string) (string, error) { lookCalled = true; return pathBin, nil }
	got, err = resolveADBBin(o, "")
	if err != nil || got != trustedBin || lookCalled {
		t.Fatalf("trusted path tier failed: got=%s lookCalled=%v err=%v", got, lookCalled, err)
	}
	// Non-executable trusted file must be skipped in favor of PATH (POSIX only).
	if runtime.GOOS != "windows" {
		if err := os.Chmod(trustedBin, 0o644); err != nil {
			t.Fatal(err)
		}
		got, err = resolveADBBin(o, "")
		if err != nil || got != pathBin || !lookCalled {
			t.Fatalf("non-executable trusted path not skipped: got=%s lookCalled=%v err=%v", got, lookCalled, err)
		}
	}
	// Trusted missing -> LookPath("adb").
	o.ADBTrustedPath = filepath.Join(t.TempDir(), "missing")
	lookArg := ""
	o.LookPathADB = func(file string) (string, error) { lookArg = file; return pathBin, nil }
	got, err = resolveADBBin(o, "")
	if err != nil || got != pathBin || lookArg != "adb" {
		t.Fatalf("PATH fallback failed: got=%s lookArg=%q err=%v", got, lookArg, err)
	}
	// Bare-name --adb-bin resolves via LookPath(bareName).
	o.LookPathADB = func(file string) (string, error) { lookArg = file; return pathBin, nil }
	got, err = resolveADBBin(o, "custom-adb")
	if err != nil || got != pathBin || lookArg != "custom-adb" {
		t.Fatalf("bare-name --adb-bin lookup failed: got=%s lookArg=%q err=%v", got, lookArg, err)
	}
}

func TestRevsshADBRejectsNonADBUnknownAndBadPositionalTargets(t *testing.T) {
	f := newCLIFixture(t)
	seedKindDevice(t, f, "pc", "127.0.1.1", registry.KindSSH, 22)
	seedKindDevice(t, f, "legacy", "127.0.1.2", "", 22) // Kind="" -> ssh
	seedKindDevice(t, f, "phone", "127.0.1.3", registry.KindADB, 5555)

	cases := [][]string{
		{"adb", "pc", "--", "shell", "id"},
		{"adb", "PC", "--", "shell", "id"},
		{"adb", "legacy", "--", "shell", "id"},
		{"adb", "ghost", "--", "shell", "id"},
		{"adb"},
		{"adb", "--disconnect"},
		{"adb", "pc", "--disconnect"},
	}
	for _, args := range cases {
		adbCalls, probes := 0, 0
		o := f.opts()
		o.ADBBin = fakeADBExecutable(t)
		o.ProbeListen = func(addr string, timeout time.Duration) bool { probes++; return true }
		o.RunADB = func(ctx context.Context, argv, env []string, stdout, stderr io.Writer) (int, error) {
			adbCalls++
			return 0, nil
		}
		code, _, _ := kindRunCLI(f, o, args...)
		if code == 0 {
			t.Fatalf("revssh adb accepted invalid target/args %v", args)
		}
		if adbCalls != 0 || probes != 0 {
			t.Fatalf("rejected call %v touched RunADB(%d) or probe(%d)", args, adbCalls, probes)
		}
	}
}

func TestRevsshADBGlobalOptionInjectionRedAnchor(t *testing.T) {
	f := newCLIFixture(t)
	seedKindDevice(t, f, "phone", "127.0.1.2", registry.KindADB, 5555)

	cases := [][]string{
		{"adb", "phone", "--", "-s", "10.0.0.9:5555", "shell", "id"},
		{"adb", "phone", "--", "-H", "evil.example", "shell", "id"},
		{"adb", "phone", "--", "-P", "5038", "shell", "id"},
		{"adb", "phone", "--", "-L", "tcp:1234", "shell", "id"},
		{"adb", "phone", "--", "-t", "3", "shell", "id"},
		{"adb", "phone", "--", "-s127.0.0.1:1", "shell", "id"},
		{"adb", "phone", "--", "--help"},
		{"adb", "phone", "--", "--"},
		// Without explicit "--" separator, reorderArgs rejects unknown leading flags.
		{"adb", "phone", "-s", "10.0.0.9:5555", "shell", "id"},
		{"adb", "phone", "-H", "evil.example", "shell", "id"},
		// Empty subcommand.
		{"adb", "phone"},
		{"adb", "phone", "--", ""},
	}
	for _, args := range cases {
		log := &adbCallLog{}
		probes := 0
		o := f.opts()
		o.ADBBin = fakeADBExecutable(t)
		o.ProbeListen = func(addr string, timeout time.Duration) bool { probes++; return true }
		o.RunADB = func(ctx context.Context, argv, env []string, stdout, stderr io.Writer) (int, error) {
			log.add(argv, env)
			// If a mutation lets the injection through validation, let connect and
			// get-state succeed so the injected subcommand argv itself is observed.
			if len(argv) == 3 && argv[0] == "-s" && argv[2] == "get-state" {
				fmt.Fprint(stdout, "device\n")
			}
			return 0, nil
		}
		code, _, _ := kindRunCLI(f, o, args...)
		if code == 0 {
			t.Fatalf("RED ANCHOR FAILED: global option injection accepted: %v -> RunADB calls=%v", args, log.snapshot())
		}
		if log.len() != 0 {
			t.Fatalf("RED ANCHOR FAILED: RunADB invoked %d times for injection %v: %v", log.len(), args, log.snapshot())
		}
		if probes != 0 {
			t.Fatalf("injection %v reached probeListen before validation", args)
		}
	}
}

func TestRevsshADBForbiddenLifecycleSubcommandsBlocked(t *testing.T) {
	f := newCLIFixture(t)
	seedKindDevice(t, f, "phone", "127.0.1.2", registry.KindADB, 5555)
	forbidden := []string{"kill-server", "start-server", "connect", "disconnect", "reconnect", "nodaemon", "mdns", "pair", "unpair"}
	for _, sub := range forbidden {
		for _, wrap := range [][]string{
			{"adb", "phone", sub},
			{"adb", "phone", "--", sub, "extra"},
		} {
			log := &adbCallLog{}
			o := f.opts()
			o.ADBBin = fakeADBExecutable(t)
			o.ProbeListen = func(addr string, timeout time.Duration) bool { return true }
			o.RunADB = func(ctx context.Context, argv, env []string, stdout, stderr io.Writer) (int, error) {
				log.add(argv, env)
				return 0, nil
			}
			if code, _, errS := kindRunCLI(f, o, wrap...); code == 0 {
				t.Fatalf("forbidden subcommand %q accepted", sub)
			} else if !strings.Contains(errS, "forbidden") && !strings.Contains(errS, "invalid") {
				t.Logf("subcommand %q rejection message: %s", sub, errS)
			}
			if log.len() != 0 {
				t.Fatalf("forbidden subcommand %q reached RunADB: %v", sub, log.snapshot())
			}
		}
	}
}

func TestRevsshADBOfflineTunnelBlocksBeforeADBServerStart(t *testing.T) {
	f := newCLIFixture(t)
	seedKindDevice(t, f, "phone", "127.0.1.44", registry.KindADB, 5555)
	adbCalls := 0
	o := f.opts()
	o.ADBBin = fakeADBExecutable(t)
	o.ProbeListen = func(addr string, timeout time.Duration) bool {
		if addr != "127.0.1.44:2222" {
			t.Errorf("probeListen wrong addr %s", addr)
		}
		return false
	}
	o.RunADB = func(ctx context.Context, argv, env []string, stdout, stderr io.Writer) (int, error) {
		adbCalls++
		return 0, nil
	}
	code, _, errS := kindRunCLI(f, o, "adb", "phone", "--", "shell", "id")
	if code != contract.ExitError || adbCalls != 0 {
		t.Fatalf("offline tunnel did not block adb invocation: code=%d calls=%d", code, adbCalls)
	}
	if !strings.Contains(errS, "offline") && !strings.Contains(errS, "not listening") {
		t.Fatalf("offline error message unclear: %s", errS)
	}
}

func TestRevsshADBConnectZeroExitButGetStateNotDeviceRedAnchor(t *testing.T) {
	f := newCLIFixture(t)
	seedKindDevice(t, f, "phone", "127.0.1.9", registry.KindADB, 5555)
	serial := "127.0.1.9:2222"

	cases := []struct {
		name      string
		stateOut  string
		stateCode int
		stateErr  error
		wantHint  string
	}{
		{name: "unauthorized", stateOut: "unauthorized\n", stateCode: 0, wantHint: "unauthorized"},
		{name: "offline", stateOut: "offline\n", stateCode: 0},
		{name: "wrong-case-Device", stateOut: "Device\n", stateCode: 0},
		{name: "trailing-junk", stateOut: "device extra\n", stateCode: 0},
		{name: "empty", stateOut: "", stateCode: 0},
		{name: "device-but-nonzero-exit", stateOut: "device\n", stateCode: 1, stateErr: errors.New("exit status 1")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			log := &adbCallLog{}
			o := f.opts()
			o.ADBBin = fakeADBExecutable(t)
			o.ProbeListen = func(addr string, timeout time.Duration) bool { return true }
			o.RunADB = func(ctx context.Context, argv, env []string, stdout, stderr io.Writer) (int, error) {
				log.add(argv, env)
				if len(argv) > 0 && argv[0] == "connect" {
					// Classic platform-tools quirk: connect exits 0 even on failure!
					fmt.Fprintf(stdout, "failed to connect to %s: Connection refused\n", serial)
					return 0, nil
				}
				fmt.Fprint(stdout, tc.stateOut)
				return tc.stateCode, tc.stateErr
			}
			code, out, errS := kindRunCLI(f, o, "adb", "phone", "--", "shell", "getprop", "ro.product.model")
			if code != contract.ExitError {
				t.Fatalf("non-device state %q must return ExitError(%d), got %d (out=%q err=%s)", tc.stateOut, contract.ExitError, code, out, errS)
			}
			calls := log.snapshot()
			// Exactly 2 calls (connect, get-state); subcommand MUST NOT run.
			if len(calls) != 2 {
				t.Fatalf("expected 2 calls (connect+get-state) and NO subcommand, got %d: %v", len(calls), calls)
			}
			if len(calls[1]) != 3 || calls[1][0] != "-s" || calls[1][1] != serial || calls[1][2] != "get-state" {
				t.Fatalf("second call was not `adb -s %s get-state`: %v", serial, calls[1])
			}
			if tc.wantHint != "" && !strings.Contains(errS, tc.wantHint) {
				t.Fatalf("stderr missing hint %q: %s", tc.wantHint, errS)
			}
		})
	}
}

func TestRevsshADBConnectNonZeroStillAllowedWhenGetStateDevice(t *testing.T) {
	f := newCLIFixture(t)
	seedKindDevice(t, f, "phone", "127.0.1.10", registry.KindADB, 5555)
	o := f.opts()
	o.ADBBin = fakeADBExecutable(t)
	o.ProbeListen = func(addr string, timeout time.Duration) bool { return true }
	calls := 0
	o.RunADB = func(ctx context.Context, argv, env []string, stdout, stderr io.Writer) (int, error) {
		calls++
		if argv[0] == "connect" {
			return 1, errors.New("adb connect reported error") // already connected case
		}
		if len(argv) == 3 && argv[2] == "get-state" {
			fmt.Fprint(stdout, " device\r\n") // trimmed whitespace -> exact "device"
			return 0, nil
		}
		fmt.Fprint(stdout, "ok-model")
		return 0, nil
	}
	code, out, errS := kindRunCLI(f, o, "adb", "phone", "shell", "getprop", "ro.product.model")
	if code != 0 || out != "ok-model" || calls != 3 {
		t.Fatalf("already-connected flow failed: code=%d out=%q calls=%d err=%s", code, out, calls, errS)
	}
}

func TestRevsshADBPreservesSubcommandExitCodeAndStderr(t *testing.T) {
	f := newCLIFixture(t)
	seedKindDevice(t, f, "phone", "127.0.1.11", registry.KindADB, 5555)
	o := f.opts()
	o.ADBBin = fakeADBExecutable(t)
	o.ProbeListen = func(addr string, timeout time.Duration) bool { return true }
	o.RunADB = func(ctx context.Context, argv, env []string, stdout, stderr io.Writer) (int, error) {
		if argv[0] == "connect" {
			return 0, nil
		}
		if len(argv) == 3 && argv[2] == "get-state" {
			fmt.Fprint(stdout, "device\n")
			return 0, nil
		}
		_, _ = io.WriteString(stdout, "partial-out")
		_, _ = io.WriteString(stderr, "remote-failure-detail")
		return 7, errors.New("exit status 7")
	}
	code, out, errS := kindRunCLI(f, o, "adb", "phone", "shell", "false")
	if code != 7 || out != "partial-out" || !strings.Contains(errS, "remote-failure-detail") {
		t.Fatalf("exit/stdout/stderr passthrough wrong: code=%d out=%q err=%q", code, out, errS)
	}
	// Error with code==0 must never surface exit 0.
	o.RunADB = func(ctx context.Context, argv, env []string, stdout, stderr io.Writer) (int, error) {
		if argv[0] == "connect" {
			return 0, nil
		}
		if len(argv) == 3 && argv[2] == "get-state" {
			fmt.Fprint(stdout, "device\n")
			return 0, nil
		}
		return 0, errors.New("spawn failed")
	}
	if code2, _, _ := kindRunCLI(f, o, "adb", "phone", "shell", "id"); code2 == 0 {
		t.Fatal("run error with code==0 returned exit 0")
	}
}

func TestRevsshADBDisconnectFlagDirectShortcut(t *testing.T) {
	f := newCLIFixture(t)
	seedKindDevice(t, f, "phone", "127.0.1.12", registry.KindADB, 5555)
	probes := 0
	log := &adbCallLog{}
	o := f.opts()
	o.ADBBin = fakeADBExecutable(t)
	o.ProbeListen = func(addr string, timeout time.Duration) bool { probes++; return true }
	o.RunADB = func(ctx context.Context, argv, env []string, stdout, stderr io.Writer) (int, error) {
		log.add(argv, env)
		fmt.Fprint(stdout, "disconnected\n")
		return 0, nil
	}
	code, out, errS := kindRunCLI(f, o, "adb", "phone", "--disconnect")
	if code != 0 || out != "disconnected\n" {
		t.Fatalf("--disconnect failed: code=%d out=%q err=%s", code, out, errS)
	}
	if probes != 0 {
		t.Fatalf("--disconnect should not probe/connect tunnel first, probes=%d", probes)
	}
	calls := log.snapshot()
	if len(calls) != 1 || len(calls[0]) != 2 || calls[0][0] != "disconnect" || calls[0][1] != "127.0.1.12:2222" {
		t.Fatalf("--disconnect argv = %v, want [[disconnect 127.0.1.12:2222]]", calls)
	}

	// Failure exit code propagated (non-zero), and --disconnect with extra args
	// still directly executes `adb disconnect <serial>` per spec.
	o.RunADB = func(ctx context.Context, argv, env []string, stdout, stderr io.Writer) (int, error) {
		log.add(argv, env)
		return 3, errors.New("exit status 3")
	}
	before := log.len()
	code2, _, _ := kindRunCLI(f, o, "adb", "phone", "--disconnect", "shell", "id")
	if code2 != 3 {
		t.Fatalf("--disconnect non-zero exit not propagated: %d", code2)
	}
	calls2 := log.snapshot()[before:]
	if len(calls2) != 1 || strings.Join(calls2[0], " ") != "disconnect 127.0.1.12:2222" {
		t.Fatalf("--disconnect with extra args argv wrong: %v", calls2)
	}
}

func TestRevsshADBEnvVarsStrippedAndSubcommandArgsAfterVerbAllowed(t *testing.T) {
	f := newCLIFixture(t)
	seedKindDevice(t, f, "phone", "127.0.1.13", registry.KindADB, 5555)
	t.Setenv("ADB_HOST", "should-be-removed")
	t.Setenv("ADB_SERVER_SOCKET", "tcp:evil:5037")
	t.Setenv("ANDROID_ADB_SERVER_PORT", "9999")

	log := &adbCallLog{}
	o := f.opts()
	o.ADBBin = fakeADBExecutable(t)
	o.ProbeListen = func(addr string, timeout time.Duration) bool { return true }
	o.RunADB = func(ctx context.Context, argv, env []string, stdout, stderr io.Writer) (int, error) {
		log.add(argv, env)
		if len(argv) == 3 && argv[2] == "get-state" {
			fmt.Fprint(stdout, "device\n")
		}
		return 0, nil
	}
	code, _, errS := kindRunCLI(f, o, "adb", "phone", "--", "shell", "-n", "-x")
	if code != 0 {
		t.Fatalf("shell -n -x failed: %s", errS)
	}
	calls := log.snapshot()
	wantLast := []string{"-s", "127.0.1.13:2222", "shell", "-n", "-x"}
	if strings.Join(calls[2], "\x00") != strings.Join(wantLast, "\x00") {
		t.Fatalf("args after subcommand mangled: got %q want %q", calls[2], wantLast)
	}

	log.mu.Lock()
	for i, env := range log.envs {
		for _, kv := range env {
			k := kv
			if eq := strings.IndexByte(kv, '='); eq >= 0 {
				k = kv[:eq]
			}
			switch strings.ToUpper(k) {
			case "ADB_HOST", "ADB_SERVER_SOCKET", "ANDROID_ADB_SERVER_PORT":
				t.Fatalf("call %d child env still contains %s", i, k)
			}
		}
	}
	log.mu.Unlock()
}

func TestRevsshADBTimeoutValidationAndSubcommandTimeoutEnforced(t *testing.T) {
	f := newCLIFixture(t)
	seedKindDevice(t, f, "phone", "127.0.1.14", registry.KindADB, 5555)

	for _, bad := range []string{"0", "-1s"} {
		adbCalls := 0
		o := f.opts()
		o.ADBBin = fakeADBExecutable(t)
		o.RunADB = func(ctx context.Context, argv, env []string, stdout, stderr io.Writer) (int, error) {
			adbCalls++
			return 0, nil
		}
		if code, _, _ := kindRunCLI(f, o, "adb", "phone", "--timeout", bad, "shell", "id"); code == 0 || adbCalls != 0 {
			t.Fatalf("invalid timeout %s accepted (code=%d calls=%d)", bad, code, adbCalls)
		}
	}

	// Subcommand hanging until ctx.Done() must be cut off by --timeout.
	o := f.opts()
	o.ADBBin = fakeADBExecutable(t)
	o.ProbeListen = func(addr string, timeout time.Duration) bool { return true }
	o.RunADB = func(ctx context.Context, argv, env []string, stdout, stderr io.Writer) (int, error) {
		if argv[0] == "connect" {
			return 0, nil
		}
		if len(argv) == 3 && argv[2] == "get-state" {
			fmt.Fprint(stdout, "device\n")
			return 0, nil
		}
		<-ctx.Done()
		return -1, ctx.Err()
	}
	start := time.Now()
	code, _, errS := kindRunCLI(f, o, "adb", "phone", "--timeout", "60ms", "shell", "sleep", "30")
	elapsed := time.Since(start)
	if code != contract.ExitError || elapsed > 2*time.Second {
		t.Fatalf("timeout not enforced: code=%d elapsed=%s err=%s", code, elapsed, errS)
	}
	if !strings.Contains(errS, "timed out") {
		t.Fatalf("timeout message missing: %s", errS)
	}

	// Oversized --timeout clamps to maxADBTimeout rather than failing.
	o.RunADB = func(ctx context.Context, argv, env []string, stdout, stderr io.Writer) (int, error) {
		if len(argv) == 3 && argv[2] == "get-state" {
			fmt.Fprint(stdout, "device\n")
		}
		return 0, nil
	}
	if code, _, _ := kindRunCLI(f, o, "adb", "phone", "--timeout", "45m", "shell", "id"); code != 0 {
		t.Fatalf("oversized timeout should clamp not fail, got code=%d", code)
	}
}

func TestBestEffortADBDisconnectUnitBehaviors(t *testing.T) {
	fakeADB := fakeADBExecutable(t)
	// 1) Success -> no warning.
	warnBuf := &strings.Builder{}
	o := Options{
		ADBBin: fakeADB,
		RunADB: func(ctx context.Context, argv, env []string, stdout, stderr io.Writer) (int, error) {
			if len(argv) != 2 || argv[0] != "disconnect" || argv[1] != "127.0.1.21:2222" {
				t.Errorf("unexpected best-effort argv: %v", argv)
			}
			return 0, nil
		},
	}
	bestEffortADBDisconnect(o, "127.0.1.21", warnBuf)
	if warnBuf.Len() != 0 {
		t.Fatalf("success disconnect emitted warning: %s", warnBuf.String())
	}

	// 2) Failure -> warning emitted, no panic/return error to caller.
	warnBuf2 := &strings.Builder{}
	o.RunADB = func(ctx context.Context, argv, env []string, stdout, stderr io.Writer) (int, error) {
		_, _ = io.WriteString(stderr, "cannot connect\n")
		return 1, errors.New("exit status 1")
	}
	bestEffortADBDisconnect(o, "127.0.1.21", warnBuf2)
	if !strings.Contains(warnBuf2.String(), "warning:") || !strings.Contains(warnBuf2.String(), "127.0.1.21:2222") {
		t.Fatalf("failure disconnect missing warning: %s", warnBuf2.String())
	}

	// 3) Invalid slot -> no-op, RunADB not called.
	called := false
	o.RunADB = func(ctx context.Context, argv, env []string, stdout, stderr io.Writer) (int, error) {
		called = true
		return 0, nil
	}
	bestEffortADBDisconnect(o, "not-an-ip", warnBuf2)
	if called {
		t.Fatal("invalid slot still invoked RunADB")
	}
}

func TestRevokeActiveRevokeFailureStillAttemptsBestEffortADBDisconnect(t *testing.T) {
	f := newCLIFixture(t)
	seedKindDevice(t, f, "phoneA", "127.0.1.25", registry.KindADB, 5555)
	fakeADB := fakeADBExecutable(t)
	adbCalled := false
	o := f.opts()
	o.ADBBin = fakeADB
	o.ActiveRevoke = func(slotIP string) error { return errors.New("injected active revoke error") }
	o.RunADB = func(ctx context.Context, argv, env []string, stdout, stderr io.Writer) (int, error) {
		adbCalled = true
		return 0, nil
	}
	code, _, _ := kindRunCLI(f, o, "revoke", "phoneA")
	if code != contract.ExitError {
		t.Fatalf("existing ActiveRevoke failure semantics must stay non-zero, got %d", code)
	}
	if !adbCalled {
		t.Fatal("best-effort adb disconnect skipped when ActiveRevoke errored")
	}
}

func TestADBSubcommandAndHelperFunctionsUnit(t *testing.T) {
	for _, s := range []string{"kill-server", "start-server", "connect", "disconnect", "reconnect", "nodaemon", "mdns", "pair", "unpair"} {
		if !isForbiddenADBSubcommand(s) {
			t.Fatalf("isForbiddenADBSubcommand(%q) = false", s)
		}
	}
	for _, s := range []string{"shell", "push", "pull", "exec-out", "install", "kill", "start", "CONNECT", "pairing"} {
		if isForbiddenADBSubcommand(s) {
			t.Fatalf("unexpected forbidden subcommand %q", s)
		}
	}
	if exitCodeFromRun(0, nil, nil) != 0 || exitCodeFromRun(0, errors.New("x"), nil) != contract.ExitError ||
		exitCodeFromRun(-1, errors.New("x"), nil) != contract.ExitError || exitCodeFromRun(7, errors.New("exit 7"), nil) != 7 {
		t.Fatal("exitCodeFromRun mapping wrong")
	}
	long := strings.Repeat("中", 400) + "\n\tx"
	trimmed := oneLineTrim(long, 20)
	r := []rune(trimmed)
	if len(r) != 23 || string(r[:20]) != strings.Repeat("中", 20) || !strings.HasSuffix(trimmed, "...") {
		t.Fatalf("oneLineTrim rune-safe truncation wrong: len=%d val=%q", len(r), trimmed)
	}
	if got := oneLineTrim("a\n\tb\x00c", 50); got != "a b c" {
		t.Fatalf("oneLineTrim control cleanup wrong: %q", got)
	}
}

func TestRevsshADBPairUnpairBlockedRedAnchor(t *testing.T) {
	f := newCLIFixture(t)
	seedKindDevice(t, f, "phone", "127.0.1.30", registry.KindADB, 5555)

	cases := [][]string{
		{"adb", "phone", "pair", "192.0.2.10:12345", "123456"},
		{"adb", "phone", "--", "pair", "192.0.2.10:12345", "123456"},
		{"adb", "phone", "unpair", "192.0.2.10:12345"},
		{"adb", "phone", "--", "unpair", "192.0.2.10:12345"},
	}
	for _, args := range cases {
		log := &adbCallLog{}
		probes := 0
		o := f.opts()
		o.ADBBin = fakeADBExecutable(t)
		o.ProbeListen = func(addr string, timeout time.Duration) bool { probes++; return true }
		o.RunADB = func(ctx context.Context, argv, env []string, stdout, stderr io.Writer) (int, error) {
			log.add(argv, env)
			return 0, nil
		}
		code, _, errS := kindRunCLI(f, o, args...)
		if code != contract.ExitUsage {
			t.Fatalf("pair/unpair subcommand must be rejected with ExitUsage(%d), got code=%d for %v", contract.ExitUsage, code, args)
		}
		if !strings.Contains(errS, "forbidden") {
			t.Fatalf("pair/unpair rejection missing 'forbidden' message: %s", errS)
		}
		if log.len() != 0 || probes != 0 {
			t.Fatalf("pair/unpair reached RunADB (%d) or probeListen (%d): %v", log.len(), probes, log.snapshot())
		}
	}
}
