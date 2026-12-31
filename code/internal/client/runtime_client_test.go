package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"revssh/internal/contract"
)

func TestInstanceLockCrossProcessRejectsSecond(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "device key")
	if err := os.WriteFile(keyPath, []byte("dummy private key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath+".pub", []byte("ssh-ed25519 "+testVectorPub+" test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(dir, "data")
	readyFile := filepath.Join(dir, "ready.pid")
	missingManaged := filepath.Join(dir, "no-managed")
	overrideManagedDataDir(t, missingManaged)
	t.Setenv("REVSSH_TEST_MANAGED_DATA_DIR", missingManaged)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("REVSSH_TEST_HELPER", "1")
	cmd := exec.Command(exe, "--lock-holder", keyPath, dataDir, readyFile)
	cmd.Env = os.Environ()
	if err := cmd.Start(); err != nil {
		t.Fatalf("start lock holder: %v", err)
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if data, err := os.ReadFile(readyFile); err == nil && strings.TrimSpace(string(data)) != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("lock holder did not become ready")
		}
		time.Sleep(20 * time.Millisecond)
	}
	opts := &commonOptions{keyPath: keyPath, dataDir: dataDir}
	if _, err := acquireInstanceLock(opts); !errors.Is(err, errInstanceLocked) {
		t.Fatalf("second acquire error = %v, want errInstanceLocked", err)
	}
	lockPath := instanceLockPath(dataDir, testVectorFP)
	held, err := probeInstanceLock(lockPath)
	if err != nil || !held {
		t.Fatalf("probe held = %v, %v; want true", held, err)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("kill lock holder: %v", err)
	}
	_, _ = cmd.Process.Wait()
	cmd.Process = nil
	deadline = time.Now().Add(3 * time.Second)
	for {
		held, _ := probeInstanceLock(lockPath)
		if !held {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("lock remained held after holder died")
		}
		time.Sleep(20 * time.Millisecond)
	}
	lock, err := acquireInstanceLock(opts)
	if err != nil {
		t.Fatalf("acquire after holder died: %v", err)
	}
	if err := lock.Release(); err != nil {
		t.Fatal(err)
	}
}

func TestRotatingLogBoundsAndRotates(t *testing.T) {
	dir := t.TempDir()
	logDir := filepath.Join(dir, "logs")
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(logDir, "revssh-client.log")
	w := &rotatingFileWriter{path: logPath, maxBytes: 100, maxFiles: 3}
	if err := w.openLocked(); err != nil {
		t.Fatalf("openLocked: %v", err)
	}
	if n, err := w.Write(bytes.Repeat([]byte("a"), 60)); err != nil || n != 60 {
		t.Fatalf("write1 = %d, %v", n, err)
	}
	if n, err := w.Write(bytes.Repeat([]byte("b"), 60)); err != nil || n != 60 {
		t.Fatalf("write2 = %d, %v", n, err)
	}
	if n, err := w.Write(bytes.Repeat([]byte("c"), 60)); err != nil || n != 60 {
		t.Fatalf("write3 = %d, %v", n, err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Dir(logPath))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
		if info, err := e.Info(); err == nil && info.Size() > 100 {
			t.Fatalf("log file %s size %d exceeds bound 100", e.Name(), info.Size())
		}
	}
	if len(entries) != 3 {
		t.Fatalf("rotated log file count = %d (%v), want 3", len(entries), names)
	}
	latest, err := os.ReadFile(logPath)
	if err != nil || !bytes.HasPrefix(latest, []byte("ccc")) {
		t.Fatalf("latest log content = %q, %v", latest, err)
	}
}

func TestRunStateWriterReadiness(t *testing.T) {
	dir := t.TempDir()
	alive := func(pid int) bool { return pid > 0 }
	w, err := newRunStateWriterWithClock(dir, 25*time.Millisecond, time.Now, alive)
	if err != nil {
		t.Fatalf("newRunStateWriter: %v", err)
	}
	defer w.Close()
	if _, err := readRunState(runStatePath(dir)); err != nil {
		t.Fatalf("initial state missing: %v", err)
	}
	w.TunnelStarted("127.0.1.7:2222", 4242)
	statePath := runStatePath(dir)
	deadline := time.Now().Add(2 * time.Second)
	var st *runState
	for {
		st, err = readRunState(statePath)
		if err == nil && st.Ready {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("state never became ready: %+v err=%v", st, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if st.Slot != "127.0.1.7:2222" || st.SSHPID != 4242 {
		t.Fatalf("unexpected ready state: %+v", st)
	}
	baseline := "old-generation"
	notBefore := time.Now().Add(-time.Second)
	if err := validateRunStateReady(st, baseline, notBefore, time.Now(), 20*time.Millisecond, alive); err != nil {
		t.Fatalf("valid ready state rejected: %v", err)
	}
	if err := validateRunStateReady(st, st.Generation, notBefore, time.Now(), 20*time.Millisecond, alive); err == nil {
		t.Fatalf("state with unchanged baseline accepted")
	}
	if err := validateRunStateReady(st, baseline, notBefore, time.Now(), 5*time.Second, alive); err == nil {
		t.Fatalf("state with insufficient ssh alive time accepted")
	}
	if err := validateRunStateReady(st, baseline, notBefore, time.Now(), 20*time.Millisecond, func(int) bool { return false }); err == nil {
		t.Fatalf("state with dead ssh pid accepted")
	}
	bad := *st
	bad.Slot = "127.0.1.255:2222"
	if err := validateRunStateReady(&bad, baseline, notBefore, time.Now(), 20*time.Millisecond, alive); err == nil {
		t.Fatalf("state with invalid slot accepted")
	}
	w.TunnelExited()
	st, _ = readRunState(statePath)
	if st.Ready || st.SSHPID != 0 || st.Slot != "" {
		t.Fatalf("state after exit still ready: %+v", st)
	}
}

func TestWaitForServiceReadySuccessAndTimeout(t *testing.T) {
	dir := t.TempDir()
	statePath := runStatePath(dir)
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		t.Fatal(err)
	}
	ready := runState{
		PID:          1234,
		Generation:   "gen-new",
		StartedAt:    time.Now().UnixNano(),
		Slot:         "127.0.1.2:2222",
		SSHPID:       4321,
		SSHStartedAt: time.Now().Add(-6 * time.Second).UnixNano(),
		Ready:        true,
		UpdatedAt:    time.Now().UnixNano(),
	}
	data, _ := json.Marshal(ready)
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	alive := func(pid int) bool { return pid > 0 }
	st, err := waitForServiceReady(context.Background(), readyWaitDeps{
		statePath:          statePath,
		baselineGeneration: "gen-old",
		notBefore:          time.Now().Add(-time.Second),
		timeout:            time.Second,
		poll:               10 * time.Millisecond,
		minAlive:           5 * time.Second,
		alive:              alive,
		logf:               func(string, ...any) {},
	})
	if err != nil || st.PID != 1234 {
		t.Fatalf("waitForServiceReady success = %+v, %v", st, err)
	}
	// Invalid state must time out rather than exit 0.
	bad := ready
	bad.Ready = false
	data, _ = json.Marshal(bad)
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = waitForServiceReady(context.Background(), readyWaitDeps{
		statePath:          statePath,
		baselineGeneration: "gen-old",
		notBefore:          time.Now().Add(-time.Second),
		timeout:            80 * time.Millisecond,
		poll:               10 * time.Millisecond,
		minAlive:           5 * time.Second,
		alive:              alive,
		logf:               func(string, ...any) {},
	})
	if err == nil {
		t.Fatalf("waitForServiceReady accepted non-ready state")
	}
}

func TestRunLoopTunnelCallbacks(t *testing.T) {
	runCalls, exitCalls := 0, 0
	deps := runLoopDeps{
		resolveSlot: func(context.Context, bool) (string, error) { return "127.0.1.4:2222", nil },
		startTunnel: func(string) (tunnelProcess, *safeBuffer, error) {
			return &fakeTunnelProc{waitErr: errors.New("exit status 255")}, newSafeBuffer(1024), nil
		},
		sleep:  func(context.Context, time.Duration) bool { return false },
		policy: testBackoff(),
		logf:   func(string, ...any) {},
		onTunnelRun: func(slot string, sshPID int) {
			runCalls++
		},
		onTunnelExit: func() { exitCalls++ },
	}
	if err := runLoop(context.Background(), deps); err != nil {
		t.Fatal(err)
	}
	if runCalls != 1 || exitCalls != 1 {
		t.Fatalf("callbacks run=%d exit=%d, want 1/1", runCalls, exitCalls)
	}
}

type fakeServiceController struct {
	mu             sync.Mutex
	paths          servicePaths
	admin          bool
	probeState     serviceState
	probeErr       error
	probeCalls     int
	installCalls   int
	installErr     error
	installOpts    *commonOptions
	startCalls     int
	startErr       error
	uninstallCalls int
	stopCalls      int
	elevateHandled bool
	elevateCode    int
	elevateErr     error
	elevateReqs    []elevationRequest
	managed        *commonOptions
	managedErr     error
	validateErr    error
	validateCalls  int
}

func (f *fakeServiceController) Paths() servicePaths { return f.paths }
func (f *fakeServiceController) IsAdmin() (bool, error) {
	return f.admin, nil
}
func (f *fakeServiceController) Elevate(ctx context.Context, req elevationRequest) (bool, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.elevateReqs = append(f.elevateReqs, req)
	return f.elevateHandled, f.elevateCode, f.elevateErr
}
func (f *fakeServiceController) Probe(ctx context.Context) (serviceState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.probeCalls++
	return f.probeState, f.probeErr
}
func (f *fakeServiceController) Install(ctx context.Context, opts *commonOptions, force bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.installCalls++
	cp := *opts
	f.installOpts = &cp
	return f.installErr
}
func (f *fakeServiceController) Uninstall(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.uninstallCalls++
	return nil
}
func (f *fakeServiceController) Start(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.startCalls++
	return f.startErr
}
func (f *fakeServiceController) Stop(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopCalls++
	return nil
}
func (f *fakeServiceController) LoadManagedOptions() (*commonOptions, error) {
	return f.managed, f.managedErr
}
func (f *fakeServiceController) ValidateManagedRuntime(context.Context, *commonOptions) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.validateCalls++
	return f.validateErr
}
func (f *fakeServiceController) RenderUnit() (string, error) { return "", errServiceUnsupported }

func startupTestFixture(t *testing.T) (*commonOptions, servicePaths) {
	t.Helper()
	trusted, err := resolveServiceSSHPath("")
	if err != nil {
		t.Skipf("trusted service ssh unavailable: %v", err)
	}
	dir := t.TempDir()
	paths := servicePaths{
		ConfigPath: filepath.Join(dir, "managed", "client.json"),
		DataDir:    filepath.Join(dir, "managed"),
		InstallExe: filepath.Join(dir, "bin", "revssh-client.exe"),
		LogPath:    filepath.Join(dir, "managed", "logs", "revssh-client.log"),
	}
	opts := &commonOptions{
		host:           "example.test",
		port:           22,
		user:           "tunnel-r",
		keyPath:        filepath.Join(dir, "device_ed25519"),
		fleetKeyPath:   filepath.Join(dir, "fleet.key"),
		knownHostsPath: filepath.Join(dir, "known_hosts"),
		localTarget:    "127.0.0.1:22",
		dataDir:        filepath.Join(dir, "portable"),
		logPath:        "",
		ownerSID:       "S-1-5-21-1-2-3-500",
		sshBin:         trusted,
		configDir:      dir,
	}
	return opts, paths
}

func TestRunDefaultStartupStateMachine(t *testing.T) {
	runCase := func(t *testing.T, svc *fakeServiceController, opts *commonOptions, preflightErr error, waitSt *runState, waitErr error) (int, *bytes.Buffer, *bytes.Buffer, *int, *int) {
		t.Helper()
		var logs, errs bytes.Buffer
		fgCalls := 0
		preflightCalls := 0
		waitCalls := 0
		deps := runStartupDeps{
			svc: svc,
			preflight: func(o *commonOptions, p servicePaths) error {
				preflightCalls++
				return preflightErr
			},
			waitReady: func(ctx context.Context, statePath, baseline string, notBefore time.Time, timeout time.Duration) (*runState, error) {
				waitCalls++
				return waitSt, waitErr
			},
			runForeground: func(context.Context, *commonOptions) int {
				fgCalls++
				return contractExitOKForTest
			},
			logf:      func(format string, args ...any) { logs.WriteString(fmt.Sprintf(format, args...) + "\n") },
			errf:      func(format string, args ...any) { errs.WriteString(fmt.Sprintf(format, args...) + "\n") },
			now:       time.Now,
			noElevate: false,
		}
		code := runDefaultStartup(context.Background(), opts, deps)
		return code, &logs, &errs, &fgCalls, &waitCalls
	}

	t.Run("not installed preflight failure degrades to foreground", func(t *testing.T) {
		opts, paths := startupTestFixture(t)
		svc := &fakeServiceController{paths: paths, admin: true, probeState: serviceNotInstalled}
		code, logs, _, fg, wait := runCase(t, svc, opts, errors.New("bad key"), nil, nil)
		if code != 0 || svc.installCalls != 0 || *fg != 1 || *wait != 0 {
			t.Fatalf("code=%d install=%d fg=%d wait=%d", code, svc.installCalls, *fg, *wait)
		}
		if !strings.Contains(logs.String(), "continuing in foreground") {
			t.Fatalf("missing foreground degrade log: %s", logs.String())
		}
	})

	t.Run("not installed install success waits ready", func(t *testing.T) {
		opts, paths := startupTestFixture(t)
		svc := &fakeServiceController{paths: paths, admin: true, probeState: serviceNotInstalled}
		ready := &runState{PID: 123, Generation: "gen", Slot: "127.0.1.3:2222"}
		code, _, _, fg, wait := runCase(t, svc, opts, nil, ready, nil)
		if code != 0 || svc.installCalls != 1 || *fg != 0 || *wait != 1 {
			t.Fatalf("code=%d install=%d fg=%d wait=%d", code, svc.installCalls, *fg, *wait)
		}
	})

	t.Run("not installed install failure degrades to foreground", func(t *testing.T) {
		opts, paths := startupTestFixture(t)
		svc := &fakeServiceController{paths: paths, admin: true, probeState: serviceNotInstalled, installErr: errors.New("boom")}
		code, logs, _, fg, _ := runCase(t, svc, opts, nil, nil, nil)
		if code != 0 || svc.installCalls != 1 || *fg != 1 {
			t.Fatalf("code=%d install=%d fg=%d", code, svc.installCalls, *fg)
		}
		if !strings.Contains(logs.String(), "continuing in foreground") {
			t.Fatalf("missing fallback log: %s", logs.String())
		}
	})

	t.Run("not installed elevation unavailable degrades to foreground", func(t *testing.T) {
		opts, paths := startupTestFixture(t)
		svc := &fakeServiceController{paths: paths, admin: false, probeState: serviceNotInstalled, elevateHandled: false}
		code, _, _, fg, _ := runCase(t, svc, opts, nil, nil, nil)
		if code != 0 || svc.installCalls != 0 || *fg != 1 || len(svc.elevateReqs) != 1 {
			t.Fatalf("code=%d install=%d fg=%d elevateReqs=%d", code, svc.installCalls, *fg, len(svc.elevateReqs))
		}
	})

	t.Run("not installed ready timeout exits nonzero without double", func(t *testing.T) {
		opts, paths := startupTestFixture(t)
		svc := &fakeServiceController{paths: paths, admin: true, probeState: serviceNotInstalled}
		code, _, errs, fg, wait := runCase(t, svc, opts, nil, nil, errors.New("timeout"))
		if code != 1 || svc.installCalls != 1 || *fg != 0 || *wait != 1 {
			t.Fatalf("code=%d install=%d fg=%d wait=%d", code, svc.installCalls, *fg, *wait)
		}
		if !strings.Contains(errs.String(), "did not become ready") {
			t.Fatalf("missing timeout error: %s", errs.String())
		}
	})

	t.Run("running identical config exits zero", func(t *testing.T) {
		opts, paths := startupTestFixture(t)
		managed := normalizedRequestForService(opts, paths)
		svc := &fakeServiceController{paths: paths, admin: true, probeState: serviceRunning, managed: managed}
		code, logs, errs, fg, _ := runCase(t, svc, opts, nil, nil, nil)
		if code != 0 || *fg != 0 || svc.startCalls != 0 || svc.installCalls != 0 {
			t.Fatalf("code=%d fg=%d start=%d errs=%s", code, *fg, svc.startCalls, errs.String())
		}
		if !strings.Contains(logs.String(), "already running") {
			t.Fatalf("missing already running log: %s", logs.String())
		}
	})

	t.Run("running changed host produces diff and force command", func(t *testing.T) {
		opts, paths := startupTestFixture(t)
		managed := normalizedRequestForService(opts, paths)
		managed.host = "installed.example.test"
		svc := &fakeServiceController{paths: paths, admin: true, probeState: serviceRunning, managed: managed}
		code, _, errs, fg, _ := runCase(t, svc, opts, nil, nil, nil)
		if code != 1 || *fg != 0 || svc.startCalls != 0 {
			t.Fatalf("code=%d fg=%d start=%d", code, *fg, svc.startCalls)
		}
		text := errs.String()
		if !strings.Contains(text, "host:") || !strings.Contains(text, "service install --force") || !strings.Contains(text, "--host example.test") {
			t.Fatalf("diff/force command missing:\n%s", text)
		}
	})

	t.Run("running explicit log path is not silently dropped", func(t *testing.T) {
		opts, paths := startupTestFixture(t)
		managed := normalizedRequestForService(opts, paths)
		opts.explicit = map[string]bool{"log-path": true}
		opts.logPath = filepath.Join(paths.DataDir, "custom.log")
		svc := &fakeServiceController{paths: paths, admin: true, probeState: serviceRunning, managed: managed}
		code, _, errs, _, _ := runCase(t, svc, opts, nil, nil, nil)
		if code != 1 || !strings.Contains(errs.String(), "log_path:") {
			t.Fatalf("explicit log_path diff not surfaced: code=%d errs=%s", code, errs.String())
		}
	})

	t.Run("running with accept-new-host-key rejected", func(t *testing.T) {
		opts, paths := startupTestFixture(t)
		managed := normalizedRequestForService(opts, paths)
		opts.acceptNewHostKey = true
		svc := &fakeServiceController{paths: paths, admin: true, probeState: serviceRunning, managed: managed}
		code, _, errs, _, _ := runCase(t, svc, opts, nil, nil, nil)
		if code != 1 || !strings.Contains(errs.String(), "accept-new-host-key") {
			t.Fatalf("accept-new with installed service not rejected: code=%d errs=%s", code, errs.String())
		}
	})

	t.Run("stopped identical starts via admin", func(t *testing.T) {
		opts, paths := startupTestFixture(t)
		managed := normalizedRequestForService(opts, paths)
		svc := &fakeServiceController{paths: paths, admin: true, probeState: serviceStopped, managed: managed}
		code, _, _, fg, _ := runCase(t, svc, opts, nil, nil, nil)
		if code != 0 || svc.startCalls != 1 || *fg != 0 {
			t.Fatalf("code=%d start=%d fg=%d", code, svc.startCalls, *fg)
		}
	})

	t.Run("stopped identical non-admin no elevation fails without double", func(t *testing.T) {
		opts, paths := startupTestFixture(t)
		managed := normalizedRequestForService(opts, paths)
		svc := &fakeServiceController{paths: paths, admin: false, probeState: serviceStopped, managed: managed, elevateHandled: false}
		code, _, errs, fg, _ := runCase(t, svc, opts, nil, nil, nil)
		if code != 1 || svc.startCalls != 0 || *fg != 0 {
			t.Fatalf("code=%d start=%d fg=%d", code, svc.startCalls, *fg)
		}
		if !strings.Contains(errs.String(), "could not be started") {
			t.Fatalf("missing start failure: %s", errs.String())
		}
	})

	t.Run("unknown access denied never registers or doubles", func(t *testing.T) {
		opts, paths := startupTestFixture(t)
		svc := &fakeServiceController{paths: paths, admin: true, probeState: serviceUnknownAccessDenied}
		code, _, errs, fg, _ := runCase(t, svc, opts, nil, nil, nil)
		if code != 1 || svc.installCalls != 0 || *fg != 0 {
			t.Fatalf("code=%d install=%d fg=%d", code, svc.installCalls, *fg)
		}
		if !strings.Contains(errs.String(), "access denied") {
			t.Fatalf("missing access denied error: %s", errs.String())
		}
	})
}

const contractExitOKForTest = 0

func TestRunLoopReconnectDoesNotRecallService(t *testing.T) {
	opts, paths := startupTestFixture(t)
	managed := normalizedRequestForService(opts, paths)
	svc := &fakeServiceController{paths: paths, admin: true, probeState: serviceRunning, managed: managed}
	if code := runDefaultStartup(context.Background(), opts, runStartupDeps{svc: svc, logf: func(string, ...any) {}, errf: func(string, ...any) {}}); code != 0 {
		t.Fatalf("startup code = %d", code)
	}
	probeAfterStartup := svc.probeCalls
	installAfterStartup := svc.installCalls
	startCalls := 0
	deps := runLoopDeps{
		resolveSlot: func(context.Context, bool) (string, error) { return "127.0.1.5:2222", nil },
		startTunnel: func(string) (tunnelProcess, *safeBuffer, error) {
			startCalls++
			return &fakeTunnelProc{waitErr: errors.New("exit status 255")}, newSafeBuffer(1024), nil
		},
		sleep:  func(context.Context, time.Duration) bool { return startCalls < 3 },
		policy: testBackoff(),
		logf:   func(string, ...any) {},
	}
	if err := runLoop(context.Background(), deps); err != nil {
		t.Fatal(err)
	}
	if startCalls != 3 {
		t.Fatalf("tunnel attempts = %d, want 3", startCalls)
	}
	if svc.probeCalls != probeAfterStartup || svc.installCalls != installAfterStartup {
		t.Fatalf("runLoop re-triggered service hooks: probe %d->%d install %d->%d", probeAfterStartup, svc.probeCalls, installAfterStartup, svc.installCalls)
	}
}

func TestRunDefaultStartupFallbackLoopDoesNotRecheck(t *testing.T) {
	opts, paths := startupTestFixture(t)
	svc := &fakeServiceController{paths: paths, admin: true, probeState: serviceNotInstalled}
	startCalls := 0
	code := runDefaultStartup(context.Background(), opts, runStartupDeps{
		svc:       svc,
		preflight: func(*commonOptions, servicePaths) error { return errors.New("preflight failed") },
		runForeground: func(ctx context.Context, o *commonOptions) int {
			deps := runLoopDeps{
				resolveSlot: func(context.Context, bool) (string, error) { return "127.0.1.6:2222", nil },
				startTunnel: func(string) (tunnelProcess, *safeBuffer, error) {
					startCalls++
					return &fakeTunnelProc{waitErr: errors.New("exit status 255")}, newSafeBuffer(1024), nil
				},
				sleep:  func(context.Context, time.Duration) bool { return startCalls < 3 },
				policy: testBackoff(),
				logf:   func(string, ...any) {},
			}
			if err := runLoop(ctx, deps); err != nil {
				return 1
			}
			return 0
		},
		logf: func(string, ...any) {},
		errf: func(string, ...any) {},
		now:  time.Now,
	})
	if code != 0 || startCalls != 3 {
		t.Fatalf("fallback code=%d tunnel attempts=%d, want 0/3", code, startCalls)
	}
	if svc.probeCalls != 1 || svc.installCalls != 0 {
		t.Fatalf("fallback re-triggered registration: probe=%d install=%d, want 1/0", svc.probeCalls, svc.installCalls)
	}
}

func TestRunAsServiceValidationErrorWiring(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "device_ed25519")
	if err := os.WriteFile(keyPath, []byte("dummy"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath+".pub", []byte("ssh-ed25519 "+testVectorPub+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "client.json")
	managedDir := filepath.Join(dir, "managed")
	jsonPath := func(p string) string { return strings.ReplaceAll(p, `\`, `\\`) }
	cfg := `{"host":"example.test","key_path":"` + jsonPath(keyPath) + `","known_hosts_path":"` + jsonPath(filepath.Join(dir, "known_hosts")) + `","data_dir":"` + jsonPath(managedDir) + `"}`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	old := activeService
	fake := &fakeServiceController{paths: servicePaths{ConfigPath: cfgPath, DataDir: managedDir}, validateErr: errors.New("dirty managed ACL")}
	activeService = fake
	t.Cleanup(func() { activeService = old })
	_, errb := captureCLI(t)
	code := Main([]string{"run", "--as-service", "--config", cfgPath})
	if code != contract.ExitError {
		t.Fatalf("run --as-service invalid managed config code = %d, want ExitError(1); err=%s", code, errb.String())
	}
	if fake.validateCalls != 1 || !strings.Contains(errb.String(), "dirty managed ACL") {
		t.Fatalf("ValidateManagedRuntime calls=%d err=%s", fake.validateCalls, errb.String())
	}
	if fake.probeCalls != 0 || fake.installCalls != 0 {
		t.Fatalf("--as-service triggered startup probe/install: probe=%d install=%d", fake.probeCalls, fake.installCalls)
	}
	if _, err := os.Lstat(filepath.Join(managedDir, "logs", "revssh-client.log")); err == nil {
		t.Fatalf("logging touched managed data dir before --as-service validation passed")
	}
}

func TestRunAsServiceFlagBoundaries(t *testing.T) {
	_, _ = captureCLI(t)
	if code := Main([]string{"run", "--as-service", "--foreground"}); code != 2 {
		t.Fatalf("as-service + foreground code = %d, want 2", code)
	}
	_, _ = captureCLI(t)
	if code := Main([]string{"run", "--as-service", "--no-autostart"}); code != 2 {
		t.Fatalf("as-service + no-autostart code = %d, want 2", code)
	}
	_, errb := captureCLI(t)
	if code := Main([]string{"run", "--as-service", "--host", "example.test"}); code != 2 {
		t.Fatalf("as-service extra flag code = %d, want 2; err=%s", code, errb.String())
	}
	if !strings.Contains(errb.String(), "only accepts --config") {
		t.Fatalf("as-service extra flag error missing: %s", errb.String())
	}
}

func TestKnownHostsMatchingNonStandardPortAndRevoked(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	non22 := write("known22", "[example.test]:2222 ssh-ed25519 "+testVectorPub+"\n")
	if !knownHostsHasEntry(non22, "example.test", 2222, "") {
		t.Fatalf("plain [host]:2222 known_hosts entry was not matched")
	}
	wild := write("wild", "!bad.example.test,*.example.test ssh-ed25519 "+testVectorPub+"\n")
	if !knownHostsHasEntry(wild, "good.example.test", 22, "") {
		t.Fatalf("wildcard known_hosts entry was not matched")
	}
	if knownHostsHasEntry(wild, "bad.example.test", 22, "") {
		t.Fatalf("negated known_hosts pattern was accepted")
	}
	revoked := write("revoked", "@revoked example.test ssh-ed25519 "+testVectorPub+"\n")
	if knownHostsHasEntry(revoked, "example.test", 22, "") {
		t.Fatalf("@revoked known_hosts entry was accepted as a valid host key")
	}
	cert := write("cert", "@cert-authority example.test ssh-ed25519 "+testVectorPub+"\n")
	if knownHostsHasEntry(cert, "example.test", 22, "") {
		t.Fatalf("@cert-authority known_hosts entry was accepted as a valid host key")
	}
	if hasUsableKnownHostsLine("@revoked example.test ssh-ed25519 " + testVectorPub + "\n") {
		t.Fatalf("@revoked ssh-keygen output line was accepted")
	}
	if hasUsableKnownHostsLine("@cert-authority example.test ssh-ed25519 " + testVectorPub + "\n") {
		t.Fatalf("@cert-authority ssh-keygen output line was accepted")
	}
	if !hasUsableKnownHostsLine("# comment\nexample.test ssh-ed25519 " + testVectorPub + "\n") {
		t.Fatalf("normal known_hosts line was rejected")
	}
}

func TestKnownHostsRealKeygenFallbackRejectsRevokedOnly(t *testing.T) {
	sshPath, err := resolveSSHPath("")
	if err != nil {
		t.Skipf("native ssh unavailable: %v", err)
	}
	keygen, err := resolveKeygenPath("", sshPath)
	if err != nil || keygen == "" {
		t.Skipf("native ssh-keygen unavailable: %v", err)
	}
	dir := t.TempDir()
	revoked := filepath.Join(dir, "revoked_known_hosts")
	if err := os.WriteFile(revoked, []byte("@revoked example.test ssh-ed25519 "+testVectorPub+" revoked\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if knownHostsHasEntry(revoked, "example.test", 22, keygen) {
		t.Fatalf("real ssh-keygen -F fallback accepted a @revoked-only known_hosts file")
	}
	cert := filepath.Join(dir, "cert_known_hosts")
	if err := os.WriteFile(cert, []byte("@cert-authority example.test ssh-ed25519 "+testVectorPub+" ca\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if knownHostsHasEntry(cert, "example.test", 22, keygen) {
		t.Fatalf("real ssh-keygen -F fallback accepted a @cert-authority-only known_hosts file")
	}
}

func TestProbeInstanceLockForOptionsReturnsMissingPubError(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "device_ed25519")
	if err := os.WriteFile(keyPath, []byte("dummy"), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := &commonOptions{keyPath: keyPath, dataDir: dir}
	held, err := probeInstanceLockForOptions(servicePaths{DataDir: dir}, opts)
	if err == nil {
		t.Fatalf("probeInstanceLockForOptions missing .pub = held=%v err=nil, want error", held)
	}
	if held {
		t.Fatalf("probeInstanceLockForOptions missing .pub returned held=true with err=%v", err)
	}
}

func TestRunAsServicePrecheckRejectsMissingConfigBeforeRuntimeValidation(t *testing.T) {
	old := activeService
	fake := &fakeServiceController{paths: servicePaths{ConfigPath: filepath.Join(t.TempDir(), "managed", "client.json"), DataDir: filepath.Join(t.TempDir(), "managed")}}
	activeService = fake
	t.Cleanup(func() { activeService = old })
	_, errb := captureCLI(t)
	missing := filepath.Join(t.TempDir(), "missing-client.json")
	code := Main([]string{"run", "--as-service", "--config", missing})
	if code != contract.ExitError {
		t.Fatalf("missing --as-service config precheck code = %d, want %d; err=%s", code, contract.ExitError, errb.String())
	}
	if fake.validateCalls != 0 {
		t.Fatalf("missing config reached ValidateManagedRuntime (calls=%d)", fake.validateCalls)
	}
	if !strings.Contains(errb.String(), "precheck failed") {
		t.Fatalf("missing precheck error text: %s", errb.String())
	}
}

func TestInstanceLockUsesCanonicalManagedPathWhenInstalled(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "device key")
	if err := os.WriteFile(keyPath, []byte("dummy"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath+".pub", []byte("ssh-ed25519 "+testVectorPub+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	managedDir := filepath.Join(dir, "managed")
	if err := os.MkdirAll(managedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	overrideManagedDataDir(t, managedDir)
	opts := &commonOptions{keyPath: keyPath, dataDir: filepath.Join(dir, "portable")}
	lock, err := acquireInstanceLock(opts)
	if err != nil {
		t.Fatalf("acquireInstanceLock: %v", err)
	}
	canonical := instanceLockPath(managedDir, testVectorFP)
	portable := instanceLockPath(opts.dataDir, testVectorFP)
	if _, err := os.Lstat(canonical); err != nil {
		_ = lock.Release()
		t.Fatalf("canonical managed lock file missing: %v", err)
	}
	if _, err := os.Lstat(portable); err == nil {
		_ = lock.Release()
		t.Fatalf("portable lock file was erroneously created when managed root exists")
	}
	if err := lock.Release(); err != nil {
		t.Fatal(err)
	}

	// With no managed root, portable data dir remains the fallback.
	missingManaged := filepath.Join(dir, "no-managed")
	overrideManagedDataDir(t, missingManaged)
	lock2, err := acquireInstanceLock(opts)
	if err != nil {
		t.Fatalf("acquire portable lock: %v", err)
	}
	if _, err := os.Lstat(portable); err != nil {
		_ = lock2.Release()
		t.Fatalf("portable lock file missing when managed root absent: %v", err)
	}
	_ = lock2.Release()
}
