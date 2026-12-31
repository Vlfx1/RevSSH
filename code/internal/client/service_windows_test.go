//go:build windows

package client

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"unsafe"

	"revssh/internal/contract"
)

type fakeSchtasks struct {
	mu            sync.Mutex
	taskXML       []byte
	queryOverride []byte
	failCreateN   int
	failRun       bool
	failDelete    bool
	queryDenied   bool
	runCalls      int
	createCalls   int
	deleteCalls   int
	lastCommand   []string
	events        []string
	onEvent       func(string)
	onEnd         func()
}

func (f *fakeSchtasks) noteLocked(event string) {
	f.events = append(f.events, event)
	if f.onEvent != nil {
		f.onEvent(event)
	}
}

func validateFakeSchtasksCreateXML(data []byte) error {
	if len(data) >= 2 && ((data[0] == 0xFF && data[1] == 0xFE) || (data[0] == 0xFE && data[1] == 0xFF)) {
		text, err := decodeTaskXML(data)
		if err != nil {
			return err
		}
		lower := strings.ToLower(string(text))
		if !strings.Contains(lower, `encoding="utf-16"`) && !strings.Contains(lower, `encoding='utf-16'`) {
			return errors.New("UTF-16 BOM but XML declaration encoding is not UTF-16")
		}
		return nil
	}
	lower := strings.ToLower(string(data))
	if strings.Contains(lower, `encoding="utf-16"`) || strings.Contains(lower, `encoding='utf-16'`) {
		return errors.New("XML declares UTF-16 without a UTF-16 BOM")
	}
	return nil
}

func (f *fakeSchtasks) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastCommand = append([]string{name}, args...)
	if !strings.EqualFold(filepath.Base(name), "schtasks.exe") {
		return nil, errors.New("unexpected command " + name)
	}
	if len(args) == 0 {
		return nil, errors.New("missing action")
	}
	switch args[0] {
	case "/Query":
		f.noteLocked("query")
		if f.queryDenied {
			return []byte("ERROR: Access is denied."), errors.New("exit status 1")
		}
		if f.queryOverride != nil {
			return append([]byte{}, f.queryOverride...), nil
		}
		if len(f.taskXML) == 0 {
			return []byte("ERROR: The system cannot find the file specified."), errors.New("exit status 1")
		}
		return append([]byte{}, f.taskXML...), nil
	case "/Create":
		f.noteLocked("create")
		f.createCalls++
		if f.failCreateN > 0 {
			f.failCreateN--
			return []byte("ERROR: injected task create failure"), errors.New("exit status 1")
		}
		xmlPath := ""
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "/XML" {
				xmlPath = args[i+1]
			}
		}
		if xmlPath == "" {
			return nil, errors.New("missing /XML")
		}
		data, err := os.ReadFile(xmlPath)
		if err != nil {
			return nil, err
		}
		if err := validateFakeSchtasksCreateXML(data); err != nil {
			return []byte("ERROR: " + err.Error()), err
		}
		f.taskXML = data
		f.noteLocked("create-ok")
		return nil, nil
	case "/Run":
		f.noteLocked("run")
		if f.failRun {
			return []byte("ERROR: injected run failure"), errors.New("exit status 1")
		}
		f.runCalls++
		return nil, nil
	case "/End":
		f.noteLocked("end")
		f.runCalls = 0
		if f.onEnd != nil {
			cb := f.onEnd
			f.onEnd = nil
			cb()
		}
		return nil, nil
	case "/Delete":
		f.noteLocked("delete")
		f.deleteCalls++
		if f.failDelete {
			return []byte("ERROR: injected delete failure"), errors.New("exit status 1")
		}
		f.taskXML = nil
		return nil, nil
	default:
		return nil, errors.New("unexpected action " + args[0])
	}
}

type windowsServiceFixture struct {
	root      string
	paths     servicePaths
	opts      *commonOptions
	sourceExe string
	fake      *fakeSchtasks
	deps      windowsDeps
	ownerSID  string
}

func newWindowsServiceFixture(t *testing.T) *windowsServiceFixture {
	t.Helper()
	if st, err := os.Lstat(defaultTrustedSSHPath()); err != nil || st.IsDir() {
		t.Skipf("trusted system ssh not available: %s", defaultTrustedSSHPath())
	}
	ownerSID := testOwnerSID(t)
	root := filepath.Join(t.TempDir(), "root with space")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	keyDir := filepath.Join(root, "user keys")
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(keyDir, "device_ed25519")
	if err := os.WriteFile(keyPath, []byte("dummy device private key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath+".pub", []byte("ssh-ed25519 "+testVectorPub+" test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := protectPrivateKey(keyPath, ownerSID); err != nil {
		t.Fatalf("protect fixture key: %v", err)
	}
	knownHosts := filepath.Join(root, "known_hosts")
	if err := os.WriteFile(knownHosts, []byte("example.test ssh-ed25519 "+testVectorPub+" test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := protectManagedPath(knownHosts, false, ownerSID); err != nil {
		t.Fatalf("protect fixture known_hosts: %v", err)
	}
	dataDir := filepath.Join(root, "data dir")
	paths := servicePaths{
		ConfigPath: filepath.Join(dataDir, "client.json"),
		DataDir:    dataDir,
		InstallExe: filepath.Join(root, "program files", "revssh-client.exe"),
		TaskName:   `\RevSSHTestClient`,
		LogPath:    filepath.Join(dataDir, "logs", "revssh-client.log"),
	}
	overrideManagedDataDir(t, dataDir)
	srcDir := filepath.Join(root, "src")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sourceExe := filepath.Join(srcDir, "revssh-client.exe")
	if err := os.WriteFile(sourceExe, []byte("v1-test-executable-bytes"), 0o755); err != nil {
		t.Fatal(err)
	}
	opts := &commonOptions{
		host:           "example.test",
		port:           22,
		user:           "tunnel-r",
		keyPath:        keyPath,
		fleetKeyPath:   filepath.Join(root, "fleet.key"),
		knownHostsPath: knownHosts,
		localTarget:    "127.0.0.1:22",
		dataDir:        filepath.Join(root, "portable data"),
		logPath:        "",
		ownerSID:       ownerSID,
		configDir:      root,
	}
	fake := &fakeSchtasks{}
	deps := windowsDeps{
		run: fake.run,
		execPath: func() (string, error) {
			return sourceExe, nil
		},
		ensureDirFn: func(path, owner string) error {
			return os.MkdirAll(path, 0o700)
		},
		writeManagedFn: func(path string, data []byte, owner string) error {
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				return err
			}
			return os.WriteFile(path, data, 0o600)
		},
		copyExecutableFn: func(src, dst, owner string) error {
			data, err := os.ReadFile(src)
			if err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
				return err
			}
			return os.WriteFile(dst, data, 0o755)
		},
		ensureLockFn: func(paths servicePaths, opts *commonOptions, owner string) error {
			fp, err := instanceFingerprint(opts.keyPath)
			if err != nil {
				return err
			}
			lp := instanceLockPath(paths.DataDir, fp)
			if err := os.MkdirAll(filepath.Dir(lp), 0o700); err != nil {
				return err
			}
			if _, err := os.Lstat(lp); os.IsNotExist(err) {
				return os.WriteFile(lp, []byte("\n"), 0o600)
			}
			return nil
		},
	}
	// Managed private keys get a strict 2-SID DACL that non-elevated test
	// tokens cannot read back. Keep an in-memory copy so force/rollback tests
	// can snapshot and verify the managed key exactly like an elevated service
	// installer does on disk.
	var cacheMu sync.Mutex
	managedCache := map[string][]byte{}
	fixtureEnsureDir := func(path, owner string) error {
		return os.MkdirAll(path, 0o700)
	}
	deps.copyPrivateKeyFn = func(src, dst, owner string) error {
		data, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		if err := copyManagedPrivateKeyAtomicWith(src, dst, owner, fixtureEnsureDir); err != nil {
			return err
		}
		cacheMu.Lock()
		managedCache[dst] = append([]byte(nil), data...)
		cacheMu.Unlock()
		return nil
	}
	deps.writeManagedKeyFn = func(path string, data []byte, owner string) error {
		if err := writeManagedPrivateKeyAtomicWith(path, data, owner, fixtureEnsureDir); err != nil {
			return err
		}
		cacheMu.Lock()
		managedCache[path] = append([]byte(nil), data...)
		cacheMu.Unlock()
		return nil
	}
	deps.readManagedFileFn = func(path string) ([]byte, bool, error) {
		data, ok, err := readRegularFileIfExists(path)
		if err == nil && ok {
			cacheMu.Lock()
			managedCache[path] = append([]byte(nil), data...)
			cacheMu.Unlock()
			return data, true, nil
		}
		if err != nil && errors.Is(err, os.ErrPermission) {
			cacheMu.Lock()
			data, ok := managedCache[path]
			cacheMu.Unlock()
			if ok {
				return append([]byte(nil), data...), true, nil
			}
		}
		return data, ok, err
	}
	return &windowsServiceFixture{
		root:      root,
		paths:     paths,
		opts:      opts,
		sourceExe: sourceExe,
		fake:      fake,
		deps:      deps,
		ownerSID:  ownerSID,
	}
}

func writeProtectedKnownHostsWithHost(t *testing.T, fx *windowsServiceFixture, extraHost string) string {
	t.Helper()
	src, err := os.ReadFile(fx.opts.knownHostsPath)
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(fx.root, "known_hosts_"+strings.ReplaceAll(extraHost, ".", "_"))
	content := strings.TrimRight(string(src), "\r\n") + "\n" + extraHost + " ssh-ed25519 " + testVectorPub + " extra\n"
	if err := os.WriteFile(dst, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := protectManagedPath(dst, false, fx.ownerSID); err != nil {
		t.Fatalf("protect extra known_hosts: %v", err)
	}
	return dst
}

func TestWindowsManagedConfigReadPrecheckRejectsDirtyACL(t *testing.T) {
	fx := newWindowsServiceFixture(t)
	icacls, err := findICACLS()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resetWindowsACLTree(t, fx.root) })
	cfgPath := filepath.Join(fx.root, "precheck-client.json")
	if err := os.WriteFile(cfgPath, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := protectManagedPath(cfgPath, false, fx.ownerSID); err != nil {
		t.Fatal(err)
	}
	if err := precheckManagedConfigRead(cfgPath); err != nil {
		t.Fatalf("protected managed config rejected by pre-read precheck: %v", err)
	}
	runICACLSTest(t, icacls, cfgPath, "/grant", "*S-1-5-32-545:(W)")
	if err := precheckManagedConfigRead(cfgPath); err == nil {
		t.Fatalf("managed config writable by Users accepted by pre-read precheck")
	}
}

func TestWindowsTaskXMLFieldsAndMutationAnchors(t *testing.T) {
	paths := servicePaths{
		ConfigPath: `C:\ProgramData\RevSSH\client.json`,
		DataDir:    `C:\ProgramData\RevSSH`,
		InstallExe: `C:\Program Files\RevSSH\revssh-client.exe`,
		TaskName:   `\RevSSHClient`,
		LogPath:    `C:\ProgramData\RevSSH\logs\revssh-client.log`,
	}
	xmlText, err := renderWindowsTaskXML(paths)
	if err != nil {
		t.Fatalf("renderWindowsTaskXML: %v", err)
	}
	for _, want := range []string{
		"<BootTrigger>",
		"<UserId>S-1-5-18</UserId>",
		"<RunLevel>HighestAvailable</RunLevel>",
		"<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>",
		"<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>",
		"<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>",
		"<StartWhenAvailable>true</StartWhenAvailable>",
		"<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>",
		"<RestartOnFailure>",
		"<Command>C:\\Program Files\\RevSSH\\revssh-client.exe</Command>",
		`run --as-service --config "C:\ProgramData\RevSSH\client.json"`,
	} {
		if !strings.Contains(xmlText, want) {
			t.Fatalf("task XML missing %q:\n%s", want, xmlText)
		}
	}
	encoded := encodeTaskXMLUTF16(xmlText)
	if len(encoded) < 2 || encoded[0] != 0xFF || encoded[1] != 0xFE {
		t.Fatalf("task XML not UTF-16LE BOM")
	}
	if err := validateWindowsTaskXML(encoded, paths); err != nil {
		t.Fatalf("generated task XML failed validation: %v", err)
	}
	// Explicit ServiceAccount is also accepted by validation for schema variants
	// even though schtasks /Create /XML rejects the literal token and derives
	// ServiceAccount from S-1-5-18 when omitted.
	withExplicit := strings.Replace(xmlText, "<UserId>S-1-5-18</UserId>", "<UserId>S-1-5-18</UserId><LogonType>ServiceAccount</LogonType>", 1)
	if err := validateWindowsTaskXML(encodeTaskXMLUTF16(withExplicit), paths); err != nil {
		t.Fatalf("validator rejected explicit ServiceAccount variant: %v", err)
	}
	mutations := []struct {
		name string
		old  string
		new  string
	}{
		{"disable boot trigger", "<BootTrigger>\r\n      <Enabled>true</Enabled>\r\n    </BootTrigger>", "<BootTrigger>\r\n      <Enabled>false</Enabled>\r\n    </BootTrigger>"},
		{"settings disabled", "<Enabled>true</Enabled>\r\n    <Hidden>false</Hidden>", "<Enabled>false</Enabled>\r\n    <Hidden>false</Hidden>"},
		{"wrong principal", "<UserId>S-1-5-18</UserId>", "<UserId>S-1-5-32-545</UserId>"},
		{"wrong logon type", "<UserId>S-1-5-18</UserId>", "<UserId>S-1-5-18</UserId><LogonType>InteractiveToken</LogonType>"},
		{"wrong run level", "<RunLevel>HighestAvailable</RunLevel>", "<RunLevel>LeastPrivilege</RunLevel>"},
		{"execution time limit", "<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>", "<ExecutionTimeLimit>PT1H</ExecutionTimeLimit>"},
		{"battery start", "<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>", "<DisallowStartIfOnBatteries>true</DisallowStartIfOnBatteries>"},
		{"battery stop", "<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>", "<StopIfGoingOnBatteries>true</StopIfGoingOnBatteries>"},
		{"start when available", "<StartWhenAvailable>true</StartWhenAvailable>", "<StartWhenAvailable>false</StartWhenAvailable>"},
		{"multiple instances", "<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>", "<MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy>"},
		{"missing restart", "<RestartOnFailure>\r\n      <Interval>PT1M</Interval>\r\n      <Count>999</Count>\r\n    </RestartOnFailure>\r\n", ""},
		{"cmd wrapper", "<Command>C:\\Program Files\\RevSSH\\revssh-client.exe</Command>", "<Command>cmd.exe</Command>"},
		{"powershell wrapper", `run --as-service --config "C:\ProgramData\RevSSH\client.json"`, `run --as-service --config "C:\ProgramData\RevSSH\client.json" --accept-new-host-key`},
	}
	for _, m := range mutations {
		mutated := strings.Replace(xmlText, m.old, m.new, 1)
		if mutated == xmlText {
			t.Fatalf("mutation %q did not change XML", m.name)
		}
		if err := validateWindowsTaskXML(encodeTaskXMLUTF16(mutated), paths); err == nil {
			t.Fatalf("mutation %q was not rejected by validateWindowsTaskXML", m.name)
		}
	}
}

func TestWindowsServiceInstallVerifyUninstall(t *testing.T) {
	fx := newWindowsServiceFixture(t)
	ctx := context.Background()
	if err := installWindowsService(ctx, fx.paths, fx.opts, false, fx.deps); err != nil {
		t.Fatalf("installWindowsService: %v", err)
	}
	if fx.fake.createCalls != 1 || fx.fake.runCalls != 1 {
		t.Fatalf("schtasks calls create=%d run=%d, want 1/1", fx.fake.createCalls, fx.fake.runCalls)
	}
	if !strings.HasSuffix(strings.ToLower(fx.fake.lastCommand[0]), `system32\schtasks.exe`) {
		t.Fatalf("schtasks was not invoked via absolute System32 path: %q", fx.fake.lastCommand[0])
	}
	// Installed copy and managed config.
	if data, err := os.ReadFile(fx.paths.InstallExe); err != nil || string(data) != "v1-test-executable-bytes" {
		t.Fatalf("installed exe = %q, %v", data, err)
	}
	managed, err := loadManagedOptionsFromPaths(fx.paths)
	if err != nil {
		t.Fatalf("load managed options: %v", err)
	}
	if managed.host != fx.opts.host || managed.dataDir != fx.paths.DataDir ||
		managed.logPath != fx.paths.LogPath || managed.ownerSID != fx.ownerSID ||
		managed.sshBin != defaultTrustedSSHPath() {
		t.Fatalf("managed config mismatch: %+v", managed)
	}
	if managed.acceptNewHostKey {
		t.Fatalf("managed config persisted accept-new")
	}
	if _, err := os.Lstat(instanceLockPath(fx.paths.DataDir, testVectorFP)); err != nil {
		t.Fatalf("managed lock file not created: %v", err)
	}
	if err := validateWindowsTaskXML(fx.fake.taskXML, fx.paths); err != nil {
		t.Fatalf("registered task XML invalid: %v", err)
	}

	// Probe: installed but not holding lock -> stopped; lock held -> running.
	state, err := probeWindowsService(ctx, fx.paths, fx.deps)
	if err != nil || state != serviceStopped {
		t.Fatalf("probe before lock = %q, %v; want stopped", state, err)
	}
	lock, err := acquireInstanceLock(managed)
	if err != nil {
		t.Fatalf("acquireInstanceLock on installed managed config: %v", err)
	}
	state, err = probeWindowsService(ctx, fx.paths, fx.deps)
	if err != nil || state != serviceRunning {
		_ = lock.Release()
		t.Fatalf("probe with lock = %q, %v; want running", state, err)
	}
	_ = lock.Release()
	state, err = probeWindowsService(ctx, fx.paths, fx.deps)
	if err != nil || state != serviceStopped {
		t.Fatalf("probe after lock release = %q, %v; want stopped", state, err)
	}

	if err := uninstallWindowsService(ctx, fx.paths, fx.deps); err != nil {
		t.Fatalf("uninstallWindowsService: %v", err)
	}
	if len(fx.fake.taskXML) != 0 {
		t.Fatalf("task still registered after uninstall")
	}
	for _, p := range []string{
		fx.paths.ConfigPath,
		fx.paths.InstallExe,
		managedKeyPathFor(fx.paths),
		managedPubKeyPathFor(fx.paths),
		managedKnownHostsPathFor(fx.paths),
		fx.paths.DataDir,
	} {
		if _, err := os.Lstat(p); err == nil {
			t.Fatalf("uninstall left managed path behind: %s", p)
		}
	}
	if state, err := probeWindowsService(ctx, fx.paths, fx.deps); err != nil || state != serviceNotInstalled {
		t.Fatalf("probe after uninstall = %q, %v; want not_installed", state, err)
	}
}

func TestWindowsServiceInstallFailureZeroResidue(t *testing.T) {
	fx := newWindowsServiceFixture(t)
	fx.fake.failCreateN = 1
	ctx := context.Background()
	if err := installWindowsService(ctx, fx.paths, fx.opts, false, fx.deps); err == nil {
		t.Fatalf("install succeeded despite injected task create failure")
	}
	if len(fx.fake.taskXML) != 0 {
		t.Fatalf("task left behind after failed new install")
	}
	for _, p := range []string{fx.paths.ConfigPath, fx.paths.InstallExe, fx.paths.DataDir, filepath.Dir(fx.paths.InstallExe)} {
		if _, err := os.Lstat(p); err == nil {
			t.Fatalf("failed new install left path behind: %s", p)
		}
	}
}

func TestWindowsServiceInstallForceFailureRestoresSnapshot(t *testing.T) {
	fx := newWindowsServiceFixture(t)
	ctx := context.Background()
	if err := installWindowsService(ctx, fx.paths, fx.opts, false, fx.deps); err != nil {
		t.Fatalf("initial install: %v", err)
	}
	oldTask := append([]byte{}, fx.fake.taskXML...)
	oldConfig, err := os.ReadFile(fx.paths.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	oldExe, err := os.ReadFile(fx.paths.InstallExe)
	if err != nil {
		t.Fatal(err)
	}

	// New version: changed host + new exe bytes; make task create fail once so
	// rollback restores the old task on the following /Create.
	newOpts := *fx.opts
	newOpts.host = "new.example.test"
	newOpts.knownHostsPath = writeProtectedKnownHostsWithHost(t, fx, newOpts.host)
	if err := os.WriteFile(fx.sourceExe, []byte("v2-new-executable-bytes"), 0o755); err != nil {
		t.Fatal(err)
	}
	fx.fake.failCreateN = 1
	fx.fake.events = nil
	if err := installWindowsService(ctx, fx.paths, &newOpts, true, fx.deps); err == nil {
		t.Fatalf("force install succeeded despite injected failure")
	}
	for _, ev := range fx.fake.events {
		if ev == "run" {
			t.Fatalf("rollback started the old task even though it was not running: %v", fx.fake.events)
		}
	}
	if string(fx.fake.taskXML) != string(oldTask) {
		t.Fatalf("old task XML was not restored after failed --force install")
	}
	gotConfig, err := os.ReadFile(fx.paths.ConfigPath)
	if err != nil {
		t.Fatalf("read restored config: %v", err)
	}
	if string(gotConfig) != string(oldConfig) {
		t.Fatalf("old config was not restored after failed --force install:\n%s", gotConfig)
	}
	gotExe, err := os.ReadFile(fx.paths.InstallExe)
	if err != nil {
		t.Fatalf("read restored exe: %v", err)
	}
	if string(gotExe) != string(oldExe) {
		t.Fatalf("old executable was not restored after failed --force install: %q", gotExe)
	}
	managed, err := loadManagedOptionsFromPaths(fx.paths)
	if err != nil || managed.host != "example.test" {
		t.Fatalf("restored managed host = %v, %v; want example.test", managed, err)
	}
}

func TestWindowsInstallManagedSelfContainedCopiesRedAnchor(t *testing.T) {
	fx := newWindowsServiceFixture(t)
	t.Cleanup(func() { resetWindowsACLTree(t, fx.root) })
	ctx := context.Background()
	sourceKey, err := os.ReadFile(fx.opts.keyPath)
	if err != nil {
		t.Fatal(err)
	}
	sourcePub, err := os.ReadFile(fx.opts.keyPath + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	sourceKH, err := os.ReadFile(fx.opts.knownHostsPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := installWindowsService(ctx, fx.paths, fx.opts, false, fx.deps); err != nil {
		t.Fatalf("installWindowsService: %v", err)
	}
	managed, err := loadManagedOptionsFromPaths(fx.paths)
	if err != nil {
		t.Fatalf("load managed options: %v", err)
	}
	managedKey := managedKeyPathFor(fx.paths)
	managedPub := managedPubKeyPathFor(fx.paths)
	managedKH := managedKnownHostsPathFor(fx.paths)
	if !sameWindowsPath(managed.keyPath, managedKey) {
		t.Fatalf("managed key_path = %q, want %q", managed.keyPath, managedKey)
	}
	if !sameWindowsPath(managed.knownHostsPath, managedKH) {
		t.Fatalf("managed known_hosts_path = %q, want %q", managed.knownHostsPath, managedKH)
	}
	if !sameWindowsPath(managedPub, managedKey+".pub") {
		t.Fatalf("managed pub path = %q", managedPub)
	}
	gotPub, err := os.ReadFile(managedPub)
	if err != nil || string(gotPub) != string(sourcePub) {
		t.Fatalf("managed .pub content mismatch: err=%v data=%q", err, gotPub)
	}
	gotKH, err := os.ReadFile(managedKH)
	if err != nil || string(gotKH) != string(sourceKH) {
		t.Fatalf("managed known_hosts content mismatch: err=%v data=%q", err, gotKH)
	}
	gotKey, gotKeyOK, err := fx.deps.readManagedFile(managedKey)
	if err != nil || !gotKeyOK || string(gotKey) != string(sourceKey) {
		t.Fatalf("managed private key content mismatch: ok=%v err=%v data=%q", gotKeyOK, err, gotKey)
	}
	// Source key/known_hosts must remain untouched at their original paths.
	if got, err := os.ReadFile(fx.opts.keyPath); err != nil || string(got) != string(sourceKey) {
		t.Fatalf("source private key changed: err=%v", err)
	}
	if got, err := os.ReadFile(fx.opts.knownHostsPath); err != nil || string(got) != string(sourceKH) {
		t.Fatalf("source known_hosts changed: err=%v", err)
	}

	// Managed private key: exactly 2 SIDs, SYSTEM + Administrators, no ownerSID.
	entries, protected, err := inspectFileDACL(managedKey)
	if err != nil {
		t.Fatalf("inspect managed private key DACL: %v", err)
	}
	if !protected {
		t.Fatalf("managed private key DACL is not protected")
	}
	if len(entries) != 2 {
		t.Fatalf("managed private key has %d ACEs, want exactly 2: %+v", len(entries), entries)
	}
	allowedKey := map[string]bool{"S-1-5-18": true, "S-1-5-32-544": true}
	for _, e := range entries {
		sid := normalizedSID(e.Sid)
		if sid == normalizedSID(fx.ownerSID) {
			t.Fatalf("managed private key retains ownerSID ACE %s: %+v", fx.ownerSID, entries)
		}
		if !allowedKey[sid] {
			t.Fatalf("managed private key has unexpected SID %s: %+v", e.Sid, entries)
		}
		if e.AceType != windowsAccessAllowedACEType || e.AceFlags != 0 || e.Mask&windowsFileAllAccess != windowsFileAllAccess {
			t.Fatalf("managed private key has non-converged ACE %+v", e)
		}
	}
	if ok, detail, err := checkServicePrivateKeyProtection(managedKey); err != nil || !ok {
		t.Fatalf("checkServicePrivateKeyProtection = %v, %q, %v", ok, detail, err)
	}
	// Managed .pub and known_hosts: normal managed 3-SID DACL with owner read.
	pubEntries, pubProtected, err := inspectFileDACL(managedPub)
	if err != nil || !pubProtected {
		t.Fatalf("inspect managed .pub DACL: protected=%v err=%v", pubProtected, err)
	}
	if len(pubEntries) != 3 {
		t.Fatalf("managed .pub has %d ACEs, want 3: %+v", len(pubEntries), pubEntries)
	}
	foundOwner := false
	for _, e := range pubEntries {
		if normalizedSID(e.Sid) == normalizedSID(fx.ownerSID) {
			foundOwner = true
			if e.Mask&windowsFileWriteMask != 0 || e.Mask == 0 {
				t.Fatalf("managed .pub owner ACE is not read-only: %+v", e)
			}
		}
	}
	if !foundOwner {
		t.Fatalf("managed .pub missing ownerSID read ACE %s: %+v", fx.ownerSID, pubEntries)
	}
	if ok, detail, err := checkManagedPathACL(managedPub, false, fx.ownerSID); err != nil || !ok {
		t.Fatalf("managed .pub ACL check = %v, %q, %v", ok, detail, err)
	}
	if ok, detail, err := checkManagedPathACL(managedKH, false, fx.ownerSID); err != nil || !ok {
		t.Fatalf("managed known_hosts ACL check = %v, %q, %v", ok, detail, err)
	}
	khEntries, khProtected, err := inspectFileDACL(managedKH)
	if err != nil || !khProtected || len(khEntries) != 3 {
		t.Fatalf("managed known_hosts DACL = protected=%v entries=%+v err=%v", khProtected, khEntries, err)
	}
}

func TestWindowsServicePrivateKeyRejectsOwnerSIDACERedAnchor(t *testing.T) {
	ownerSID := testOwnerSID(t)
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "service_key")
	if err := os.WriteFile(keyPath, []byte("dummy service private key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := protectServicePrivateKey(keyPath); err != nil {
		t.Fatalf("protectServicePrivateKey: %v", err)
	}
	if ok, detail, err := checkServicePrivateKeyProtection(keyPath); err != nil || !ok {
		t.Fatalf("strict service key check = %v, %q, %v", ok, detail, err)
	}
	icacls, err := findICACLS()
	if err != nil {
		t.Fatal(err)
	}
	runICACLSTest(t, icacls, keyPath, "/grant", "*"+ownerSID+":(R)")
	if ok, detail, err := checkServicePrivateKeyProtection(keyPath); err != nil || ok {
		t.Fatalf("3-SID service key containing ownerSID accepted: ok=%v detail=%q err=%v", ok, detail, err)
	}
	if err := protectServicePrivateKey(keyPath); err != nil {
		t.Fatalf("restore strict service key: %v", err)
	}
	entries, _, err := inspectFileDACL(keyPath)
	if err != nil || len(entries) != 2 {
		t.Fatalf("restored service key entries=%+v err=%v, want 2", entries, err)
	}
	for _, e := range entries {
		if normalizedSID(e.Sid) == normalizedSID(ownerSID) {
			t.Fatalf("restored service key still contains ownerSID ACE: %+v", entries)
		}
	}
}

func TestWindowsConfigDiffManagedKeyAndKnownHostsSemantics(t *testing.T) {
	dir := t.TempDir()
	const otherPub = "AAAAC3NzaC1lZDI1NTE5AAAAILu3ALSp1Yb+guiP/GUzh2J0qyA+apo9m+LOM4tNMclf"
	managedDir := filepath.Join(dir, "managed")
	if err := os.MkdirAll(managedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	sourceKey := write("key1", "dummy key one\n")
	write("key1.pub", "ssh-ed25519 "+testVectorPub+" one\n")
	sourceKey2 := write("key2", "dummy key two\n")
	write("key2.pub", "ssh-ed25519 "+otherPub+" two\n")
	kh1 := write("source_known_hosts", "example.test ssh-ed25519 "+testVectorPub+" one\n")
	managedKeyPath := filepath.Join(managedDir, "keys", deviceKeyFileName)
	managedPubPath := managedKeyPath + ".pub"
	if err := os.MkdirAll(filepath.Dir(managedPubPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(managedKeyPath, []byte("dummy key one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(managedPubPath, []byte("ssh-ed25519 "+testVectorPub+" one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	managedKH := filepath.Join(managedDir, knownHostsFileName)
	if err := os.WriteFile(managedKH, []byte("example.test ssh-ed25519 "+testVectorPub+" one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	requested := commonOptions{
		host:           "example.test",
		port:           22,
		user:           "tunnel-r",
		keyPath:        sourceKey,
		fleetKeyPath:   filepath.Join(dir, "fleet.key"),
		knownHostsPath: kh1,
		slotCachePath:  filepath.Join(managedDir, "state", slotCacheFileName),
		localTarget:    "127.0.0.1:22",
		sshBin:         `C:\Windows\System32\OpenSSH\ssh.exe`,
		logPath:        filepath.Join(managedDir, "logs", "revssh-client.log"),
		dataDir:        managedDir,
		ownerSID:       "S-1-5-21-1-2-3-500",
	}
	installed := requested
	installed.keyPath = managedKeyPath
	installed.knownHostsPath = managedKH
	installed.sshBin = requested.sshBin
	if diff := configDiff(&requested, &installed); len(diff) != 0 {
		t.Fatalf("same-fingerprint key and same-sha256 known_hosts produced false diff: %v", diff)
	}
	// Different private key (different .pub fingerprint) must diff.
	reqOtherKey := requested
	reqOtherKey.keyPath = sourceKey2
	if diff := configDiff(&reqOtherKey, &installed); !diffContainsField(diff, "key_path:") {
		t.Fatalf("different private key did not produce key_path diff: %v", diff)
	}
	// Different source known_hosts content must diff.
	write("source_known_hosts", "example.test ssh-ed25519 "+testVectorPub+" one\nextra.test ssh-ed25519 "+testVectorPub+" extra\n")
	if diff := configDiff(&requested, &installed); !diffContainsField(diff, "known_hosts_path:") {
		t.Fatalf("different source known_hosts content did not produce known_hosts_path diff: %v", diff)
	}
	write("source_known_hosts", "example.test ssh-ed25519 "+testVectorPub+" one\n")
	// Different managed copy content must diff too.
	if err := os.WriteFile(managedKH, []byte("example.test ssh-ed25519 "+testVectorPub+" one\nchanged\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if diff := configDiff(&requested, &installed); !diffContainsField(diff, "known_hosts_path:") {
		t.Fatalf("different managed known_hosts content did not produce known_hosts_path diff: %v", diff)
	}
	if err := os.WriteFile(managedKH, []byte("example.test ssh-ed25519 "+testVectorPub+" one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Only the managed known_hosts copy gets the content-hash equivalence.
	otherKH := write("other_known_hosts", "example.test ssh-ed25519 "+testVectorPub+" one\n")
	installedOtherKH := installed
	installedOtherKH.knownHostsPath = otherKH
	if diff := configDiff(&requested, &installedOtherKH); !diffContainsField(diff, "known_hosts_path:") {
		t.Fatalf("non-managed known_hosts path with equal content was treated as same: %v", diff)
	}
}

func diffContainsField(diff []string, prefix string) bool {
	for _, line := range diff {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}
	return false
}

func TestWindowsForceRollbackRestoresManagedKeyPubKnownHosts(t *testing.T) {
	fx := newWindowsServiceFixture(t)
	t.Cleanup(func() { resetWindowsACLTree(t, fx.root) })
	ctx := context.Background()
	if err := installWindowsService(ctx, fx.paths, fx.opts, false, fx.deps); err != nil {
		t.Fatalf("initial install: %v", err)
	}
	managedKey := managedKeyPathFor(fx.paths)
	managedPub := managedPubKeyPathFor(fx.paths)
	managedKH := managedKnownHostsPathFor(fx.paths)
	oldKey, ok, err := fx.deps.readManagedFile(managedKey)
	if err != nil || !ok {
		t.Fatalf("read initial managed key: ok=%v err=%v", ok, err)
	}
	oldPub, err := os.ReadFile(managedPub)
	if err != nil {
		t.Fatal(err)
	}
	oldKH, err := os.ReadFile(managedKH)
	if err != nil {
		t.Fatal(err)
	}
	const otherPub = "AAAAC3NzaC1lZDI1NTE5AAAAILu3ALSp1Yb+guiP/GUzh2J0qyA+apo9m+LOM4tNMclf"
	key2 := filepath.Join(fx.root, "user keys", "device2")
	if err := os.WriteFile(key2, []byte("second device private key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key2+".pub", []byte("ssh-ed25519 "+otherPub+" second\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := protectPrivateKey(key2, fx.ownerSID); err != nil {
		t.Fatalf("protect key2: %v", err)
	}
	kh2 := filepath.Join(fx.root, "known_hosts_new")
	if err := os.WriteFile(kh2, []byte("new.example.test ssh-ed25519 "+otherPub+" new\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := protectManagedPath(kh2, false, fx.ownerSID); err != nil {
		t.Fatalf("protect new known_hosts: %v", err)
	}
	newOpts := *fx.opts
	newOpts.host = "new.example.test"
	newOpts.keyPath = key2
	newOpts.knownHostsPath = kh2
	if err := os.WriteFile(fx.sourceExe, []byte("v2-new-executable-bytes"), 0o755); err != nil {
		t.Fatal(err)
	}
	fx.fake.failCreateN = 1
	if err := installWindowsService(ctx, fx.paths, &newOpts, true, fx.deps); err == nil {
		t.Fatalf("force install succeeded despite injected task create failure")
	}
	managed, err := loadManagedOptionsFromPaths(fx.paths)
	if err != nil {
		t.Fatalf("load restored managed config: %v", err)
	}
	if managed.host != "example.test" || !sameWindowsPath(managed.keyPath, managedKey) || !sameWindowsPath(managed.knownHostsPath, managedKH) {
		t.Fatalf("restored managed config unexpected: %+v", managed)
	}
	gotPub, err := os.ReadFile(managedPub)
	if err != nil || string(gotPub) != string(oldPub) {
		t.Fatalf("managed .pub not restored: err=%v data=%q", err, gotPub)
	}
	gotKH, err := os.ReadFile(managedKH)
	if err != nil || string(gotKH) != string(oldKH) {
		t.Fatalf("managed known_hosts not restored: err=%v data=%q", err, gotKH)
	}
	gotKey, ok, err := fx.deps.readManagedFile(managedKey)
	if err != nil || !ok || string(gotKey) != string(oldKey) {
		t.Fatalf("managed private key not restored: ok=%v err=%v data=%q", ok, err, gotKey)
	}
	if ok, detail, err := checkServicePrivateKeyProtection(managedKey); err != nil || !ok {
		t.Fatalf("restored managed key ACL = %v, %q, %v", ok, detail, err)
	}
	if ok, detail, err := checkManagedPathACL(managedPub, false, fx.ownerSID); err != nil || !ok {
		t.Fatalf("restored managed .pub ACL = %v, %q, %v", ok, detail, err)
	}
	if ok, detail, err := checkManagedPathACL(managedKH, false, fx.ownerSID); err != nil || !ok {
		t.Fatalf("restored managed known_hosts ACL = %v, %q, %v", ok, detail, err)
	}
}

func TestWindowsRunD8NoFalseDiffForManagedCopies(t *testing.T) {
	fx := newWindowsServiceFixture(t)
	if err := installWindowsService(context.Background(), fx.paths, fx.opts, false, fx.deps); err != nil {
		t.Fatalf("installWindowsService: %v", err)
	}
	managed, err := loadManagedOptionsFromPaths(fx.paths)
	if err != nil {
		t.Fatalf("load managed options: %v", err)
	}
	runStartup := func(opts *commonOptions) (int, string) {
		t.Helper()
		svc := &fakeServiceController{paths: fx.paths, admin: true, probeState: serviceRunning, managed: managed}
		var logs, errs strings.Builder
		code := runDefaultStartup(context.Background(), opts, runStartupDeps{
			svc:  svc,
			logf: func(format string, args ...any) { fmt.Fprintf(&logs, format, args...) },
			errf: func(format string, args ...any) { fmt.Fprintf(&errs, format, args...) },
		})
		return code, logs.String() + errs.String()
	}
	if code, text := runStartup(fx.opts); code != contract.ExitOK || !strings.Contains(text, "already running") {
		t.Fatalf("same source key/known_hosts produced run D-8 failure: code=%d out=%s", code, text)
	}
	const otherPub = "AAAAC3NzaC1lZDI1NTE5AAAAILu3ALSp1Yb+guiP/GUzh2J0qyA+apo9m+LOM4tNMclf"
	otherKey := filepath.Join(fx.root, "user keys", "other_key")
	if err := os.WriteFile(otherKey, []byte("other private key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(otherKey+".pub", []byte("ssh-ed25519 "+otherPub+" other\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	changedKey := *fx.opts
	changedKey.keyPath = otherKey
	if code, text := runStartup(&changedKey); code != contract.ExitError || !strings.Contains(text, "key_path:") {
		t.Fatalf("changed key did not produce run D-8 key_path diff: code=%d out=%s", code, text)
	}
	otherKH := filepath.Join(fx.root, "known_hosts_changed")
	if err := os.WriteFile(otherKH, []byte("changed.example.test ssh-ed25519 "+otherPub+" changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	changedKH := *fx.opts
	changedKH.knownHostsPath = otherKH
	if code, text := runStartup(&changedKH); code != contract.ExitError || !strings.Contains(text, "known_hosts_path:") {
		t.Fatalf("changed known_hosts did not produce run D-8 known_hosts_path diff: code=%d out=%s", code, text)
	}
}

func TestWindowsProbeAfterQueryDeniedUsesManagedStateRedAnchors(t *testing.T) {
	t.Run("readable managed layout lock states", func(t *testing.T) {
		fx := newWindowsServiceFixture(t)
		ctx := context.Background()
		if err := installWindowsService(ctx, fx.paths, fx.opts, false, fx.deps); err != nil {
			t.Fatalf("installWindowsService: %v", err)
		}
		fx.fake.queryDenied = true
		state, err := probeWindowsService(ctx, fx.paths, fx.deps)
		if err != nil || state != serviceStopped {
			t.Fatalf("probe denied without lock = %q, %v; want stopped", state, err)
		}
		managed, err := loadManagedOptionsFromPaths(fx.paths)
		if err != nil {
			t.Fatalf("load managed options: %v", err)
		}
		lock, err := acquireInstanceLock(managed)
		if err != nil {
			t.Fatalf("acquireInstanceLock: %v", err)
		}
		state, err = probeWindowsService(ctx, fx.paths, fx.deps)
		if err != nil || state != serviceRunning {
			_ = lock.Release()
			t.Fatalf("probe denied with lock = %q, %v; want running", state, err)
		}
		_ = lock.Release()
		state, err = probeWindowsService(ctx, fx.paths, fx.deps)
		if err != nil || state != serviceStopped {
			t.Fatalf("probe denied after lock release = %q, %v; want stopped", state, err)
		}
	})

	t.Run("missing managed config stays unknown", func(t *testing.T) {
		fx := newWindowsServiceFixture(t)
		ctx := context.Background()
		if err := installWindowsService(ctx, fx.paths, fx.opts, false, fx.deps); err != nil {
			t.Fatalf("installWindowsService: %v", err)
		}
		fx.fake.queryDenied = true
		if err := os.Remove(fx.paths.ConfigPath); err != nil {
			t.Fatalf("remove managed config: %v", err)
		}
		if state, err := probeWindowsService(ctx, fx.paths, fx.deps); err != nil || state != serviceUnknownAccessDenied {
			t.Fatalf("probe denied with missing config = %q, %v; want unknown_access_denied", state, err)
		}
	})

	t.Run("missing install exe stays unknown", func(t *testing.T) {
		fx := newWindowsServiceFixture(t)
		ctx := context.Background()
		if err := installWindowsService(ctx, fx.paths, fx.opts, false, fx.deps); err != nil {
			t.Fatalf("installWindowsService: %v", err)
		}
		fx.fake.queryDenied = true
		if err := os.Remove(fx.paths.InstallExe); err != nil {
			t.Fatalf("remove install exe: %v", err)
		}
		if state, err := probeWindowsService(ctx, fx.paths, fx.deps); err != nil || state != serviceUnknownAccessDenied {
			t.Fatalf("probe denied with missing exe = %q, %v; want unknown_access_denied", state, err)
		}
	})

	t.Run("unreadable managed config stays unknown", func(t *testing.T) {
		fx := newWindowsServiceFixture(t)
		t.Cleanup(func() { resetWindowsACLTree(t, fx.root) })
		ctx := context.Background()
		if err := installWindowsService(ctx, fx.paths, fx.opts, false, fx.deps); err != nil {
			t.Fatalf("installWindowsService: %v", err)
		}
		fx.fake.queryDenied = true
		icacls, err := findICACLS()
		if err != nil {
			t.Fatal(err)
		}
		runICACLSTest(t, icacls, fx.paths.ConfigPath, "/deny", "*"+fx.ownerSID+":(R)")
		if state, err := probeWindowsService(ctx, fx.paths, fx.deps); err != nil || state != serviceUnknownAccessDenied {
			t.Fatalf("probe denied with unreadable config = %q, %v; want unknown_access_denied", state, err)
		}
	})
}

func TestWindowsServiceStatusUnknownAccessDeniedOutput(t *testing.T) {
	old := activeService
	dir := t.TempDir()
	fake := &fakeServiceController{
		paths: servicePaths{
			ConfigPath: filepath.Join(dir, "managed", "client.json"),
			DataDir:    filepath.Join(dir, "managed"),
		},
		probeState: serviceUnknownAccessDenied,
	}
	activeService = fake
	t.Cleanup(func() { activeService = old })
	out, _ := captureCLI(t)
	code := Main([]string{"service", "status"})
	if code != contract.ExitError {
		t.Fatalf("service status unknown access denied code = %d, want %d", code, contract.ExitError)
	}
	text := out.String()
	if !strings.Contains(text, "installed: unknown\n") {
		t.Fatalf("service status did not report installed: unknown:\n%s", text)
	}
	if !strings.Contains(text, "state: unknown_access_denied\n") {
		t.Fatalf("service status did not report unknown_access_denied state:\n%s", text)
	}
}

func encodeOEMForTest(t *testing.T, text string) []byte {
	t.Helper()
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	getOEMCP := kernel32.NewProc("GetOEMCP")
	wideToMulti := kernel32.NewProc("WideCharToMultiByte")
	cp, _, _ := getOEMCP.Call()
	if cp == 0 {
		t.Fatal("GetOEMCP failed")
	}
	u, err := syscall.UTF16FromString(text)
	if err != nil {
		t.Fatal(err)
	}
	u = u[:len(u)-1]
	if len(u) == 0 {
		return nil
	}
	need, _, _ := wideToMulti.Call(cp, 0, uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)), 0, 0, 0, 0)
	if need == 0 {
		t.Fatal("WideCharToMultiByte size query failed")
	}
	out := make([]byte, int(need))
	got, _, _ := wideToMulti.Call(cp, 0, uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)), uintptr(unsafe.Pointer(&out[0])), uintptr(len(out)), 0, 0)
	if got == 0 {
		t.Fatal("WideCharToMultiByte encode failed")
	}
	return out
}

func TestWindowsTaskXMLOEMDecodeNonASCII(t *testing.T) {
	var chosen string
	for _, candidate := range []string{"é", "ü", "ñ", "Ω", "中"} {
		raw := encodeOEMForTest(t, candidate)
		decoded, err := decodeTaskXMLText(raw)
		if err == nil && decoded == candidate {
			chosen = candidate
			break
		}
	}
	if chosen == "" {
		t.Skip("no non-ASCII character representable in the current OEM code page")
	}
	xmlText := `<?xml version="1.0" encoding="UTF-16"?>` + "\r\n<Task><Description>" + chosen + "</Description></Task>\r\n"
	raw := encodeOEMForTest(t, xmlText)
	if len(raw) == 0 {
		t.Fatal("empty OEM encoding")
	}
	decoded, err := decodeTaskXMLText(raw)
	if err != nil {
		t.Fatalf("decodeTaskXMLText OEM: %v", err)
	}
	if decoded != xmlText {
		t.Fatalf("OEM decode mismatch: %q want %q", decoded, xmlText)
	}
	canonical, err := canonicalTaskXMLBytes(raw)
	if err != nil {
		t.Fatalf("canonicalTaskXMLBytes OEM: %v", err)
	}
	if len(canonical) < 2 || canonical[0] != 0xFF || canonical[1] != 0xFE {
		t.Fatalf("canonical OEM XML missing UTF-16LE BOM")
	}
	again, err := decodeTaskXMLText(canonical)
	if err != nil || again != xmlText {
		t.Fatalf("canonical round-trip mismatch: err=%v", err)
	}
}

func TestWindowsTaskXMLSnapshotLegacySingleByteRestoredAsUTF16(t *testing.T) {
	fx := newWindowsServiceFixture(t)
	ctx := context.Background()
	if err := installWindowsService(ctx, fx.paths, fx.opts, false, fx.deps); err != nil {
		t.Fatalf("initial install: %v", err)
	}
	oldTask := append([]byte{}, fx.fake.taskXML...)
	oldTextBytes, err := decodeTaskXML(oldTask)
	if err != nil {
		t.Fatalf("decode old task XML: %v", err)
	}
	oldText := string(oldTextBytes)

	// Simulate real Windows schtasks /Query /XML on a non-UTF16-aware code path:
	// UTF-16 declaration but single-byte OEM/ANSI body without a BOM.
	legacy := []byte(oldText)
	if err := validateFakeSchtasksCreateXML(legacy); err == nil {
		t.Fatalf("test setup: mock /Create must reject a single-byte UTF-16 declaration without BOM")
	}
	fx.fake.queryOverride = legacy
	fx.fake.failCreateN = 1
	newOpts := *fx.opts
	newOpts.host = "new.example.test"
	newOpts.knownHostsPath = writeProtectedKnownHostsWithHost(t, fx, newOpts.host)
	if err := os.WriteFile(fx.sourceExe, []byte("v2-new-executable-bytes"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := installWindowsService(ctx, fx.paths, &newOpts, true, fx.deps); err == nil {
		t.Fatalf("force install succeeded despite injected create failure")
	} else if strings.Contains(err.Error(), "rollback also failed") {
		t.Fatalf("rollback failed to restore legacy snapshot: %v", err)
	}
	finalXML := fx.fake.taskXML
	if len(finalXML) < 2 || finalXML[0] != 0xFF || finalXML[1] != 0xFE {
		t.Fatalf("restored task XML lacks UTF-16LE BOM (len=%d)", len(finalXML))
	}
	canonicalOld, err := canonicalTaskXMLBytes(oldTask)
	if err != nil {
		t.Fatalf("canonical old task XML: %v", err)
	}
	if string(finalXML) != string(canonicalOld) {
		t.Fatalf("restored task XML is not the canonical old snapshot")
	}
	decoded, err := decodeTaskXML(finalXML)
	if err != nil {
		t.Fatalf("decode restored task XML: %v", err)
	}
	if string(decoded) != oldText {
		t.Fatalf("restored task XML text changed after legacy decode/re-encode")
	}
}

func TestWindowsForceRollbackRestoresFilesBeforeRun(t *testing.T) {
	fx := newWindowsServiceFixture(t)
	ctx := context.Background()
	if err := installWindowsService(ctx, fx.paths, fx.opts, false, fx.deps); err != nil {
		t.Fatalf("initial install: %v", err)
	}
	oldTask := append([]byte{}, fx.fake.taskXML...)
	oldConfig, err := os.ReadFile(fx.paths.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	oldExe, err := os.ReadFile(fx.paths.InstallExe)
	if err != nil {
		t.Fatal(err)
	}
	overrideManagedDataDir(t, filepath.Join(fx.root, "no-managed"))
	managed, err := loadManagedOptionsFromPaths(fx.paths)
	if err != nil {
		t.Fatalf("load managed options: %v", err)
	}
	lock, err := acquireInstanceLock(managed)
	if err != nil {
		t.Fatalf("acquire old service lock: %v", err)
	}
	defer func() { _ = lock.Release() }()

	var events []string
	note := func(ev string) { events = append(events, ev) }
	fx.fake.onEvent = note
	fx.fake.onEnd = func() { _ = lock.Release() }
	fx.deps.writeManagedFn = func(path string, data []byte, owner string) error {
		switch path {
		case fx.paths.ConfigPath:
			if string(data) == string(oldConfig) {
				note("restore:config")
			} else {
				note("write:config-new")
			}
		case fx.paths.InstallExe:
			if string(data) == string(oldExe) {
				note("restore:exe")
			} else {
				note("write:exe-new")
			}
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
		return os.WriteFile(path, data, 0o600)
	}
	fx.fake.failRun = true
	newOpts := *fx.opts
	newOpts.host = "new.example.test"
	newOpts.knownHostsPath = writeProtectedKnownHostsWithHost(t, fx, newOpts.host)
	if err := os.WriteFile(fx.sourceExe, []byte("v2-new-executable-bytes"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := installWindowsService(ctx, fx.paths, &newOpts, true, fx.deps); err == nil {
		t.Fatalf("force install succeeded despite injected /Run failure")
	} else {
		t.Logf("force install returned expected error: %v", err)
	}
	if string(fx.fake.taskXML) != string(oldTask) {
		t.Fatalf("old task XML not restored byte-for-byte after /Run failure")
	}
	gotConfig, err := os.ReadFile(fx.paths.ConfigPath)
	if err != nil || string(gotConfig) != string(oldConfig) {
		t.Fatalf("old config not restored after /Run failure: err=%v", err)
	}
	gotExe, err := os.ReadFile(fx.paths.InstallExe)
	if err != nil || string(gotExe) != string(oldExe) {
		t.Fatalf("old exe not restored after /Run failure: err=%v", err)
	}

	indexOf := func(name string) int {
		for i := len(events) - 1; i >= 0; i-- {
			if events[i] == name {
				return i
			}
		}
		return -1
	}
	restoreConfig := indexOf("restore:config")
	restoreExe := indexOf("restore:exe")
	lastRun := indexOf("run")
	lastCreate := indexOf("create-ok")
	if restoreConfig < 0 || restoreExe < 0 || lastRun < 0 || lastCreate < 0 {
		t.Fatalf("missing rollback events: %v", events)
	}
	if lastCreate < restoreConfig || lastCreate < restoreExe {
		t.Fatalf("old task was recreated before config/exe restore: %v", events)
	}
	if lastRun < restoreConfig || lastRun < restoreExe || lastRun < lastCreate {
		t.Fatalf("old task /Run happened before file/task restore: %v", events)
	}
}

func TestWindowsServicePreflightRejectsBadInputs(t *testing.T) {
	fx := newWindowsServiceFixture(t)
	ctx := context.Background()
	_ = ctx
	cases := []struct {
		name string
		mut  func(o *commonOptions)
	}{
		{"missing key", func(o *commonOptions) { o.keyPath = filepath.Join(fx.root, "no-such-key") }},
		{"missing known_hosts", func(o *commonOptions) { o.knownHostsPath = filepath.Join(fx.root, "no-known-hosts") }},
		{"known_hosts missing entry", func(o *commonOptions) {
			p := filepath.Join(fx.root, "other_known_hosts")
			_ = os.WriteFile(p, []byte("other.example.test ssh-ed25519 "+testVectorPub+"\n"), 0o600)
			_ = protectManagedPath(p, false, fx.ownerSID)
			o.knownHostsPath = p
		}},
		{"accept-new-host-key forbidden", func(o *commonOptions) { o.acceptNewHostKey = true }},
		{"untrusted ssh bin", func(o *commonOptions) { o.sshBin = fx.sourceExe }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := *fx.opts
			tc.mut(&o)
			if err := preflightServiceInstall(&o, fx.paths); err == nil {
				t.Fatalf("preflight accepted %s", tc.name)
			}
			if _, err := os.Lstat(fx.paths.ConfigPath); err == nil {
				t.Fatalf("preflight failure wrote managed config")
			}
		})
	}

	// Dirty key ACL (third-party Users ACE) must be rejected.
	t.Run("dirty key ACL", func(t *testing.T) {
		icacls, err := findICACLS()
		if err != nil {
			t.Fatal(err)
		}
		dirtyKey := filepath.Join(fx.root, "dirty-key")
		if err := os.WriteFile(dirtyKey, []byte("dummy"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := protectPrivateKey(dirtyKey, fx.ownerSID); err != nil {
			t.Fatal(err)
		}
		runICACLSTest(t, icacls, dirtyKey, "/grant", "*S-1-5-32-545:(R)")
		o := *fx.opts
		o.keyPath = dirtyKey
		if err := preflightServiceInstall(&o, fx.paths); err == nil {
			t.Fatalf("preflight accepted dirty key ACL")
		}
	})

	// known_hosts with Users write must be rejected.
	t.Run("known_hosts Users write", func(t *testing.T) {
		icacls, err := findICACLS()
		if err != nil {
			t.Fatal(err)
		}
		badKH := filepath.Join(fx.root, "bad_known_hosts")
		if err := os.WriteFile(badKH, []byte("example.test ssh-ed25519 "+testVectorPub+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := protectManagedPath(badKH, false, fx.ownerSID); err != nil {
			t.Fatal(err)
		}
		runICACLSTest(t, icacls, badKH, "/grant", "*S-1-5-32-545:(W)")
		o := *fx.opts
		o.knownHostsPath = badKH
		if err := preflightServiceInstall(&o, fx.paths); err == nil {
			t.Fatalf("preflight accepted known_hosts writable by Users")
		}
	})

	// A writable/delete-child parent directory lets another principal replace
	// known_hosts wholesale; Users:(DC) must be rejected even when the file
	// itself has a clean DACL.
	t.Run("known_hosts parent delete-child", func(t *testing.T) {
		icacls, err := findICACLS()
		if err != nil {
			t.Fatal(err)
		}
		parent := filepath.Join(fx.root, "bad-known-parent")
		if err := os.MkdirAll(parent, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resetWindowsACLTree(t, parent) })
		badKH := filepath.Join(parent, "known_hosts")
		if err := os.WriteFile(badKH, []byte("example.test ssh-ed25519 "+testVectorPub+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := protectManagedPath(badKH, false, fx.ownerSID); err != nil {
			t.Fatal(err)
		}
		runICACLSTest(t, icacls, parent, "/grant", "*S-1-5-32-545:(DC)")
		o := *fx.opts
		o.knownHostsPath = badKH
		if err := preflightServiceInstall(&o, fx.paths); err == nil {
			t.Fatalf("preflight accepted known_hosts in a delete-child-writable parent directory")
		}
	})
}

func TestWindowsValidateManagedRuntimeRejectsDirtyACL(t *testing.T) {
	fx := newWindowsServiceFixture(t)
	t.Cleanup(func() { resetWindowsACLTree(t, fx.root) })
	ctx := context.Background()
	_ = ctx
	frozen := frozenManagedOptions(fx.opts, fx.paths)
	// Construct the strict on-disk managed layout manually (write first, then
	// tighten ACLs) so this test validates the strict ACL policy even when the
	// test process is not an elevated Administrators token.
	for _, dir := range []string{fx.paths.DataDir, filepath.Join(fx.paths.DataDir, "keys"), filepath.Join(fx.paths.DataDir, "state"), filepath.Join(fx.paths.DataDir, "state", "locks"), filepath.Join(fx.paths.DataDir, "logs")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	keyData, err := os.ReadFile(fx.opts.keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(frozen.keyPath, keyData, 0o600); err != nil {
		t.Fatal(err)
	}
	pubData, err := os.ReadFile(fx.opts.keyPath + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(frozen.keyPath+".pub", pubData, 0o600); err != nil {
		t.Fatal(err)
	}
	khData, err := os.ReadFile(fx.opts.knownHostsPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(frozen.knownHostsPath, khData, 0o600); err != nil {
		t.Fatal(err)
	}
	cfgBytes, err := managedConfigJSON(frozen)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fx.paths.ConfigPath, cfgBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	// Protect files then dirs bottom-up.
	if err := protectServicePrivateKey(frozen.keyPath); err != nil {
		t.Fatalf("protect managed key: %v", err)
	}
	if err := protectManagedPath(frozen.keyPath+".pub", false, fx.ownerSID); err != nil {
		t.Fatalf("protect managed pub: %v", err)
	}
	if err := protectManagedPath(frozen.knownHostsPath, false, fx.ownerSID); err != nil {
		t.Fatalf("protect managed known_hosts: %v", err)
	}
	if err := protectManagedPath(fx.paths.ConfigPath, false, fx.ownerSID); err != nil {
		t.Fatalf("protect config: %v", err)
	}
	for _, dir := range []string{filepath.Join(fx.paths.DataDir, "state", "locks"), filepath.Join(fx.paths.DataDir, "state"), filepath.Join(fx.paths.DataDir, "logs"), filepath.Join(fx.paths.DataDir, "keys"), fx.paths.DataDir} {
		if err := protectManagedPath(dir, true, fx.ownerSID); err != nil {
			t.Fatalf("protect dir %s: %v", dir, err)
		}
	}
	managed, err := loadManagedOptionsFromPaths(fx.paths)
	if err != nil {
		t.Fatalf("load managed options: %v", err)
	}
	if err := validateManagedRuntimeOptions(managed, fx.paths); err != nil {
		t.Fatalf("valid as-service runtime rejected: %v", err)
	}
	icacls, err := findICACLS()
	if err != nil {
		t.Fatal(err)
	}
	// A managed service private key containing ownerSID (3-SID) must reject.
	runICACLSTest(t, icacls, managed.keyPath, "/grant", "*"+fx.ownerSID+":(R)")
	if err := validateManagedRuntimeOptions(managed, fx.paths); err == nil {
		t.Fatalf("as-service runtime accepted managed private key containing ownerSID ACE")
	}
	if err := protectServicePrivateKey(managed.keyPath); err != nil {
		t.Fatalf("restore managed private key ACL: %v", err)
	}
	if err := validateManagedRuntimeOptions(managed, fx.paths); err != nil {
		t.Fatalf("restored managed private key rejected: %v", err)
	}
	// Users write on managed config must reject --as-service startup.
	runICACLSTest(t, icacls, fx.paths.ConfigPath, "/grant", "*S-1-5-32-545:(W)")
	if err := validateManagedRuntimeOptions(managed, fx.paths); err == nil {
		t.Fatalf("as-service runtime accepted managed config writable by Users")
	}
	if err := protectManagedPath(fx.paths.ConfigPath, false, fx.ownerSID); err != nil {
		t.Fatal(err)
	}
	if err := validateManagedRuntimeOptions(managed, fx.paths); err != nil {
		t.Fatalf("restored managed config rejected: %v", err)
	}
	// Untrusted ssh path must reject.
	bad := *managed
	bad.sshBin = fx.sourceExe
	if err := validateManagedRuntimeOptions(&bad, fx.paths); err == nil {
		t.Fatalf("as-service runtime accepted untrusted ssh_bin")
	}
	// Wrong managed config path must reject.
	bad = *managed
	bad.configPath = filepath.Join(fx.root, "other.json")
	if err := validateManagedRuntimeOptions(&bad, fx.paths); err == nil {
		t.Fatalf("as-service runtime accepted non-managed config path")
	}
	// Owner write on data dir must reject.
	runICACLSTest(t, icacls, fx.paths.DataDir, "/grant", "*"+fx.ownerSID+":(W)")
	if err := validateManagedRuntimeOptions(managed, fx.paths); err == nil {
		t.Fatalf("as-service runtime accepted data dir writable by owner")
	}
	if err := protectManagedPath(fx.paths.DataDir, true, fx.ownerSID); err != nil {
		t.Fatalf("restore data dir ACL: %v", err)
	}

	// known_hosts mounting Users write after install must reject as-service.
	khPath := managed.knownHostsPath
	runICACLSTest(t, icacls, khPath, "/grant", "*S-1-5-32-545:(W)")
	if err := validateManagedRuntimeOptions(managed, fx.paths); err == nil {
		t.Fatalf("as-service runtime accepted known_hosts writable by Users")
	}
	if err := protectManagedPath(khPath, false, fx.ownerSID); err != nil {
		t.Fatal(err)
	}

	// known_hosts in a parent directory writable for delete-child by another
	// principal must also reject as-service startup.
	parent := filepath.Join(fx.root, "bad-runtime-kh-parent")
	if err := os.MkdirAll(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	badKH := filepath.Join(parent, "known_hosts")
	if err := os.WriteFile(badKH, []byte("example.test ssh-ed25519 "+testVectorPub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := protectManagedPath(badKH, false, fx.ownerSID); err != nil {
		t.Fatal(err)
	}
	runICACLSTest(t, icacls, parent, "/grant", "*S-1-5-32-545:(DC)")
	badKHOpts := *managed
	badKHOpts.knownHostsPath = badKH
	if err := validateManagedRuntimeOptions(&badKHOpts, fx.paths); err == nil {
		t.Fatalf("as-service runtime accepted known_hosts in delete-child-writable parent")
	}
}

func TestWindowsAcquireLockOnProtectedManagedLockFile(t *testing.T) {
	ownerSID := testOwnerSID(t)
	root := filepath.Join(t.TempDir(), "lock test")
	t.Cleanup(func() { resetWindowsACLTree(t, root) })
	overrideManagedDataDir(t, filepath.Join(root, "no-managed"))
	keyPath := filepath.Join(root, "key")
	if err := os.MkdirAll(filepath.Join(root, "state", "locks"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("dummy"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath+".pub", []byte("ssh-ed25519 "+testVectorPub+" test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	lockPath := instanceLockPath(root, testVectorFP)
	if err := os.WriteFile(lockPath, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := protectManagedPath(lockPath, false, ownerSID); err != nil {
		t.Fatalf("protectManagedPath lock: %v", err)
	}
	opts := &commonOptions{keyPath: keyPath, dataDir: root}
	lock, err := acquireInstanceLock(opts)
	if err != nil {
		t.Fatalf("acquireInstanceLock on owner-read-only managed lock file: %v", err)
	}
	if held, err := probeInstanceLock(lockPath); err != nil || !held {
		_ = lock.Release()
		t.Fatalf("probe protected held lock = %v, %v", held, err)
	}
	if err := lock.Release(); err != nil {
		t.Fatal(err)
	}
	if held, err := probeInstanceLock(lockPath); err != nil || held {
		t.Fatalf("probe protected released lock = %v, %v", held, err)
	}
}

func TestWindowsProbeUnknownAccessDenied(t *testing.T) {
	fx := newWindowsServiceFixture(t)
	fx.fake.queryDenied = true
	state, err := probeWindowsService(context.Background(), fx.paths, fx.deps)
	if err != nil || state != serviceUnknownAccessDenied {
		t.Fatalf("probe access denied = %q, %v; want unknown_access_denied", state, err)
	}
}
