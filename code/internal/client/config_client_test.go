package client

import (
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func resolveTestOptions(t *testing.T, cmd string, args []string) (commonOptions, error) {
	t.Helper()
	o := defaultCommonOptions()
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	registerAllConfigFlags(fs, &o)
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	err := resolveOptions(cmd, fs, &o)
	return o, err
}

func overrideExecutablePath(t *testing.T, exePath string) {
	t.Helper()
	old := executablePathFunc
	executablePathFunc = func() (string, error) { return exePath, nil }
	t.Cleanup(func() { executablePathFunc = old })
}

func overrideManagedConfigPath(t *testing.T, managedPath string) {
	t.Helper()
	old := managedConfigPathFunc
	managedConfigPathFunc = func() string { return managedPath }
	t.Cleanup(func() { managedConfigPathFunc = old })
}

func writeTestJSON(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestClientConfigRelativePathsAndPrecedence(t *testing.T) {
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "bundle")
	exePath := filepath.Join(cfgDir, "revssh-client.exe")
	overrideExecutablePath(t, exePath)
	cfgPath := filepath.Join(cfgDir, "client.json")
	writeTestJSON(t, cfgPath, `{
  "host": "config.example.test",
  "port": 2200,
  "user": "tunnel-r",
  "key_path": "./keys/device_ed25519",
  "fleet_key_path": "./fleet.key",
  "known_hosts_path": "./known_hosts",
  "slot": "127.0.1.7",
  "slot_cache_path": "./state/cache",
  "local_target": "127.0.0.1:2222",
  "ssh_bin": "./bin/ssh",
  "ssh_keygen_bin": "./bin/ssh-keygen",
  "log_path": "./logs/client.log",
  "data_dir": "./state",
  "owner_sid": "S-1-5-21-1-2-3-500"
}`)

	o, err := resolveTestOptions(t, "run", []string{"--config", cfgPath, "--host", "flag.example.test", "--port", "2222"})
	if err != nil {
		t.Fatalf("resolveOptions: %v", err)
	}
	if o.host != "flag.example.test" || o.port != 2222 {
		t.Fatalf("flag precedence failed: host=%q port=%d", o.host, o.port)
	}
	if o.user != "tunnel-r" || o.localTarget != "127.0.0.1:2222" {
		t.Fatalf("config values not applied: user=%q localTarget=%q", o.user, o.localTarget)
	}
	wantKey := filepath.Join(cfgDir, "keys", "device_ed25519")
	if o.keyPath != wantKey {
		t.Fatalf("keyPath = %q, want %q", o.keyPath, wantKey)
	}
	if o.fleetKeyPath != filepath.Join(cfgDir, "fleet.key") ||
		o.knownHostsPath != filepath.Join(cfgDir, "known_hosts") ||
		o.slotCachePath != filepath.Join(cfgDir, "state", "cache") ||
		o.logPath != filepath.Join(cfgDir, "logs", "client.log") ||
		o.dataDir != filepath.Join(cfgDir, "state") {
		t.Fatalf("relative paths not resolved against client.json dir: %+v", o)
	}
	if o.slot != "127.0.1.7:2222" {
		t.Fatalf("slot = %q, want normalized 127.0.1.7:2222", o.slot)
	}
	if o.sshBin != filepath.Join(cfgDir, "bin", "ssh") || o.sshKeygenBin != filepath.Join(cfgDir, "bin", "ssh-keygen") {
		t.Fatalf("ssh paths = %q / %q", o.sshBin, o.sshKeygenBin)
	}
	if o.ownerSID != "S-1-5-21-1-2-3-500" || !o.configLoaded || o.configPath != cfgPath {
		t.Fatalf("config metadata = ownerSID %q loaded=%v path=%q", o.ownerSID, o.configLoaded, o.configPath)
	}
}

func TestClientConfigStrictSchemaAndLimits(t *testing.T) {
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "bundle")
	overrideExecutablePath(t, filepath.Join(cfgDir, "revssh-client.exe"))

	unknown := filepath.Join(cfgDir, "unknown.json")
	writeTestJSON(t, unknown, `{"host":"x.test","unexpected_field":1}`)
	if _, err := resolveTestOptions(t, "run", []string{"--config", unknown}); err == nil {
		t.Fatalf("unknown JSON field was accepted")
	}

	trailing := filepath.Join(cfgDir, "trailing.json")
	writeTestJSON(t, trailing, `{"host":"x.test"} {"host":"y.test"}`)
	if _, err := resolveTestOptions(t, "run", []string{"--config", trailing}); err == nil {
		t.Fatalf("trailing JSON value was accepted")
	}

	tooBig := filepath.Join(cfgDir, "big.json")
	writeTestJSON(t, tooBig, `{"host":"x.test"}`+strings.Repeat(" ", maxClientConfigBytes))
	if _, err := resolveTestOptions(t, "run", []string{"--config", tooBig}); err == nil {
		t.Fatalf("oversized client.json was accepted")
	}

	tilde := filepath.Join(cfgDir, "tilde.json")
	writeTestJSON(t, tilde, `{"host":"x.test","key_path":"~/.ssh/id_ed25519"}`)
	if _, err := resolveTestOptions(t, "run", []string{"--config", tilde}); err == nil {
		t.Fatalf("tilde path in client.json was accepted; portable config must not depend on user profile")
	}

	badPort := filepath.Join(cfgDir, "badport.json")
	writeTestJSON(t, badPort, `{"host":"x.test","port":0}`)
	o, err := resolveTestOptions(t, "run", []string{"--config", badPort})
	if err != nil {
		t.Fatalf("resolveOptions badport: %v", err)
	}
	if err := validatePort(o.port); err == nil {
		t.Fatalf("invalid configured port 0 accepted")
	}
}

func TestClientConfigDiscoveryOrder(t *testing.T) {
	dir := t.TempDir()
	exeDir := filepath.Join(dir, "bundle")
	managedDir := filepath.Join(dir, "managed")
	managedCfg := filepath.Join(managedDir, "client.json")
	exeCfg := filepath.Join(exeDir, "client.json")
	overrideExecutablePath(t, filepath.Join(exeDir, "revssh-client.exe"))
	overrideManagedConfigPath(t, managedCfg)
	writeTestJSON(t, exeCfg, `{"host":"exe.example.test"}`)
	writeTestJSON(t, managedCfg, `{"host":"managed.example.test"}`)

	runOpts, err := resolveTestOptions(t, "run", nil)
	if err != nil {
		t.Fatalf("run discovery: %v", err)
	}
	if runOpts.host != "exe.example.test" || runOpts.configPath != exeCfg {
		t.Fatalf("run discovery = host %q path %q, want exe-dir bootstrap first", runOpts.host, runOpts.configPath)
	}
	svcOpts, err := resolveTestOptions(t, "service", nil)
	if err != nil {
		t.Fatalf("service discovery: %v", err)
	}
	if svcOpts.host != "managed.example.test" || svcOpts.configPath != managedCfg {
		t.Fatalf("service discovery = host %q path %q, want managed config first", svcOpts.host, svcOpts.configPath)
	}
	if err := os.Remove(exeCfg); err != nil {
		t.Fatal(err)
	}
	fallback, err := resolveTestOptions(t, "run", nil)
	if err != nil {
		t.Fatalf("run fallback discovery: %v", err)
	}
	if fallback.host != "managed.example.test" || fallback.configPath != managedCfg {
		t.Fatalf("run without exe-dir bootstrap should discover managed config: got %q/%q", fallback.host, fallback.configPath)
	}
	explicit := filepath.Join(dir, "explicit.json")
	writeTestJSON(t, explicit, `{"host":"explicit.example.test"}`)
	explicitOpts, err := resolveTestOptions(t, "run", []string{"--config", explicit})
	if err != nil || explicitOpts.host != "explicit.example.test" {
		t.Fatalf("explicit --config did not win: host=%q err=%v", explicitOpts.host, err)
	}
}

func overrideManagedDataDir(t *testing.T, managedDir string) {
	t.Helper()
	old := managedDataDirFunc
	managedDataDirFunc = func() string { return managedDir }
	t.Cleanup(func() { managedDataDirFunc = old })
}

func TestClientConfigServiceDefaultKeyPathUsesManagedDataDir(t *testing.T) {
	dir := t.TempDir()
	managedDir := filepath.Join(dir, "managed-data")
	overrideExecutablePath(t, filepath.Join(dir, "bundle", "revssh-client.exe"))
	overrideManagedConfigPath(t, filepath.Join(dir, "managed-config", "client.json"))
	overrideManagedDataDir(t, managedDir)
	o, err := resolveTestOptions(t, "service", nil)
	if err != nil {
		t.Fatalf("resolveOptions service: %v", err)
	}
	wantKey := filepath.Join(managedDir, "keys", "device_ed25519")
	if o.keyPath != wantKey {
		t.Fatalf("service default key path = %q, want %q", o.keyPath, wantKey)
	}
	if o.dataDir != managedDir {
		t.Fatalf("service default data dir = %q, want %q", o.dataDir, managedDir)
	}

	// A portable bootstrap config whose init already created <config_dir>/keys
	// must reuse that existing key so the documented init -> service install
	// flow does not fail with "device key unavailable".
	bundle := filepath.Join(dir, "bundle")
	overrideExecutablePath(t, filepath.Join(bundle, "revssh-client.exe"))
	overrideManagedConfigPath(t, filepath.Join(bundle, "client.json"))
	writeTestJSON(t, filepath.Join(bundle, "client.json"), `{"host":"example.test"}`)
	portableKeyDir := filepath.Join(bundle, "keys")
	if err := os.MkdirAll(portableKeyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	portableKey := filepath.Join(portableKeyDir, "device_ed25519")
	if err := os.WriteFile(portableKey, []byte("dummy"), 0o600); err != nil {
		t.Fatal(err)
	}
	o2, err := resolveTestOptions(t, "service", nil)
	if err != nil {
		t.Fatalf("resolveOptions service with bundle config: %v", err)
	}
	if o2.keyPath != portableKey {
		t.Fatalf("service key path with existing portable key = %q, want %q", o2.keyPath, portableKey)
	}
}

func TestInstallOwnerSIDValidation(t *testing.T) {
	if err := validateInstallOwnerSID("S-1-5-21-111-222-333-500"); err != nil {
		t.Fatalf("valid user SID rejected: %v", err)
	}
	if err := validateInstallOwnerSID("s-1-5-21-111-222-333-500"); err != nil {
		t.Fatalf("valid lowercase user SID rejected: %v", err)
	}
	for _, sid := range []string{
		"", "not-a-sid", "S-1-1-0", "S-1-5-32-545", "S-1-5-32-546",
		"S-1-", "S-1--5", "S-1-5-", "S-1-5--21", "S-1-5-21-x", "S-1-5-21-1 2",
		"S-1-5-21-1-2-3-500x", "S-2-5-21-1",
	} {
		if sid == "" {
			if err := validateInstallOwnerSID(sid); err != nil {
				t.Fatalf("empty owner SID rejected: %v", err)
			}
			continue
		}
		if err := validateInstallOwnerSID(sid); err == nil {
			t.Fatalf("broad/invalid owner SID %q accepted", sid)
		}
	}
}

func TestClientExampleConfigValid(t *testing.T) {
	path := filepath.Join("..", "..", "..", "docs", "examples", "client.example.json")
	cfg, err := readClientConfigFile(path)
	if err != nil {
		t.Fatalf("readClientConfigFile(%s): %v", path, err)
	}
	if cfg.Host == nil || *cfg.Host == "" || cfg.KeyPath == nil || *cfg.KeyPath != "./keys/device_ed25519" {
		t.Fatalf("example config fields unexpected: %+v", cfg)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "PRIVATE KEY") {
		t.Fatalf("example config must not contain private key material")
	}
}

func TestPortableInitUsesConfigDirNotHomeSSH(t *testing.T) {
	helper := helperBinary(t)
	dir := t.TempDir()
	bundle := filepath.Join(dir, "bundle")
	fakeHome := filepath.Join(dir, "home")
	if err := os.MkdirAll(fakeHome, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("USERPROFILE", fakeHome)
	t.Setenv("HOME", fakeHome)
	overrideExecutablePath(t, filepath.Join(bundle, "revssh-client.exe"))
	cfgPath := filepath.Join(bundle, "client.json")
	writeTestJSON(t, cfgPath, `{
  "host": "example.test",
  "key_path": "./keys/device_ed25519",
  "known_hosts_path": "./known_hosts",
  "data_dir": "./state"
}`)
	out, errb := captureCLI(t)
	code := Main([]string{
		"init", "--config", cfgPath,
		"--ssh-bin", helper, "--ssh-keygen-bin", helper,
	})
	if code != 0 {
		t.Fatalf("portable init code = %d, stderr=%s stdout=%s", code, errb.String(), out.String())
	}
	keyPath := filepath.Join(bundle, "keys", "device_ed25519")
	if _, err := os.Lstat(keyPath); err != nil {
		t.Fatalf("device key not created in config dir: %v", err)
	}
	if _, err := os.Lstat(keyPath + ".pub"); err != nil {
		t.Fatalf("device public key not created in config dir: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(fakeHome, ".ssh")); err == nil {
		t.Fatalf("portable init touched ~/.ssh")
	}
}
