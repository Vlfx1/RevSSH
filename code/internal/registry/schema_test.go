package registry

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const (
	schemaVectorPub = "AAAAC3NzaC1lZDI1NTE5AAAAILkovDsxLwDOFN7UYMKsmJgS6xe81cQRuf3siwf/UHbJ"
	schemaVectorFP  = "SHA256:ck8JHdJL5d1cAWQg08UUglM2ObEITDi8PVVLfalsJU8"
)

func TestSchemaJSONRoundTrip(t *testing.T) {
	cfg := Config{
		FleetPubkeys:              []string{schemaVectorPub},
		EnrollmentRateLimitPerMin: 20,
		PendingCap:                100,
		PendingTTLSeconds:         86400,
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	var gotCfg Config
	if err := json.Unmarshal(raw, &gotCfg); err != nil {
		t.Fatalf("unmarshal config: %v", err)
	}
	if !reflect.DeepEqual(gotCfg, cfg) {
		t.Fatalf("config roundtrip mismatch: got %+v want %+v", gotCfg, cfg)
	}

	dev := Device{
		Alias:        "pc",
		Fingerprint:  schemaVectorFP,
		Pubkey:       schemaVectorPub,
		Slot:         "127.0.1.1",
		Port:         TunnelListenPort,
		SSHUser:      "pcuser",
		TargetPort:   DefaultTargetPort,
		IdentityFile: "~/.ssh/id_ed25519",
		Tags:         []string{"home", "windows"},
		State:        StateApproved,
		CreatedAt:    "2026-12-25T22:00:00Z",
		UpdatedAt:    "2026-12-25T22:00:00Z",
		Note:         "desk",
	}
	reg := Registry{Version: RegistrySchemaVersion, UpdatedAt: dev.UpdatedAt, Devices: []Device{dev}}
	raw, err = json.Marshal(reg)
	if err != nil {
		t.Fatalf("marshal registry: %v", err)
	}
	var gotReg Registry
	if err := json.Unmarshal(raw, &gotReg); err != nil {
		t.Fatalf("unmarshal registry: %v", err)
	}
	if !reflect.DeepEqual(gotReg, reg) {
		t.Fatalf("registry roundtrip mismatch: got %+v want %+v", gotReg, reg)
	}
	if gotReg.Devices[0].Port != 2222 {
		t.Fatalf("port = %d, want 2222", gotReg.Devices[0].Port)
	}

	pending := PendingEntry{
		Fingerprint: schemaVectorFP,
		Pubkey:      schemaVectorPub,
		State:       StatePending,
		CreatedAt:   dev.CreatedAt,
		UpdatedAt:   dev.UpdatedAt,
	}
	pendingRaw, _ := json.Marshal(pending)
	var gotPending PendingEntry
	if err := json.Unmarshal(pendingRaw, &gotPending); err != nil {
		t.Fatalf("unmarshal pending: %v", err)
	}
	if !reflect.DeepEqual(gotPending, pending) {
		t.Fatalf("pending roundtrip mismatch: got %+v want %+v", gotPending, pending)
	}

	black := BlacklistEntry{
		Fingerprint:   schemaVectorFP,
		Alias:         "pc",
		Reason:        "lost",
		BlacklistedAt: dev.UpdatedAt,
	}
	blackRaw, _ := json.Marshal(black)
	var gotBlack BlacklistEntry
	if err := json.Unmarshal(blackRaw, &gotBlack); err != nil {
		t.Fatalf("unmarshal blacklist: %v", err)
	}
	if !reflect.DeepEqual(gotBlack, black) {
		t.Fatalf("blacklist roundtrip mismatch: got %+v want %+v", gotBlack, black)
	}
}

func TestSchemaRequiredJSONKeys(t *testing.T) {
	raw, err := json.Marshal(Device{
		Alias:       "pc",
		Fingerprint: schemaVectorFP,
		Pubkey:      schemaVectorPub,
		Slot:        "127.0.1.1",
		Port:        2222,
		TargetPort:  22,
		State:       StateApproved,
		CreatedAt:   "t0",
		UpdatedAt:   "t1",
	})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{
		"alias", "fingerprint", "pubkey", "slot", "port", "target_port",
		"state", "created_at", "updated_at",
	} {
		if _, ok := m[key]; !ok {
			t.Errorf("Device JSON missing required key %q: %s", key, raw)
		}
	}
	for _, key := range []string{"ssh_user", "identity_file", "tags", "note"} {
		if _, ok := m[key]; ok {
			t.Errorf("Device JSON unexpectedly includes empty optional key %q: %s", key, raw)
		}
	}
}

func TestDefaultPathsAndConstants(t *testing.T) {
	checks := map[string]string{
		"config":             DefaultConfigPath,
		"registry":           DefaultRegistryPath,
		"backup":             DefaultRegistryBackupPath,
		"lock":               DefaultRegistryLockPath,
		"blacklist":          DefaultBlacklistPath,
		"pending dir":        DefaultPendingDir,
		"binary":             DefaultBinaryPath,
		"shell link":         DefaultShellLinkPath,
		"managed ssh config": DefaultManagedSSHConfigPath,
		"tunnel user":        TunnelUserName,
		"auth user":          AuthUserName,
		"read group":         RevsshReadGroup,
	}
	for name, got := range checks {
		if got == "" {
			t.Errorf("%s constant is empty", name)
		}
	}
	if DefaultConfigPath != "/etc/revssh/config.json" ||
		DefaultRegistryPath != "/var/lib/revssh/registry.json" ||
		DefaultRegistryBackupPath != "/var/lib/revssh/registry.json.bak" ||
		DefaultRegistryLockPath != "/var/lib/revssh/registry.lock" ||
		DefaultBlacklistPath != "/var/lib/revssh/blacklist_fps.txt" ||
		DefaultPendingDir != "/var/spool/revssh/pending" ||
		DefaultBinaryPath != "/usr/local/bin/revssh" ||
		DefaultShellLinkPath != "/usr/local/libexec/revssh-shell" {
		t.Fatalf("cloud default path constants drifted from v0.1.0")
	}
	if TunnelListenPort != 2222 || DefaultTargetPort != 22 || TunnelUserName != "tunnel-r" {
		t.Errorf("ports/users = %d/%d/%q, want 2222/22/tunnel-r", TunnelListenPort, DefaultTargetPort, TunnelUserName)
	}
	if MinSlotIP != 1 || MaxSlotIP != 254 {
		t.Errorf("slot range = %d..%d, want 1..254", MinSlotIP, MaxSlotIP)
	}
	if DefaultEnrollmentRateLimitPerMin != 20 || DefaultPendingCap != 100 || DefaultPendingTTLSeconds != 86400 {
		t.Errorf("defaults rate/cap/ttl = %d/%d/%d, want 20/100/86400", DefaultEnrollmentRateLimitPerMin, DefaultPendingCap, DefaultPendingTTLSeconds)
	}
	if RegistrySchemaVersion != 1 {
		t.Errorf("RegistrySchemaVersion = %d, want 1", RegistrySchemaVersion)
	}
	if StateApproved != "approved" || StatePending != "pending" || StateBlacklisted != "blacklisted" {
		t.Errorf("state constants unexpected")
	}
}

func TestConfigOptionalOverridesAndFailClosed(t *testing.T) {
	dir := t.TempDir()
	// v0.1.0 style config with only fleet_pubkeys: optional fields all zero/empty.
	legacyPath := filepath.Join(dir, "legacy.json")
	writeJSONFile(t, legacyPath, map[string]any{"fleet_pubkeys": []string{schemaVectorPub}})
	legacy, err := LoadConfigFile(legacyPath)
	if err != nil {
		t.Fatalf("LoadConfigFile legacy: %v", err)
	}
	if legacy.TunnelUser != "" || legacy.TunnelListenPort != 0 || legacy.SSHConfigPath != "" || legacy.ManagedSSHConfigPath != "" {
		t.Fatalf("legacy optional fields unexpectedly populated: %+v", legacy)
	}
	legacyRaw, _ := json.Marshal(legacy)
	if string(legacyRaw) != `{"fleet_pubkeys":["`+schemaVectorPub+`"]}` {
		t.Fatalf("optional fields broke omitempty serialization: %s", legacyRaw)
	}

	// SSH config path overrides are wired and accepted.
	sshPath := filepath.Join(dir, "ssh-custom.json")
	writeJSONFile(t, sshPath, map[string]any{
		"fleet_pubkeys":           []string{schemaVectorPub},
		"ssh_config_path":         "/etc/ssh/custom_config",
		"managed_ssh_config_path": "/etc/ssh/custom_config.d/revssh.conf",
	})
	oc, err := LoadConfigFile(sshPath)
	if err != nil || oc.SSHConfigPath != "/etc/ssh/custom_config" || oc.ManagedSSHConfigPath != "/etc/ssh/custom_config.d/revssh.conf" {
		t.Fatalf("wired ssh config overrides rejected or wrong: %+v err=%v", oc, err)
	}

	// tunnel_user / tunnel_listen_port: explicit default values accepted.
	defPath := filepath.Join(dir, "explicit-defaults.json")
	writeJSONFile(t, defPath, map[string]any{
		"fleet_pubkeys":      []string{schemaVectorPub},
		"tunnel_user":        "tunnel-r",
		"tunnel_listen_port": 2222,
	})
	dc, err := LoadConfigFile(defPath)
	if err != nil || dc.TunnelUser != "tunnel-r" || dc.TunnelListenPort != 2222 {
		t.Fatalf("explicit default tunnel_user/tunnel_listen_port rejected: %+v err=%v", dc, err)
	}

	// Non-default values fail closed with explicit reason (not silently ignored).
	badCases := []struct {
		name    string
		key     string
		val     any
		wantSub string
	}{
		{"non-default tunnel_user", "tunnel_user", "tunnel-custom", "tunnel_user"},
		{"bad user chars tunnel_user", "tunnel_user", "bad user name", "tunnel_user"},
		{"non-default port 2223", "tunnel_listen_port", 2223, "tunnel_listen_port"},
		{"negative port", "tunnel_listen_port", -1, "tunnel_listen_port"},
		{"out-of-range port", "tunnel_listen_port", 65536, "tunnel_listen_port"},
	}
	for _, bc := range badCases {
		t.Run(bc.name, func(t *testing.T) {
			badPath := filepath.Join(t.TempDir(), "bad.json")
			writeJSONFile(t, badPath, map[string]any{"fleet_pubkeys": []string{}, bc.key: bc.val})
			_, err := LoadConfigFile(badPath)
			if err == nil {
				t.Fatalf("fail-closed violation: %s=%v accepted", bc.key, bc.val)
			}
			if !strings.Contains(err.Error(), bc.wantSub) || !strings.Contains(err.Error(), "not supported") {
				t.Fatalf("error %q missing field name / not-supported hint", err.Error())
			}
		})
	}
}

func TestServerConfigExampleFileLoads(t *testing.T) {
	example := filepath.Join("..", "..", "..", "docs", "examples", "server.config.example.json")
	raw, err := os.ReadFile(example)
	if err != nil {
		t.Fatalf("read example server config: %v", err)
	}
	cfg, err := LoadConfigFile(example)
	if err != nil {
		t.Fatalf("example server config %s failed LoadConfigFile: %v", example, err)
	}
	if len(cfg.FleetPubkeys) != 1 {
		t.Fatalf("example fleet_pubkeys count = %d, want 1", len(cfg.FleetPubkeys))
	}
	// Unwired keys must not be advertised in example config.
	for _, absent := range []string{"tunnel_user", "tunnel_listen_port"} {
		if strings.Contains(string(raw), `"`+absent+`"`) {
			t.Fatalf("example config still contains unwired key %q", absent)
		}
	}
	if cfg.TunnelUser != "" || cfg.TunnelListenPort != 0 {
		t.Fatalf("example config should omit unwired tunnel_user/tunnel_listen_port: %+v", cfg)
	}
	if cfg.SSHConfigPath == "" || cfg.ManagedSSHConfigPath == "" {
		t.Fatalf("example config should keep wired ssh_config_path/managed_ssh_config_path: %+v", cfg)
	}
}
