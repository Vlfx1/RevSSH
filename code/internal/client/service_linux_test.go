//go:build linux

package client

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLinuxServiceRenderUnitCLI(t *testing.T) {
	out, errb := captureCLI(t)
	if code := Main([]string{"service", "render-unit"}); code != 0 {
		t.Fatalf("service render-unit code = %d, stderr=%s", code, errb.String())
	}
	text := out.String()
	if !strings.Contains(text, "ExecStart=/usr/local/bin/revssh-client run --as-service --config /etc/revssh-client/client.json") ||
		!strings.Contains(text, "WantedBy=multi-user.target") {
		t.Fatalf("render-unit output unexpected:\n%s", text)
	}
	_, _ = captureCLI(t)
	if code := Main([]string{"service", "render-unit", "extra"}); code != 2 {
		t.Fatalf("render-unit extra arg code = %d, want 2", code)
	}
}

func TestLinuxSystemdUnitRequiredFields(t *testing.T) {
	unit, err := (&linuxService{}).RenderUnit()
	if err != nil {
		t.Fatalf("RenderUnit: %v", err)
	}
	for _, want := range []string{
		"[Unit]",
		"After=network-online.target",
		"Wants=network-online.target",
		"StartLimitIntervalSec=0",
		"[Service]",
		"Type=simple",
		"User=root",
		"Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"ExecStart=/usr/local/bin/revssh-client run --as-service --config /etc/revssh-client/client.json",
		"Restart=always",
		"RestartSec=5",
		"NoNewPrivileges=yes",
		"[Install]",
		"WantedBy=multi-user.target",
	} {
		if !strings.Contains(unit, want) {
			t.Fatalf("unit missing %q:\n%s", want, unit)
		}
	}
	for _, forbidden := range []string{"cmd.exe", "powershell", "--accept-new-host-key"} {
		if strings.Contains(strings.ToLower(unit), strings.ToLower(forbidden)) {
			t.Fatalf("unit contains forbidden %q:\n%s", forbidden, unit)
		}
	}
}

type linuxCall struct {
	name string
	args []string
}

func TestLinuxUninstallOrderAndNoSwallow(t *testing.T) {
	oldEuid := linuxEuidFunc
	linuxEuidFunc = func() int { return 0 }
	t.Cleanup(func() { linuxEuidFunc = oldEuid })

	root := t.TempDir()
	paths := servicePaths{
		UnitPath:   filepath.Join(root, "etc", "revssh-client.service"),
		ConfigPath: filepath.Join(root, "etc", "revssh-client", "client.json"),
		InstallExe: filepath.Join(root, "usr", "local", "bin", "revssh-client"),
		DataDir:    filepath.Join(root, "var", "lib", "revssh-client"),
	}
	for _, p := range []string{paths.UnitPath, paths.ConfigPath, paths.InstallExe, filepath.Join(paths.DataDir, "state")} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if filepath.Ext(p) == "" || strings.Contains(p, "client.json") || strings.Contains(p, "revssh-client") {
			if err := os.WriteFile(p, []byte("x"), 0o600); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
		}
	}

	var calls []string
	deps := linuxDeps{
		run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			calls = append(calls, strings.Join(append([]string{filepath.Base(name)}, args...), " "))
			return nil, nil
		},
		execPath:     func() (string, error) { return paths.InstallExe, nil },
		systemctlBin: "/usr/bin/systemctl",
	}
	if err := uninstallLinuxService(context.Background(), paths, deps); err != nil {
		t.Fatalf("uninstallLinuxService: %v", err)
	}
	wantOrder := []string{
		"systemctl disable --now revssh-client.service",
		"systemctl daemon-reload",
		"systemctl reset-failed revssh-client.service",
	}
	if len(calls) != len(wantOrder) {
		t.Fatalf("systemctl calls = %v, want %v", calls, wantOrder)
	}
	for i := range wantOrder {
		if calls[i] != wantOrder[i] {
			t.Fatalf("call[%d] = %q, want %q", i, calls[i], wantOrder[i])
		}
	}
	// Files removed between disable and daemon-reload is verified by checking
	// they are gone after the call.
	for _, p := range []string{paths.UnitPath, paths.ConfigPath, paths.InstallExe, paths.DataDir} {
		if _, err := os.Lstat(p); err == nil {
			t.Fatalf("uninstall left %s behind", p)
		}
	}

	// Any failing systemctl step must surface as an error (not swallowed).
	failDeps := linuxDeps{
		run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "reset-failed" {
				return []byte("injected failure"), errors.New("exit status 1")
			}
			return nil, nil
		},
		execPath:     func() (string, error) { return "", nil },
		systemctlBin: "/usr/bin/systemctl",
	}
	if err := uninstallLinuxService(context.Background(), paths, failDeps); err == nil {
		t.Fatalf("uninstall swallowed reset-failed error")
	}
}

func TestLinuxKeyProtectionRejectsSymlinkAndBadOwner(t *testing.T) {
	dir := t.TempDir()
	realKey := filepath.Join(dir, "real-key")
	if err := os.WriteFile(realKey, []byte("dummy"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, detail, err := checkPrivateKeyProtection(realKey, ""); err != nil || !ok {
		t.Fatalf("valid linux key rejected: %v %q %v", ok, detail, err)
	}
	if err := os.Chmod(realKey, 0o644); err != nil {
		t.Fatal(err)
	}
	if ok, detail, err := checkPrivateKeyProtection(realKey, ""); err != nil || ok {
		t.Fatalf("linux key with 0644 accepted: %v %q %v", ok, detail, err)
	}
	link := filepath.Join(dir, "link-key")
	if err := os.Symlink(realKey, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if ok, detail, err := checkPrivateKeyProtection(link, ""); err != nil || ok {
		t.Fatalf("linux symlink key accepted: %v %q %v", ok, detail, err)
	}
	if err := protectPrivateKey(link, ""); err == nil {
		t.Fatalf("protectPrivateKey followed symlink")
	}
}

func TestLinuxRollbackRestoresEnableAfterFiles(t *testing.T) {
	root := t.TempDir()
	paths := servicePaths{
		UnitPath:   filepath.Join(root, "etc", "systemd", "system", "revssh-client.service"),
		ConfigPath: filepath.Join(root, "etc", "revssh-client", "client.json"),
		InstallExe: filepath.Join(root, "usr", "local", "bin", "revssh-client"),
		DataDir:    filepath.Join(root, "var", "lib", "revssh-client"),
	}
	for _, p := range []string{paths.UnitPath, paths.ConfigPath, paths.InstallExe, filepath.Join(paths.DataDir, "state")} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	oldUnit, oldConfig, oldExe := []byte("old-unit\n"), []byte("old-config\n"), []byte("old-exe\n")
	snap := linuxInstallSnapshot{
		unitExisted: true, unitData: oldUnit,
		configExisted: true, configData: oldConfig,
		exeExisted: true, exeData: oldExe,
		dataDirExisted: true, configDirExisted: true,
		wasEnabled: true, wasRunning: true,
	}
	for p, data := range map[string][]byte{
		paths.UnitPath: []byte("new-unit\n"), paths.ConfigPath: []byte("new-config\n"), paths.InstallExe: []byte("new-exe\n"),
	} {
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	var calls []string
	filesAtEnable := ""
	deps := linuxDeps{
		run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			calls = append(calls, strings.Join(append([]string{filepath.Base(name)}, args...), " "))
			if len(args) > 0 && args[0] == "enable" {
				u, _ := os.ReadFile(paths.UnitPath)
				c, _ := os.ReadFile(paths.ConfigPath)
				e, _ := os.ReadFile(paths.InstallExe)
				filesAtEnable = string(u) + "|" + string(c) + "|" + string(e)
			}
			return nil, nil
		},
		execPath:     func() (string, error) { return paths.InstallExe, nil },
		systemctlBin: "/usr/bin/systemctl",
	}
	if err := rollbackLinuxInstall(context.Background(), paths, &snap, deps); err != nil {
		t.Fatalf("rollbackLinuxInstall: %v", err)
	}
	want := []string{
		"systemctl disable --now revssh-client.service",
		"systemctl daemon-reload",
		"systemctl enable revssh-client.service",
		"systemctl start revssh-client.service",
	}
	if len(calls) != len(want) {
		t.Fatalf("rollback systemctl calls = %v, want %v", calls, want)
	}
	for i := range want {
		if calls[i] != want[i] {
			t.Fatalf("call[%d] = %q, want %q", i, calls[i], want[i])
		}
	}
	if filesAtEnable != string(oldUnit)+"|"+string(oldConfig)+"|"+string(oldExe) {
		t.Fatalf("systemctl enable ran before unit/config/exe restore: %q", filesAtEnable)
	}
}

func TestLinuxServiceTrustedPathsRejectCustomAndDirtyConfig(t *testing.T) {
	if _, err := resolveServiceSSHPath("/tmp/evil-ssh"); err == nil {
		t.Fatalf("custom service ssh path accepted")
	}
	if _, err := resolveServiceSSHPath("/usr/local/bin/ssh"); err == nil {
		t.Fatalf("non-system /usr/local/bin/ssh service path accepted")
	}
	if _, err := resolveServiceKeygenPath("/tmp/evil-ssh-keygen", "/usr/bin/ssh"); err == nil {
		t.Fatalf("custom service ssh_keygen_bin accepted")
	}
	if _, err := resolveServiceKeygenPath("/usr/local/bin/ssh-keygen", "/usr/bin/ssh"); err == nil {
		t.Fatalf("non-system ssh_keygen_bin accepted")
	}
	cfg := filepath.Join(t.TempDir(), "client.json")
	if err := os.WriteFile(cfg, []byte("{}"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := precheckManagedConfigRead(cfg); err == nil {
		t.Fatalf("world/group-writable managed config accepted by pre-read check")
	}
	if err := os.Chmod(cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := precheckManagedConfigRead(cfg); err != nil {
		t.Fatalf("0600 current-owner config rejected by pre-read check: %v", err)
	}
}

func TestLinuxResolversRejectNonRootOrWritableTrustedBinary(t *testing.T) {
	old := linuxTrustedPathLstat
	t.Cleanup(func() { linuxTrustedPathLstat = old })
	base := map[string]trustedPathStat{
		"/usr/bin/ssh":        {Mode: 0o755, UID: 0, HasUID: true},
		"/usr/bin/ssh-keygen": {Mode: 0o755, UID: 0, HasUID: true},
		"/usr/bin":            {Mode: os.ModeDir | 0o755, UID: 0, HasUID: true},
		"/usr":                {Mode: os.ModeDir | 0o755, UID: 0, HasUID: true},
		"/":                   {Mode: os.ModeDir | 0o755, UID: 0, HasUID: true},
	}
	for _, tc := range []struct {
		name   string
		path   string
		mutate trustedPathStat
	}{
		{"non-root", "/usr/bin/ssh", trustedPathStat{Mode: 0o755, UID: 1000, HasUID: true}},
		{"mode-0777", "/usr/bin/ssh", trustedPathStat{Mode: 0o777, UID: 0, HasUID: true}},
		{"mode-0666", "/usr/bin/ssh", trustedPathStat{Mode: 0o666, UID: 0, HasUID: true}},
		{"keygen-0777", "/usr/bin/ssh-keygen", trustedPathStat{Mode: 0o777, UID: 0, HasUID: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := map[string]trustedPathStat{}
			for k, v := range base {
				fs[k] = v
			}
			fs[tc.path] = tc.mutate
			linuxTrustedPathLstat = func(p string) (trustedPathStat, error) {
				st, ok := fs[p]
				if !ok {
					return trustedPathStat{}, os.ErrNotExist
				}
				return st, nil
			}
			if _, err := resolveServiceSSHPath(""); err == nil && tc.path == "/usr/bin/ssh" {
				t.Fatalf("resolver accepted bad ssh binary %s", tc.name)
			}
			if _, err := resolveServiceKeygenPath("", "/usr/bin/ssh"); err == nil && tc.path == "/usr/bin/ssh-keygen" {
				t.Fatalf("resolver accepted bad ssh-keygen %s", tc.name)
			}
		})
	}
}
