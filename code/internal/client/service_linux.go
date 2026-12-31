//go:build linux

package client

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const linuxUnitName = "revssh-client.service"

var linuxEuidFunc = os.Geteuid

type linuxDeps struct {
	run          runCommandFunc
	execPath     func() (string, error)
	systemctlBin string
}

func defaultLinuxDeps() linuxDeps {
	return linuxDeps{run: runExternalCommandLinux, execPath: executablePathFunc, systemctlBin: findSystemctlPath()}
}

func runExternalCommandLinux(ctx context.Context, name string, args ...string) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, name, args...)
	cmd.Stdin = nil
	return cmd.CombinedOutput()
}

func findSystemctlPath() string {
	for _, p := range []string{"/bin/systemctl", "/usr/bin/systemctl"} {
		if st, err := os.Lstat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return "/usr/bin/systemctl"
}

type linuxService struct{}

func newPlatformServiceController() serviceController { return &linuxService{} }

func (l *linuxService) Paths() servicePaths {
	dataDir := managedDataDirFunc()
	if dataDir == "" {
		dataDir = defaultManagedDataDir()
	}
	configPath := managedConfigPathFunc()
	if configPath == "" {
		configPath = defaultManagedConfigPath()
	}
	return servicePaths{
		ConfigPath: configPath,
		DataDir:    dataDir,
		InstallExe: defaultManagedExecutablePath(),
		UnitPath:   linuxUnitPath,
		TaskName:   "",
		LogPath:    defaultServiceLogPath(dataDir),
	}
}

func (l *linuxService) IsAdmin() (bool, error) { return linuxEuidFunc() == 0, nil }

func (l *linuxService) Elevate(ctx context.Context, req elevationRequest) (bool, int, error) {
	// Linux has no UAC equivalent; callers print the exact sudo command.
	return false, 0, nil
}

func (l *linuxService) Probe(ctx context.Context) (serviceState, error) {
	return probeLinuxService(ctx, l.Paths(), defaultLinuxDeps())
}

func (l *linuxService) Install(ctx context.Context, opts *commonOptions, force bool) error {
	return installLinuxService(ctx, l.Paths(), opts, force, defaultLinuxDeps())
}

func (l *linuxService) Uninstall(ctx context.Context) error {
	return uninstallLinuxService(ctx, l.Paths(), defaultLinuxDeps())
}

func (l *linuxService) Start(ctx context.Context) error {
	return startLinuxService(ctx, l.Paths(), defaultLinuxDeps())
}

func (l *linuxService) Stop(ctx context.Context) error {
	return stopLinuxService(ctx, l.Paths(), defaultLinuxDeps())
}

func (l *linuxService) LoadManagedOptions() (*commonOptions, error) {
	return loadManagedOptionsFromPaths(l.Paths())
}

func (l *linuxService) ValidateManagedRuntime(ctx context.Context, opts *commonOptions) error {
	paths := l.Paths()
	if err := validateManagedRuntimeOptions(opts, paths); err != nil {
		return err
	}
	if opts.logPath != "" && !isPathUnder(opts.logPath, paths.DataDir) {
		return fmt.Errorf("log_path %s must be inside managed data dir %s", opts.logPath, paths.DataDir)
	}
	if !isPathUnder(opts.slotCachePath, paths.DataDir) {
		return fmt.Errorf("slot_cache_path %s must be inside managed data dir %s", opts.slotCachePath, paths.DataDir)
	}
	stateDir := filepath.Join(paths.DataDir, "state")
	for _, dir := range []string{stateDir, filepath.Join(stateDir, "locks"), filepath.Join(paths.DataDir, "keys")} {
		if err := rejectReparsePath(dir); err != nil {
			return fmt.Errorf("managed directory %s: %w", dir, err)
		}
		if ok, detail, err := checkManagedPathACL(dir, true, ""); err != nil {
			return fmt.Errorf("managed directory ACL check %s: %w", dir, err)
		} else if !ok {
			return fmt.Errorf("managed directory ACL rejected %s: %s", dir, detail)
		}
	}
	return nil
}

func (l *linuxService) RenderUnit() (string, error) {
	return renderSystemdUnit(), nil
}

// renderSystemdUnit returns the exact systemd system unit, also exposed through
// `revssh-client service render-unit` for offline systemd-analyze verify.
func renderSystemdUnit() string {
	return `[Unit]
Description=RevSSH Reverse Tunnel Client
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=root
Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ExecStart=/usr/local/bin/revssh-client run --as-service --config /etc/revssh-client/client.json
Restart=always
RestartSec=5
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
`
}

func probeLinuxService(ctx context.Context, paths servicePaths, deps linuxDeps) (serviceState, error) {
	st, err := os.Lstat(paths.UnitPath)
	if err != nil {
		if os.IsNotExist(err) {
			return serviceNotInstalled, nil
		}
		if errors.Is(err, os.ErrPermission) {
			return serviceUnknownAccessDenied, nil
		}
		return serviceUnknownAccessDenied, err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return serviceUnknownAccessDenied, fmt.Errorf("unit path is a symlink: %s", paths.UnitPath)
	}
	if _, err := deps.run(ctx, deps.systemctlBin, "is-active", "--quiet", linuxUnitName); err == nil {
		return serviceRunning, nil
	}
	opts, lerr := loadManagedOptionsFromPaths(paths)
	if lerr == nil {
		if held, perr := probeInstanceLockForOptions(paths, opts); perr == nil && held {
			return serviceRunning, nil
		} else if errors.Is(perr, errLockAccessDenied) {
			return serviceUnknownAccessDenied, nil
		} else if perr != nil {
			return serviceUnknownAccessDenied, perr
		}
	} else if errors.Is(lerr, os.ErrPermission) {
		return serviceUnknownAccessDenied, nil
	}
	return serviceStopped, nil
}

func ensureLinuxManagedDir(dir string) error {
	if dir == "" {
		return fmt.Errorf("empty managed directory")
	}
	if err := rejectReparsePath(dir); err != nil {
		return err
	}
	if st, err := os.Lstat(dir); err == nil {
		if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
			return fmt.Errorf("managed path is not a real directory: %s", dir)
		}
	} else if !os.IsNotExist(err) {
		return err
	} else if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create managed directory %s: %w", dir, err)
	}
	return protectManagedPath(dir, true, "")
}

func writeLinuxFileAtomic(path string, data []byte, mode os.FileMode, protectManaged bool) error {
	if err := rejectReparsePath(path); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if st, err := os.Lstat(path); err == nil {
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to overwrite symlink: %s", path)
		}
		if st.IsDir() {
			return fmt.Errorf("target path is a directory: %s", path)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".revssh-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	if protectManaged {
		return protectManagedPath(path, false, "")
	}
	return nil
}

type linuxInstallSnapshot struct {
	unitExisted      bool
	unitData         []byte
	configExisted    bool
	configData       []byte
	exeExisted       bool
	exeData          []byte
	dataDirExisted   bool
	configDirExisted bool
	wasEnabled       bool
	wasRunning       bool
}

func readLinuxExisting(path string) ([]byte, bool, error) {
	st, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return nil, false, fmt.Errorf("managed path is not a regular non-symlink file: %s", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

func installLinuxService(ctx context.Context, paths servicePaths, opts *commonOptions, force bool, deps linuxDeps) error {
	if linuxEuidFunc() != 0 {
		return fmt.Errorf("installing the systemd service requires root (use sudo)")
	}
	frozen := frozenManagedOptions(opts, paths)
	if err := preflightServiceInstall(frozen, paths); err != nil {
		return err
	}
	if _, err := readPublicKeyFile(frozen.keyPath + ".pub"); err != nil {
		return fmt.Errorf("device public key unavailable: %w", err)
	}
	if st, err := os.Lstat(paths.UnitPath); err == nil {
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to overwrite symlink unit: %s", paths.UnitPath)
		}
		if !force {
			return fmt.Errorf("unit %s already installed; use --force to replace", paths.UnitPath)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	snap := linuxInstallSnapshot{
		dataDirExisted:   pathExistsLinux(paths.DataDir),
		configDirExisted: pathExistsLinux(filepath.Dir(paths.ConfigPath)),
	}
	if st, perr := probeLinuxService(ctx, paths, deps); perr == nil && st == serviceRunning {
		snap.wasRunning = true
	}
	if snap.unitExisted {
		if _, eerr := deps.run(ctx, deps.systemctlBin, "is-enabled", "--quiet", linuxUnitName); eerr == nil {
			snap.wasEnabled = true
		}
	}
	var err error
	if snap.unitData, snap.unitExisted, err = readLinuxExisting(paths.UnitPath); err != nil {
		return err
	}
	if snap.configData, snap.configExisted, err = readLinuxExisting(paths.ConfigPath); err != nil {
		return err
	}
	if snap.exeData, snap.exeExisted, err = readLinuxExisting(paths.InstallExe); err != nil {
		return err
	}
	err = performLinuxInstall(ctx, paths, frozen, deps, snap.unitExisted)
	if err != nil {
		rbErr := rollbackLinuxInstall(ctx, paths, &snap, deps)
		if rbErr != nil {
			return fmt.Errorf("%w (rollback also failed: %v)", err, rbErr)
		}
		return err
	}
	return nil
}

func performLinuxInstall(ctx context.Context, paths servicePaths, opts *commonOptions, deps linuxDeps, restartExisting bool) error {
	for _, dir := range []string{
		filepath.Dir(paths.ConfigPath),
		paths.DataDir,
		filepath.Join(paths.DataDir, "keys"),
		filepath.Join(paths.DataDir, "state"),
		filepath.Join(paths.DataDir, "state", "locks"),
	} {
		if err := ensureLinuxManagedDir(dir); err != nil {
			return err
		}
	}
	cfgBytes, err := managedConfigJSON(opts)
	if err != nil {
		return err
	}
	if err := writeLinuxFileAtomic(paths.ConfigPath, cfgBytes, 0o600, true); err != nil {
		return fmt.Errorf("write managed config: %w", err)
	}
	src, err := deps.execPath()
	if err != nil {
		return fmt.Errorf("determine current executable: %w", err)
	}
	if !sameLinuxPath(src, paths.InstallExe) {
		data, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		if err := writeLinuxFileAtomic(paths.InstallExe, data, 0o755, false); err != nil {
			return fmt.Errorf("install executable copy: %w", err)
		}
	}
	unit := renderSystemdUnit()
	if err := writeLinuxFileAtomic(paths.UnitPath, []byte(unit), 0o644, false); err != nil {
		return fmt.Errorf("write systemd unit: %w", err)
	}
	if out, err := deps.run(ctx, deps.systemctlBin, "daemon-reload"); err != nil {
		return fmt.Errorf("systemctl daemon-reload failed: %w: %s", err, trimOneLine(string(out), 300))
	}
	if out, err := deps.run(ctx, deps.systemctlBin, "enable", "--now", linuxUnitName); err != nil {
		return fmt.Errorf("systemctl enable --now failed: %w: %s", err, trimOneLine(string(out), 300))
	}
	if restartExisting {
		if out, err := deps.run(ctx, deps.systemctlBin, "restart", linuxUnitName); err != nil {
			return fmt.Errorf("systemctl restart failed: %w: %s", err, trimOneLine(string(out), 300))
		}
	}
	return nil
}

func rollbackLinuxInstall(ctx context.Context, paths servicePaths, snap *linuxInstallSnapshot, deps linuxDeps) error {
	var errs []string
	_, _ = deps.run(ctx, deps.systemctlBin, "disable", "--now", linuxUnitName)
	if snap.unitExisted {
		if err := writeLinuxFileAtomic(paths.UnitPath, snap.unitData, 0o644, false); err != nil {
			errs = append(errs, fmt.Sprintf("restore unit: %v", err))
		}
	} else if err := os.Remove(paths.UnitPath); err != nil && !os.IsNotExist(err) {
		errs = append(errs, fmt.Sprintf("remove new unit: %v", err))
	}
	if snap.configExisted {
		if err := writeLinuxFileAtomic(paths.ConfigPath, snap.configData, 0o600, true); err != nil {
			errs = append(errs, fmt.Sprintf("restore config: %v", err))
		}
	} else if err := os.Remove(paths.ConfigPath); err != nil && !os.IsNotExist(err) {
		errs = append(errs, fmt.Sprintf("remove new config: %v", err))
	}
	if snap.exeExisted {
		if err := writeLinuxFileAtomic(paths.InstallExe, snap.exeData, 0o755, false); err != nil {
			errs = append(errs, fmt.Sprintf("restore executable: %v", err))
		}
	} else if err := os.Remove(paths.InstallExe); err != nil && !os.IsNotExist(err) {
		errs = append(errs, fmt.Sprintf("remove new executable: %v", err))
	}
	if !snap.dataDirExisted {
		_ = os.RemoveAll(paths.DataDir)
	}
	if !snap.configDirExisted {
		if dir := filepath.Dir(paths.ConfigPath); dir != "" && dir != "." && dir != string(filepath.Separator) {
			if entries, err := os.ReadDir(dir); err == nil && len(entries) == 0 {
				_ = os.Remove(dir)
			}
		}
	}
	if out, err := deps.run(ctx, deps.systemctlBin, "daemon-reload"); err != nil {
		errs = append(errs, fmt.Sprintf("rollback daemon-reload: %v: %s", err, trimOneLine(string(out), 200)))
	}
	if snap.wasEnabled {
		if out, err := deps.run(ctx, deps.systemctlBin, "enable", linuxUnitName); err != nil {
			errs = append(errs, fmt.Sprintf("rollback enable: %v: %s", err, trimOneLine(string(out), 200)))
		}
	}
	if snap.wasRunning {
		if out, err := deps.run(ctx, deps.systemctlBin, "start", linuxUnitName); err != nil {
			errs = append(errs, fmt.Sprintf("restart previous service: %v: %s", err, trimOneLine(string(out), 200)))
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func linuxSystemctl(ctx context.Context, deps linuxDeps, args ...string) error {
	out, err := deps.run(ctx, deps.systemctlBin, args...)
	if err != nil {
		return fmt.Errorf("systemctl %s failed: %w: %s", strings.Join(args, " "), err, trimOneLine(string(out), 300))
	}
	return nil
}

func startLinuxService(ctx context.Context, paths servicePaths, deps linuxDeps) error {
	if st, err := os.Lstat(paths.UnitPath); err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("unit %s is not installed", paths.UnitPath)
		}
		return err
	} else if st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("unit path is a symlink: %s", paths.UnitPath)
	}
	return linuxSystemctl(ctx, deps, "start", linuxUnitName)
}

func stopLinuxService(ctx context.Context, paths servicePaths, deps linuxDeps) error {
	if st, err := os.Lstat(paths.UnitPath); err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("unit %s is not installed", paths.UnitPath)
		}
		return err
	} else if st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("unit path is a symlink: %s", paths.UnitPath)
	}
	return linuxSystemctl(ctx, deps, "stop", linuxUnitName)
}

func uninstallLinuxService(ctx context.Context, paths servicePaths, deps linuxDeps) error {
	if linuxEuidFunc() != 0 {
		return fmt.Errorf("uninstalling the systemd service requires root (use sudo)")
	}
	if err := linuxSystemctl(ctx, deps, "disable", "--now", linuxUnitName); err != nil {
		return err
	}
	var removeErrs []string
	if st, err := os.Lstat(paths.UnitPath); err == nil {
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to remove symlink unit: %s", paths.UnitPath)
		}
		if err := os.Remove(paths.UnitPath); err != nil && !os.IsNotExist(err) {
			removeErrs = append(removeErrs, fmt.Sprintf("remove unit: %v", err))
		}
	} else if !os.IsNotExist(err) {
		removeErrs = append(removeErrs, fmt.Sprintf("stat unit: %v", err))
	}
	if err := os.Remove(paths.ConfigPath); err != nil && !os.IsNotExist(err) {
		removeErrs = append(removeErrs, fmt.Sprintf("remove managed config: %v", err))
	}
	if dir := filepath.Dir(paths.ConfigPath); dir != "" && dir != "." && dir != string(filepath.Separator) {
		if entries, err := os.ReadDir(dir); err == nil && len(entries) == 0 {
			if err := os.Remove(dir); err != nil && !os.IsNotExist(err) {
				removeErrs = append(removeErrs, fmt.Sprintf("remove managed config dir: %v", err))
			}
		}
	}
	if err := os.Remove(paths.InstallExe); err != nil && !os.IsNotExist(err) {
		removeErrs = append(removeErrs, fmt.Sprintf("remove installed executable: %v", err))
	}
	if err := os.RemoveAll(paths.DataDir); err != nil {
		removeErrs = append(removeErrs, fmt.Sprintf("remove managed data dir: %v", err))
	}
	if err := linuxSystemctl(ctx, deps, "daemon-reload"); err != nil {
		removeErrs = append(removeErrs, err.Error())
	}
	if err := linuxSystemctl(ctx, deps, "reset-failed", linuxUnitName); err != nil {
		removeErrs = append(removeErrs, err.Error())
	}
	if len(removeErrs) > 0 {
		return errors.New(strings.Join(removeErrs, "; "))
	}
	return nil
}

func sameLinuxPath(a, b string) bool {
	return filepath.Clean(a) == filepath.Clean(b)
}

func pathExistsLinux(p string) bool {
	if p == "" {
		return false
	}
	_, err := os.Lstat(p)
	return err == nil
}
