package client

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"revssh/internal/contract"
)

type serviceState string

const (
	serviceRunning             serviceState = "running"
	serviceStopped             serviceState = "stopped"
	serviceNotInstalled        serviceState = "not_installed"
	serviceUnknownAccessDenied serviceState = "unknown_access_denied"
)

func (s serviceState) String() string { return string(s) }

type runCommandFunc func(ctx context.Context, name string, args ...string) ([]byte, error)

type servicePaths struct {
	ConfigPath string
	DataDir    string
	InstallExe string
	UnitPath   string
	TaskName   string
	LogPath    string
}

type elevationRequest struct {
	Op        string
	Args      []string
	NoElevate bool
}

type serviceController interface {
	Paths() servicePaths
	IsAdmin() (bool, error)
	Elevate(ctx context.Context, req elevationRequest) (handled bool, exitCode int, err error)
	Probe(ctx context.Context) (serviceState, error)
	Install(ctx context.Context, opts *commonOptions, force bool) error
	Uninstall(ctx context.Context) error
	Start(ctx context.Context) error
	Stop(ctx context.Context) error
	LoadManagedOptions() (*commonOptions, error)
	ValidateManagedRuntime(ctx context.Context, opts *commonOptions) error
	RenderUnit() (string, error)
}

var activeService serviceController = newPlatformServiceController()

func cmdService(args []string) int {
	if len(args) == 0 {
		printServiceUsage(cliErr)
		return contract.ExitUsage
	}
	op := args[0]
	rest := args[1:]
	switch op {
	case "help", "-h", "--help":
		printServiceUsage(cliOut)
		return contract.ExitOK
	case "install":
		return cmdServiceInstall(rest)
	case "uninstall":
		return cmdServiceUninstall(rest)
	case "status":
		return cmdServiceStatus(rest)
	case "start":
		return cmdServiceStart(rest)
	case "stop":
		return cmdServiceStop(rest)
	case "render-unit":
		return cmdServiceRenderUnit(rest)
	default:
		fmt.Fprintf(cliErr, "revssh-client service: unknown subcommand %q\n", op)
		printServiceUsage(cliErr)
		return contract.ExitUsage
	}
}

func printServiceUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: revssh-client service <command> [flags]

Commands:
  install [--force]   Install the unattended boot service and managed client.json
  uninstall           Stop and remove the service, managed config and installed copy
  status              Report service installed/running state
  start               Start the installed service
  stop                Stop the installed service
  render-unit         Print the Linux systemd unit for offline verification
`)
}

func parseReceiptFlags(args []string) (receiptPath, nonce string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--elevate-receipt" && i+1 < len(args):
			receiptPath = args[i+1]
			i++
		case strings.HasPrefix(a, "--elevate-receipt="):
			receiptPath = strings.TrimPrefix(a, "--elevate-receipt=")
		case a == "--elevate-nonce" && i+1 < len(args):
			nonce = args[i+1]
			i++
		case strings.HasPrefix(a, "--elevate-nonce="):
			nonce = strings.TrimPrefix(a, "--elevate-nonce=")
		}
	}
	return receiptPath, nonce
}

type elevationReceipt struct {
	Nonce    string `json:"nonce"`
	ExitCode int    `json:"exit_code"`
	Message  string `json:"message"`
}

func finishServiceWithReceipt(args []string, code int, msg string) int {
	receiptPath, nonce := parseReceiptFlags(args)
	if receiptPath == "" {
		return code
	}
	if len(msg) > 2048 {
		msg = msg[:2048]
	}
	if err := writeElevationReceipt(receiptPath, nonce, code, msg); err != nil {
		logError("write elevation receipt: %v", err)
		if code == contract.ExitOK {
			code = contract.ExitError
		}
	}
	return code
}

func cmdServiceInstall(args []string) int {
	opts := defaultCommonOptions()
	fs := flag.NewFlagSet("revssh-client service install", flag.ContinueOnError)
	fs.SetOutput(cliErr)
	registerAllConfigFlags(fs, &opts)
	force := fs.Bool("force", false, "replace an existing service installation")
	noElevate := fs.Bool("no-elevate", false, "never launch a UAC elevation prompt")
	receipt := fs.String("elevate-receipt", "", "internal: elevation receipt path")
	fs.String("elevate-nonce", "", "internal: elevation receipt nonce")
	if err := fs.Parse(args); err != nil {
		return finishServiceWithReceipt(args, contract.ExitUsage, "invalid arguments")
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(cliErr, "revssh-client service install: unexpected arguments: %v\n", fs.Args())
		return finishServiceWithReceipt(args, contract.ExitUsage, "unexpected arguments")
	}
	if *receipt != "" {
		if err := validateElevationReceiptPath(*receipt); err != nil {
			logError("service install: invalid receipt path: %v", err)
			return contract.ExitError
		}
	}
	if err := resolveOptions("service", fs, &opts); err != nil {
		logError("service install: %v", err)
		return finishServiceWithReceipt(args, contract.ExitUsage, err.Error())
	}
	if err := validateTargetOptions(&opts); err != nil {
		logError("service install: %v", err)
		return finishServiceWithReceipt(args, contract.ExitUsage, err.Error())
	}
	if err := validateLocalTarget(opts.localTarget); err != nil {
		logError("service install: %v", err)
		return finishServiceWithReceipt(args, contract.ExitUsage, err.Error())
	}
	ownerSID, err := resolveInstallOwnerSID(&opts)
	if err != nil {
		logError("service install: %v", err)
		return finishServiceWithReceipt(args, contract.ExitError, err.Error())
	}
	opts.ownerSID = ownerSID
	paths := activeService.Paths()
	if err := preflightServiceInstall(&opts, paths); err != nil {
		logError("service install preflight failed: %v", err)
		return finishServiceWithReceipt(args, contract.ExitError, err.Error())
	}
	frozen := frozenSourceOptions(&opts, paths)
	requestArgs := buildServiceInstallArgs(frozen, *force)
	ctx, cancel := signalContext(context.Background())
	defer cancel()
	admin, err := activeService.IsAdmin()
	if err != nil {
		logError("service install: admin check: %v", err)
		return finishServiceWithReceipt(args, contract.ExitError, err.Error())
	}
	if admin {
		if err := activeService.Install(ctx, &opts, *force); err != nil {
			logError("service install: %v", err)
			return finishServiceWithReceipt(args, contract.ExitError, err.Error())
		}
		logClient("service installed and started (config: %s, log: %s)", paths.ConfigPath, logPathForManaged(frozen, paths))
		return finishServiceWithReceipt(args, contract.ExitOK, "installed")
	}
	if *noElevate {
		logError("service install requires administrator privileges and --no-elevate was set")
		fmt.Fprintln(cliErr, adminHintPrefix()+manualServiceCommand(requestArgs))
		return finishServiceWithReceipt(args, contract.ExitError, "administrator privileges required")
	}
	req := elevationRequest{Op: "install", Args: requestArgs, NoElevate: false}
	handled, exitCode, err := activeService.Elevate(ctx, req)
	if !handled {
		logError("service install requires administrator privileges (elevation unavailable or disabled)")
		fmt.Fprintln(cliErr, adminHintPrefix()+manualServiceCommand(requestArgs))
		return finishServiceWithReceipt(args, contract.ExitError, "elevation unavailable")
	}
	if err != nil {
		logError("service install: elevation failed: %v", err)
		return finishServiceWithReceipt(args, contract.ExitError, err.Error())
	}
	if exitCode != contract.ExitOK {
		logError("service install: elevated helper exited with code %d", exitCode)
		return finishServiceWithReceipt(args, contract.ExitError, fmt.Sprintf("elevated exit %d", exitCode))
	}
	logClient("service installed and started (config: %s, log: %s)", paths.ConfigPath, logPathForManaged(frozen, paths))
	return finishServiceWithReceipt(args, contract.ExitOK, "installed")
}

func cmdServiceUninstall(args []string) int {
	return cmdSimpleServiceOp("uninstall", args)
}

func cmdServiceStart(args []string) int {
	return cmdSimpleServiceOp("start", args)
}

func cmdServiceStop(args []string) int {
	return cmdSimpleServiceOp("stop", args)
}

func cmdSimpleServiceOp(op string, args []string) int {
	fs := flag.NewFlagSet("revssh-client service "+op, flag.ContinueOnError)
	fs.SetOutput(cliErr)
	noElevate := fs.Bool("no-elevate", false, "never launch a UAC elevation prompt")
	receipt := fs.String("elevate-receipt", "", "internal: elevation receipt path")
	fs.String("elevate-nonce", "", "internal: elevation receipt nonce")
	if err := fs.Parse(args); err != nil {
		return finishServiceWithReceipt(args, contract.ExitUsage, "invalid arguments")
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(cliErr, "revssh-client service %s: unexpected arguments: %v\n", op, fs.Args())
		return finishServiceWithReceipt(args, contract.ExitUsage, "unexpected arguments")
	}
	if *receipt != "" {
		if err := validateElevationReceiptPath(*receipt); err != nil {
			logError("service %s: invalid receipt path: %v", op, err)
			return contract.ExitError
		}
	}
	ctx, cancel := signalContext(context.Background())
	defer cancel()
	admin, err := activeService.IsAdmin()
	if err != nil {
		logError("service %s: admin check: %v", op, err)
		return finishServiceWithReceipt(args, contract.ExitError, err.Error())
	}
	run := func() error {
		switch op {
		case "uninstall":
			return activeService.Uninstall(ctx)
		case "start":
			return activeService.Start(ctx)
		case "stop":
			return activeService.Stop(ctx)
		}
		return fmt.Errorf("unsupported service operation %q", op)
	}
	if admin {
		if err := run(); err != nil {
			logError("service %s: %v", op, err)
			return finishServiceWithReceipt(args, contract.ExitError, err.Error())
		}
		logClient("service %s: ok", op)
		return finishServiceWithReceipt(args, contract.ExitOK, op+" ok")
	}
	if *noElevate {
		logError("service %s requires administrator privileges and --no-elevate was set", op)
		fmt.Fprintln(cliErr, adminHintPrefix()+manualServiceCommand([]string{"service", op}))
		return finishServiceWithReceipt(args, contract.ExitError, "administrator privileges required")
	}
	req := elevationRequest{Op: op, Args: []string{"service", op}, NoElevate: false}
	handled, exitCode, err := activeService.Elevate(ctx, req)
	if !handled {
		logError("service %s requires administrator privileges (elevation unavailable or disabled)", op)
		fmt.Fprintln(cliErr, adminHintPrefix()+manualServiceCommand([]string{"service", op}))
		return finishServiceWithReceipt(args, contract.ExitError, "elevation unavailable")
	}
	if err != nil {
		logError("service %s: elevation failed: %v", op, err)
		return finishServiceWithReceipt(args, contract.ExitError, err.Error())
	}
	if exitCode != contract.ExitOK {
		logError("service %s: elevated helper exited with code %d", op, exitCode)
		return finishServiceWithReceipt(args, contract.ExitError, fmt.Sprintf("elevated exit %d", exitCode))
	}
	logClient("service %s: ok", op)
	return finishServiceWithReceipt(args, contract.ExitOK, op+" ok")
}

func cmdServiceStatus(args []string) int {
	fs := flag.NewFlagSet("revssh-client service status", flag.ContinueOnError)
	fs.SetOutput(cliErr)
	if err := fs.Parse(args); err != nil {
		return contract.ExitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(cliErr, "revssh-client service status: unexpected arguments: %v\n", fs.Args())
		return contract.ExitUsage
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	state, err := activeService.Probe(ctx)
	if err != nil {
		logError("service status: %v", err)
		return contract.ExitError
	}
	paths := activeService.Paths()
	installed := "no"
	switch state {
	case serviceRunning, serviceStopped:
		installed = "yes"
	case serviceUnknownAccessDenied:
		installed = "unknown"
	}
	fmt.Fprintf(cliOut, "installed: %s\n", installed)
	fmt.Fprintf(cliOut, "state: %s\n", state)
	fmt.Fprintf(cliOut, "config: %s\n", paths.ConfigPath)
	if managed, lerr := activeService.LoadManagedOptions(); lerr == nil && managed != nil {
		fmt.Fprintf(cliOut, "log: %s\n", logPathForDisplay(managed, paths))
	} else {
		fmt.Fprintf(cliOut, "log: %s\n", serviceLogPath(paths))
	}
	if state == serviceUnknownAccessDenied {
		return contract.ExitError
	}
	return contract.ExitOK
}

func cmdServiceRenderUnit(args []string) int {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Fprintln(cliOut, "Usage: revssh-client service render-unit")
		return contract.ExitOK
	}
	if len(args) != 0 {
		fmt.Fprintf(cliErr, "revssh-client service render-unit: unexpected arguments: %v\n", args)
		return contract.ExitUsage
	}
	unit, err := activeService.RenderUnit()
	if err != nil {
		logError("service render-unit: %v", err)
		return contract.ExitError
	}
	fmt.Fprint(cliOut, unit)
	return contract.ExitOK
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

func serviceLogPath(paths servicePaths) string {
	if paths.LogPath != "" {
		return paths.LogPath
	}
	return defaultServiceLogPath(paths.DataDir)
}

func logPathForDisplay(managed *commonOptions, paths servicePaths) string {
	if managed != nil && managed.logPath != "" {
		return managed.logPath
	}
	return serviceLogPath(paths)
}

func manualServiceCommand(args []string) string {
	parts := []string{"revssh-client"}
	for _, a := range args {
		parts = append(parts, quoteCommandArg(a))
	}
	return strings.Join(parts, " ")
}

func normalizedSID(sid string) string {
	return strings.ToUpper(strings.TrimSpace(sid))
}

func validateInstallOwnerSID(sid string) error {
	s := normalizedSID(sid)
	if s == "" {
		return nil
	}
	if !strings.HasPrefix(s, "S-1-") {
		return fmt.Errorf("invalid owner_sid %q", sid)
	}
	rest := strings.TrimPrefix(s, "S-1-")
	parts := strings.Split(rest, "-")
	if len(parts) == 0 {
		return fmt.Errorf("invalid owner_sid %q", sid)
	}
	for _, p := range parts {
		if p == "" {
			return fmt.Errorf("invalid owner_sid %q", sid)
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return fmt.Errorf("invalid owner_sid %q", sid)
			}
		}
	}
	if strings.HasPrefix(s, "S-1-5-32-") || s == "S-1-1-0" || s == "S-1-5-7" || s == "S-1-5-11" {
		return fmt.Errorf("owner_sid %q must identify the installing user, not a broad built-in group", sid)
	}
	return nil
}

// preflightServiceInstall validates all inputs before any elevated write.
func preflightServiceInstall(opts *commonOptions, paths servicePaths) error {
	if err := validateTargetOptions(opts); err != nil {
		return err
	}
	if err := validateLocalTarget(opts.localTarget); err != nil {
		return err
	}
	if opts.acceptNewHostKey {
		return fmt.Errorf("service install does not accept --accept-new-host-key; unattended services require StrictHostKeyChecking=yes")
	}
	if opts.ownerSID == "" {
		owner, err := resolveInstallOwnerSID(opts)
		if err != nil {
			return err
		}
		opts.ownerSID = owner
	}
	if err := validateInstallOwnerSID(opts.ownerSID); err != nil {
		return err
	}
	if opts.explicit != nil {
		if opts.explicit["data-dir"] && !samePathValue(opts.dataDir, paths.DataDir) {
			return fmt.Errorf("service install fixes data_dir to %s (got %s)", paths.DataDir, opts.dataDir)
		}
		if opts.explicit["log-path"] && !samePathValue(opts.logPath, paths.LogPath) {
			return fmt.Errorf("service install fixes log_path to %q (got %q)", paths.LogPath, opts.logPath)
		}
		if opts.explicit["cache"] {
			want := filepath.Join(paths.DataDir, "state", slotCacheFileName)
			if !samePathValue(opts.slotCachePath, want) {
				return fmt.Errorf("service install fixes slot_cache_path to %s (got %s)", want, opts.slotCachePath)
			}
		}
	}
	if err := rejectReparsePath(opts.keyPath); err != nil {
		return fmt.Errorf("device key: %w", err)
	}
	st, err := os.Lstat(opts.keyPath)
	if err != nil {
		return fmt.Errorf("device key %s unavailable: %w", opts.keyPath, err)
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("device key %s is a symlink", opts.keyPath)
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("device key %s is not a regular file", opts.keyPath)
	}
	keyOwnerSID, err := effectiveOwnerSID(opts, opts.keyPath)
	if err != nil {
		return fmt.Errorf("determine key owner SID: %w", err)
	}
	ok, detail, err := checkPrivateKeyProtection(opts.keyPath, keyOwnerSID)
	if err != nil {
		return fmt.Errorf("device key ACL check: %w", err)
	}
	if !ok {
		return fmt.Errorf("device key %s ACL is not compliant: %s", opts.keyPath, detail)
	}
	if _, err := readPublicKeyFile(opts.keyPath + ".pub"); err != nil {
		return fmt.Errorf("device public key %s unavailable: %w", opts.keyPath+".pub", err)
	}
	if fp, ferr := instanceFingerprint(opts.keyPath); ferr == nil {
		sourceLock := instanceLockPath(opts.dataDir, fp)
		canonicalLock := instanceLockPath(paths.DataDir, fp)
		if !samePathValue(sourceLock, canonicalLock) {
			if held, herr := probeInstanceLock(sourceLock); herr == nil && held {
				return fmt.Errorf("another revssh-client instance holds the device lock %s; stop it before installing the service", sourceLock)
			}
		}
	}
	if err := rejectReparsePath(opts.knownHostsPath); err != nil {
		return fmt.Errorf("known_hosts: %w", err)
	}
	kh, err := os.Lstat(opts.knownHostsPath)
	if err != nil {
		return fmt.Errorf("known_hosts %s unavailable: %w", opts.knownHostsPath, err)
	}
	if kh.Mode()&os.ModeSymlink != 0 || !kh.Mode().IsRegular() {
		return fmt.Errorf("known_hosts %s must be a regular non-symlink file", opts.knownHostsPath)
	}
	khOK, khDetail, err := checkKnownHostsNotWritableByOthers(opts.knownHostsPath, opts.ownerSID)
	if err != nil {
		return fmt.Errorf("known_hosts ACL check: %w", err)
	}
	if !khOK {
		return fmt.Errorf("known_hosts %s is not protected: %s", opts.knownHostsPath, khDetail)
	}
	sshPath, err := resolveServiceSSHPath(opts.sshBin)
	if err != nil {
		return err
	}
	opts.sshBin = sshPath
	keygen := ""
	if resolvedKeygen, kerr := resolveServiceKeygenPath(opts.sshKeygenBin, sshPath); kerr != nil {
		return kerr
	} else if resolvedKeygen != "" {
		opts.sshKeygenBin = resolvedKeygen
		keygen = resolvedKeygen
	} else {
		keygen = trustedKeygenPath(sshPath)
	}
	if !knownHostsHasEntry(opts.knownHostsPath, opts.host, opts.port, keygen) {
		return fmt.Errorf("known_hosts %s has no entry for %s", opts.knownHostsPath, knownHostsTarget(opts.host, opts.port))
	}
	return nil
}

func trustedKeygenPath(sshPath string) string {
	dir := filepath.Dir(sshPath)
	name := "ssh-keygen"
	if strings.HasSuffix(strings.ToLower(sshPath), ".exe") {
		name += ".exe"
	}
	candidates := []string{filepath.Join(dir, name)}
	if runtime.GOOS == "windows" {
		candidates = append(candidates, filepath.Join(filepath.Dir(defaultTrustedSSHPath()), name))
	} else {
		candidates = append(candidates, "/usr/bin/ssh-keygen", "/bin/ssh-keygen")
	}
	for _, candidate := range candidates {
		if st, err := os.Lstat(candidate); err == nil && !st.IsDir() && st.Mode()&os.ModeSymlink == 0 {
			return candidate
		}
	}
	return ""
}

func samePathValue(a, b string) bool {
	ca, cb := filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func knownHostsTarget(host string, port int) string {
	if port == 22 {
		return host
	}
	return fmt.Sprintf("[%s]:%d", host, port)
}

func knownHostsPasswords(host string, port int) []string {
	if port == 22 {
		return []string{host, fmt.Sprintf("[%s]:22", host)}
	}
	return []string{fmt.Sprintf("[%s]:%d", host, port)}
}

// hostGlobMatch implements OpenSSH known_hosts hostname wildcard matching:
// only '*' and '?' are special; '[' and ']' are literal characters (e.g.
// "[host]:2222"), unlike filepath.Match character classes.
func hostGlobMatch(pattern, target string) bool {
	p := []rune(strings.ToLower(pattern))
	t := []rune(strings.ToLower(target))
	dp := make([][]bool, len(p)+1)
	for i := range dp {
		dp[i] = make([]bool, len(t)+1)
	}
	dp[0][0] = true
	for i := 0; i < len(p); i++ {
		if p[i] == '*' {
			dp[i+1][0] = dp[i][0]
		}
	}
	for i := 1; i <= len(p); i++ {
		for j := 1; j <= len(t); j++ {
			switch p[i-1] {
			case '*':
				dp[i][j] = dp[i-1][j] || dp[i][j-1]
			case '?':
				dp[i][j] = dp[i-1][j-1]
			default:
				dp[i][j] = dp[i-1][j-1] && p[i-1] == t[j-1]
			}
		}
	}
	return dp[len(p)][len(t)]
}

func matchHostPatternList(patterns, target string) bool {
	matched := false
	for _, raw := range strings.Split(patterns, ",") {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		neg := strings.HasPrefix(p, "!")
		if neg {
			p = p[1:]
		}
		if hostGlobMatch(p, target) {
			if neg {
				return false
			}
			matched = true
		}
	}
	return matched
}

// knownHostsHasEntry checks plain known_hosts patterns and falls back to the
// trusted native ssh-keygen -F lookup for hashed entries. Lines carrying a
// known_hosts marker (@revoked, @cert-authority, ...) are never accepted as a
// usable host key, whether parsed locally or returned by ssh-keygen -F.
func knownHostsHasEntry(path, host string, port int, keygenPath string) bool {
	data, err := os.ReadFile(path)
	if err == nil {
		targets := knownHostsPasswords(host, port)
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "@") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 3 {
				continue
			}
			pattern := fields[0]
			if strings.HasPrefix(pattern, "@") || strings.HasPrefix(pattern, "|") {
				continue
			}
			for _, target := range targets {
				if matchHostPatternList(pattern, target) {
					return true
				}
			}
		}
	}
	if keygenPath == "" {
		return false
	}
	target := knownHostsTarget(host, port)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := runKeygenFind(ctx, keygenPath, target, path)
	if err != nil {
		return false
	}
	return hasUsableKnownHostsLine(string(out))
}

func hasUsableKnownHostsLine(output string) bool {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "@") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		if strings.HasPrefix(fields[0], "@") {
			continue
		}
		return true
	}
	return false
}

// managedConfigJSON serializes the frozen managed config. Only path
// references are written; private key material is never included.
func managedConfigJSON(opts *commonOptions) ([]byte, error) {
	cfg := struct {
		Host           string `json:"host"`
		Port           int    `json:"port"`
		User           string `json:"user"`
		KeyPath        string `json:"key_path"`
		FleetKeyPath   string `json:"fleet_key_path,omitempty"`
		KnownHostsPath string `json:"known_hosts_path"`
		Slot           string `json:"slot,omitempty"`
		SlotCachePath  string `json:"slot_cache_path"`
		LocalTarget    string `json:"local_target"`
		SSHBinary      string `json:"ssh_bin,omitempty"`
		SSHKeygenBin   string `json:"ssh_keygen_bin,omitempty"`
		LogPath        string `json:"log_path,omitempty"`
		DataDir        string `json:"data_dir"`
		OwnerSID       string `json:"owner_sid,omitempty"`
	}{
		Host:           opts.host,
		Port:           opts.port,
		User:           opts.user,
		KeyPath:        opts.keyPath,
		FleetKeyPath:   opts.fleetKeyPath,
		KnownHostsPath: opts.knownHostsPath,
		Slot:           opts.slot,
		SlotCachePath:  opts.slotCachePath,
		LocalTarget:    opts.localTarget,
		SSHBinary:      opts.sshBin,
		SSHKeygenBin:   opts.sshKeygenBin,
		LogPath:        opts.logPath,
		DataDir:        opts.dataDir,
		OwnerSID:       opts.ownerSID,
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func frozenManagedOptions(opts *commonOptions, paths servicePaths) *commonOptions {
	m := *opts
	m.configPath = paths.ConfigPath
	m.configDir = filepath.Dir(paths.ConfigPath)
	m.dataDir = paths.DataDir
	m.slotCachePath = filepath.Join(paths.DataDir, "state", slotCacheFileName)
	if paths.LogPath != "" {
		m.logPath = paths.LogPath
	} else {
		m.logPath = ""
	}
	freezeManagedServicePaths(&m, paths)
	return &m
}

// frozenSourceOptions keeps the source key/known_hosts paths for preflight
// and elevation arguments while freezing the managed config/data/log framing.
func frozenSourceOptions(opts *commonOptions, paths servicePaths) *commonOptions {
	m := frozenManagedOptions(opts, paths)
	m.keyPath = opts.keyPath
	m.knownHostsPath = opts.knownHostsPath
	return m
}

func configDiff(requested, installed *commonOptions) []string {
	var diff []string
	add := func(field, req, inst string, fold bool) {
		eq := req == inst
		if fold {
			eq = strings.EqualFold(req, inst)
		}
		if !eq {
			diff = append(diff, fmt.Sprintf("%s: requested %q != installed %q", field, req, inst))
		}
	}
	caseInsensitive := runtime.GOOS == "windows"
	// Windows paths are case-insensitive; host names are case-insensitive.
	add("host", requested.host, installed.host, true)
	if requested.port != installed.port {
		diff = append(diff, fmt.Sprintf("port: requested %d != installed %d", requested.port, installed.port))
	}
	add("user", requested.user, installed.user, false)
	if !pathsEquivalentForDiff(requested.keyPath, installed.keyPath, caseInsensitive) &&
		!publicKeyFingerprintsEquivalent(requested.keyPath, installed.keyPath) {
		diff = append(diff, fmt.Sprintf("key_path: requested %q != installed %q", requested.keyPath, installed.keyPath))
	}
	add("fleet_key_path", requested.fleetKeyPath, installed.fleetKeyPath, caseInsensitive)
	if !pathsEquivalentForDiff(requested.knownHostsPath, installed.knownHostsPath, caseInsensitive) &&
		!managedKnownHostsContentEquivalent(requested.knownHostsPath, installed, caseInsensitive) {
		diff = append(diff, fmt.Sprintf("known_hosts_path: requested %q != installed %q", requested.knownHostsPath, installed.knownHostsPath))
	}
	add("slot", requested.slot, installed.slot, false)
	add("slot_cache_path", requested.slotCachePath, installed.slotCachePath, caseInsensitive)
	add("local_target", requested.localTarget, installed.localTarget, false)
	add("ssh_bin", requested.sshBin, installed.sshBin, caseInsensitive)
	add("ssh_keygen_bin", requested.sshKeygenBin, installed.sshKeygenBin, caseInsensitive)
	add("log_path", requested.logPath, installed.logPath, caseInsensitive)
	add("data_dir", requested.dataDir, installed.dataDir, caseInsensitive)
	if requested.ownerSID != "" {
		add("owner_sid", requested.ownerSID, installed.ownerSID, true)
	}
	if requested.acceptNewHostKey != installed.acceptNewHostKey {
		diff = append(diff, fmt.Sprintf("accept_new_host_key: requested %v != installed %v", requested.acceptNewHostKey, installed.acceptNewHostKey))
	}
	return diff
}

func pathsEquivalentForDiff(a, b string, fold bool) bool {
	if a == "" || b == "" {
		return a == b
	}
	ca, cb := filepath.Clean(a), filepath.Clean(b)
	if fold {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func publicKeyFingerprintsEquivalent(aKeyPath, bKeyPath string) bool {
	if aKeyPath == "" || bKeyPath == "" {
		return false
	}
	a, aerr := readPublicKeyFile(aKeyPath + ".pub")
	if aerr != nil {
		return false
	}
	b, berr := readPublicKeyFile(bKeyPath + ".pub")
	if berr != nil {
		return false
	}
	return a.Fingerprint == b.Fingerprint
}

func fileRegularSHA256(path string) ([32]byte, bool) {
	var zero [32]byte
	if path == "" {
		return zero, false
	}
	st, err := os.Lstat(path)
	if err != nil || st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return zero, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return zero, false
	}
	return sha256.Sum256(data), true
}

// managedKnownHostsContentEquivalent treats the frozen self-contained
// known_hosts copy as unchanged when the requested source file has identical
// bytes (SHA256). The installed side must be the managed copy under data_dir.
func managedKnownHostsContentEquivalent(requestedPath string, installed *commonOptions, fold bool) bool {
	if requestedPath == "" || installed == nil || installed.knownHostsPath == "" {
		return false
	}
	managedCopy := false
	if installed.dataDir != "" &&
		pathsEquivalentForDiff(installed.knownHostsPath, filepath.Join(installed.dataDir, knownHostsFileName), fold) {
		managedCopy = true
	}
	if !managedCopy {
		if root := managedDataDirFunc(); root != "" &&
			pathsEquivalentForDiff(installed.knownHostsPath, filepath.Join(root, knownHostsFileName), fold) {
			managedCopy = true
		}
	}
	if !managedCopy {
		return false
	}
	reqSum, reqOK := fileRegularSHA256(requestedPath)
	instSum, instOK := fileRegularSHA256(installed.knownHostsPath)
	return reqOK && instOK && reqSum == instSum
}

// diffCommonOptions preserves the design-doc D-8 diff name.
func diffCommonOptions(requested, installed *commonOptions) []string {
	return configDiff(requested, installed)
}

func formatForceCommand(opts *commonOptions) string {
	args := buildServiceInstallArgs(opts, true)
	parts := []string{"revssh-client"}
	for _, a := range args {
		parts = append(parts, quoteCommandArg(a))
	}
	return strings.Join(parts, " ")
}

func buildServiceInstallArgs(opts *commonOptions, force bool) []string {
	args := []string{"service", "install"}
	if force {
		args = append(args, "--force")
	}
	add := func(flagName, value string) {
		args = append(args, flagName, value)
	}
	add("--host", opts.host)
	add("--port", fmt.Sprintf("%d", opts.port))
	add("--user", opts.user)
	add("--key", opts.keyPath)
	add("--fleet-key", opts.fleetKeyPath)
	add("--known-hosts", opts.knownHostsPath)
	add("--slot", opts.slot)
	add("--cache", opts.slotCachePath)
	add("--local-target", opts.localTarget)
	add("--ssh-bin", opts.sshBin)
	add("--ssh-keygen-bin", opts.sshKeygenBin)
	add("--log-path", opts.logPath)
	add("--data-dir", opts.dataDir)
	add("--owner-sid", opts.ownerSID)
	return args
}

func loadManagedOptionsFromPaths(paths servicePaths) (*commonOptions, error) {
	if paths.ConfigPath == "" {
		return nil, fmt.Errorf("managed config path is unavailable")
	}
	o, err := loadManagedOptions(paths.ConfigPath)
	if err != nil {
		return nil, err
	}
	return &o, nil
}

// validateManagedRuntimeOptions is called on --as-service startup and by the
// platform driver after loading managed config.
func validateManagedRuntimeOptions(opts *commonOptions, paths servicePaths) error {
	if paths.ConfigPath == "" || paths.DataDir == "" {
		return fmt.Errorf("managed paths are unavailable")
	}
	if !samePathValue(opts.configPath, paths.ConfigPath) {
		return fmt.Errorf("--as-service requires the managed config %s (got %s)", paths.ConfigPath, opts.configPath)
	}
	if !samePathValue(opts.dataDir, paths.DataDir) {
		return fmt.Errorf("--as-service data_dir must be %s (got %s)", paths.DataDir, opts.dataDir)
	}
	if opts.logPath != "" && !isPathUnder(opts.logPath, paths.DataDir) {
		return fmt.Errorf("--as-service log_path %s must be inside managed data dir %s", opts.logPath, paths.DataDir)
	}
	if !isPathUnder(opts.slotCachePath, paths.DataDir) {
		return fmt.Errorf("--as-service slot_cache_path %s must be inside managed data dir %s", opts.slotCachePath, paths.DataDir)
	}
	if opts.acceptNewHostKey {
		return fmt.Errorf("--as-service forbids --accept-new-host-key")
	}
	if err := validateInstallOwnerSID(opts.ownerSID); err != nil {
		return err
	}
	if err := validateTargetOptions(opts); err != nil {
		return err
	}
	if err := validateLocalTarget(opts.localTarget); err != nil {
		return err
	}
	if err := rejectReparsePath(paths.ConfigPath); err != nil {
		return fmt.Errorf("managed config: %w", err)
	}
	if ok, detail, err := checkManagedPathACL(paths.ConfigPath, false, opts.ownerSID); err != nil {
		return fmt.Errorf("managed config ACL check: %w", err)
	} else if !ok {
		return fmt.Errorf("managed config ACL rejected: %s", detail)
	}
	if err := rejectReparsePath(paths.DataDir); err != nil {
		return fmt.Errorf("managed data dir: %w", err)
	}
	if ok, detail, err := checkManagedPathACL(paths.DataDir, true, opts.ownerSID); err != nil {
		return fmt.Errorf("managed data dir ACL check: %w", err)
	} else if !ok {
		return fmt.Errorf("managed data dir ACL rejected: %s", detail)
	}
	sshPath, err := resolveServiceSSHPath(opts.sshBin)
	if err != nil {
		return err
	}
	opts.sshBin = sshPath
	keygen := ""
	if resolvedKeygen, kerr := resolveServiceKeygenPath(opts.sshKeygenBin, sshPath); kerr != nil {
		return kerr
	} else if resolvedKeygen != "" {
		opts.sshKeygenBin = resolvedKeygen
		keygen = resolvedKeygen
	} else {
		keygen = trustedKeygenPath(sshPath)
	}
	if err := rejectReparsePath(opts.keyPath); err != nil {
		return fmt.Errorf("device key: %w", err)
	}
	if st, err := os.Lstat(opts.keyPath); err != nil || !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("device key %s is unavailable or not a regular file", opts.keyPath)
	}
	keyOwnerSID, err := effectiveOwnerSID(opts, opts.keyPath)
	if err != nil {
		return err
	}
	if ok, detail, err := checkManagedRuntimeKey(opts, keyOwnerSID); err != nil {
		return fmt.Errorf("device key ACL check: %w", err)
	} else if !ok {
		return fmt.Errorf("device key ACL rejected: %s", detail)
	}
	if _, err := readPublicKeyFile(opts.keyPath + ".pub"); err != nil {
		return fmt.Errorf("device public key unavailable: %w", err)
	}
	if err := rejectReparsePath(opts.knownHostsPath); err != nil {
		return fmt.Errorf("known_hosts: %w", err)
	}
	if st, err := os.Lstat(opts.knownHostsPath); err != nil || !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("known_hosts %s is unavailable or not a regular file", opts.knownHostsPath)
	}
	if ok, detail, err := checkKnownHostsNotWritableByOthers(opts.knownHostsPath, opts.ownerSID); err != nil {
		return fmt.Errorf("known_hosts ACL check: %w", err)
	} else if !ok {
		return fmt.Errorf("known_hosts ACL rejected: %s", detail)
	}
	if !knownHostsHasEntry(opts.knownHostsPath, opts.host, opts.port, keygen) {
		return fmt.Errorf("known_hosts %s has no entry for %s", opts.knownHostsPath, knownHostsTarget(opts.host, opts.port))
	}
	return nil
}

func runKeygenFind(ctx context.Context, keygenPath, target, knownHosts string) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, keygenPath, "-F", target, "-f", knownHosts)
	cmd.Stdin = nil
	return cmd.Output()
}

var errServiceUnsupported = errors.New("service management is not supported on this platform")
