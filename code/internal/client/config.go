package client

import (
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"revssh/internal/contract"
)

const (
	defaultSSHPort       = 22
	defaultLocalTarget   = "127.0.0.1:22"
	slotCacheFileName    = "revssh_slot_cache"
	deviceKeyFileName    = "device_ed25519"
	fleetKeyFileName     = "fleet.key"
	knownHostsFileName   = "known_hosts"
	defaultConnectLimitS = 10
)

// Test seams for deterministic config discovery.
var (
	executablePathFunc    = os.Executable
	managedConfigPathFunc = defaultManagedConfigPath
	managedDataDirFunc    = defaultManagedDataDir
)

type commonOptions struct {
	sshBin           string
	sshKeygenBin     string
	host             string
	port             int
	user             string
	keyPath          string
	fleetKeyPath     string
	knownHostsPath   string
	acceptNewHostKey bool

	slot          string
	slotCachePath string
	localTarget   string
	logPath       string
	dataDir       string
	ownerSID      string

	configPath   string
	configDir    string
	configLoaded bool
	explicit     map[string]bool
}

func homeDir() string {
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return home
	}
	for _, k := range []string{"USERPROFILE", "HOME"} {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return ""
}

func defaultCommonOptions() commonOptions {
	return commonOptions{
		port:        defaultSSHPort,
		user:        contract.TunnelUserName,
		localTarget: defaultLocalTarget,
	}
}

func expandHome(p string) (string, error) {
	if p == "" {
		return "", nil
	}
	if p == "~" {
		if home := homeDir(); home != "" {
			return home, nil
		}
		return "", fmt.Errorf("cannot resolve home directory for %q", p)
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home := homeDir(); home != "" {
			return filepath.Join(home, p[2:]), nil
		}
		return "", fmt.Errorf("cannot resolve home directory for %q", p)
	}
	return filepath.Clean(p), nil
}

func registerBaseFlags(fs *flag.FlagSet, o *commonOptions) {
	fs.StringVar(&o.configPath, "config", o.configPath, "path to client.json (default: exe-dir client.json, then managed config)")
	fs.StringVar(&o.sshBin, "ssh-bin", o.sshBin, "path to native ssh executable")
	fs.StringVar(&o.sshKeygenBin, "ssh-keygen-bin", o.sshKeygenBin, "path to native ssh-keygen executable")
	fs.StringVar(&o.keyPath, "key", o.keyPath, "device private key path")
}

func registerTargetFlags(fs *flag.FlagSet, o *commonOptions) {
	fs.StringVar(&o.host, "host", o.host, "cloud server host")
	fs.IntVar(&o.port, "port", o.port, "cloud server SSH port")
	fs.StringVar(&o.user, "user", o.user, "cloud SSH user")
	fs.StringVar(&o.knownHostsPath, "known-hosts", o.knownHostsPath, "UserKnownHostsFile path")
	fs.BoolVar(&o.acceptNewHostKey, "accept-new-host-key", o.acceptNewHostKey, "allow StrictHostKeyChecking=accept-new on first connect (never disables checking)")
}

func registerFleetKeyFlag(fs *flag.FlagSet, o *commonOptions) {
	fs.StringVar(&o.fleetKeyPath, "fleet-key", o.fleetKeyPath, "restricted enrollment fleet key path")
}

func registerRunFlags(fs *flag.FlagSet, o *commonOptions, includeLog bool) {
	fs.StringVar(&o.slot, "slot", o.slot, "manual slot override: 127.0.1.N:2222 (or 127.0.1.N)")
	fs.StringVar(&o.localTarget, "local-target", o.localTarget, "local device sshd target host:port")
	fs.StringVar(&o.slotCachePath, "cache", o.slotCachePath, "slot cache path")
	if includeLog {
		fs.StringVar(&o.logPath, "log-path", o.logPath, "rotating client log file path")
		fs.StringVar(&o.dataDir, "data-dir", o.dataDir, "managed client state/data directory")
	}
}

// registerAllConfigFlags registers every client.json-backing flag exactly once,
// used by service subcommands and the managed-config loader.
func registerAllConfigFlags(fs *flag.FlagSet, o *commonOptions) {
	registerBaseFlags(fs, o)
	registerTargetFlags(fs, o)
	registerFleetKeyFlag(fs, o)
	fs.StringVar(&o.slot, "slot", o.slot, "manual slot override: 127.0.1.N:2222 (or 127.0.1.N)")
	fs.StringVar(&o.localTarget, "local-target", o.localTarget, "local device sshd target host:port")
	fs.StringVar(&o.slotCachePath, "cache", o.slotCachePath, "slot cache path")
	fs.StringVar(&o.logPath, "log-path", o.logPath, "rotating client log file path")
	fs.StringVar(&o.dataDir, "data-dir", o.dataDir, "managed client state/data directory")
	fs.StringVar(&o.ownerSID, "owner-sid", o.ownerSID, "owner SID recorded by Windows install")
}

func visitedFlags(fs *flag.FlagSet) map[string]bool {
	m := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { m[f.Name] = true })
	return m
}

func executableDir() string {
	p, err := executablePathFunc()
	if err != nil || p == "" {
		if wd, werr := os.Getwd(); werr == nil {
			return wd
		}
		return "."
	}
	return filepath.Dir(p)
}

func discoverClientConfigPath(cmd string) string {
	exeDir := executableDir()
	managed := managedConfigPathFunc()
	exeCandidate := filepath.Join(exeDir, "client.json")
	if cmd == "service" {
		if managed != "" && fileExistsRegular(managed) {
			return managed
		}
		if fileExistsRegular(exeCandidate) {
			return exeCandidate
		}
		return ""
	}
	if fileExistsRegular(exeCandidate) {
		return exeCandidate
	}
	if managed != "" && fileExistsRegular(managed) {
		return managed
	}
	return ""
}

func setConfigString(o *commonOptions, visited map[string]bool, flagName, key string, p *string, pathRelative bool) error {
	if visited[flagName] || p == nil {
		return nil
	}
	raw := *p
	if raw == "" {
		return nil
	}
	if pathRelative {
		resolved, err := configPath(o.configDir, raw)
		if err != nil {
			return fmt.Errorf("client.json %s: %w", key, err)
		}
		raw = resolved
	}
	switch key {
	case "host":
		o.host = raw
	case "user":
		o.user = raw
	case "key_path":
		o.keyPath = raw
	case "fleet_key_path":
		o.fleetKeyPath = raw
	case "known_hosts_path":
		o.knownHostsPath = raw
	case "slot":
		o.slot = raw
	case "slot_cache_path":
		o.slotCachePath = raw
	case "local_target":
		o.localTarget = raw
	case "ssh_bin":
		o.sshBin = raw
	case "ssh_keygen_bin":
		o.sshKeygenBin = raw
	case "log_path":
		o.logPath = raw
	case "data_dir":
		o.dataDir = raw
	case "owner_sid":
		o.ownerSID = raw
	}
	return nil
}

// resolveOptions applies the precedence flag.Visit > client.json > built-in
// defaults and converts every path to an absolute path.
func resolveOptions(cmd string, fs *flag.FlagSet, o *commonOptions) error {
	visited := visitedFlags(fs)
	o.explicit = visited

	configPathValue := ""
	if visited["config"] {
		if strings.TrimSpace(o.configPath) == "" {
			return fmt.Errorf("--config requires a path")
		}
		abs, err := absClean(o.configPath)
		if err != nil {
			return fmt.Errorf("resolve --config: %w", err)
		}
		if !fileExistsRegular(abs) {
			return fmt.Errorf("config file not found: %s", abs)
		}
		configPathValue = abs
	} else {
		if discovered := discoverClientConfigPath(cmd); discovered != "" {
			abs, err := absClean(discovered)
			if err != nil {
				return fmt.Errorf("resolve discovered config: %w", err)
			}
			configPathValue = abs
		}
	}

	var cfg *clientConfigFile
	if configPathValue != "" {
		var err error
		cfg, err = readClientConfigFile(configPathValue)
		if err != nil {
			return err
		}
		o.configPath = configPathValue
		o.configDir = filepath.Dir(configPathValue)
		o.configLoaded = true
	} else {
		if cmd == "service" {
			managedRoot := managedDataDirFunc()
			if managedRoot == "" {
				managedRoot = executableDir()
			}
			o.configDir = managedRoot
		} else {
			o.configDir = executableDir()
		}
		o.configLoaded = false
	}
	if absDir, err := filepath.Abs(o.configDir); err == nil {
		o.configDir = absDir
	}

	if cfg != nil {
		if err := setConfigString(o, visited, "host", "host", cfg.Host, false); err != nil {
			return err
		}
		if !visited["port"] && cfg.Port != nil {
			o.port = *cfg.Port
		}
		if err := setConfigString(o, visited, "user", "user", cfg.User, false); err != nil {
			return err
		}
		if err := setConfigString(o, visited, "key", "key_path", cfg.KeyPath, true); err != nil {
			return err
		}
		if err := setConfigString(o, visited, "fleet-key", "fleet_key_path", cfg.FleetKeyPath, true); err != nil {
			return err
		}
		if err := setConfigString(o, visited, "known-hosts", "known_hosts_path", cfg.KnownHostsPath, true); err != nil {
			return err
		}
		if err := setConfigString(o, visited, "slot", "slot", cfg.Slot, false); err != nil {
			return err
		}
		if err := setConfigString(o, visited, "cache", "slot_cache_path", cfg.SlotCachePath, true); err != nil {
			return err
		}
		if err := setConfigString(o, visited, "local-target", "local_target", cfg.LocalTarget, false); err != nil {
			return err
		}
		if err := setConfigString(o, visited, "ssh-bin", "ssh_bin", cfg.SSHBinary, true); err != nil {
			return err
		}
		if err := setConfigString(o, visited, "ssh-keygen-bin", "ssh_keygen_bin", cfg.SSHKeygenBin, true); err != nil {
			return err
		}
		if err := setConfigString(o, visited, "log-path", "log_path", cfg.LogPath, true); err != nil {
			return err
		}
		if err := setConfigString(o, visited, "data-dir", "data_dir", cfg.DataDir, true); err != nil {
			return err
		}
		if err := setConfigString(o, visited, "owner-sid", "owner_sid", cfg.OwnerSID, false); err != nil {
			return err
		}
	}

	if o.host != "" {
		o.host = strings.TrimSpace(o.host)
	}
	if o.user != "" {
		o.user = strings.TrimSpace(o.user)
	}
	if o.localTarget == "" {
		o.localTarget = defaultLocalTarget
	}
	if o.keyPath == "" {
		if cmd == "service" {
			portableKey := filepath.Join(o.configDir, "keys", deviceKeyFileName)
			managedKey := ""
			if managedRoot := managedDataDirFunc(); managedRoot != "" {
				managedKey = filepath.Join(managedRoot, "keys", deviceKeyFileName)
			}
			if o.configLoaded && !samePathValue(portableKey, managedKey) && fileExistsRegular(portableKey) {
				o.keyPath = portableKey
			} else if managedKey != "" {
				o.keyPath = managedKey
			} else {
				o.keyPath = portableKey
			}
		} else {
			o.keyPath = filepath.Join(o.configDir, "keys", deviceKeyFileName)
		}
	}
	if o.fleetKeyPath == "" {
		o.fleetKeyPath = filepath.Join(o.configDir, fleetKeyFileName)
	}
	if o.knownHostsPath == "" {
		o.knownHostsPath = filepath.Join(o.configDir, knownHostsFileName)
	}
	if o.dataDir == "" {
		if cmd == "service" {
			o.dataDir = managedDataDirFunc()
		} else {
			o.dataDir = o.configDir
		}
	}
	if o.slotCachePath == "" {
		o.slotCachePath = filepath.Join(o.dataDir, "state", slotCacheFileName)
	}
	if o.logPath == "" && cmd == "service" {
		o.logPath = defaultServiceLogPath(o.dataDir)
	}

	for _, ref := range []*string{&o.keyPath, &o.fleetKeyPath, &o.knownHostsPath, &o.slotCachePath, &o.logPath, &o.dataDir} {
		if *ref == "" {
			continue
		}
		abs, err := absClean(*ref)
		if err != nil {
			return err
		}
		*ref = abs
	}
	if o.sshBin != "" {
		abs, err := absClean(o.sshBin)
		if err != nil {
			return err
		}
		o.sshBin = abs
	}
	if o.sshKeygenBin != "" {
		abs, err := absClean(o.sshKeygenBin)
		if err != nil {
			return err
		}
		o.sshKeygenBin = abs
	}
	if o.slot != "" {
		norm, err := normalizeSlotFlag(o.slot)
		if err != nil {
			return err
		}
		o.slot = norm
	}
	return nil
}

var validatedHostRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$`)
var validatedUserRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$`)

func validateHost(host string) error {
	if !validatedHostRe.MatchString(host) {
		return fmt.Errorf("invalid host %q: use a hostname or IPv4 address without spaces or shell characters", host)
	}
	return nil
}

func validateUser(user string) error {
	if !validatedUserRe.MatchString(user) {
		return fmt.Errorf("invalid SSH user %q", user)
	}
	return nil
}

func validatePort(port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid port %d: must be 1..65535", port)
	}
	return nil
}

func validateLocalTarget(target string) error {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return fmt.Errorf("invalid --local-target %q: use host:port (e.g. 127.0.0.1:22)", target)
	}
	if host == "" || strings.ContainsAny(host, " \t\r\n") {
		return fmt.Errorf("invalid --local-target %q: missing or bad host", target)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid --local-target %q: bad port", target)
	}
	if strings.ContainsAny(target, " \t\r\n") {
		return fmt.Errorf("invalid --local-target %q: whitespace not allowed", target)
	}
	return nil
}

func normalizeSlotFlag(v string) (string, error) {
	v = strings.TrimSpace(v)
	if contract.IsValidSlotAddr(v) {
		return v, nil
	}
	if contract.IsValidSlot(v) {
		return v + ":" + strconv.Itoa(contract.TunnelListenPort), nil
	}
	return "", fmt.Errorf("invalid --slot %q: must be 127.0.1.1..254:2222 or 127.0.1.1..254", v)
}

func localTargetHostPort(target string) (string, string) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return "", ""
	}
	return host, port
}

// loadManagedOptions loads the managed Windows/Linux service client.json with
// the same strict schema, relative-path resolution, defaults and precedence
// rules as normal CLI usage.
func loadManagedOptions(path string) (commonOptions, error) {
	o := defaultCommonOptions()
	fs := flag.NewFlagSet("managed-config", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	registerAllConfigFlags(fs, &o)
	if err := fs.Parse([]string{"--config", path}); err != nil {
		return o, err
	}
	if err := resolveOptions("service", fs, &o); err != nil {
		return o, err
	}
	return o, nil
}
