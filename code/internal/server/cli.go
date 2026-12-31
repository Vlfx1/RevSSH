package server

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"revssh/internal/contract"
	"revssh/internal/registry"
)

// RunSSHFunc executes the native ssh binary (or a test mock) with argv slice.
type RunSSHFunc func(ctx context.Context, argv []string) (stdout, stderr string, code int, err error)

// RunADBFunc executes the native adb binary (or a test mock) with pure argv slice
// (without argv[0] binary path) and the full sanitized child environment slice.
// stdout/stderr are streamed as raw io.Writers so binary payloads (screencap etc.)
// are never corrupted by string conversion. Returns process exit code and error.
type RunADBFunc func(ctx context.Context, argv, env []string, stdout, stderr io.Writer) (code int, err error)

// Options configures server CLI execution; zero fields use production defaults.
type Options struct {
	Out       io.Writer
	Err       io.Writer
	Paths     registry.Paths
	SSHConfig string // main user ssh config path (supports ~)
	Managed   string // managed fragment path (default <dir of SSHConfig>/config.d/revssh.conf)
	Now       func() time.Time

	// Probe/exec injection seams (production defaults use os/exec + net.Dial).
	SSHBin      string
	SSHExtraArg []string // test-only helper-process prefix args
	RunSSH      RunSSHFunc
	ProbeListen func(addr string, timeout time.Duration) bool

	// ADB lookup/exec seams. ADBBin is the non-CLI-flag override used after
	// --adb-bin; ADBTrustedPath defaults to /opt/revssh-platform-tools/adb;
	// LookPathADB defaults to exec.LookPath; RunADB defaults to os/exec argv run.
	ADBBin         string
	ADBExtraArg    []string // test-only helper-process prefix args (mirrors SSHExtraArg)
	ADBTrustedPath string
	LookPathADB    func(file string) (string, error)
	RunADB         RunADBFunc

	// ActiveRevoke terminates the process(es) listening on <slot>:2222.
	// Production default: real Linux /proc + socket PID matching; no-op on non-Linux.
	ActiveRevoke func(slotIP string) error
}

func (o Options) withDefaults() Options {
	o.Paths = o.Paths.Resolve()
	if o.Out == nil {
		o.Out = os.Stdout
	}
	if o.Err == nil {
		o.Err = os.Stderr
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.SSHConfig == "" {
		o.SSHConfig = registry.DefaultSSHConfigPath
	}
	if o.SSHBin == "" {
		o.SSHBin = "ssh"
	}
	if o.ADBTrustedPath == "" {
		o.ADBTrustedPath = DefaultADBTrustedPath
	}
	if o.LookPathADB == nil {
		o.LookPathADB = exec.LookPath
	}
	if o.ActiveRevoke == nil {
		o.ActiveRevoke = defaultActiveRevoke
	}
	return o
}

// RunServer runs the server management CLI on the full os.Args slice
// (args[1] is the subcommand).
func RunServer(args []string) int {
	return RunServerWithOptions(args, Options{})
}

func RunServerWithOptions(args []string, opts Options) int {
	o := opts.withDefaults()
	if len(args) < 2 {
		printUsage(o.Err)
		return contract.ExitUsage
	}
	sub := args[1]
	rest := args[2:]
	switch sub {
	case "help", "-h", "--help":
		printUsage(o.Out)
		return contract.ExitOK
	case "pending":
		return cmdPending(rest, o)
	case "approve":
		return cmdApprove(rest, o)
	case "reject":
		return cmdReject(rest, o)
	case "revoke":
		return cmdRevoke(rest, o)
	case "set":
		return cmdSet(rest, o)
	case "ls", "list":
		return cmdLS(rest, o)
	case "adb":
		return cmdADB(rest, o)
	case "status":
		return cmdStatus(rest, o)
	case "exec":
		return cmdExec(rest, o)
	case "sync-config":
		return cmdSyncConfig(rest, o)
	case "doctor":
		return cmdDoctor(rest, o)
	default:
		fmt.Fprintf(o.Err, "revssh: unknown subcommand %q\n", sub)
		printUsage(o.Err)
		return contract.ExitUsage
	}
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: revssh <subcommand> [flags]

Subcommands:
  pending          List pending enrollment entries
  approve <fp>     Approve a pending fingerprint (--alias <name> [--kind ssh|adb] [--slot 127.0.1.N] [--user u] [--target-port p] [--identity path] [--tag t] [--note s])
  reject <fp>      Reject a pending fingerprint and add it to blacklist
  revoke <target>  Revoke an approved device (by alias or fingerprint), blacklist it, kill its active tunnel and update config
  set <target>     Update approved device fields (--kind/--rename/--slot/--user/--target-port/--identity/--tag/--note)
  ls               List approved devices (alias: list; appends kind=<kind>)
  list             Alias of ls
  adb <alias>      Connect and run adb on a kind=adb device (always <slot>:2222; use -- before flag-like adb args; or --disconnect)
  status           Probe device tunnel states (offline / listening / reachable; adb uses TCP only)
  exec             Run command concurrently via native ssh (--all / --tag t / --hosts a,b / positional targets; use -- before remote command)
  sync-config      Re-render managed SSH config fragment atomically
  doctor           Validate config, registry, blacklist, spool and SSH config Include

Common flags (all subcommands):
  --json                        Output JSON
  --config <path>               Path to config.json
  --registry <path>             Path to registry.json (lock/.bak/blacklist derived when not specified)
  --blacklist-file <path>       Path to blacklist_fps.txt
  --pending-dir <path>          Path to pending spool directory
  --ssh-config <path>           Path to user main ssh config (default ~/.ssh/config)
  --managed-ssh-config <path>   Path to managed fragment (default <dir of ssh-config>/config.d/revssh.conf)
`)
}

type commonFlags struct {
	json        bool
	config      string
	registry    string
	blacklist   string
	pendingDir  string
	sshConfig   string
	managedConf string
}

func (cf *commonFlags) bind(fs *flag.FlagSet, o Options) {
	fs.BoolVar(&cf.json, "json", false, "output JSON")
	fs.StringVar(&cf.config, "config", o.Paths.Config, "path to config.json")
	fs.StringVar(&cf.registry, "registry", o.Paths.Registry, "path to registry.json")
	fs.StringVar(&cf.blacklist, "blacklist-file", o.Paths.Blacklist, "path to blacklist_fps.txt")
	fs.StringVar(&cf.pendingDir, "pending-dir", o.Paths.PendingDir, "path to pending spool directory")
	fs.StringVar(&cf.sshConfig, "ssh-config", o.SSHConfig, "path to main user SSH config")
	fs.StringVar(&cf.managedConf, "managed-ssh-config", o.Managed, "path to managed SSH config fragment")
}

type cliEnv struct {
	opts       Options
	cf         commonFlags
	store      *registry.Store
	sshMain    string
	sshManaged string
}

func newCLIFlags(sub string, o Options) (*flag.FlagSet, *commonFlags) {
	fs := flag.NewFlagSet(sub, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cf := &commonFlags{}
	cf.bind(fs, o)
	return fs, cf
}

// parseSubFlags returns (env, -1) on success, or (_, exitCode >= 0) when the
// caller must return exitCode immediately (0 for -h, 2 for parse errors).
func parseSubFlags(fs *flag.FlagSet, cf *commonFlags, args []string, o Options, extraUsage string) (cliEnv, int) {
	// Support flags interspersed with positional arguments (Go flag stops at the
	// first non-flag by default, which breaks `revssh approve <fp> --alias x`).
	reordered := reorderArgs(fs, args)
	if err := fs.Parse(reordered); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintf(o.Out, "Usage: revssh %s [flags]\n%s\n", fs.Name(), extraUsage)
			return cliEnv{}, contract.ExitOK
		}
		fmt.Fprintf(o.Err, "revssh %s: invalid arguments: %v\n", fs.Name(), err)
		return cliEnv{}, contract.ExitUsage
	}
	visited := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	blacklistP := cf.blacklist
	pendingP := cf.pendingDir
	// When caller overrides only --registry (without explicit --blacklist-file /
	// --pending-dir flags), derive them beside that custom registry so isolated
	// runs never fall back to system paths. Explicit flags or Options.Paths
	// defaults (o.Paths.Blacklist / o.Paths.PendingDir) are otherwise inherited.
	if visited["registry"] && cf.registry != o.Paths.Registry {
		if !visited["blacklist-file"] {
			blacklistP = ""
		}
		if !visited["pending-dir"] {
			pendingP = ""
		}
	}
	p := registry.Paths{
		Config:     cf.config,
		Registry:   cf.registry,
		Blacklist:  blacklistP,
		PendingDir: pendingP,
	}
	st := registry.NewStore(p)
	// Optional config.json environment path overrides (v0.2.0, all omitempty):
	// explicit CLI flags and non-empty Options values always win; absent fields
	// keep exact v0.1.0 defaults and derivation.
	sshConfigVal := cf.sshConfig
	managed := cf.managedConf
	if cfg, cfgErr := registry.LoadConfigFile(p.Config); cfgErr == nil {
		if !visited["ssh-config"] && cfg.SSHConfigPath != "" {
			sshConfigVal = cfg.SSHConfigPath
		}
		if !visited["managed-ssh-config"] && managed == "" && cfg.ManagedSSHConfigPath != "" {
			managed = cfg.ManagedSSHConfigPath
		}
	}
	mainPath := expandHome(sshConfigVal)
	if managed == "" {
		managed = filepath.Join(filepath.Dir(mainPath), "config.d", "revssh.conf")
	}
	managed = expandHome(managed)
	env := cliEnv{opts: o, cf: *cf, store: st, sshMain: mainPath, sshManaged: managed}
	return env, -1
}

// reorderArgs places recognized flags (with their values) before positionals
// and appends "--" so positionals starting with '-' are never misparsed.
// Everything after an explicit user "--" goes straight to positionals.
func reorderArgs(fs *flag.FlagSet, args []string) []string {
	flagPart := make([]string, 0, len(args))
	posPart := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			posPart = append(posPart, args[i+1:]...)
			break
		}
		if len(tok) > 1 && tok[0] == '-' {
			name := strings.TrimLeft(tok, "-")
			hasEq := false
			if eq := strings.IndexByte(name, '='); eq >= 0 {
				name = name[:eq]
				hasEq = true
			}
			f := fs.Lookup(name)
			if f == nil {
				// Unknown flag: let flag.Parse report it; pass it as a flag token.
				flagPart = append(flagPart, tok)
				continue
			}
			flagPart = append(flagPart, tok)
			if !hasEq {
				if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
					continue
				}
				if i+1 < len(args) {
					i++
					flagPart = append(flagPart, args[i])
				}
			}
			continue
		}
		posPart = append(posPart, tok)
	}
	out := make([]string, 0, len(flagPart)+len(posPart)+1)
	out = append(out, flagPart...)
	out = append(out, "--")
	out = append(out, posPart...)
	return out
}

func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if p == "~" {
				return home
			}
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

// durationFlag accepts either a Go duration ("8s", "500ms") or bare seconds ("8").
type durationFlag struct {
	d time.Duration
}

func (d *durationFlag) String() string {
	return d.d.String()
}

func (d *durationFlag) Set(s string) error {
	if v, err := time.ParseDuration(s); err == nil {
		if v <= 0 {
			return errors.New("duration must be positive")
		}
		d.d = v
		return nil
	}
	if v, err := time.ParseDuration(s + "s"); err == nil && v > 0 {
		d.d = v
		return nil
	}
	return fmt.Errorf("invalid duration %q (use e.g. 8 or 8s)", s)
}

// tagsFlag collects repeated --tag and comma-separated tags.
type tagsFlag struct {
	vals []string
}

func (t *tagsFlag) String() string {
	return strings.Join(t.vals, ",")
}

func (t *tagsFlag) Set(s string) error {
	for _, part := range strings.Split(s, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		for _, r := range p {
			if r < 32 || r == 127 {
				return errors.New("tag contains control character")
			}
		}
		found := false
		for _, existing := range t.vals {
			if existing == p {
				found = true
				break
			}
		}
		if !found {
			t.vals = append(t.vals, p)
		}
	}
	return nil
}

func (t *tagsFlag) nonNil() []string {
	if t.vals == nil {
		return []string{}
	}
	return t.vals
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

func nowRFC3339(now func() time.Time) string {
	return now().UTC().Format(time.RFC3339)
}

func configForRead(store *registry.Store) (registry.Config, error) {
	cfg, err := registry.LoadConfigFile(store.Paths.Config)
	if err != nil {
		// Missing config.json is fine for non-enroll operations (use default limits).
		if os.IsNotExist(err) {
			return registry.Config{}, nil
		}
		return registry.Config{}, err
	}
	return cfg, nil
}
