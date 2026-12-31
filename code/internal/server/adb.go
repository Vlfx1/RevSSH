package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"

	"revssh/internal/contract"
	"revssh/internal/registry"
)

const (
	// DefaultADBTrustedPath is the preferred standalone platform-tools binary
	// location on cloud (installed by T4 to /opt/revssh-platform-tools/adb).
	DefaultADBTrustedPath = "/opt/revssh-platform-tools/adb"

	defaultADBTimeout              = 15 * time.Second
	maxADBTimeout                  = 30 * time.Minute
	bestEffortADBDisconnectTimeout = 5 * time.Second
	adbProbeListenMaxTimeout       = 2 * time.Second
	adbStderrDetailMaxChars        = 300
)

// isForbiddenADBSubcommand blocks lifecycle/server-control subcommands that
// could disrupt the shared local adb server (5037) or other devices' sessions,
// plus host-level pair/unpair which ignore -s and target arbitrary host:port.
func isForbiddenADBSubcommand(sub string) bool {
	switch sub {
	case "kill-server", "start-server", "connect", "disconnect", "reconnect", "nodaemon", "mdns", "pair", "unpair":
		return true
	default:
		return false
	}
}

// adbChildEnv returns os.Environ() with ADB routing overrides stripped so an
// ambient ADB_HOST / ADB_SERVER_SOCKET / ANDROID_ADB_SERVER_PORT cannot redirect
// the child adb client away from the local loopback 127.0.0.1:5037 server.
func adbChildEnv() []string {
	src := os.Environ()
	out := make([]string, 0, len(src))
	for _, kv := range src {
		k := kv
		if i := strings.IndexByte(kv, '='); i >= 0 {
			k = kv[:i]
		}
		switch strings.ToUpper(k) {
		case "ADB_HOST", "ADB_SERVER_SOCKET", "ANDROID_ADB_SERVER_PORT":
			continue
		}
		out = append(out, kv)
	}
	return out
}

func isExecutableRegularFile(path string) bool {
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() {
		return false
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o111 == 0 {
		return false
	}
	return true
}

// resolveADBBin resolves the adb binary in strict precedence:
// --adb-bin flag > Options.ADBBin > /opt/revssh-platform-tools/adb (if executable)
// > LookPath("adb"). Explicit overrides fail closed rather than silently falling
// back to another binary. Never auto-installs any package.
func resolveADBBin(o Options, flagPath string) (string, error) {
	o = o.withDefaults()
	resolveExplicit := func(raw string) (string, error) {
		if strings.ContainsAny(raw, `/\`) {
			abs, err := filepath.Abs(filepath.Clean(raw))
			if err != nil {
				return "", fmt.Errorf("resolve adb binary path %q: %w", raw, err)
			}
			if !isExecutableRegularFile(abs) {
				return "", fmt.Errorf("adb binary %q does not exist or is not an executable regular file", raw)
			}
			return abs, nil
		}
		p, err := o.LookPathADB(raw)
		if err != nil || p == "" || !isExecutableRegularFile(p) {
			return "", fmt.Errorf("adb binary %q not found on PATH or is not executable", raw)
		}
		return p, nil
	}

	if strings.TrimSpace(flagPath) != "" {
		return resolveExplicit(flagPath)
	}
	if strings.TrimSpace(o.ADBBin) != "" {
		return resolveExplicit(o.ADBBin)
	}
	if o.ADBTrustedPath != "" && isExecutableRegularFile(o.ADBTrustedPath) {
		return o.ADBTrustedPath, nil
	}
	p, err := o.LookPathADB("adb")
	if err != nil || p == "" || !isExecutableRegularFile(p) {
		return "", fmt.Errorf(
			"adb client not found (checked --adb-bin, ADBBin, %s, and PATH); install official Android platform-tools to /opt/revssh-platform-tools/adb or pass --adb-bin <path> (revssh never auto-installs packages)",
			o.ADBTrustedPath,
		)
	}
	return p, nil
}

// makeRunADB returns o.RunADB when injected, otherwise an os/exec runner using
// pure argv (no shell) and binary-safe io.Writer passthrough.
func makeRunADB(o Options, adbBin string) RunADBFunc {
	if o.RunADB != nil {
		return o.RunADB
	}
	return func(ctx context.Context, argv, env []string, stdout, stderr io.Writer) (int, error) {
		full := make([]string, 0, len(o.ADBExtraArg)+len(argv))
		full = append(full, o.ADBExtraArg...)
		full = append(full, argv...)
		cmd := exec.CommandContext(ctx, adbBin, full...)
		cmd.Env = env
		// Never let child adb read interactive stdin from the revssh CLI caller.
		cmd.Stdin = nil
		cmd.Stdout = stdout
		cmd.Stderr = stderr
		cmd.WaitDelay = 5 * time.Second
		err := cmd.Run()
		code := 0
		if err != nil {
			code = -1
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				code = ee.ExitCode()
			}
		}
		return code, err
	}
}

func oneLineTrim(s string, maxLen int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	runes := []rune(s)
	if len(runes) > maxLen {
		return string(runes[:maxLen]) + "..."
	}
	return s
}

// bestEffortADBDisconnect runs `adb disconnect <slot>:2222` with a short timeout
// when an adb binary is available. Missing adb is a silent no-op; execution
// failure emits only a warning on warnW and NEVER blocks the caller's flow.
func bestEffortADBDisconnect(o Options, slotIP string, warnW io.Writer) {
	// Mirror defaultActiveRevoke (revoke_other.go): real cloud-side cleanup is a
	// Linux operation by default; cross-platform unit tests exercise the full
	// logic hermetically via the injected RunADB seam (no real adb on dev hosts).
	if o.RunADB == nil && runtime.GOOS != "linux" {
		return
	}
	if err := registry.ValidateSlot(slotIP); err != nil {
		return
	}
	o = o.withDefaults()
	adbBin, err := resolveADBBin(o, "")
	if err != nil {
		return
	}
	if warnW == nil {
		warnW = o.Err
	}
	serial := net.JoinHostPort(slotIP, "2222")
	ctx, cancel := context.WithTimeout(context.Background(), bestEffortADBDisconnectTimeout)
	defer cancel()
	var outBuf, errBuf bytes.Buffer
	runADB := makeRunADB(o, adbBin)
	code, rerr := runADB(ctx, []string{"disconnect", serial}, adbChildEnv(), &outBuf, &errBuf)
	if rerr != nil || code != 0 {
		detail := oneLineTrim(errBuf.String()+" "+outBuf.String(), adbStderrDetailMaxChars)
		fmt.Fprintf(warnW, "warning: best-effort adb disconnect %s failed (exit=%d err=%v) %s\n", serial, code, rerr, detail)
	}
}

func adbStepContext(timeout time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), timeout)
}

func exitCodeFromRun(code int, rerr error, ctxErr error) int {
	if ctxErr != nil || code < 0 || (rerr != nil && code == 0) {
		return contract.ExitError
	}
	return code
}

func cmdADB(args []string, o Options) int {
	o = o.withDefaults()
	fs, cf := newCLIFlags("adb", o)
	toFlag := durationFlag{d: defaultADBTimeout}
	fs.Var(&toFlag, "timeout", "per-step timeout (connect/get-state/command), default 15s, max 30m")
	adbBinFlag := fs.String("adb-bin", "", "adb binary path override (wins over ADBBin, /opt/revssh-platform-tools/adb and PATH)")
	disconnectFlag := fs.Bool("disconnect", false, "directly run adb disconnect <slot>:2222 and exit")
	env, code := parseSubFlags(fs, cf, args, o, "Run native adb on a kind=adb device at <slot>:2222: adb <alias> [--timeout d] [--adb-bin p] [--disconnect] [--] [<subcommand> [args...]]")
	if code >= 0 {
		return code
	}
	_ = cf // --json common flag intentionally does not wrap raw adb byte output.
	if toFlag.d <= 0 {
		fmt.Fprintln(o.Err, "revssh adb: --timeout must be positive")
		return contract.ExitUsage
	}
	if toFlag.d > maxADBTimeout {
		toFlag.d = maxADBTimeout
	}

	pos := fs.Args()
	if len(pos) == 0 || strings.TrimSpace(pos[0]) == "" {
		fmt.Fprintln(o.Err, "usage: revssh adb <alias> [--timeout d] [--adb-bin path] [--disconnect] [--] [<subcommand> [args...]]")
		return contract.ExitUsage
	}
	alias := pos[0]
	cmdArgs := pos[1:]

	reg, _, err := env.store.LoadRegistrySnapshot()
	if err != nil {
		fmt.Fprintf(o.Err, "revssh adb: %v\n", err)
		return contract.ExitError
	}
	d, found := deviceByTarget(reg.Devices, alias)
	if !found || d.State != registry.StateApproved {
		fmt.Fprintf(o.Err, "revssh adb: approved device %q not found in registry\n", alias)
		return contract.ExitError
	}
	if registry.EffectiveKind(d.Kind) != registry.KindADB {
		fmt.Fprintf(o.Err, "revssh adb: device %q has kind=%s, not kind=adb (use ssh %s instead)\n", d.Alias, registry.EffectiveKind(d.Kind), d.Alias)
		return contract.ExitError
	}
	if err := registry.ValidateSlot(d.Slot); err != nil {
		fmt.Fprintf(o.Err, "revssh adb: device %q has invalid slot: %v\n", d.Alias, err)
		return contract.ExitError
	}
	// Cloud endpoint is always <slot>:2222 (AKC permitlisten), never TargetPort.
	serial := net.JoinHostPort(d.Slot, "2222")

	if !*disconnectFlag {
		if len(cmdArgs) == 0 {
			fmt.Fprintln(o.Err, "revssh adb: missing adb subcommand (or pass --disconnect)")
			return contract.ExitUsage
		}
		sub := cmdArgs[0]
		if sub == "" || strings.HasPrefix(sub, "-") {
			fmt.Fprintf(o.Err, "revssh adb: invalid subcommand %q: must not start with '-' (global adb flags such as -s/-H/-P/-L/-t are forbidden)\n", sub)
			return contract.ExitUsage
		}
		if isForbiddenADBSubcommand(sub) {
			fmt.Fprintf(o.Err, "revssh adb: subcommand %q is forbidden (pairing, connection and adb-server lifecycle are managed by revssh)\n", sub)
			return contract.ExitUsage
		}
	}

	adbBin, err := resolveADBBin(o, *adbBinFlag)
	if err != nil {
		fmt.Fprintf(o.Err, "revssh adb: %v\n", err)
		return contract.ExitError
	}
	runADB := makeRunADB(o, adbBin)
	envp := adbChildEnv()

	if *disconnectFlag {
		// Direct shortcut per spec: run `adb disconnect <serial>` directly.
		dctx, dcancel := adbStepContext(toFlag.d)
		defer dcancel()
		c, rerr := runADB(dctx, []string{"disconnect", serial}, envp, o.Out, o.Err)
		if rerr != nil || dctx.Err() != nil {
			fmt.Fprintf(o.Err, "revssh adb: adb disconnect %s failed: exit=%d err=%v\n", serial, c, rerr)
		}
		return exitCodeFromRun(c, rerr, dctx.Err())
	}

	probeListen := o.ProbeListen
	if probeListen == nil {
		probeListen = defaultProbeListen
	}
	lisTimeout := toFlag.d
	if lisTimeout > adbProbeListenMaxTimeout {
		lisTimeout = adbProbeListenMaxTimeout
	}
	if !probeListen(serial, lisTimeout) {
		fmt.Fprintf(o.Err, "revssh adb: target %s is not listening (tunnel offline); refusing to invoke adb\n", serial)
		return contract.ExitError
	}

	// 1) adb connect <serial> — exit code alone is never trusted (some platform
	// tools builds exit 0 on failure). Output kept off o.Out to keep subcommand
	// stdout byte-clean.
	cctx, ccancel := adbStepContext(toFlag.d)
	var connOut, connErr bytes.Buffer
	connCode, connRunErr := runADB(cctx, []string{"connect", serial}, envp, &connOut, &connErr)
	ccancel()

	// 2) Mandatory liveness/auth check: `adb -s <serial> get-state` must print
	// exactly "device" after trimming whitespace. Runs even if connect failed
	// (device may already be connected), and gates subcommand execution.
	gctx, gcancel := adbStepContext(toFlag.d)
	var stOut, stErr bytes.Buffer
	stCode, stRunErr := runADB(gctx, []string{"-s", serial, "get-state"}, envp, &stOut, &stErr)
	gcancel()

	state := strings.TrimSpace(stOut.String())
	if stRunErr != nil || stCode != 0 || state != "device" {
		if state == "unauthorized" {
			fmt.Fprintf(o.Err, "revssh adb: device %s (%s) is unauthorized: authorize the cloud adb RSA public key on the phone (tap Allow on phone dialog, or pre-provision /root/.android/adbkey)\n", d.Alias, serial)
			return contract.ExitError
		}
		detail := oneLineTrim(connOut.String()+" "+connErr.String()+" "+stOut.String()+" "+stErr.String(), adbStderrDetailMaxChars)
		if detail != "" {
			fmt.Fprintf(o.Err, "revssh adb: device %s (%s) state=%q is not \"device\" (connect exit=%d err=%v, get-state exit=%d err=%v): %s\n",
				d.Alias, serial, state, connCode, connRunErr, stCode, stRunErr, detail)
		} else {
			fmt.Fprintf(o.Err, "revssh adb: device %s (%s) state=%q is not \"device\" (connect exit=%d err=%v, get-state exit=%d err=%v)\n",
				d.Alias, serial, state, connCode, connRunErr, stCode, stRunErr)
		}
		return contract.ExitError
	}

	// 3) Verified device: run `adb -s <serial> <subcommand> [args...]` streaming
	// stdout/stderr raw to preserve binary output (e.g. exec-out screencap -p).
	sctx, scancel := adbStepContext(toFlag.d)
	defer scancel()
	argv := make([]string, 0, len(cmdArgs)+2)
	argv = append(argv, "-s", serial)
	argv = append(argv, cmdArgs...)
	c, rerr := runADB(sctx, argv, envp, o.Out, o.Err)
	if sctx.Err() != nil {
		fmt.Fprintf(o.Err, "revssh adb: command timed out after %s\n", toFlag.d)
	}
	if rerr != nil && c == 0 {
		c = contract.ExitError
	}
	if c < 0 {
		return contract.ExitError
	}
	return c
}
