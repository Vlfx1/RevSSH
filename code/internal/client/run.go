package client

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"revssh/internal/contract"
)

const (
	stableTunnelThreshold = 60 * time.Second
	tunnelStderrCap       = 16 * 1024
)

type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func newSafeBuffer(max int) *safeBuffer {
	return &safeBuffer{max: max}
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	orig := len(p)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.max <= 0 || b.buf.Len() < b.max {
		remaining := b.max - b.buf.Len()
		if b.max <= 0 || len(p) <= remaining {
			b.buf.Write(p)
		} else if remaining > 0 {
			b.buf.Write(p[:remaining])
		}
	}
	return orig, nil
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type tunnelProcess interface {
	Wait() error
	Terminate() error
}

type pidProvider interface {
	PID() int
}

func tunnelProcessPID(proc tunnelProcess) int {
	if p, ok := proc.(pidProvider); ok {
		return p.PID()
	}
	return 0
}

type runLoopDeps struct {
	resolveSlot  func(ctx context.Context, refresh bool) (string, error)
	startTunnel  func(slotAddr string) (tunnelProcess, *safeBuffer, error)
	sleep        func(ctx context.Context, d time.Duration) bool
	now          func() time.Time
	policy       backoffPolicy
	logf         func(format string, args ...any)
	onTunnelRun  func(slot string, sshPID int)
	onTunnelExit func()
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	if ctx.Err() != nil {
		return false
	}
	if d <= 0 {
		return true
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func runLoop(ctx context.Context, deps runLoopDeps) error {
	if deps.sleep == nil {
		deps.sleep = sleepContext
	}
	if deps.now == nil {
		deps.now = time.Now
	}
	if deps.policy.jitter == nil {
		p := defaultBackoffPolicy()
		deps.policy = p
	}
	if deps.logf == nil {
		deps.logf = logClient
	}
	var state backoffState
	refresh := true
	cycle := 0

	notifyExit := func() {
		if deps.onTunnelExit != nil {
			deps.onTunnelExit()
		}
	}

	for {
		if ctx.Err() != nil {
			return nil
		}
		cycle++
		slot, err := deps.resolveSlot(ctx, refresh)
		if err != nil {
			delay := deps.policy.Next(&state, failureNetwork, false)
			deps.logf("slot resolve failed (cycle %d): %v; retrying in %s", cycle, err, delay)
			if !deps.sleep(ctx, delay) {
				return nil
			}
			continue
		}

		proc, stderrBuf, err := deps.startTunnel(slot)
		if err != nil {
			delay := deps.policy.Next(&state, failureNetwork, false)
			deps.logf("start tunnel on %s failed (cycle %d): %v; retrying in %s", slot, cycle, err, delay)
			if !deps.sleep(ctx, delay) {
				return nil
			}
			continue
		}
		refresh = false
		startedAt := deps.now()
		deps.logf("tunnel running on %s (cycle %d)", slot, cycle)
		if deps.onTunnelRun != nil {
			deps.onTunnelRun(slot, tunnelProcessPID(proc))
		}

		waitCh := make(chan error, 1)
		go func() { waitCh <- proc.Wait() }()

		var waitErr error
		select {
		case <-ctx.Done():
			_ = proc.Terminate()
			select {
			case <-waitCh:
			case <-time.After(5 * time.Second):
			}
			notifyExit()
			return nil
		case waitErr = <-waitCh:
		}
		notifyExit()
		if ctx.Err() != nil {
			return nil
		}
		duration := deps.now().Sub(startedAt)
		stderrText := ""
		if stderrBuf != nil {
			stderrText = stderrBuf.String()
		}
		kind := classifyFailure(stderrText, waitErr)
		if kind == failureBind {
			refresh = true
		}
		stable := duration >= stableTunnelThreshold
		delay := deps.policy.Next(&state, kind, stable)
		deps.logf("tunnel exited after %s (%s) err=%v stderr=%q; retrying in %s",
			duration.Round(time.Millisecond), kind, waitErr, trimOneLine(stderrText, 300), delay)
		if !deps.sleep(ctx, delay) {
			return nil
		}
	}
}

func cmdRun(args []string) int {
	opts := defaultCommonOptions()
	fs := flag.NewFlagSet("revssh-client run", flag.ContinueOnError)
	fs.SetOutput(cliErr)
	registerBaseFlags(fs, &opts)
	registerTargetFlags(fs, &opts)
	registerRunFlags(fs, &opts, true)
	foregroundFlag := fs.Bool("foreground", false, "run in foreground and skip autostart check/registration")
	noAutostartFlag := fs.Bool("no-autostart", false, "alias for --foreground")
	asServiceFlag := fs.Bool("as-service", false, "internal: launched by the installed system service")
	noElevateFlag := fs.Bool("no-elevate", false, "never launch a UAC elevation prompt")
	if err := fs.Parse(args); err != nil {
		return contract.ExitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(cliErr, "revssh-client run: unexpected arguments: %v\n", fs.Args())
		return contract.ExitUsage
	}
	asService := *asServiceFlag
	foreground := *foregroundFlag || *noAutostartFlag
	if asService && foreground {
		logError("run: --as-service cannot be combined with --foreground/--no-autostart")
		return contract.ExitUsage
	}
	if asService {
		visited := visitedFlags(fs)
		for name := range visited {
			if name != "as-service" && name != "config" {
				logError("run: --as-service only accepts --config (rejected flag --%s)", name)
				return contract.ExitUsage
			}
		}
		if opts.acceptNewHostKey {
			logError("run: --as-service forbids --accept-new-host-key")
			return contract.ExitUsage
		}
		cfgPath := ""
		if visited["config"] {
			if strings.TrimSpace(opts.configPath) == "" {
				logError("run: --as-service preflight: --config requires a path")
				return contract.ExitUsage
			}
			abs, err := absClean(opts.configPath)
			if err != nil {
				logError("run: --as-service preflight: %v", err)
				return contract.ExitError
			}
			cfgPath = abs
		} else {
			managed := managedConfigPathFunc()
			if managed == "" {
				managed = defaultManagedConfigPath()
			}
			abs, err := absClean(managed)
			if err != nil {
				logError("run: --as-service preflight: %v", err)
				return contract.ExitError
			}
			cfgPath = abs
		}
		if err := precheckManagedConfigRead(cfgPath); err != nil {
			logError("run: --as-service managed config precheck failed: %v", err)
			return contract.ExitError
		}
	}
	if err := resolveOptions("run", fs, &opts); err != nil {
		logError("run: %v", err)
		return contract.ExitUsage
	}
	if err := validateTargetOptions(&opts); err != nil {
		logError("run: %v", err)
		return contract.ExitUsage
	}
	if err := validateLocalTarget(opts.localTarget); err != nil {
		logError("run: %v", err)
		return contract.ExitUsage
	}
	if !fileExistsRegular(opts.keyPath) {
		logError("run: device key %s not found (run `revssh-client init` first)", opts.keyPath)
		return contract.ExitError
	}
	if !asService {
		if !fileExistsRegular(opts.knownHostsPath) && !opts.acceptNewHostKey {
			logError("run: known_hosts file %s does not exist; first connection requires explicit --accept-new-host-key", opts.knownHostsPath)
			return contract.ExitError
		}
		if opts.acceptNewHostKey {
			if err := ensureKnownHostsParent(opts.knownHostsPath); err != nil {
				logError("run: %v", err)
				return contract.ExitError
			}
		}
	}
	ctx, cancel := signalContext(context.Background())
	defer cancel()

	if asService {
		if !opts.configLoaded {
			logError("run: --as-service requires the managed --config file")
			return contract.ExitError
		}
		if opts.logPath == "" {
			opts.logPath = defaultServiceLogPath(opts.dataDir)
		}
		if err := activeService.ValidateManagedRuntime(ctx, &opts); err != nil {
			logError("run: managed service validation failed: %v", err)
			return contract.ExitError
		}
		closeLog, lerr := setupRunLogging(&opts)
		if lerr != nil {
			logError("run: %v", lerr)
			return contract.ExitError
		}
		defer closeLog()
		tools, err := resolveSSHTools(ctx, opts)
		if err != nil {
			logError("run: %v", err)
			return contract.ExitError
		}
		logClient("ssh: %s (%s)", tools.SSHPath, tools.SSHVersion)
		return runTunnelManaged(ctx, &opts, tools, true)
	}
	if foreground {
		tools, err := resolveSSHTools(ctx, opts)
		if err != nil {
			logError("run: %v", err)
			return contract.ExitError
		}
		return runTunnelManaged(ctx, &opts, tools, false)
	}

	runForeground := func(fctx context.Context, o *commonOptions) int {
		tools, err := resolveSSHTools(fctx, *o)
		if err != nil {
			logError("run: %v", err)
			return contract.ExitError
		}
		return runTunnelManaged(fctx, o, tools, false)
	}
	deps := runStartupDeps{
		svc:           activeService,
		preflight:     preflightServiceInstall,
		runForeground: runForeground,
		logf:          logClient,
		errf:          logError,
		now:           time.Now,
		noElevate:     *noElevateFlag,
	}
	deps.waitReady = func(wctx context.Context, statePath, baseline string, notBefore time.Time, timeout time.Duration) (*runState, error) {
		return waitForServiceReady(wctx, readyWaitDeps{
			statePath:          statePath,
			baselineGeneration: baseline,
			notBefore:          notBefore,
			timeout:            timeout,
			alive:              processAlive,
			now:                time.Now,
			logf:               logClient,
		})
	}
	return runDefaultStartup(ctx, &opts, deps)
}

func setupRunLogging(opts *commonOptions) (func(), error) {
	if opts.logPath == "" {
		return func() {}, nil
	}
	w, err := openRotatingLog(opts.logPath)
	if err != nil {
		return nil, fmt.Errorf("open log %s: %w", opts.logPath, err)
	}
	restore := setLogSink(w)
	return func() {
		restore()
		_ = w.Close()
	}, nil
}

func runTunnelManaged(ctx context.Context, opts *commonOptions, tools sshTools, asService bool) int {
	lock, err := acquireInstanceLock(opts)
	if err != nil {
		if errors.Is(err, errInstanceLocked) {
			logError("run: %v; refusing to start a second tunnel", err)
		} else {
			logError("run: acquire instance lock: %v", err)
		}
		return contract.ExitError
	}
	defer func() { _ = lock.Release() }()

	if !asService {
		closeLog, lerr := setupRunLogging(opts)
		if lerr != nil {
			if errors.Is(lerr, os.ErrPermission) && (opts.explicit == nil || !opts.explicit["log-path"]) {
				logClient("warning: %v; continuing with stderr logging", lerr)
			} else {
				logError("run: %v", lerr)
				return contract.ExitError
			}
		} else {
			defer closeLog()
		}
		logClient("ssh: %s (%s)", tools.SSHPath, tools.SSHVersion)
	}

	var stateWriter *runStateWriter
	if asService {
		sw, err := newRunStateWriter(opts.dataDir)
		if err != nil {
			logError("run: create run state file: %v", err)
			return contract.ExitError
		}
		stateWriter = sw
		defer func() { _ = stateWriter.Close() }()
	}

	provider := &slotProvider{
		manual:    opts.slot,
		cachePath: opts.slotCachePath,
		fetch: func(fctx context.Context) (string, error) {
			return fetchSlot(fctx, tools, *opts, opts.keyPath)
		},
		logf: logClient,
	}
	deps := runLoopDeps{
		resolveSlot: provider.Resolve,
		startTunnel: func(slotAddr string) (tunnelProcess, *safeBuffer, error) {
			buf := newSafeBuffer(tunnelStderrCap)
			sshArgs := buildTunnelArgs(*opts, opts.keyPath, slotAddr, opts.localTarget)
			proc, err := startManagedProcess(tools.SSHPath, sshArgs, nil, buf)
			if err != nil {
				return nil, buf, err
			}
			return proc, buf, nil
		},
		policy: defaultBackoffPolicy(),
		logf:   logClient,
	}
	if stateWriter != nil {
		deps.onTunnelRun = func(slot string, sshPID int) {
			stateWriter.TunnelStarted(slot, sshPID)
		}
		deps.onTunnelExit = func() {
			stateWriter.TunnelExited()
		}
	}
	if err := runLoop(ctx, deps); err != nil {
		logError("run: %v", err)
		return contract.ExitError
	}
	return contract.ExitOK
}
