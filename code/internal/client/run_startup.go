package client

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"revssh/internal/contract"
)

var errElevationUnavailable = errors.New("elevation unavailable")

type runStartupDeps struct {
	svc           serviceController
	preflight     func(*commonOptions, servicePaths) error
	waitReady     func(ctx context.Context, statePath, baseline string, notBefore time.Time, timeout time.Duration) (*runState, error)
	runForeground func(ctx context.Context, opts *commonOptions) int
	logf          func(string, ...any)
	errf          func(string, ...any)
	now           func() time.Time
	noElevate     bool
}

// installServiceViaElevation performs the D-7 registration path: direct when
// already elevated, else the platform's narrow elevation flow. attempted=false
// with errElevationUnavailable means "degrade to foreground".
func installServiceViaElevation(ctx context.Context, svc serviceController, opts *commonOptions, force, noElevate bool) (bool, error) {
	admin, err := svc.IsAdmin()
	if err != nil {
		return false, err
	}
	if admin {
		return true, svc.Install(ctx, opts, force)
	}
	if noElevate {
		return false, errElevationUnavailable
	}
	frozen := frozenSourceOptions(opts, svc.Paths())
	req := elevationRequest{Op: "install", Args: buildServiceInstallArgs(frozen, force), NoElevate: false}
	handled, exitCode, err := svc.Elevate(ctx, req)
	if !handled {
		return false, errElevationUnavailable
	}
	if err != nil {
		return true, err
	}
	if exitCode != contract.ExitOK {
		return true, fmt.Errorf("elevated install helper exited with code %d", exitCode)
	}
	return true, nil
}

func startServiceViaElevation(ctx context.Context, svc serviceController, noElevate bool) (bool, error) {
	admin, err := svc.IsAdmin()
	if err != nil {
		return false, err
	}
	if admin {
		return true, svc.Start(ctx)
	}
	if noElevate {
		return false, errElevationUnavailable
	}
	req := elevationRequest{Op: "start", Args: []string{"service", "start"}, NoElevate: false}
	handled, exitCode, err := svc.Elevate(ctx, req)
	if !handled {
		return false, errElevationUnavailable
	}
	if err != nil {
		return true, err
	}
	if exitCode != contract.ExitOK {
		return true, fmt.Errorf("elevated start helper exited with code %d", exitCode)
	}
	return true, nil
}

func normalizedRequestForService(opts *commonOptions, paths servicePaths) *commonOptions {
	n := *opts
	// Defaults are normalized to the fixed service paths, but explicitly
	// supplied CLI flags are preserved so D-8 surfaces a real diff instead of
	// silently dropping changed parameters.
	if !opts.explicit["data-dir"] {
		n.dataDir = paths.DataDir
	}
	if !opts.explicit["cache"] {
		n.slotCachePath = filepath.Join(paths.DataDir, "state", slotCacheFileName)
	}
	if !opts.explicit["log-path"] {
		n.logPath = paths.LogPath
	}
	if n.localTarget == "" {
		n.localTarget = defaultLocalTarget
	}
	if sshPath, err := resolveServiceSSHPath(n.sshBin); err == nil {
		n.sshBin = sshPath
	}
	return &n
}

func printPlannedServiceParams(opts *commonOptions, paths servicePaths, logf func(string, ...any)) {
	n := normalizedRequestForService(opts, paths)
	logf("run: first-run autostart registration, planned managed config:")
	logf("  host=%s port=%d user=%s local_target=%s slot=%s", n.host, n.port, n.user, n.localTarget, n.slot)
	logf("  key=%s known_hosts=%s ssh=%s", n.keyPath, n.knownHostsPath, n.sshBin)
	logf("  data_dir=%s log_path=%s", n.dataDir, n.logPath)
}

// runDefaultStartup implements the startup-only D-6/D-7/D-8 state machine.
// It is never called from runLoop or from --as-service/--foreground.
func runDefaultStartup(ctx context.Context, opts *commonOptions, deps runStartupDeps) int {
	if deps.svc == nil {
		return contract.ExitError
	}
	if deps.logf == nil {
		deps.logf = logClient
	}
	if deps.errf == nil {
		deps.errf = logError
	}
	if deps.now == nil {
		deps.now = time.Now
	}
	if deps.runForeground == nil {
		deps.runForeground = func(context.Context, *commonOptions) int { return contract.ExitError }
	}
	paths := deps.svc.Paths()
	state, err := deps.svc.Probe(ctx)
	if err != nil {
		deps.errf("run: probe service state: %v", err)
		return contract.ExitError
	}
	switch state {
	case serviceNotInstalled:
		if held, herr := probeInstanceLockForOptions(paths, opts); herr == nil && held {
			deps.errf("run: another revssh-client instance already holds the device lock; refusing to start the service or a second tunnel")
			return contract.ExitError
		}
		if deps.preflight != nil {
			if err := deps.preflight(opts, paths); err != nil {
				deps.logf("run: autostart preflight failed: %v; continuing in foreground", err)
				return deps.runForeground(ctx, opts)
			}
		}
		printPlannedServiceParams(opts, paths, deps.logf)
		statePath := runStatePath(paths.DataDir)
		baseline := readBaselineGeneration(statePath)
		notBefore := deps.now()
		attempted, ierr := installServiceViaElevation(ctx, deps.svc, opts, false, deps.noElevate)
		if !attempted || ierr != nil {
			if ierr != nil {
				deps.logf("run: autostart registration failed: %v; continuing in foreground", ierr)
			} else {
				deps.logf("run: autostart registration skipped (elevation unavailable); continuing in foreground")
			}
			return deps.runForeground(ctx, opts)
		}
		if deps.waitReady == nil {
			deps.errf("run: internal error: no readiness waiter configured")
			return contract.ExitError
		}
		st, werr := deps.waitReady(ctx, statePath, baseline, notBefore, serviceReadyTimeout)
		if werr != nil {
			deps.errf("run: service installed but tunnel did not become ready within %s: %v (see log %s)", serviceReadyTimeout, werr, serviceLogPath(paths))
			return contract.ExitError
		}
		if st == nil {
			deps.errf("run: readiness waiter returned no state")
			return contract.ExitError
		}
		deps.logf("run: service ready (pid %d, generation %s, slot %s, config %s, log %s)", st.PID, st.Generation, st.Slot, paths.ConfigPath, serviceLogPath(paths))
		return contract.ExitOK

	case serviceRunning, serviceStopped:
		if opts.acceptNewHostKey {
			deps.errf("run: --accept-new-host-key cannot be used with an installed service (StrictHostKeyChecking=yes is required)")
			return contract.ExitError
		}
		managed, err := deps.svc.LoadManagedOptions()
		if err != nil {
			deps.errf("run: service is installed but managed config cannot be loaded: %v", err)
			return contract.ExitError
		}
		reqNorm := normalizedRequestForService(opts, paths)
		diff := configDiff(reqNorm, managed)
		if len(diff) > 0 {
			for _, line := range diff {
				deps.errf("run: service config differs: %s", line)
			}
			deps.errf("run: refusing to silently ignore changed parameters; copy and run:")
			deps.errf("  %s", formatForceCommand(reqNorm))
			return contract.ExitError
		}
		if state == serviceRunning {
			deps.logf("run: service is already running (config: %s, log: %s)", paths.ConfigPath, logPathForManaged(managed, paths))
			return contract.ExitOK
		}
		if held, herr := probeInstanceLockForOptions(paths, opts); herr == nil && held {
			deps.errf("run: service is registered as stopped but another revssh-client instance already holds the device lock; refusing to start a second tunnel")
			return contract.ExitError
		}
		started, serr := startServiceViaElevation(ctx, deps.svc, deps.noElevate)
		if !started || serr != nil {
			if serr != nil {
				deps.errf("run: service is installed but stopped and could not be started: %v", serr)
			} else {
				deps.errf("run: service is installed but stopped; administrator privileges are required; run: revssh-client service start")
			}
			return contract.ExitError
		}
		deps.logf("run: service started (config: %s, log: %s)", paths.ConfigPath, logPathForManaged(managed, paths))
		return contract.ExitOK

	case serviceUnknownAccessDenied:
		deps.errf("run: cannot determine service state (access denied); refusing to start a second tunnel; stop the service first or use --foreground after ensuring it is stopped")
		return contract.ExitError

	default:
		deps.errf("run: unknown service state %q", state)
		return contract.ExitError
	}
}

func logPathForManaged(managed *commonOptions, paths servicePaths) string {
	if managed != nil && managed.logPath != "" {
		return managed.logPath
	}
	return serviceLogPath(paths)
}
