package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"revssh/internal/registry"
	"sort"
	"strings"
	"sync"
	"time"

	"revssh/internal/contract"
)

type statusResult struct {
	Alias      string `json:"alias"`
	Kind       string `json:"kind"` // normalized "ssh" | "adb"
	Slot       string `json:"slot"`
	SlotAddr   string `json:"slot_addr"`
	State      string `json:"state"` // offline | listening | reachable
	SSHOK      bool   `json:"ssh_ok"`
	DurationMS int64  `json:"duration_ms"`
	Detail     string `json:"detail,omitempty"`
}

type execResult struct {
	Alias      string `json:"alias"`
	ExitCode   int    `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	TimedOut   bool   `json:"timed_out"`
	DurationMS int64  `json:"duration_ms"`
	Error      string `json:"error,omitempty"`
}

func makeRunSSH(o Options) RunSSHFunc {
	if o.RunSSH != nil {
		return o.RunSSH
	}
	return func(ctx context.Context, argv []string) (string, string, int, error) {
		full := make([]string, 0, len(o.SSHExtraArg)+len(argv))
		full = append(full, o.SSHExtraArg...)
		full = append(full, argv...)
		cmd := exec.CommandContext(ctx, o.SSHBin, full...)
		var outBuf, errBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &errBuf
		// Never allow child ssh to read from interactive stdin.
		cmd.Stdin = nil
		// Bound pipe drain time if a child of ssh inherits stdout/stderr pipes.
		cmd.WaitDelay = 2 * time.Second
		err := cmd.Run()
		code := 0
		if err != nil {
			code = -1
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				code = ee.ExitCode()
			}
		}
		return outBuf.String(), errBuf.String(), code, err
	}
}

func defaultProbeListen(addr string, timeout time.Duration) bool {
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func sortDevicesByAlias(devs []registry.Device) []registry.Device {
	out := append([]registry.Device(nil), devs...)
	sort.Slice(out, func(i, j int) bool { return out[i].Alias < out[j].Alias })
	return out
}

func cmdStatus(args []string, o Options) int {
	fs, cf := newCLIFlags("status", o)
	toFlag := durationFlag{d: 8 * time.Second}
	fs.Var(&toFlag, "timeout", "per-device probe timeout (default 8s, must stay <=10s)")
	conc := fs.Int("concurrency", 32, "max concurrent probes")
	sshBinFlag := fs.String("ssh-bin", o.SSHBin, "native ssh binary path")
	env, code := parseSubFlags(fs, cf, args, o, "Probe approved device states (offline / listening / reachable): kind=ssh via native ssh, kind=adb uses TCP only.")
	if code >= 0 {
		return code
	}
	if len(fs.Args()) != 0 || toFlag.d <= 0 || *conc < 1 {
		fmt.Fprintln(o.Err, "revssh status: invalid flags")
		return contract.ExitUsage
	}
	if toFlag.d > 10*time.Second {
		toFlag.d = 10 * time.Second
	}
	reg, _, err := env.store.LoadRegistrySnapshot()
	if err != nil {
		fmt.Fprintf(o.Err, "revssh status: %v\n", err)
		return contract.ExitError
	}
	devs := sortDevicesByAlias(reg.Devices)

	o.SSHBin = *sshBinFlag
	runSSH := makeRunSSH(o)
	probeListen := o.ProbeListen
	if probeListen == nil {
		probeListen = defaultProbeListen
	}

	results := make([]statusResult, len(devs))
	sem := make(chan struct{}, *conc)
	var wg sync.WaitGroup
	for i, d := range devs {
		wg.Add(1)
		go func(i int, d registry.Device) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			start := time.Now()
			slotAddr := net.JoinHostPort(d.Slot, "2222")
			lisTimeout := toFlag.d
			if lisTimeout > 2*time.Second {
				lisTimeout = 2 * time.Second
			}
			kind := registry.EffectiveKind(d.Kind)
			res := statusResult{Alias: d.Alias, Kind: kind, Slot: d.Slot, SlotAddr: slotAddr}
			if !probeListen(slotAddr, lisTimeout) {
				res.State = "offline"
				res.DurationMS = time.Since(start).Milliseconds()
				results[i] = res
				return
			}
			if kind == registry.KindADB {
				// kind=adb carries adbd on <slot>:2222, never SSH. Only probe TCP
				// reachability; never invoke RunSSH or auto-run `adb connect`.
				res.State = "listening"
				res.Detail = "adb tcp listening"
				res.SSHOK = false
				res.DurationMS = time.Since(start).Milliseconds()
				results[i] = res
				return
			}

			remaining := toFlag.d - time.Since(start)
			if remaining < 100*time.Millisecond {
				remaining = 100 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), remaining)
			defer cancel()
			sshArgs := []string{"-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "ConnectionAttempts=1", d.Alias, "exit 0"}
			if env.sshMain != "" {
				sshArgs = append([]string{"-F", env.sshMain}, sshArgs...)
			}
			_, _, code, err := runSSH(ctx, sshArgs)
			res.DurationMS = time.Since(start).Milliseconds()
			res.SSHOK = err == nil && code == 0 && ctx.Err() == nil
			if res.SSHOK {
				res.State = "reachable"
			} else {
				res.State = "listening"
				if ctx.Err() != nil {
					res.Detail = "ssh probe timed out"
				} else if err != nil {
					res.Detail = fmt.Sprintf("ssh exit %d", code)
				}
			}
			results[i] = res
		}(i, d)
	}
	wg.Wait()

	nOff, nLis, nReach := 0, 0, 0
	for _, r := range results {
		switch r.State {
		case "offline":
			nOff++
		case "listening":
			nLis++
		case "reachable":
			nReach++
		}
	}
	if cf.json {
		out := map[string]any{
			"devices": results, "total": len(results),
			"offline": nOff, "listening": nLis, "reachable": nReach,
		}
		if err := writeJSON(o.Out, out); err != nil {
			return contract.ExitError
		}
		return contract.ExitOK
	}
	for _, r := range results {
		fmt.Fprintf(o.Out, "%s\t%s\t%s\t%dms\tkind=%s\n", r.Alias, r.SlotAddr, r.State, r.DurationMS, r.Kind)
	}
	fmt.Fprintf(o.Out, "total=%d offline=%d listening=%d reachable=%d\n", len(results), nOff, nLis, nReach)
	return contract.ExitOK
}

func selectExecTargets(devs []registry.Device, all bool, tagVals, hostVals []string) ([]registry.Device, error) {
	byAlias := make(map[string]registry.Device, len(devs))
	for _, d := range devs {
		byAlias[strings.ToLower(d.Alias)] = d
	}
	sel := make(map[string]registry.Device)

	if all {
		for _, d := range devs {
			sel[strings.ToLower(d.Alias)] = d
		}
	}
	if len(hostVals) > 0 {
		for _, h := range hostVals {
			d, ok := byAlias[strings.ToLower(h)]
			if !ok {
				return nil, fmt.Errorf("target alias %q not found in approved registry", h)
			}
			sel[strings.ToLower(d.Alias)] = d
		}
	}
	if len(tagVals) > 0 {
		for _, d := range devs {
			if d.State != registry.StateApproved {
				continue
			}
			for _, want := range tagVals {
				matched := false
				for _, t := range d.Tags {
					if t == want {
						matched = true
						break
					}
				}
				if matched {
					sel[strings.ToLower(d.Alias)] = d
					break
				}
			}
		}
	}
	out := make([]registry.Device, 0, len(sel))
	for _, d := range sel {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Alias < out[j].Alias })
	if len(out) == 0 {
		return nil, errors.New("no approved devices matched the target selector")
	}
	return out, nil
}

func cmdExec(args []string, o Options) int {
	fs, cf := newCLIFlags("exec", o)
	allFlag := fs.Bool("all", false, "run on all approved devices")
	var tags tagsFlag
	fs.Var(&tags, "tag", "select devices by tag (repeatable/comma-separated)")
	var hosts tagsFlag
	fs.Var(&hosts, "host", "target alias (repeatable/comma-separated)")
	fs.Var(&hosts, "hosts", "target aliases (comma-separated)")
	toFlag := durationFlag{d: 10 * time.Second}
	fs.Var(&toFlag, "timeout", "per-device execution timeout (default 10s)")
	conc := fs.Int("concurrency", 16, "max concurrent ssh processes")
	sshBinFlag := fs.String("ssh-bin", o.SSHBin, "native ssh binary path")
	env, code := parseSubFlags(fs, cf, args, o, "Run a command via native ssh concurrently: exec (--all|--tag t|--hosts a,b|<alias[,alias]>) [--] <command...>")
	if code >= 0 {
		return code
	}
	if toFlag.d <= 0 || *conc < 1 {
		fmt.Fprintln(o.Err, "revssh exec: invalid timeout or concurrency")
		return contract.ExitUsage
	}

	reg, _, err := env.store.LoadRegistrySnapshot()
	if err != nil {
		fmt.Fprintf(o.Err, "revssh exec: %v\n", err)
		return contract.ExitError
	}
	allApproved := make([]registry.Device, 0, len(reg.Devices))
	approved := make([]registry.Device, 0, len(reg.Devices))
	for _, d := range reg.Devices {
		if d.State != registry.StateApproved {
			continue
		}
		allApproved = append(allApproved, d)
		// SSH exec targets only ever include kind=ssh (default for legacy).
		if registry.EffectiveKind(d.Kind) == registry.KindSSH {
			approved = append(approved, d)
		}
	}

	pos := fs.Args()
	hasTargetFlag := *allFlag || len(tags.vals) > 0 || len(hosts.vals) > 0
	selAll := *allFlag
	selTags := tags.vals
	selHosts := hosts.vals
	var cmdArgs []string
	if hasTargetFlag {
		cmdArgs = pos
	} else {
		// Positional target form: exec <alias1[,alias2...]|all> [--] <cmd...>
		if len(pos) == 0 {
			fmt.Fprintln(o.Err, "revssh exec: missing target selector and command")
			return contract.ExitUsage
		}
		sel := pos[0]
		cmdArgs = pos[1:]
		if strings.EqualFold(sel, "all") {
			selAll = true
		} else {
			for _, part := range strings.Split(sel, ",") {
				p := strings.TrimSpace(part)
				if p != "" {
					selHosts = append(selHosts, p)
				}
			}
		}
	}
	if len(cmdArgs) > 0 && cmdArgs[0] == "--" {
		cmdArgs = cmdArgs[1:]
	}
	if len(cmdArgs) == 0 {
		fmt.Fprintln(o.Err, "revssh exec: empty remote command")
		return contract.ExitUsage
	}

	// Explicitly naming a kind=adb alias (positional or --host/--hosts) is an
	// error pointing at `revssh adb`, and must fail before ANY RunSSH invocation.
	allByAlias := make(map[string]registry.Device, len(allApproved))
	for _, d := range allApproved {
		allByAlias[strings.ToLower(d.Alias)] = d
	}
	for _, h := range selHosts {
		hs := strings.TrimSpace(h)
		if d, ok := allByAlias[strings.ToLower(hs)]; ok && registry.EffectiveKind(d.Kind) == registry.KindADB {
			fmt.Fprintf(o.Err, "revssh exec: target alias %q has kind=adb, not an SSH device; use revssh adb %s [subcommand] instead\n", hs, d.Alias)
			return contract.ExitError
		}
	}

	targets, err := selectExecTargets(approved, selAll, selTags, selHosts)
	if err != nil {
		fmt.Fprintf(o.Err, "revssh exec: %v\n", err)
		return contract.ExitError
	}

	o.SSHBin = *sshBinFlag
	runSSH := makeRunSSH(o)
	results := make([]execResult, len(targets))
	sem := make(chan struct{}, *conc)
	var wg sync.WaitGroup
	for i, d := range targets {
		wg.Add(1)
		go func(i int, d registry.Device) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			start := time.Now()
			ctx, cancel := context.WithTimeout(context.Background(), toFlag.d)
			defer cancel()
			sshArgs := make([]string, 0, 8+len(cmdArgs))
			if env.sshMain != "" {
				sshArgs = append(sshArgs, "-F", env.sshMain)
			}
			sshArgs = append(sshArgs, "-o", "BatchMode=yes", "-o", "ConnectTimeout=5")
			sshArgs = append(sshArgs, d.Alias)
			sshArgs = append(sshArgs, cmdArgs...)

			stdout, stderrStr, code, err := runSSH(ctx, sshArgs)
			timedOut := ctx.Err() != nil
			res := execResult{
				Alias:      d.Alias,
				ExitCode:   code,
				Stdout:     stdout,
				Stderr:     stderrStr,
				TimedOut:   timedOut,
				DurationMS: time.Since(start).Milliseconds(),
			}
			if timedOut {
				res.ExitCode = -1
				res.Error = fmt.Sprintf("timed out after %s", toFlag.d)
			} else if err != nil {
				res.Error = err.Error()
				if code == 0 {
					res.ExitCode = -1
				}
			}
			results[i] = res
		}(i, d)
	}
	wg.Wait()

	allOK := true
	for _, r := range results {
		if r.ExitCode != 0 || r.TimedOut {
			allOK = false
			break
		}
	}

	if cf.json {
		out := map[string]any{"ok": allOK, "results": results}
		if err := writeJSON(o.Out, out); err != nil {
			return contract.ExitError
		}
	} else {
		for _, r := range results {
			status := "ok"
			if r.TimedOut {
				status = "TIMEOUT"
			} else if r.ExitCode != 0 {
				status = fmt.Sprintf("exit=%d", r.ExitCode)
			}
			fmt.Fprintf(o.Out, "== %s (%s) ==\n", r.Alias, status)
			if r.Stdout != "" {
				fmt.Fprint(o.Out, r.Stdout)
				if !strings.HasSuffix(r.Stdout, "\n") {
					fmt.Fprintln(o.Out)
				}
			}
			if r.Stderr != "" {
				fmt.Fprintf(o.Err, "[%s stderr] %s", r.Alias, r.Stderr)
			}
		}
	}
	if !allOK {
		return contract.ExitError
	}
	return contract.ExitOK
}
