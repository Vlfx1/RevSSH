package server

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"revssh/internal/contract"
	"revssh/internal/registry"
	"revssh/internal/sshconfig"
)

func validateSSHUser(s string) error {
	if s == "" {
		return nil
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-') {
			return fmt.Errorf("invalid ssh_user %q", s)
		}
	}
	return nil
}

func containsControl(s string) bool {
	for _, r := range s {
		if r < 32 || r == 127 {
			return true
		}
	}
	return false
}

func deviceMatches(d registry.Device, target string) bool {
	if d.Alias == target || strings.EqualFold(d.Alias, target) || d.Fingerprint == target {
		return true
	}
	if hexStr, err := registry.ResolveFingerprintHex(target); err == nil {
		if dHex, err := registry.ResolveFingerprintHex(d.Fingerprint); err == nil && strings.EqualFold(dHex, hexStr) {
			return true
		}
	}
	return false
}

func deviceByTarget(devices []registry.Device, target string) (registry.Device, bool) {
	for _, d := range devices {
		if d.Alias == target || d.Fingerprint == target {
			return d, true
		}
	}
	for _, d := range devices {
		if deviceMatches(d, target) {
			return d, true
		}
	}
	return registry.Device{}, false
}

func appendWarnings(w io.Writer, warnings []string) {
	for _, msg := range warnings {
		fmt.Fprintf(w, "warning: %s\n", msg)
	}
}

func cmdPending(args []string, o Options) int {
	fs, cf := newCLIFlags("pending", o)
	env, code := parseSubFlags(fs, cf, args, o, "List pending enrollment spool entries.")
	if code >= 0 {
		return code
	}
	if len(fs.Args()) != 0 {
		fmt.Fprintln(o.Err, "revssh pending: unexpected positional arguments")
		return contract.ExitUsage
	}
	cfg, err := configForRead(env.store)
	if err != nil {
		fmt.Fprintf(o.Err, "revssh pending: %v\n", err)
		return contract.ExitError
	}
	list, err := env.store.ListPending(cfg)
	if err != nil {
		fmt.Fprintf(o.Err, "revssh pending: %v\n", err)
		return contract.ExitError
	}
	if list == nil {
		list = []registry.PendingEntry{}
	}
	if cf.json {
		if err := writeJSON(o.Out, list); err != nil {
			return contract.ExitError
		}
		return contract.ExitOK
	}
	for _, pe := range list {
		fmt.Fprintf(o.Out, "%s\tssh-ed25519 %s\t%s\n", pe.Fingerprint, pe.Pubkey, pe.CreatedAt)
	}
	return contract.ExitOK
}

func cmdApprove(args []string, o Options) int {
	fs, cf := newCLIFlags("approve", o)
	var (
		alias      = fs.String("alias", "", "device alias")
		fpFlag     = fs.String("fp", "", "pending fingerprint")
		kindFlag   = fs.String("kind", registry.KindSSH, "device kind (ssh or adb)")
		slotFlag   = fs.String("slot", "", "requested slot 127.0.1.N (default: smallest free)")
		userFlag   = fs.String("user", "", "remote ssh user on device")
		targetPort = fs.Int("target-port", registry.DefaultTargetPort, "device local port metadata (default 22; 5555 for --kind adb)")
		identity   = fs.String("identity", "", "IdentityFile path on server")
		note       = fs.String("note", "", "free-text note")
		tags       tagsFlag
	)
	fs.Var(&tags, "tag", "tag (repeatable or comma-separated)")
	env, code := parseSubFlags(fs, cf, args, o, "Approve a pending fingerprint: approve <fp> --alias <name> [options]")
	if code >= 0 {
		return code
	}
	visited := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	pos := fs.Args()
	fpArg := *fpFlag
	if fpArg == "" && len(pos) >= 1 {
		fpArg = pos[0]
		pos = pos[1:]
	}
	aliasVal := *alias
	if aliasVal == "" && len(pos) >= 1 {
		aliasVal = pos[0]
		pos = pos[1:]
	}
	if len(pos) != 0 || fpArg == "" {
		fmt.Fprintln(o.Err, "usage: revssh approve <fp> --alias <name> [--slot 127.0.1.N] ...")
		return contract.ExitUsage
	}
	if err := registry.ValidateAlias(aliasVal); err != nil {
		fmt.Fprintf(o.Err, "revssh approve: %v\n", err)
		return contract.ExitError
	}
	if err := registry.ValidateKind(*kindFlag); err != nil {
		fmt.Fprintf(o.Err, "revssh approve: %v\n", err)
		return contract.ExitError
	}
	kindVal := registry.EffectiveKind(*kindFlag)
	tpVal := *targetPort
	if !visited["target-port"] && kindVal == registry.KindADB {
		tpVal = registry.DefaultTargetPortADB
	}
	if tpVal < 1 || tpVal > 65535 {
		fmt.Fprintf(o.Err, "revssh approve: invalid target-port %d\n", tpVal)
		return contract.ExitError
	}
	if kindVal == registry.KindADB {
		if *userFlag != "" {
			fmt.Fprintln(o.Err, "revssh approve: --user must not be non-empty for --kind adb")
			return contract.ExitError
		}
		if *identity != "" {
			fmt.Fprintln(o.Err, "revssh approve: --identity must not be non-empty for --kind adb")
			return contract.ExitError
		}
	}
	if err := validateSSHUser(*userFlag); err != nil {
		fmt.Fprintf(o.Err, "revssh approve: %v\n", err)
		return contract.ExitError
	}
	if err := registry.ValidateIdentityFile(*identity); err != nil {
		fmt.Fprintf(o.Err, "revssh approve: %v\n", err)
		return contract.ExitError
	}

	cfg, err := configForRead(env.store)
	if err != nil {
		fmt.Fprintf(o.Err, "revssh approve: config error: %v\n", err)
		return contract.ExitError
	}
	pe, found, err := env.store.FindPending(cfg, fpArg)
	if err != nil {
		fmt.Fprintf(o.Err, "revssh approve: invalid fingerprint %q: %v\n", fpArg, err)
		return contract.ExitError
	}
	if !found {
		fmt.Fprintf(o.Err, "revssh approve: fingerprint %q not found in pending queue\n", fpArg)
		return contract.ExitError
	}
	key, err := contract.ParseEd25519PublicKey(pe.Pubkey)
	if err != nil || key.Fingerprint != pe.Fingerprint {
		fmt.Fprintf(o.Err, "revssh approve: pending entry fingerprint mismatch\n")
		return contract.ExitError
	}

	var created registry.Device
	nowStr := nowRFC3339(o.Now)
	// Registry mutation + managed SSH config SyncManaged run inside ONE .lock
	// critical section via UpdateAtomic; on failure registry/.bak/blacklist are
	// rolled back to exact prior bytes (rollback errors are checked).
	err = env.store.UpdateAtomic(func(work *registry.Registry) (bool, error) {
		for _, d := range work.Devices {
			if strings.EqualFold(d.Alias, aliasVal) {
				return false, fmt.Errorf("alias %q already exists", aliasVal)
			}
			if d.Fingerprint == pe.Fingerprint {
				return false, fmt.Errorf("fingerprint %s is already approved as %q", pe.Fingerprint, d.Alias)
			}
		}
		for _, b := range work.Blacklist {
			if b.Fingerprint == pe.Fingerprint {
				return false, fmt.Errorf("fingerprint %s is blacklisted and cannot be approved", pe.Fingerprint)
			}
		}
		slot, err := registry.AllocateSlot(work.Devices, *slotFlag, "")
		if err != nil {
			return false, err
		}
		dev := registry.Device{
			Alias:        aliasVal,
			Fingerprint:  pe.Fingerprint,
			Pubkey:       pe.Pubkey,
			Slot:         slot,
			Port:         registry.TunnelListenPort,
			SSHUser:      *userFlag,
			TargetPort:   tpVal,
			IdentityFile: *identity,
			Tags:         tags.nonNil(),
			State:        registry.StateApproved,
			CreatedAt:    nowStr,
			UpdatedAt:    nowStr,
			Note:         *note,
			Kind:         kindVal,
		}
		if dev.Note != "" && containsControl(dev.Note) {
			return false, errors.New("note must not contain control characters")
		}
		next := append(append([]registry.Device{}, work.Devices...), dev)
		// Preflight Include + render before any write: fail-closed and keep old
		// managed file & registry byte-identical on failure.
		if _, _, perr := sshconfig.Preflight(env.sshMain, env.sshManaged, next); perr != nil {
			return false, perr
		}
		work.Devices = next
		created = dev
		return true, nil
	}, func(cur *registry.Registry) error {
		warns, serr := sshconfig.SyncManaged(env.sshMain, env.sshManaged, cur.Devices)
		appendWarnings(o.Err, warns)
		return serr
	}, true)
	if err != nil {
		fmt.Fprintf(o.Err, "revssh approve: %v\n", err)
		return contract.ExitError
	}
	if rerr := env.store.RemovePending(created.Fingerprint); rerr != nil {
		fmt.Fprintf(o.Err, "warning: approved device but failed to remove spool file: %v\n", rerr)
	}

	if cf.json {
		if err := writeJSON(o.Out, created); err != nil {
			return contract.ExitError
		}
		return contract.ExitOK
	}
	fmt.Fprintf(o.Out, "approved %s (%s) slot=%s:%d\n", created.Alias, created.Fingerprint, created.Slot, created.Port)
	return contract.ExitOK
}

func cmdReject(args []string, o Options) int {
	fs, cf := newCLIFlags("reject", o)
	fpFlag := fs.String("fp", "", "pending fingerprint")
	reason := fs.String("reason", "rejected", "blacklist reason")
	env, code := parseSubFlags(fs, cf, args, o, "Reject a pending fingerprint and add it to the blacklist: reject <fp>")
	if code >= 0 {
		return code
	}
	fpArg := *fpFlag
	if fpArg == "" && len(fs.Args()) == 1 {
		fpArg = fs.Args()[0]
	} else if fpArg != "" && len(fs.Args()) == 0 {
		// ok
	} else {
		fmt.Fprintln(o.Err, "usage: revssh reject <fp>")
		return contract.ExitUsage
	}
	hexStr, err := registry.ResolveFingerprintHex(fpArg)
	if err != nil {
		fmt.Fprintf(o.Err, "revssh reject: %v\n", err)
		return contract.ExitError
	}

	cfg, err := configForRead(env.store)
	if err != nil {
		fmt.Fprintf(o.Err, "revssh reject: config error: %v\n", err)
		return contract.ExitError
	}
	pe, inPending, err := env.store.FindPending(cfg, fpArg)
	if err != nil {
		fmt.Fprintf(o.Err, "revssh reject: %v\n", err)
		return contract.ExitError
	}
	if !inPending {
		// If it belongs to an approved device, tell user to use revoke.
		snap, _, serr := env.store.LoadRegistrySnapshot()
		if serr != nil {
			fmt.Fprintf(o.Err, "revssh reject: %v\n", serr)
			return contract.ExitError
		}
		for _, d := range snap.Devices {
			if deviceMatches(d, fpArg) {
				fmt.Fprintf(o.Err, "revssh reject: fingerprint belongs to approved device %q; use revssh revoke instead\n", d.Alias)
				return contract.ExitError
			}
		}
	}

	var canonicalFP string
	already := false
	err = env.store.Update(func(work *registry.Registry) (bool, error) {
		for _, b := range work.Blacklist {
			if b.Fingerprint == fpArg || (inPending && b.Fingerprint == pe.Fingerprint) {
				already = true
				canonicalFP = b.Fingerprint
				break
			}
		}
		if inPending {
			canonicalFP = pe.Fingerprint
		} else if already {
			// Already blacklisted even though spool expired: idempotent success.
			return true, nil
		} else {
			// Not in pending and not already blacklisted: nothing to reject.
			if hexStr != "" {
				for _, b := range work.Blacklist {
					bh, _ := registry.ResolveFingerprintHex(b.Fingerprint)
					if strings.EqualFold(bh, hexStr) {
						already = true
						canonicalFP = b.Fingerprint
						return true, nil
					}
				}
			}
			return false, fmt.Errorf("pending fingerprint %q not found", fpArg)
		}
		if !already {
			work.Blacklist = append(work.Blacklist, registry.BlacklistEntry{
				Fingerprint:   canonicalFP,
				Reason:        *reason,
				BlacklistedAt: nowRFC3339(o.Now),
			})
		}
		return true, nil
	})
	if err != nil {
		fmt.Fprintf(o.Err, "revssh reject: %v\n", err)
		return contract.ExitError
	}
	if inPending {
		if rerr := env.store.RemovePending(pe.Fingerprint); rerr != nil {
			fmt.Fprintf(o.Err, "warning: failed to remove pending spool file: %v\n", rerr)
		}
	}

	if cf.json {
		out := map[string]any{"fingerprint": canonicalFP, "state": registry.StateBlacklisted, "rejected": true}
		if err := writeJSON(o.Out, out); err != nil {
			return contract.ExitError
		}
		return contract.ExitOK
	}
	fmt.Fprintf(o.Out, "rejected %s (blacklisted)\n", canonicalFP)
	return contract.ExitOK
}

func cmdRevoke(args []string, o Options) int {
	fs, cf := newCLIFlags("revoke", o)
	reason := fs.String("reason", "revoked", "blacklist reason")
	env, code := parseSubFlags(fs, cf, args, o, "Revoke an approved device and actively disconnect its tunnel: revoke <alias-or-fp>")
	if code >= 0 {
		return code
	}
	if len(fs.Args()) != 1 {
		fmt.Fprintln(o.Err, "usage: revssh revoke <alias-or-fp>")
		return contract.ExitUsage
	}
	target := fs.Args()[0]

	var revoked registry.Device
	cfgSyncAttempted := false
	err := env.store.UpdateAtomic(func(work *registry.Registry) (bool, error) {
		idx := -1
		for i, d := range work.Devices {
			if deviceMatches(d, target) {
				idx = i
				break
			}
		}
		if idx < 0 {
			return false, fmt.Errorf("device %q not found in approved registry", target)
		}
		revoked = work.Devices[idx]
		next := make([]registry.Device, 0, len(work.Devices)-1)
		next = append(next, work.Devices[:idx]...)
		next = append(next, work.Devices[idx+1:]...)
		work.Devices = next

		foundBL := false
		for _, b := range work.Blacklist {
			if b.Fingerprint == revoked.Fingerprint {
				foundBL = true
				break
			}
		}
		if !foundBL {
			work.Blacklist = append(work.Blacklist, registry.BlacklistEntry{
				Fingerprint:   revoked.Fingerprint,
				Alias:         revoked.Alias,
				Reason:        *reason,
				BlacklistedAt: nowRFC3339(o.Now),
			})
		}
		return true, nil
	}, func(cur *registry.Registry) error {
		// syncAfter only runs after registry+blacklist were durably written, and
		// runs inside the SAME .lock critical section (no stale-snapshot races).
		cfgSyncAttempted = true
		warns, serr := sshconfig.SyncManaged(env.sshMain, env.sshManaged, cur.Devices)
		appendWarnings(o.Err, warns)
		return serr
	}, false) // rollbackOnSyncErr=false: never roll back a security revocation

	if err != nil && !cfgSyncAttempted {
		// Pre-commit failure (e.g. device not found): nothing was modified.
		fmt.Fprintf(o.Err, "revssh revoke: %v\n", err)
		return contract.ExitError
	}
	cfgErr := err
	_ = env.store.RemovePending(revoked.Fingerprint)

	// Actively kill this device's online listener process even if config sync
	// hit a post-commit warning (auth-layer revocation is already active).
	revErr := env.opts.ActiveRevoke(revoked.Slot)
	// Best-effort adb disconnect only for kind=adb: avoids starting a local adb
	// server (5037) or emitting needless warnings when revoking pure ssh hosts.
	// Never blocks revoke.
	if registry.EffectiveKind(revoked.Kind) == registry.KindADB {
		bestEffortADBDisconnect(o, revoked.Slot, o.Err)
	}

	if cfgErr != nil || revErr != nil {
		if cfgErr != nil {
			fmt.Fprintf(o.Err, "revssh revoke: managed ssh config sync failed: %v\n", cfgErr)
		}
		if revErr != nil {
			fmt.Fprintf(o.Err, "revssh revoke: active tunnel disconnect failed: %v\n", revErr)
		}
		fmt.Fprintln(o.Err, "note: auth-layer revocation (registry + blacklist) is already active; new connections are denied")
		if cf.json {
			_ = writeJSON(o.Out, map[string]any{
				"alias": revoked.Alias, "fingerprint": revoked.Fingerprint,
				"revoked": false, "auth_revoked": true,
			})
		}
		return contract.ExitError
	}

	if cf.json {
		out := map[string]any{
			"alias": revoked.Alias, "fingerprint": revoked.Fingerprint,
			"slot": revoked.Slot, "revoked": true, "state": registry.StateBlacklisted,
		}
		if err := writeJSON(o.Out, out); err != nil {
			return contract.ExitError
		}
		return contract.ExitOK
	}
	fmt.Fprintf(o.Out, "revoked %s (%s), tunnel on %s:%d disconnected\n", revoked.Alias, revoked.Fingerprint, revoked.Slot, registry.TunnelListenPort)
	return contract.ExitOK
}

func cmdSet(args []string, o Options) int {
	fs, cf := newCLIFlags("set", o)
	rename := fs.String("rename", "", "new alias")
	slot := fs.String("slot", "", "new slot 127.0.1.N")
	kindFlag := fs.String("kind", registry.KindSSH, "device kind (ssh or adb)")
	userFlag := fs.String("user", "", "remote ssh user")
	targetPort := fs.Int("target-port", registry.DefaultTargetPort, "device local sshd port")
	identity := fs.String("identity", "", "IdentityFile path")
	note := fs.String("note", "", "note text")
	var tags tagsFlag
	fs.Var(&tags, "tag", "replace tags (repeatable or comma-separated)")
	env, code := parseSubFlags(fs, cf, args, o, "Update an approved device: set <alias> [--kind ssh|adb] [--rename r] [--slot 127.0.1.N] [--user u] [--target-port p] [--identity path] [--tag t] [--note s]")
	if code >= 0 {
		return code
	}
	if len(fs.Args()) != 1 {
		fmt.Fprintln(o.Err, "usage: revssh set <target> [--kind ...] [--rename ...] [--slot ...] ...")
		return contract.ExitUsage
	}
	target := fs.Args()[0]
	return runSetApply(env, fs, target, rename, slot, userFlag, targetPort, identity, note, kindFlag, &tags)
}

func cmdLS(args []string, o Options) int {
	fs, cf := newCLIFlags("ls", o)
	env, code := parseSubFlags(fs, cf, args, o, "List approved devices.")
	if code >= 0 {
		return code
	}
	if len(fs.Args()) != 0 {
		fmt.Fprintln(o.Err, "revssh ls: unexpected arguments")
		return contract.ExitUsage
	}
	reg, _, err := env.store.LoadRegistrySnapshot()
	if err != nil {
		fmt.Fprintf(o.Err, "revssh ls: %v\n", err)
		return contract.ExitError
	}
	devs := append([]registry.Device{}, reg.Devices...)
	sort.Slice(devs, func(i, j int) bool { return devs[i].Alias < devs[j].Alias })
	// Normalize Kind only on the output copy so legacy omitted kind prints "ssh"
	// without mutating the in-memory snapshot or rewriting registry.json bytes.
	for i := range devs {
		devs[i].Kind = registry.EffectiveKind(devs[i].Kind)
	}
	if cf.json {
		if err := writeJSON(o.Out, devs); err != nil {
			return contract.ExitError
		}
		return contract.ExitOK
	}
	for _, d := range devs {
		fmt.Fprintf(o.Out, "%s\t%s\t%s:%d\tuser=%s\ttags=%s\tkind=%s\n", d.Alias, d.Fingerprint, d.Slot, d.Port, d.SSHUser, strings.Join(d.Tags, ","), d.Kind)
	}
	return contract.ExitOK
}

func cmdSyncConfig(args []string, o Options) int {
	fs, cf := newCLIFlags("sync-config", o)
	env, code := parseSubFlags(fs, cf, args, o, "Re-render the managed SSH config fragment from the approved registry.")
	if code >= 0 {
		return code
	}
	if len(fs.Args()) != 0 {
		fmt.Fprintln(o.Err, "revssh sync-config: unexpected arguments")
		return contract.ExitUsage
	}
	reg, _, err := env.store.LoadRegistrySnapshot()
	if err != nil {
		fmt.Fprintf(o.Err, "revssh sync-config: %v\n", err)
		return contract.ExitError
	}
	warns, err := sshconfig.SyncManaged(env.sshMain, env.sshManaged, reg.Devices)
	appendWarnings(o.Err, warns)
	if err != nil {
		fmt.Fprintf(o.Err, "revssh sync-config: %v\n", err)
		return contract.ExitError
	}
	if cf.json {
		out := map[string]any{
			"synced": true, "ssh_config": env.sshMain, "managed_ssh_config": env.sshManaged,
			"devices": len(reg.Devices), "warnings": nonNilStrings(warns),
		}
		if err := writeJSON(o.Out, out); err != nil {
			return contract.ExitError
		}
		return contract.ExitOK
	}
	fmt.Fprintf(o.Out, "managed SSH config synced (%d devices) -> %s\n", len(reg.Devices), env.sshManaged)
	return contract.ExitOK
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func cmdDoctor(args []string, o Options) int {
	fs, cf := newCLIFlags("doctor", o)
	env, code := parseSubFlags(fs, cf, args, o, "Check registry/config integrity, blacklist sync and main SSH config Include.")
	if code >= 0 {
		return code
	}
	errs := make([]string, 0)
	warns := make([]string, 0)

	if _, err := registry.LoadConfigFile(env.store.Paths.Config); err != nil {
		if os.IsNotExist(err) {
			warns = append(warns, fmt.Sprintf("config.json not found at %s (fleet enrollment disabled until created)", env.store.Paths.Config))
		} else {
			errs = append(errs, err.Error())
		}
	}

	reg, exists, err := env.store.LoadRegistrySnapshot()
	if err != nil {
		errs = append(errs, err.Error())
	} else if !exists {
		warns = append(warns, fmt.Sprintf("registry.json not found at %s (treated as empty)", env.store.Paths.Registry))
	}

	cfg, _ := configForRead(env.store)
	if len(errs) == 0 || exists {
		peList, perr := env.store.ListPending(cfg)
		if perr != nil {
			errs = append(errs, perr.Error())
		} else {
			// Also check blacklisted fingerprints accidentally sitting in spool.
			blInReg := make(map[string]bool)
			for _, b := range reg.Blacklist {
				blInReg[b.Fingerprint] = true
			}
			for _, pe := range peList {
				if blInReg[pe.Fingerprint] {
					warns = append(warns, fmt.Sprintf("blacklisted fingerprint %s still has a pending spool file (approve is blocked)", pe.Fingerprint))
				}
			}
		}
	}

	if _, err := os.Stat(env.sshMain); err != nil {
		errs = append(errs, fmt.Sprintf("main ssh config unreadable: %v", err))
	} else {
		raw, rerr := os.ReadFile(env.sshMain)
		if rerr != nil {
			errs = append(errs, rerr.Error())
		} else if !sshconfig.HasInclude(env.sshMain, env.sshManaged, raw) {
			errs = append(errs, fmt.Sprintf("main ssh config %s lacks active Include for %s", env.sshMain, env.sshManaged))
		}
	}

	ok := len(errs) == 0
	pendingCount := 0
	if cfgList, perr := env.store.ListPending(cfg); perr == nil {
		pendingCount = len(cfgList)
	}

	if cf.json {
		out := map[string]any{
			"ok": ok, "errors": errs, "warnings": nonNilStrings(warns),
			"approved": len(reg.Devices), "pending": pendingCount,
		}
		if err := writeJSON(o.Out, out); err != nil {
			return contract.ExitError
		}
	} else {
		for _, e := range errs {
			fmt.Fprintf(o.Out, "ERROR: %s\n", e)
		}
		appendWarnings(o.Out, warns)
		fmt.Fprintf(o.Out, "doctor ok=%v approved=%d pending=%d\n", ok, len(reg.Devices), pendingCount)
	}
	if !ok {
		return contract.ExitError
	}
	return contract.ExitOK
}
