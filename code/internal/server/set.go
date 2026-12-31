package server

import (
	"flag"
	"fmt"
	"strings"

	"revssh/internal/contract"
	"revssh/internal/registry"
	"revssh/internal/sshconfig"
)

func runSetApply(
	env cliEnv,
	fs *flag.FlagSet,
	target string,
	rename, slot, userFlag *string,
	targetPort *int,
	identity, note, kindFlag *string,
	tags *tagsFlag,
) int {
	o := env.opts
	visited := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })

	fieldFlags := []string{"kind", "rename", "slot", "user", "target-port", "identity", "note", "tag"}
	changedAny := false
	for _, name := range fieldFlags {
		if visited[name] {
			changedAny = true
			break
		}
	}
	if !changedAny {
		fmt.Fprintln(o.Err, "revssh set: at least one field flag is required (--kind/--rename/--slot/--user/--target-port/--identity/--tag/--note)")
		return contract.ExitUsage
	}

	// Validate incoming flag values before touching state.
	if visited["kind"] {
		if err := registry.ValidateKind(*kindFlag); err != nil {
			fmt.Fprintf(o.Err, "revssh set: %v\n", err)
			return contract.ExitError
		}
	}
	if visited["rename"] {
		if err := registry.ValidateAlias(*rename); err != nil {
			fmt.Fprintf(o.Err, "revssh set: %v\n", err)
			return contract.ExitError
		}
	}
	if visited["slot"] {
		if err := registry.ValidateSlot(*slot); err != nil {
			fmt.Fprintf(o.Err, "revssh set: %v\n", err)
			return contract.ExitError
		}
	}
	if visited["user"] {
		if err := validateSSHUser(*userFlag); err != nil {
			fmt.Fprintf(o.Err, "revssh set: %v\n", err)
			return contract.ExitError
		}
	}
	if visited["target-port"] {
		if *targetPort < 1 || *targetPort > 65535 {
			fmt.Fprintf(o.Err, "revssh set: invalid target-port %d\n", *targetPort)
			return contract.ExitError
		}
	}
	if visited["identity"] {
		if err := registry.ValidateIdentityFile(*identity); err != nil {
			fmt.Fprintf(o.Err, "revssh set: %v\n", err)
			return contract.ExitError
		}
	}
	if visited["note"] && containsControl(*note) {
		fmt.Fprintln(o.Err, "revssh set: note must not contain control characters")
		return contract.ExitError
	}

	var updated registry.Device
	var oldSlot string
	var oldKind string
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
		cur := work.Devices[idx]
		oldSlot = cur.Slot
		oldKind = registry.EffectiveKind(cur.Kind)
		upd := cur

		if visited["kind"] {
			// visited guard prevents default flag value silently overwriting kind.
			upd.Kind = registry.EffectiveKind(*kindFlag)
		}
		if visited["rename"] && *rename != upd.Alias {
			for i, d := range work.Devices {
				if i != idx && strings.EqualFold(d.Alias, *rename) {
					return false, fmt.Errorf("alias %q already exists", *rename)
				}
			}
			upd.Alias = *rename
		}
		if visited["slot"] && *slot != upd.Slot {
			s, err := registry.AllocateSlot(work.Devices, *slot, cur.Alias)
			if err != nil {
				return false, err
			}
			upd.Slot = s
		}
		if visited["user"] {
			upd.SSHUser = *userFlag
		}
		if visited["target-port"] {
			upd.TargetPort = *targetPort
		}
		if visited["identity"] {
			upd.IdentityFile = *identity
		}
		if visited["tag"] {
			upd.Tags = tags.nonNil()
		}
		if visited["note"] {
			upd.Note = *note
		}

		if registry.EffectiveKind(upd.Kind) == registry.KindADB {
			if visited["user"] && *userFlag != "" {
				return false, fmt.Errorf("kind=adb does not allow non-empty --user %q", *userFlag)
			}
			if visited["identity"] && *identity != "" {
				return false, fmt.Errorf("kind=adb does not allow non-empty --identity %q", *identity)
			}
			// Switching ssh -> adb (or re-setting adb without conflicting values)
			// clears stale SSH-only fields so metadata never pretends adb is ssh.
			upd.SSHUser = ""
			upd.IdentityFile = ""
		}

		upd.Port = registry.TunnelListenPort
		upd.State = registry.StateApproved
		upd.UpdatedAt = nowRFC3339(o.Now)

		next := append([]registry.Device(nil), work.Devices...)
		next[idx] = upd
		if _, _, perr := sshconfig.Preflight(env.sshMain, env.sshManaged, next); perr != nil {
			return false, perr
		}
		work.Devices = next
		updated = upd
		return true, nil
	}, func(cur *registry.Registry) error {
		warns, serr := sshconfig.SyncManaged(env.sshMain, env.sshManaged, cur.Devices)
		appendWarnings(o.Err, warns)
		return serr
	}, true)
	if err != nil {
		fmt.Fprintf(o.Err, "revssh set: %v\n", err)
		return contract.ExitError
	}

	// Slot change must actively tear down the old slot's online tunnel so the
	// client reconnects onto the newly assigned slot and old IP is released.
	slotChanged := oldSlot != updated.Slot
	var revErr error
	if slotChanged {
		revErr = o.ActiveRevoke(oldSlot)
	}
	// Clear any stale adb-server connection bound to the old slot before that
	// slot is reused (slot change or adb -> ssh kind switch). Best-effort only.
	if slotChanged || (oldKind == registry.KindADB && registry.EffectiveKind(updated.Kind) == registry.KindSSH) {
		bestEffortADBDisconnect(o, oldSlot, o.Err)
	}
	if revErr != nil {
		fmt.Fprintf(o.Err, "revssh set: active disconnect of OLD slot %s failed (%v); OLD slot tunnel was NOT confirmed released and old listener may still be occupied (registry and managed config already point to new slot %s)\n", oldSlot, revErr, updated.Slot)
		return contract.ExitError
	}

	if env.cf.json {
		// Emit normalized kind in JSON output while leaving stored Kind as set.
		outDev := updated
		outDev.Kind = registry.EffectiveKind(outDev.Kind)
		if err := writeJSON(o.Out, outDev); err != nil {
			return contract.ExitError
		}
		return contract.ExitOK
	}
	fmt.Fprintf(o.Out, "updated %s (%s) slot=%s:%d\n", updated.Alias, updated.Fingerprint, updated.Slot, updated.Port)
	return contract.ExitOK
}
