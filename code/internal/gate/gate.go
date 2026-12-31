package gate

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"

	"revssh/internal/contract"
	"revssh/internal/registry"
)

// GateKind identifies which gate entry point is being invoked.
type GateKind string

const (
	GateShell GateKind = "shell"
	GateAKC   GateKind = "akc"
)

// Options configures the gate entry points. Zero fields take production
// defaults (or stdout/stderr/os.Getenv/time.Now).
type Options struct {
	Paths      registry.Paths
	Out        io.Writer
	Err        io.Writer
	Getenv     func(string) string
	Now        func() time.Time
	TunnelUser string
}

func (o Options) withDefaults() Options {
	o.Paths = o.Paths.Resolve()
	if o.Out == nil {
		o.Out = os.Stdout
	}
	if o.Err == nil {
		o.Err = os.Stderr
	}
	if o.Getenv == nil {
		o.Getenv = os.Getenv
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.TunnelUser == "" {
		o.TunnelUser = contract.TunnelUserName
	}
	return o
}

// RunGate executes the requested gate kind with default options. args is the
// complete os.Args slice (including argv[0] and routing token).
func RunGate(kind GateKind, args []string) int {
	return RunGateWithOptions(kind, args, Options{})
}

// RunShell executes the restricted shell gate on full os.Args.
func RunShell(args []string) int {
	return RunGate(GateShell, args)
}

// RunAKC executes the AuthorizedKeysCommand gate on full os.Args.
func RunAKC(args []string) int {
	return RunGate(GateAKC, args)
}

// RunGateWithOptions executes the AKC or restricted-shell path with explicit
// options (used by unit tests to inject paths/env/writers).
func RunGateWithOptions(kind GateKind, args []string, opts Options) int {
	o := opts.withDefaults()
	switch kind {
	case GateAKC:
		return runAKC(args, o)
	case GateShell:
		return runShell(args, o)
	default:
		return contract.ExitError
	}
}

// runAKC parses full argv ("revssh akc %u %f %t %k") and prints at most one
// authorized_keys line. On every failure it produces empty output and exit 0.
func runAKC(args []string, o Options) int {
	if len(args) != 6 || args[1] != "akc" {
		return contract.ExitOK
	}
	line := EvaluateAKC(args[2], args[3], args[4], args[5], o)
	if line != "" {
		fmt.Fprintln(o.Out, line)
	}
	return contract.ExitOK
}

// EvaluateAKC returns a single authorized_keys options+key line WITHOUT a
// trailing newline, or "" when access must be denied (fail-closed).
// It performs lock-free read-only snapshot reads and zero filesystem writes.
func EvaluateAKC(user, fp, keyType, keyB64 string, opts Options) string {
	o := opts.withDefaults()
	if user != o.TunnelUser || keyType != contract.Ed25519KeyType {
		return ""
	}
	key, err := contract.ParseEd25519PublicKey(keyB64)
	if err != nil || len(key.PublicKey) != contract.Ed25519PublicKeySize {
		return ""
	}
	// Server-side recomputed SHA256 fingerprint must equal %f from sshd.
	if key.Fingerprint != fp {
		return ""
	}

	// 1) Blacklist check FIRST (authoritative source: Registry.Blacklist in
	// registry.json, which is also projected to blacklist_fps.txt). It precedes
	// BOTH fleet enrollment and approved checks per "blacklist wins over all".
	store := registry.NewStore(o.Paths)
	store.Now = o.Now
	reg, exists, err := store.LoadRegistrySnapshot()
	if err != nil {
		// Corrupt/unreadable registry -> fail closed for everything.
		return ""
	}
	if exists {
		black := make(map[string]bool, len(reg.Blacklist))
		for _, b := range reg.Blacklist {
			black[b.Fingerprint] = true
		}
		if black[key.Fingerprint] {
			return ""
		}
	}

	// 2) Fleet enrollment key check (takes precedence over approved tunnel
	// matching so an enrollment key can never double as a tunnel key). Options
	// contain neither port-forwarding nor permitlisten; `restrict` disables
	// forwarding by default.
	cfg, cfgErr := registry.LoadConfigFile(o.Paths.Config)
	if cfgErr == nil {
		for _, rawEntry := range cfg.FleetPubkeys {
			if normalizeFleetBase64(rawEntry) == key.Base64 {
				return fmt.Sprintf("restrict,command=%q ssh-ed25519 %s", GateShellCommandEnroll, key.Base64)
			}
		}
	} else if !errors.Is(cfgErr, fs.ErrNotExist) {
		// Existing but corrupt/unreadable config.json -> fail closed entirely.
		return ""
	}

	// 3) Approved per-device key check against registry.json. Never trust alias
	// or raw strings inside key options; only regex-validated slot:2222 emitted.

	for _, d := range reg.Devices {
		if d.Fingerprint != key.Fingerprint {
			continue
		}
		if d.State != registry.StateApproved {
			continue
		}
		if !contract.IsValidSlot(d.Slot) || d.Port != contract.TunnelListenPort {
			continue
		}
		slotAddr, err := registry.SlotToAddr(d.Slot)
		if err != nil || !contract.IsValidSlotAddr(slotAddr) {
			continue
		}
		return fmt.Sprintf(
			"restrict,port-forwarding,permitlisten=\"%s\",command=\"revssh-gate get-slot %s\" ssh-ed25519 %s",
			slotAddr, slotAddr, key.Base64,
		)
	}
	return ""
}

// normalizeFleetBase64 accepts canonical bare base64 (%k form per contract) or
// a two-token "ssh-ed25519 <base64>" line, and returns canonical base64 only if
// it passes strict Ed25519 wire validation ("" otherwise — never matches).
func normalizeFleetBase64(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, contract.Ed25519KeyType+" ") {
		parts := strings.Fields(s)
		if len(parts) != 2 {
			return ""
		}
		s = parts[1]
	}
	k, err := contract.ParseEd25519PublicKey(s)
	if err != nil {
		return ""
	}
	return k.Base64
}

func runShell(args []string, o Options) int {
	// sshd runs external login shells as `shell -c "<forced command>"`; argv0 is
	// the shell path and args must be exactly [".../revssh-shell", "-c", cmd].
	if len(args) != 3 || args[1] != "-c" {
		fmt.Fprintln(o.Err, "revssh-shell: command denied")
		return contract.ExitError
	}

	switch {
	case args[2] == GateShellCommandEnroll:
		return runEnroll(o)

	default:
		if addr, ok := ParseGateGetSlotCommand(args[2]); ok {
			orig := o.Getenv("SSH_ORIGINAL_COMMAND")
			if orig == "" || orig == "get-slot" {
				// Static slot was bound by AKC at auth time; tunnel-r never needs
				// to read registry.json.
				fmt.Fprintln(o.Out, addr)
				return contract.ExitOK
			}
		}
		fmt.Fprintln(o.Err, "revssh-shell: command denied")
		return contract.ExitError
	}
}

func runEnroll(o Options) int {
	orig := o.Getenv("SSH_ORIGINAL_COMMAND")
	key, err := ParseEnrollCommand(orig)
	if err != nil {
		// Never echo raw untrusted SSH_ORIGINAL_COMMAND to stderr/logs.
		fmt.Fprintln(o.Err, "revssh-shell: invalid enroll command")
		return contract.ExitError
	}

	// P2-6 note (accepted boundary for this batch): in production config.json is
	// 0640 root:revssh-read, so tunnel-r cannot read it. Enroll then applies the
	// frozen contract defaults (rate 20/min, pending cap 100, TTL 86400s) without
	// loosening the file permission boundary.
	cfg, cfgErr := registry.LoadConfigFile(o.Paths.Config)
	if cfgErr != nil {
		cfg = registry.Config{}
	}

	store := registry.NewStore(o.Paths)
	store.Now = o.Now
	pe, _, err := store.Enroll(cfg, key)
	if err != nil {
		switch {
		case errors.Is(err, registry.ErrBlacklisted):
			fmt.Fprintln(o.Err, "revssh-shell: key is blacklisted")
		case errors.Is(err, registry.ErrRateLimited):
			fmt.Fprintln(o.Err, "revssh-shell: enrollment rate limit exceeded")
		case errors.Is(err, registry.ErrPendingCap):
			fmt.Fprintln(o.Err, "revssh-shell: pending capacity limit reached")
		default:
			fmt.Fprintln(o.Err, "revssh-shell: enrollment rejected")
		}
		return contract.ExitError
	}

	fmt.Fprintf(o.Out, "PENDING %s\n", pe.Fingerprint)
	return contract.ExitOK
}
