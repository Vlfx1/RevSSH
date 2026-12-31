package sshconfig

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"revssh/internal/registry"
)

// HeaderLine marks the managed fragment so humans never hand-edit it.
const HeaderLine = "# Managed by revssh, DO NOT EDIT"

// Render produces the deterministic managed SSH config fragment:
// LF-only, no BOM, devices sorted by alias, exact spec §3.0.4 layout.
func Render(devices []registry.Device) ([]byte, error) {
	approved := make([]registry.Device, 0, len(devices))
	for _, d := range devices {
		if d.State != registry.StateApproved {
			continue
		}
		// Non-SSH endpoints (e.g. kind=adb reverse-tunnelled adbd) must never be
		// rendered into ssh_config where `ssh <alias>` would be misdirected.
		if registry.EffectiveKind(d.Kind) != registry.KindSSH {
			continue
		}
		if err := validateDeviceForRender(d); err != nil {
			return nil, err
		}
		approved = append(approved, d)
	}
	sort.Slice(approved, func(i, j int) bool {
		return approved[i].Alias < approved[j].Alias
	})

	var b strings.Builder
	b.WriteString(HeaderLine)
	b.WriteByte('\n')
	for _, d := range approved {
		b.WriteString("Host ")
		b.WriteString(d.Alias)
		b.WriteByte('\n')
		b.WriteString("    HostName ")
		b.WriteString(d.Slot)
		b.WriteByte('\n')
		b.WriteString("    Port 2222\n")
		b.WriteString("    HostKeyAlias revssh-")
		b.WriteString(d.Alias)
		b.WriteByte('\n')
		b.WriteString("    StrictHostKeyChecking accept-new\n")
		b.WriteString("    ServerAliveInterval 30\n")
		b.WriteString("    ConnectTimeout 5\n")
		if d.SSHUser != "" {
			b.WriteString("    User ")
			b.WriteString(d.SSHUser)
			b.WriteByte('\n')
		}
		if d.IdentityFile != "" {
			b.WriteString("    IdentityFile ")
			if strings.ContainsAny(d.IdentityFile, " \t") {
				b.WriteString("\"")
				b.WriteString(d.IdentityFile)
				b.WriteString("\"")
			} else {
				b.WriteString(d.IdentityFile)
			}
			b.WriteByte('\n')
		}
	}
	out := []byte(b.String())
	if bytes.Contains(out, []byte("\r")) || bytes.HasPrefix(out, []byte{0xEF, 0xBB, 0xBF}) {
		return nil, fmt.Errorf("internal error: non-LF or BOM byte in rendered config")
	}
	return out, nil
}

// validateDeviceForRender delegates to registry.ValidateDeviceFields so
// sshconfig and store.go share one strict field-validation rule set.
func validateDeviceForRender(d registry.Device) error {
	return registry.ValidateDeviceFields(d)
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

func stripQuotes(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

func resolveIncludePattern(mainPath, pattern string) string {
	p := stripQuotes(pattern)
	p = expandHome(p)
	isAbs := filepath.IsAbs(p) || strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\\`) || (len(p) >= 2 && p[1] == ':')
	if !isAbs {
		p = filepath.Join(filepath.Dir(mainPath), p)
	}
	return filepath.Clean(p)
}

// HasInclude reports whether an active (non-commented) Include directive in
// mainContent would include managedPath (supports exact paths and globs).
func HasInclude(mainPath, managedPath string, mainContent []byte) bool {
	managedAbs, err := filepath.Abs(expandHome(managedPath))
	if err != nil {
		managedAbs = filepath.Clean(expandHome(managedPath))
	}
	lines := strings.Split(string(mainContent), "\n")
	for _, rawLine := range lines {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.EqualFold(fields[0], "Include") {
			continue
		}
		for _, pat := range fields[1:] {
			if strings.HasPrefix(pat, "#") {
				break
			}
			resolved := resolveIncludePattern(mainPath, pat)
			absResolved, err := filepath.Abs(resolved)
			if err == nil {
				resolved = absResolved
			}
			if filepath.Clean(resolved) == managedAbs {
				return true
			}
			if strings.ContainsAny(resolved, "*?[") {
				if ok, err := filepath.Match(resolved, managedAbs); err == nil && ok {
					return true
				}
			}
		}
	}
	return false
}

// Preflight checks that mainPath exists and includes managedPath, and renders
// the fragment in memory, without writing or modifying any file.
func Preflight(mainPath, managedPath string, devices []registry.Device) (rendered []byte, warnings []string, err error) {
	mainPath = expandHome(mainPath)
	managedPath = expandHome(managedPath)
	raw, err := os.ReadFile(mainPath)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot read main SSH config %s: %w (main file is never auto-modified; verify --ssh-config)", mainPath, err)
	}
	if !HasInclude(mainPath, managedPath, raw) {
		return nil, nil, fmt.Errorf("main SSH config %s lacks an active Include for %s (add e.g. 'Include ~/.ssh/config.d/revssh.conf' to the top of %s once; refusing to modify it or write managed fragment)", mainPath, managedPath, mainPath)
	}
	rendered, err = Render(devices)
	if err != nil {
		return nil, nil, fmt.Errorf("render managed SSH config failed: %w", err)
	}
	warnings = findHostConflicts(mainPath, raw, devices)
	return rendered, warnings, nil
}

func findHostConflicts(mainPath string, raw []byte, devices []registry.Device) []string {
	aliases := make(map[string]bool, len(devices))
	for _, d := range devices {
		if d.State == registry.StateApproved && registry.EffectiveKind(d.Kind) == registry.KindSSH {
			aliases[strings.ToLower(d.Alias)] = true
		}
	}
	warnings := make([]string, 0)
	seen := make(map[string]bool)
	for _, rawLine := range strings.Split(string(raw), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.EqualFold(fields[0], "Host") {
			continue
		}
		for _, tok := range fields[1:] {
			tok = strings.Trim(stripQuotes(tok), ",")
			lt := strings.ToLower(tok)
			if aliases[lt] && !strings.ContainsAny(tok, "*?") && !seen[lt] {
				seen[lt] = true
				warnings = append(warnings, fmt.Sprintf("device alias %q conflicts with a Host entry in main SSH config %s (verify Host order / semantics via ssh -G)", tok, mainPath))
			}
		}
	}
	sort.Strings(warnings)
	return warnings
}

// SyncManaged validates main config Include + conflict warnings, renders in
// memory, then atomically writes managedPath preserving existing permissions
// (default 0644 for a new file). On any preflight/render failure managedPath
// is left byte-for-byte untouched.
func SyncManaged(mainPath, managedPath string, devices []registry.Device) (warnings []string, err error) {
	rendered, warnings, err := Preflight(mainPath, managedPath, devices)
	if err != nil {
		return nil, err
	}
	if err := writeManagedAtomic(expandHome(managedPath), rendered); err != nil {
		return warnings, err
	}
	return warnings, nil
}

func writeManagedAtomic(target string, data []byte) error {
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("ensure managed config dir %s: %w", dir, err)
	}
	mode := fs.FileMode(0644)
	if st, err := os.Stat(target); err == nil {
		mode = st.Mode().Perm()
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat managed config %s: %w", target, err)
	}
	var rb [6]byte
	_, _ = rand.Read(rb[:])
	tmpPath := filepath.Join(dir, fmt.Sprintf(".%s.%s.tmp", filepath.Base(target), hex.EncodeToString(rb[:])))
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("create managed temp file: %w", err)
	}
	fail := func(cause error) error {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return cause
	}
	if _, err := f.Write(data); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Chmod(mode); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, target); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("atomic rename managed config: %w", err)
	}
	if runtime.GOOS != "windows" {
		if d, err := os.Open(dir); err == nil {
			_ = d.Sync()
			_ = d.Close()
		}
	}
	return nil
}
