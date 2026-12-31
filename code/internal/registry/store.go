package registry

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"revssh/internal/contract"
)

var (
	sshUserRe = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
	hex64Re   = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

// Paths bundles all on-disk storage locations for the server side.
type Paths struct {
	Config     string
	Registry   string
	Backup     string
	Lock       string
	Blacklist  string
	PendingDir string
}

// DefaultPaths returns the production cloud paths from registry defaults.
func DefaultPaths() Paths {
	return Paths{
		Config:     DefaultConfigPath,
		Registry:   DefaultRegistryPath,
		Backup:     DefaultRegistryBackupPath,
		Lock:       DefaultRegistryLockPath,
		Blacklist:  DefaultBlacklistPath,
		PendingDir: DefaultPendingDir,
	}
}

// Resolve fills zero-value fields so Backup/Lock track an overridden Registry
// path while production defaults stay exact.
func (p Paths) Resolve() Paths {
	def := DefaultPaths()
	if p.Registry == "" {
		p.Registry = def.Registry
	}
	if p.Config == "" {
		p.Config = def.Config
	}
	if p.Backup == "" {
		p.Backup = p.Registry + ".bak"
	}
	if p.Lock == "" {
		if strings.HasSuffix(p.Registry, ".json") {
			p.Lock = strings.TrimSuffix(p.Registry, ".json") + ".lock"
		} else {
			p.Lock = p.Registry + ".lock"
		}
	}
	if p.Blacklist == "" {
		if p.Registry != def.Registry {
			p.Blacklist = filepath.Join(filepath.Dir(p.Registry), "blacklist_fps.txt")
		} else {
			p.Blacklist = def.Blacklist
		}
	}
	if p.PendingDir == "" {
		if p.Registry != def.Registry {
			p.PendingDir = filepath.Join(filepath.Dir(p.Registry), "spool-pending")
		} else {
			p.PendingDir = def.PendingDir
		}
	}
	return p
}

// Store manages registry.json, blacklist_fps.txt and pending spool files.
type Store struct {
	Paths Paths
	Now   func() time.Time
}

func NewStore(paths Paths) *Store {
	return &Store{Paths: paths.Resolve(), Now: time.Now}
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Store) nowString() string {
	return s.now().UTC().Format(time.RFC3339)
}

// NewRegistry returns an empty versioned registry with non-nil slices.
func NewRegistry() Registry {
	return Registry{
		Version:   RegistrySchemaVersion,
		Devices:   make([]Device, 0),
		Blacklist: make([]BlacklistEntry, 0),
	}
}

// ConfigLimits applies contract defaults to non-positive config knobs.
func ConfigLimits(cfg Config) (ratePerMin, pendingCap, ttlSeconds int) {
	ratePerMin = cfg.EnrollmentRateLimitPerMin
	if ratePerMin <= 0 {
		ratePerMin = DefaultEnrollmentRateLimitPerMin
	}
	pendingCap = cfg.PendingCap
	if pendingCap <= 0 {
		pendingCap = DefaultPendingCap
	}
	ttlSeconds = cfg.PendingTTLSeconds
	if ttlSeconds <= 0 {
		ttlSeconds = DefaultPendingTTLSeconds
	}
	return
}

// LoadConfigFile reads and validates config.json. Missing or malformed files
// return an error so callers can fail closed (tunnel-r may skip NotExist).
func LoadConfigFile(path string) (Config, error) {
	var cfg Config
	raw, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("config JSON corrupt (%s): %w", path, err)
	}
	if cfg.FleetPubkeys == nil {
		cfg.FleetPubkeys = make([]string, 0)
	}
	// Do NOT fail whole config load on a malformed fleet_pubkeys string: a bad
	// extra entry simply never matches a verified candidate key in gate, while
	// an approved-device outage must not be caused by an unrelated stale entry.
	if cfg.EnrollmentRateLimitPerMin < 0 || cfg.PendingCap < 0 || cfg.PendingTTLSeconds < 0 {
		return cfg, errors.New("config rate/cap/ttl values must not be negative")
	}
	// tunnel_user and tunnel_listen_port are not yet wired into gate/wire
	// enforcement in v0.2.0; fail closed on non-default values instead of
	// silently accepting config that has no effect (P2-2 option a).
	if cfg.TunnelUser != "" && cfg.TunnelUser != contract.TunnelUserName {
		return cfg, fmt.Errorf("config tunnel_user %q is not supported in v0.2.0: wire protocol constant must be %q (or omitted)", cfg.TunnelUser, contract.TunnelUserName)
	}
	if cfg.TunnelListenPort != 0 && cfg.TunnelListenPort != contract.TunnelListenPort {
		return cfg, fmt.Errorf("config tunnel_listen_port %d is not supported in v0.2.0: wire protocol port must be %d (or omitted)", cfg.TunnelListenPort, contract.TunnelListenPort)
	}
	return cfg, nil
}

// ValidateSHA256Fingerprint strictly validates an OpenSSH SHA256 fingerprint:
// "SHA256:" followed by exactly 43 canonical unpadded standard-base64 characters
// decoding to 32 bytes (no '=' padding, no whitespace, no trailing junk).
func ValidateSHA256Fingerprint(fp string) error {
	if !strings.HasPrefix(fp, "SHA256:") {
		return fmt.Errorf("fingerprint %q missing SHA256: prefix", fp)
	}
	b64 := strings.TrimPrefix(fp, "SHA256:")
	if len(b64) != 43 || strings.Contains(b64, "=") {
		return fmt.Errorf("fingerprint %q must have 43 unpadded base64 chars", fp)
	}
	raw, err := base64.RawStdEncoding.DecodeString(b64)
	if err != nil || len(raw) != 32 {
		return fmt.Errorf("fingerprint %q does not decode to 32 bytes", fp)
	}
	if base64.RawStdEncoding.EncodeToString(raw) != b64 {
		return fmt.Errorf("fingerprint %q is not canonical base64", fp)
	}
	return nil
}

// ValidateDeviceFields validates the structural/config fields of a device using
// the exact rules shared by registry persistence and sshconfig rendering
// (pubkey/fingerprint crypto binding is checked in ValidateRegistry).
func ValidateDeviceFields(d Device) error {
	if err := ValidateAlias(d.Alias); err != nil {
		return err
	}
	if err := ValidateKind(d.Kind); err != nil {
		return fmt.Errorf("device %s: %w", d.Alias, err)
	}
	if !contract.IsValidSlot(d.Slot) {
		return fmt.Errorf("device %s invalid slot %q", d.Alias, d.Slot)
	}
	if d.Port != TunnelListenPort {
		return fmt.Errorf("device %s port must be %d (got %d)", d.Alias, TunnelListenPort, d.Port)
	}
	if d.TargetPort < 1 || d.TargetPort > 65535 {
		return fmt.Errorf("device %s invalid target_port %d", d.Alias, d.TargetPort)
	}
	if d.State != StateApproved {
		return fmt.Errorf("device %s invalid state %q (want approved)", d.Alias, d.State)
	}
	// SSHUser and IdentityFile are never required for any kind (kind=adb leaves
	// them empty; CLI rejects/clears them for adb). When present in raw JSON they
	// must still be syntactically clean so no control characters enter state.
	if d.SSHUser != "" && !sshUserRe.MatchString(d.SSHUser) {
		return fmt.Errorf("device %s invalid ssh_user %q", d.Alias, d.SSHUser)
	}
	if err := ValidateIdentityFile(d.IdentityFile); err != nil {
		return fmt.Errorf("device %s: %w", d.Alias, err)
	}
	for _, t := range d.Tags {
		if t == "" || hasControl(t) {
			return fmt.Errorf("device %s invalid tag %q", d.Alias, t)
		}
	}
	return nil
}

// ValidateRegistry performs strict structural and cross-field checks. Any
// corruption fails closed so writers never overwrite a broken file blindly.
func ValidateRegistry(reg *Registry) error {
	if reg == nil {
		return errors.New("registry is nil")
	}
	if reg.Version != RegistrySchemaVersion {
		return fmt.Errorf("unsupported registry version %d (want %d)", reg.Version, RegistrySchemaVersion)
	}
	seenAlias := make(map[string]bool, len(reg.Devices))
	seenFP := make(map[string]bool, len(reg.Devices))
	seenSlot := make(map[string]bool, len(reg.Devices))
	for i, d := range reg.Devices {
		if err := ValidateDeviceFields(d); err != nil {
			return fmt.Errorf("devices[%d]: %w", i, err)
		}
		key, err := contract.ParseEd25519PublicKey(d.Pubkey)
		if err != nil {
			return fmt.Errorf("devices[%d] (%s) pubkey invalid: %w", i, d.Alias, err)
		}
		if err := ValidateSHA256Fingerprint(d.Fingerprint); err != nil || key.Fingerprint != d.Fingerprint {
			return fmt.Errorf("devices[%d] (%s) fingerprint does not match pubkey / non-canonical", i, d.Alias)
		}
		la := strings.ToLower(d.Alias)
		if seenAlias[la] {
			return fmt.Errorf("duplicate device alias %q (case-insensitive)", d.Alias)
		}
		seenAlias[la] = true
		if seenFP[d.Fingerprint] {
			return fmt.Errorf("duplicate device fingerprint %s", d.Fingerprint)
		}
		seenFP[d.Fingerprint] = true
		if seenSlot[d.Slot] {
			return fmt.Errorf("duplicate device slot %s", d.Slot)
		}
		seenSlot[d.Slot] = true
	}
	seenBL := make(map[string]bool, len(reg.Blacklist))
	for i, b := range reg.Blacklist {
		if err := ValidateSHA256Fingerprint(b.Fingerprint); err != nil {
			return fmt.Errorf("blacklist[%d]: %w", i, err)
		}
		if seenBL[b.Fingerprint] {
			return fmt.Errorf("blacklist[%d] duplicate fingerprint %s", i, b.Fingerprint)
		}
		seenBL[b.Fingerprint] = true
	}
	return nil
}

// ValidateIdentityFile checks that an IdentityFile value cannot inject extra
// ssh_config directives or break option quoting.
func ValidateIdentityFile(s string) error {
	if s == "" {
		return nil
	}
	for _, r := range s {
		if r < 32 || r == 127 || r == '"' {
			return fmt.Errorf("identity_file contains forbidden control/quote character")
		}
	}
	return nil
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 32 || r == 127 {
			return true
		}
	}
	return false
}

func cloneRegistry(reg Registry) (Registry, error) {
	var out Registry
	raw, err := json.Marshal(reg)
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return out, err
	}
	return out, nil
}

func unmarshalRegistry(raw []byte) (Registry, error) {
	var reg Registry
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&reg); err != nil {
		return reg, fmt.Errorf("registry JSON corrupt: %w", err)
	}
	if dec.More() {
		return reg, errors.New("registry JSON has trailing data")
	}
	if err := ValidateRegistry(&reg); err != nil {
		return reg, fmt.Errorf("registry validation failed: %w", err)
	}
	if reg.Devices == nil {
		reg.Devices = make([]Device, 0)
	}
	if reg.Blacklist == nil {
		reg.Blacklist = make([]BlacklistEntry, 0)
	}
	return reg, nil
}

// LoadRegistrySnapshot reads registry.json without creating lock files or
// writing anything. It returns (emptyRegistry, false, nil) when absent, and a
// non-nil error on read/parse/validation failure (fail-closed).
func (s *Store) LoadRegistrySnapshot() (Registry, bool, error) {
	p := s.Paths.Resolve()
	raw, err := os.ReadFile(p.Registry)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return NewRegistry(), false, nil
		}
		return NewRegistry(), false, fmt.Errorf("read registry %s: %w", p.Registry, err)
	}
	reg, err := unmarshalRegistry(raw)
	if err != nil {
		return NewRegistry(), true, fmt.Errorf("load registry %s: %w", p.Registry, err)
	}
	return reg, true, nil
}

// Update runs fn under the exclusive fixed .lock file lock (no post-commit hook).
func (s *Store) Update(fn func(reg *Registry) (bool, error)) error {
	return s.UpdateAtomic(fn, nil, true)
}

// UpdateAtomic executes fn, registry persistence, and an optional post-write
// syncAfter hook (e.g. managed SSH config SyncManaged) ALL inside the SAME
// exclusive .lock critical section, so concurrent writers cannot overwrite a
// freshly rendered fragment with a stale snapshot.
//
// On commit it snapshots prior file bytes first. If registry/blacklist/bak write
// fails midway, or syncAfter fails while rollbackOnSyncErr is true, it restores
// the exact prior bytes (or removes files created by this attempt) under the
// same lock and checks every rollback error (joining errors on rollback failure
// so rollback failure is never silently swallowed).
// When rollbackOnSyncErr is false (security revocation), syncAfter errors are
// still returned (non-zero to caller) WITHOUT rolling back the committed
// security state in registry/blacklist.
func (s *Store) UpdateAtomic(fn func(reg *Registry) (bool, error), syncAfter func(reg *Registry) error, rollbackOnSyncErr bool) error {
	p := s.Paths.Resolve()
	if err := os.MkdirAll(filepath.Dir(p.Registry), 0750); err != nil {
		return fmt.Errorf("ensure registry dir: %w", err)
	}
	release, err := lockFileExclusive(p.Lock, 0600, 5*time.Second)
	if err != nil {
		return err
	}
	defer func() { _ = release() }()

	oldRaw, readErr := os.ReadFile(p.Registry)
	existed := readErr == nil
	oldRegMode := fs.FileMode(0640)
	var cur Registry
	switch {
	case existed:
		cur, err = unmarshalRegistry(oldRaw)
		if err != nil {
			return fmt.Errorf("refusing to modify corrupt registry (original left untouched): %w", err)
		}
		if st, serr := os.Stat(p.Registry); serr == nil {
			oldRegMode = st.Mode().Perm()
		}
	case errors.Is(readErr, fs.ErrNotExist):
		cur = NewRegistry()
	default:
		return fmt.Errorf("read existing registry: %w", readErr)
	}

	// Snapshot other mutable files for exact rollback if needed later.
	oldBakRaw, oldBakExists := readOptionalSnapshot(p.Backup)
	oldBLRaw, oldBLExists := readOptionalSnapshot(p.Blacklist)

	work, err := cloneRegistry(cur)
	if err != nil {
		return err
	}
	changed, err := fn(&work)
	if err != nil {
		return err
	}
	if !changed {
		return nil
	}
	work.Version = RegistrySchemaVersion
	work.UpdatedAt = s.nowString()
	if work.Devices == nil {
		work.Devices = make([]Device, 0)
	}
	if work.Blacklist == nil {
		work.Blacklist = make([]BlacklistEntry, 0)
	}
	if err := ValidateRegistry(&work); err != nil {
		return fmt.Errorf("refusing to persist invalid registry: %w", err)
	}

	out, err := json.MarshalIndent(work, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal registry: %w", err)
	}
	out = append(out, '\n')

	rollbackAll := func() error {
		var rbErrs []error
		if rerr := restoreOptionalSnapshot(p.Registry, oldRaw, existed, oldRegMode, true); rerr != nil {
			rbErrs = append(rbErrs, fmt.Errorf("rollback registry.json: %w", rerr))
		}
		if rerr := restoreOptionalSnapshot(p.Backup, oldBakRaw, oldBakExists, 0600, false); rerr != nil {
			rbErrs = append(rbErrs, fmt.Errorf("rollback .bak: %w", rerr))
		}
		if rerr := restoreOptionalSnapshot(p.Blacklist, oldBLRaw, oldBLExists, 0640, true); rerr != nil {
			rbErrs = append(rbErrs, fmt.Errorf("rollback blacklist_fps.txt: %w", rerr))
		}
		if len(rbErrs) > 0 {
			return errors.Join(rbErrs...)
		}
		return nil
	}

	if err := s.syncBlacklistFileLocked(p, work.Blacklist); err != nil {
		// syncBlacklistFileLocked is atomic per-file, but earlier steps may have
		// touched it if retried; attempt best-effort restore and join errors.
		if rbErr := restoreOptionalSnapshot(p.Blacklist, oldBLRaw, oldBLExists, 0640, true); rbErr != nil {
			return errors.Join(err, fmt.Errorf("rollback blacklist: %w", rbErr))
		}
		return err
	}
	if existed {
		if err := writeFileAtomic(p.Backup, oldRaw, atomicOpts{
			mode:          0600,
			preserveMode:  false,
			preserveOwner: false,
		}); err != nil {
			if rbErr := rollbackAll(); rbErr != nil {
				return errors.Join(fmt.Errorf("write registry backup: %w", err), rbErr)
			}
			return fmt.Errorf("write registry backup: %w", err)
		}
	}
	if err := writeFileAtomic(p.Registry, out, atomicOpts{
		mode:          0640,
		preserveMode:  false,
		preserveOwner: true,
		defaultGroup:  RevsshReadGroup,
	}); err != nil {
		if rbErr := rollbackAll(); rbErr != nil {
			return errors.Join(fmt.Errorf("write registry: %w", err), rbErr)
		}
		return fmt.Errorf("write registry: %w", err)
	}

	if syncAfter != nil {
		if serr := syncAfter(&work); serr != nil {
			if rollbackOnSyncErr {
				if rbErr := rollbackAll(); rbErr != nil {
					return errors.Join(serr, fmt.Errorf("POST-COMMIT ROLLBACK FAILED (manual sync-config/doctor required): %w", rbErr))
				}
			}
			return serr
		}
	}
	return nil
}

func readOptionalSnapshot(path string) ([]byte, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	return raw, true
}

func restoreOptionalSnapshot(path string, data []byte, existedBefore bool, mode fs.FileMode, preserveOwner bool) error {
	if !existedBefore {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	return writeFileAtomic(path, data, atomicOpts{
		mode:          mode,
		preserveMode:  false,
		preserveOwner: preserveOwner,
	})
}

// syncBlacklistFileLocked writes blacklist_fps.txt as a full projection of the
// single authoritative source Registry.Blacklist (no merge with stale file lines).
func (s *Store) syncBlacklistFileLocked(p Paths, entries []BlacklistEntry) error {
	fps := make([]string, 0, len(entries))
	for _, e := range entries {
		if err := ValidateSHA256Fingerprint(e.Fingerprint); err != nil {
			return err
		}
		fps = append(fps, e.Fingerprint)
	}
	return WriteBlacklistSet(p.Blacklist, fps)
}

// ReadBlacklistSet reads blacklist_fps.txt (one SHA256:... fingerprint per line).
// Missing file yields an empty non-nil map; other read errors are returned so
// callers fail closed instead of ignoring a blacklist they could not read.
func ReadBlacklistSet(path string) (map[string]bool, error) {
	out := make(map[string]bool)
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return out, nil
		}
		return nil, fmt.Errorf("read blacklist %s: %w", path, err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out[line] = true
	}
	return out, nil
}

// WriteBlacklistSet atomically writes sorted fingerprints to blacklist_fps.txt
// with mode 0640 (group tunnel-r for new files on POSIX).
func WriteBlacklistSet(path string, fps []string) error {
	sorted := append([]string(nil), fps...)
	sort.Strings(sorted)
	uniq := make([]string, 0, len(sorted))
	for i, fp := range sorted {
		if fp == "" {
			continue
		}
		if i == 0 || fp != sorted[i-1] {
			uniq = append(uniq, fp)
		}
	}
	var buf strings.Builder
	for _, fp := range uniq {
		buf.WriteString(fp)
		buf.WriteByte('\n')
	}
	return writeFileAtomic(path, []byte(buf.String()), atomicOpts{
		mode:          0640,
		preserveMode:  false,
		preserveOwner: true,
		defaultGroup:  TunnelUserName,
	})
}

// ResolveFingerprintHex converts a "SHA256:<raw-b64>" fingerprint or a 64-char
// hex string into canonical lowercase hex (for spool filenames).
func ResolveFingerprintHex(s string) (string, error) {
	if strings.HasPrefix(s, "SHA256:") {
		b64 := strings.TrimPrefix(s, "SHA256:")
		raw, err := base64.RawStdEncoding.DecodeString(b64)
		if err != nil || len(raw) != 32 {
			return "", fmt.Errorf("invalid SHA256 fingerprint %q", s)
		}
		return hex.EncodeToString(raw), nil
	}
	if hex64Re.MatchString(s) {
		return strings.ToLower(s), nil
	}
	return "", fmt.Errorf("invalid fingerprint %q: expected SHA256:<base64> or 64-char hex", s)
}

// AllocateSlot validates a requested slot or assigns the smallest free
// 127.0.1.1..254 not used by other devices.
func AllocateSlot(devices []Device, requested string, excludeAlias string) (string, error) {
	used := make(map[string]bool, len(devices))
	for _, d := range devices {
		if excludeAlias != "" && strings.EqualFold(d.Alias, excludeAlias) {
			continue
		}
		used[d.Slot] = true
	}
	if requested != "" {
		if err := ValidateSlot(requested); err != nil {
			return "", err
		}
		if used[requested] {
			return "", fmt.Errorf("slot %s is already assigned to another device", requested)
		}
		return requested, nil
	}
	for i := MinSlotIP; i <= MaxSlotIP; i++ {
		cand := fmt.Sprintf("127.0.1.%d", i)
		if !used[cand] {
			return cand, nil
		}
	}
	return "", errors.New("no free slot available in 127.0.1.1..254")
}
