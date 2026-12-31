package registry

import "revssh/internal/contract"

// Default server-side cloud paths and SSH config locations (spec v0.1.0 §3.0.2,
// values frozen verbatim for P-5 zero regression).
const (
	DefaultConfigDir          = "/etc/revssh"
	DefaultConfigPath         = "/etc/revssh/config.json"
	DefaultRegistryDir        = "/var/lib/revssh"
	DefaultRegistryPath       = "/var/lib/revssh/registry.json"
	DefaultRegistryBackupPath = "/var/lib/revssh/registry.json.bak"
	DefaultRegistryLockPath   = "/var/lib/revssh/registry.lock"
	DefaultBlacklistPath      = "/var/lib/revssh/blacklist_fps.txt"
	DefaultPendingDir         = "/var/spool/revssh/pending"

	DefaultBinaryPath    = "/usr/local/bin/revssh"
	DefaultShellLinkPath = "/usr/local/libexec/revssh-shell"

	DefaultSSHConfigDir         = "~/.ssh"
	DefaultSSHConfigPath        = "~/.ssh/config"
	DefaultManagedSSHConfigDir  = "~/.ssh/config.d"
	DefaultManagedSSHConfigPath = "~/.ssh/config.d/revssh.conf"
)

// Server-side runtime identities and fixed ports.
const (
	TunnelUserName   = contract.TunnelUserName
	TunnelListenPort = contract.TunnelListenPort

	AuthUserName      = "revssh-auth"
	RevsshReadGroup   = "revssh-read"
	DefaultTargetPort = 22

	MinSlotIP = 1
	MaxSlotIP = 254
)

// Device/pending/blacklist states.
const (
	StateApproved    = "approved"
	StatePending     = "pending"
	StateBlacklisted = "blacklisted"
)

// Server-side quota and schema defaults.
const (
	DefaultEnrollmentRateLimitPerMin = 20
	DefaultPendingCap                = 100
	DefaultPendingTTLSeconds         = 86400 // 24h; overridable via Config.PendingTTLSeconds
	RegistrySchemaVersion            = 1
)

// Config is /etc/revssh/config.json.
//
// FleetPubkeys contains canonical OpenSSH Ed25519 public-key wire base64 blobs
// (the same form sshd passes as AuthorizedKeysCommand %k).
// All v0.1.0 fields and JSON tags are preserved verbatim; the environment
// override fields added in v0.2.0 are optional (omitempty) and fall back to
// exact v0.1.0 values when empty/zero.
type Config struct {
	FleetPubkeys              []string `json:"fleet_pubkeys"`
	EnrollmentRateLimitPerMin int      `json:"enrollment_rate_limit_per_min,omitempty"`
	PendingCap                int      `json:"pending_cap,omitempty"`
	PendingTTLSeconds         int      `json:"pending_ttl_seconds,omitempty"`

	// Optional v0.2.0 fields (all omitempty). SSHConfigPath / ManagedSSHConfigPath
	// are consumed by server CLI; TunnelUser / TunnelListenPort are reserved and
	// fail closed in LoadConfigFile unless omitted or equal to defaults.
	TunnelUser           string `json:"tunnel_user,omitempty"`
	TunnelListenPort     int    `json:"tunnel_listen_port,omitempty"`
	SSHConfigPath        string `json:"ssh_config_path,omitempty"`
	ManagedSSHConfigPath string `json:"managed_ssh_config_path,omitempty"`
}

// Device is one approved device entry in registry.json.
type Device struct {
	Alias        string   `json:"alias"`
	Fingerprint  string   `json:"fingerprint"`
	Pubkey       string   `json:"pubkey"`
	Slot         string   `json:"slot"`
	Port         int      `json:"port"`
	SSHUser      string   `json:"ssh_user,omitempty"`
	TargetPort   int      `json:"target_port"`
	IdentityFile string   `json:"identity_file,omitempty"`
	Tags         []string `json:"tags,omitempty"`
	State        string   `json:"state"`
	CreatedAt    string   `json:"created_at"`
	UpdatedAt    string   `json:"updated_at"`
	Note         string   `json:"note,omitempty"`
	// Kind is optional endpoint kind ("ssh" default when omitted, or "adb").
	// Keeping it omitempty preserves byte-identical JSON for legacy v0.1.0/v0.2.0
	// entries that have no kind field (RegistrySchemaVersion stays 1).
	Kind string `json:"kind,omitempty"`
}

// Registry is /var/lib/revssh/registry.json.
type Registry struct {
	Version   int              `json:"version"`
	UpdatedAt string           `json:"updated_at,omitempty"`
	Devices   []Device         `json:"devices"`
	Blacklist []BlacklistEntry `json:"blacklist,omitempty"`
}

// PendingEntry is one /var/spool/revssh/pending/<fingerprint_hex>.json file.
type PendingEntry struct {
	Fingerprint string `json:"fingerprint"`
	Pubkey      string `json:"pubkey"`
	State       string `json:"state"`
	CreatedAt   string `json:"created_at"`
	UpdatedAt   string `json:"updated_at"`
}

// BlacklistEntry represents one blacklisted fingerprint. On disk the spool
// file blacklist_fps.txt stores one SHA256 fingerprint per line.
type BlacklistEntry struct {
	Fingerprint   string `json:"fingerprint"`
	Alias         string `json:"alias,omitempty"`
	Reason        string `json:"reason,omitempty"`
	BlacklistedAt string `json:"blacklisted_at,omitempty"`
}
