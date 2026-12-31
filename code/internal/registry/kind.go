package registry

import "fmt"

// Device endpoint kinds. Kind is pure server-side registry metadata; the
// reverse-tunnel wire protocol, AKC permitlisten and get-slot remain unchanged.
const (
	KindSSH = "ssh"
	KindADB = "adb"

	// DefaultTargetPortADB is the default device-local target_port metadata
	// assigned by `revssh approve --kind adb` when --target-port is not given.
	// The cloud-side endpoint address is still always <slot>:2222.
	DefaultTargetPortADB = 5555
)

// EffectiveKind normalizes an omitted Kind ("") to KindSSH. Any other non-empty
// value is returned unchanged so callers never silently coerce an invalid kind
// into ssh; use ValidateKind to reject invalid values fail-closed.
func EffectiveKind(kind string) string {
	if kind == "" {
		return KindSSH
	}
	return kind
}

// ValidateKind enforces the closed set of accepted Kind values: "" (legacy
// on-disk omitted field), KindSSH or KindADB. Matching is case-sensitive so
// variants such as "ADB", "SSH" or arbitrary values fail closed.
func ValidateKind(kind string) error {
	switch kind {
	case "", KindSSH, KindADB:
		return nil
	default:
		return fmt.Errorf("invalid device kind %q (want %q, %q or omitted)", kind, KindSSH, KindADB)
	}
}
