package gate

import (
	"fmt"
	"regexp"
	"strings"

	"revssh/internal/contract"
)

const (
	// GateShellCommandEnroll is the only forced command that enrolls a key.
	GateShellCommandEnroll = "revssh-gate enroll"
	// GateShellGetSlotPrefix prefixes the static per-key get-slot command.
	GateShellGetSlotPrefix = "revssh-gate get-slot "
)

var (
	gateGetSlotRe = regexp.MustCompile(`^revssh-gate get-slot (127\.0\.1\.([1-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4]):2222)$`)
)

// ParseGateGetSlotCommand strictly matches the static key-bound gate command
// "revssh-gate get-slot 127.0.1.N:2222" and returns the full slot address.
func ParseGateGetSlotCommand(cmd string) (string, bool) {
	m := gateGetSlotRe.FindStringSubmatch(cmd)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// ParseEnrollCommand strictly parses SSH_ORIGINAL_COMMAND for enrollment:
//
//	enroll ssh-ed25519 <base64>
//
// It requires exactly three tokens separated by single ASCII spaces and
// rejects options prefixes, comments, extra tokens, tabs/newlines and keys
// that are not canonical Ed25519 wire blobs.
func ParseEnrollCommand(cmd string) (contract.Ed25519PublicKey, error) {
	var zero contract.Ed25519PublicKey
	if cmd == "" {
		return zero, fmt.Errorf("empty enroll command")
	}
	if strings.ContainsAny(cmd, "\r\n\t") {
		return zero, fmt.Errorf("invalid control character in enroll command")
	}
	parts := strings.Split(cmd, " ")
	if len(parts) != 3 {
		return zero, fmt.Errorf("enroll command must have exactly 3 space-separated tokens (got %d)", len(parts))
	}
	if parts[0] != "enroll" {
		return zero, fmt.Errorf("enroll command must start with %q", "enroll")
	}
	if parts[1] != contract.Ed25519KeyType {
		return zero, fmt.Errorf("enroll key type must be %q (got %q)", contract.Ed25519KeyType, parts[1])
	}
	key, err := contract.ParseEd25519PublicKey(parts[2])
	if err != nil {
		return zero, fmt.Errorf("invalid enroll public key: %w", err)
	}
	return key, nil
}
