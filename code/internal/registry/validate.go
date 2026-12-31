package registry

import (
	"fmt"
	"regexp"
	"strings"

	"revssh/internal/contract"
)

var (
	aliasRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
)

// IsValidAlias reports whether s is a valid device alias:
// ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$.
func IsValidAlias(s string) bool {
	return aliasRe.MatchString(s)
}

// ValidateAlias returns a descriptive error when s is not a valid alias.
func ValidateAlias(s string) error {
	if !IsValidAlias(s) {
		return fmt.Errorf("invalid alias %q: must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$", s)
	}
	return nil
}

// ValidateSlot returns a descriptive error when s is not a canonical slot.
func ValidateSlot(s string) error {
	if !contract.IsValidSlot(s) {
		return fmt.Errorf("invalid slot %q: must be 127.0.1.1..254", s)
	}
	return nil
}

// ValidateSlotAddr returns a descriptive error when s is not "slot:2222".
func ValidateSlotAddr(s string) error {
	if !contract.IsValidSlotAddr(s) {
		return fmt.Errorf("invalid slot address %q: must be 127.0.1.1..254:2222", s)
	}
	return nil
}

// SlotToAddr converts a canonical slot to "<slot>:2222".
func SlotToAddr(slot string) (string, error) {
	if err := ValidateSlot(slot); err != nil {
		return "", err
	}
	return slot + ":2222", nil
}

// SlotFromAddr extracts and validates the canonical slot from "<slot>:2222".
func SlotFromAddr(addr string) (string, error) {
	if err := ValidateSlotAddr(addr); err != nil {
		return "", err
	}
	return strings.TrimSuffix(addr, ":2222"), nil
}
