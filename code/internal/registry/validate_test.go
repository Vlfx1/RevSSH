package registry

import (
	"testing"

	"revssh/internal/contract"
)

func TestValidateAlias(t *testing.T) {
	valid := []string{
		"a", "A", "0", "pc", "pc-01", "pc_01", "pc.01", "abc",
		"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01", // 64 chars
	}
	for _, s := range valid {
		if !IsValidAlias(s) {
			t.Errorf("IsValidAlias(%q) = false, want true", s)
		}
		if err := ValidateAlias(s); err != nil {
			t.Errorf("ValidateAlias(%q) error = %v", s, err)
		}
	}
	invalid := []string{
		"", ".pc", "-pc", "_pc", "pc 01", "pc/01", "pc\n", "pc\r\n", "pc\t",
		"pc:01", "pc@01", "电脑",
		"a0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01", // 65 chars
		"pc;rm -rf /",
	}
	for _, s := range invalid {
		if IsValidAlias(s) {
			t.Errorf("IsValidAlias(%q) = true, want false", s)
		}
		if err := ValidateAlias(s); err == nil {
			t.Errorf("ValidateAlias(%q) = nil, want error", s)
		}
	}
}

func TestValidateSlotAndAddr(t *testing.T) {
	validSlots := []string{
		"127.0.1.1", "127.0.1.2", "127.0.1.9", "127.0.1.10", "127.0.1.99",
		"127.0.1.100", "127.0.1.249", "127.0.1.250", "127.0.1.254",
	}
	for _, s := range validSlots {
		if !contract.IsValidSlot(s) {
			t.Errorf("contract.IsValidSlot(%q) = false", s)
		}
		if err := ValidateSlot(s); err != nil {
			t.Errorf("ValidateSlot(%q) = %v", s, err)
		}
		addr, err := SlotToAddr(s)
		if err != nil {
			t.Errorf("SlotToAddr(%q) = %v", s, err)
			continue
		}
		if err := ValidateSlotAddr(addr); err != nil || !contract.IsValidSlotAddr(addr) {
			t.Errorf("slot addr %q invalid: %v", addr, err)
		}
		got, err := SlotFromAddr(addr)
		if err != nil || got != s {
			t.Errorf("SlotFromAddr(%q) = %q, %v; want %q", addr, got, err, s)
		}
	}

	invalidSlots := []string{
		"", "127.0.1.0", "127.0.1.255", "127.0.1.256", "127.0.0.1", "127.0.2.1",
		"127.0.1.01", "127.0.1.1:2222", "127.0.1.1 ", "127.0.1.1\n", "127.0.1.1:22",
		"localhost", "0.0.0.0", "::1", "127.0.1.-1",
	}
	for _, s := range invalidSlots {
		if contract.IsValidSlot(s) {
			t.Errorf("contract.IsValidSlot(%q) = true, want false", s)
		}
		if err := ValidateSlot(s); err == nil {
			t.Errorf("ValidateSlot(%q) = nil", s)
		}
		if _, err := SlotToAddr(s); err == nil {
			t.Errorf("SlotToAddr(%q) = nil error", s)
		}
	}

	invalidAddrs := []string{
		"", "127.0.1.1", "127.0.1.1:2223", "127.0.1.1:22", "127.0.1.1:2222 ",
		"127.0.1.1:2222\n", "127.0.1.0:2222", "127.0.1.255:2222", "127.0.0.1:2222",
		"127.0.1.1:02222", "::1:2222",
	}
	for _, s := range invalidAddrs {
		if contract.IsValidSlotAddr(s) {
			t.Errorf("contract.IsValidSlotAddr(%q) = true, want false", s)
		}
		if err := ValidateSlotAddr(s); err == nil {
			t.Errorf("ValidateSlotAddr(%q) = nil", s)
		}
		if _, err := SlotFromAddr(s); err == nil {
			t.Errorf("SlotFromAddr(%q) = nil", s)
		}
	}
}
