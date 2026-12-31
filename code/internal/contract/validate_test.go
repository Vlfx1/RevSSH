package contract

import "testing"

func TestExitAndWireConstantsFrozen(t *testing.T) {
	if ExitOK != 0 || ExitError != 1 || ExitUsage != 2 {
		t.Fatalf("exit codes = %d/%d/%d, want 0/1/2", ExitOK, ExitError, ExitUsage)
	}
	if TunnelUserName != "tunnel-r" || TunnelListenPort != 2222 {
		t.Fatalf("wire identity constants = %q/%d, want tunnel-r/2222", TunnelUserName, TunnelListenPort)
	}
	if Ed25519KeyType != "ssh-ed25519" || Ed25519PublicKeySize != 32 || Ed25519WireSize != 51 {
		t.Fatalf("ed25519 constants unexpected: %q/%d/%d", Ed25519KeyType, Ed25519PublicKeySize, Ed25519WireSize)
	}
}

func TestIsValidSlotSharedContract(t *testing.T) {
	validSlots := []string{
		"127.0.1.1", "127.0.1.2", "127.0.1.9", "127.0.1.10", "127.0.1.99",
		"127.0.1.100", "127.0.1.249", "127.0.1.250", "127.0.1.254",
	}
	for _, s := range validSlots {
		if !IsValidSlot(s) {
			t.Errorf("IsValidSlot(%q) = false, want true", s)
		}
		addr := s + ":2222"
		if !IsValidSlotAddr(addr) {
			t.Errorf("IsValidSlotAddr(%q) = false, want true", addr)
		}
	}
	invalidSlots := []string{
		"", "127.0.1.0", "127.0.1.255", "127.0.1.256", "127.0.0.1", "127.0.2.1",
		"127.0.1.01", "127.0.1.1:2222", "127.0.1.1 ", "127.0.1.1\n", "127.0.1.1:22",
		"localhost", "0.0.0.0", "::1", "127.0.1.-1",
	}
	for _, s := range invalidSlots {
		if IsValidSlot(s) {
			t.Errorf("IsValidSlot(%q) = true, want false", s)
		}
	}
	invalidAddrs := []string{
		"", "127.0.1.1", "127.0.1.1:2223", "127.0.1.1:22", "127.0.1.1:2222 ",
		"127.0.1.1:2222\n", "127.0.1.0:2222", "127.0.1.255:2222", "127.0.0.1:2222",
		"127.0.1.1:02222", "::1:2222",
	}
	for _, s := range invalidAddrs {
		if IsValidSlotAddr(s) {
			t.Errorf("IsValidSlotAddr(%q) = true, want false", s)
		}
	}
}
