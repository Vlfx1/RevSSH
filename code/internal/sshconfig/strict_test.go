package sshconfig

import (
	"revssh/internal/registry"
	"testing"
)

func TestRenderSharesStrictRegistryFieldRules(t *testing.T) {
	base := registry.Device{
		Alias: "pc", Slot: "127.0.1.1", Port: 2222, TargetPort: 22,
		SSHUser: "valid_user", State: registry.StateApproved,
	}
	// TargetPort 0, control char in Tags, ssh_user with shell punctuation -> all
	// must now be rejected consistently with store.go ValidateDeviceFields.
	cases := []registry.Device{
		func() registry.Device { d := base; d.TargetPort = 0; return d }(),
		func() registry.Device { d := base; d.Tags = []string{"ok\nbad"}; return d }(),
		func() registry.Device { d := base; d.SSHUser = "user;id"; return d }(),
		func() registry.Device { d := base; d.Port = 2223; return d }(),
	}
	for i, d := range cases {
		if out, err := Render([]registry.Device{d}); err == nil {
			t.Fatalf("case %d: strict field rule not shared with store.go, rendered:\n%s", i, out)
		}
	}
}
