package gate

import (
	"bytes"
	"revssh/internal/registry"
	"testing"

	"revssh/internal/contract"
)

func TestAKCBlacklistPrecedesFleetAndApproved(t *testing.T) {
	f := newGateFixture(t)
	// Put the FLEET key itself into Registry.Blacklist -> even fleet enroll line must be denied!
	if err := f.st.Update(func(r *registry.Registry) (bool, error) {
		r.Blacklist = append(r.Blacklist, registry.BlacklistEntry{Fingerprint: f.fleet.Fingerprint})
		return true, nil
	}); err != nil {
		t.Fatal(err)
	}
	if got := EvaluateAKC("tunnel-r", f.fleet.Fingerprint, "ssh-ed25519", f.fleet.Base64, f.opts); got != "" {
		t.Fatalf("blacklisted fleet key still received fleet enroll line: %s", got)
	}
	var outBuf bytes.Buffer
	o := f.opts
	o.Out = &outBuf
	code := RunGateWithOptions(GateAKC, []string{"revssh", "akc", "tunnel-r", f.fleet.Fingerprint, contract.Ed25519KeyType, f.fleet.Base64}, o)
	if code != 0 || outBuf.Len() != 0 {
		t.Fatalf("blacklisted fleet via runner got code=%d out=%q", code, outBuf.String())
	}

	// Approved device blacklisted also denied (already covered, cross-check together).
	if err := f.st.Update(func(r *registry.Registry) (bool, error) {
		r.Blacklist = append(r.Blacklist, registry.BlacklistEntry{Fingerprint: f.devA.Fingerprint})
		return true, nil
	}); err != nil {
		t.Fatal(err)
	}
	if got := EvaluateAKC("tunnel-r", f.devA.Fingerprint, "ssh-ed25519", f.devA.Base64, f.opts); got != "" {
		t.Fatalf("blacklisted device got AKC line: %s", got)
	}
}
