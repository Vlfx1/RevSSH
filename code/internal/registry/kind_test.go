package registry

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"revssh/internal/contract"
)

func kindTestKey(t *testing.T) contract.Ed25519PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blob := make([]byte, 0, contract.Ed25519WireSize)
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(contract.Ed25519KeyType)))
	blob = append(blob, n[:]...)
	blob = append(blob, contract.Ed25519KeyType...)
	binary.BigEndian.PutUint32(n[:], uint32(len(pub)))
	blob = append(blob, n[:]...)
	blob = append(blob, pub...)
	k, err := contract.ParseEd25519PublicKey(base64.StdEncoding.EncodeToString(blob))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func kindTestDevice(t *testing.T, alias, slot, kind string) Device {
	t.Helper()
	k := kindTestKey(t)
	return Device{
		Alias: alias, Fingerprint: k.Fingerprint, Pubkey: k.Base64,
		Slot: slot, Port: TunnelListenPort, TargetPort: 22,
		State: StateApproved, CreatedAt: "2026-12-29T00:00:00Z", UpdatedAt: "2026-12-29T00:00:00Z",
		Kind: kind,
	}
}

func TestKindEffectiveKindAndConstants(t *testing.T) {
	if KindSSH != "ssh" || KindADB != "adb" || DefaultTargetPortADB != 5555 || DefaultTargetPort != 22 {
		t.Fatalf("unexpected kind/port constants: %q %q %d %d", KindSSH, KindADB, DefaultTargetPortADB, DefaultTargetPort)
	}
	if RegistrySchemaVersion != 1 {
		t.Fatalf("RegistrySchemaVersion changed to %d, want 1", RegistrySchemaVersion)
	}
	cases := map[string]string{
		"":     KindSSH,
		"ssh":  KindSSH,
		"adb":  KindADB,
		"ADB":  "ADB",  // never silently coerced; ValidateKind rejects it
		"http": "http", // unknown non-empty preserved so ValidateKind/validation catches it
	}
	for in, want := range cases {
		if got := EffectiveKind(in); got != want {
			t.Fatalf("EffectiveKind(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestValidateKindClosedSetCaseSensitive(t *testing.T) {
	for _, okVal := range []string{"", "ssh", "adb"} {
		if err := ValidateKind(okVal); err != nil {
			t.Fatalf("ValidateKind(%q) unexpectedly failed: %v", okVal, err)
		}
	}
	bad := []string{"ADB", "SSH", "Ssh", "aDb", "http", "tcp", "tls", " ssh", "ssh ", "adb\n", "0", "-ssh", "*"}
	for _, v := range bad {
		if err := ValidateKind(v); err == nil {
			t.Fatalf("ValidateKind(%q) must fail closed, got nil", v)
		}
	}
}

func TestValidateDeviceFieldsKindAndOptionalUserIdentity(t *testing.T) {
	for _, kind := range []string{"", KindSSH, KindADB} {
		d := kindTestDevice(t, "node", "127.0.1.10", kind)
		d.SSHUser = ""
		d.IdentityFile = ""
		if err := ValidateDeviceFields(d); err != nil {
			t.Fatalf("kind %q with empty ssh_user/identity_file should be valid: %v", kind, err)
		}
	}
	adb := kindTestDevice(t, "phone", "127.0.1.11", KindADB)
	adb.TargetPort = 5555
	adb.SSHUser = ""
	adb.IdentityFile = ""
	if err := ValidateDeviceFields(adb); err != nil {
		t.Fatalf("kind=adb device with target_port 5555 rejected: %v", err)
	}
	// kind=adb still rejects syntactically dirty strings if present in raw JSON.
	dirtyUser := adb
	dirtyUser.SSHUser = "bad;user"
	if err := ValidateDeviceFields(dirtyUser); err == nil {
		t.Fatal("kind=adb must not accept control/shell chars in ssh_user")
	}
	dirtyID := adb
	dirtyID.IdentityFile = "/tmp/key\"bad"
	if err := ValidateDeviceFields(dirtyID); err == nil {
		t.Fatal("kind=adb must not accept quote chars in identity_file")
	}
	// Invalid kinds rejected by ValidateDeviceFields itself.
	for _, badKind := range []string{"ADB", "http", "SSH"} {
		bd := kindTestDevice(t, "node2", "127.0.1.12", badKind)
		if err := ValidateDeviceFields(bd); err == nil {
			t.Fatalf("ValidateDeviceFields accepted bad kind %q", badKind)
		}
	}
}

func TestDeviceKindOmitemptyPreservesLegacyJSONBytes(t *testing.T) {
	legacy := kindTestDevice(t, "pc", "127.0.1.1", "")
	legacyBytes, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(legacyBytes, []byte(`"kind"`)) {
		t.Fatalf("legacy Kind=\"\" must omit kind key, got %s", legacyBytes)
	}
	// Round-trip of legacy JSON preserves exact bytes.
	var loaded Device
	if err := json.Unmarshal(legacyBytes, &loaded); err != nil {
		t.Fatal(err)
	}
	if loaded.Kind != "" || EffectiveKind(loaded.Kind) != KindSSH {
		t.Fatalf("loaded legacy device Kind=%q, want raw empty + EffectiveKind ssh", loaded.Kind)
	}
	reBytes, _ := json.Marshal(loaded)
	if !bytes.Equal(reBytes, legacyBytes) {
		t.Fatalf("legacy Device JSON round-trip drift: got %s want %s", reBytes, legacyBytes)
	}

	adb := kindTestDevice(t, "phone", "127.0.1.2", KindADB)
	adb.TargetPort = 5555
	adbBytes, err := json.Marshal(adb)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(adbBytes, []byte(`"kind":"adb"`)) {
		t.Fatalf("kind=adb JSON missing kind field: %s", adbBytes)
	}
	var explicitSSH Device
	sshB, _ := json.Marshal(kindTestDevice(t, "pc2", "127.0.1.3", KindSSH))
	if err := json.Unmarshal(sshB, &explicitSSH); err != nil || explicitSSH.Kind != KindSSH {
		t.Fatalf("explicit kind ssh round-trip failed: %+v err=%v", explicitSSH, err)
	}
}

func TestValidateRegistryRejectsBadKindFailClosed(t *testing.T) {
	d1 := kindTestDevice(t, "pc", "127.0.1.1", "")
	d2 := kindTestDevice(t, "phone", "127.0.1.2", KindADB)
	reg := Registry{Version: RegistrySchemaVersion, Devices: []Device{d1, d2}}
	if err := ValidateRegistry(&reg); err != nil {
		t.Fatalf("valid mixed registry rejected: %v", err)
	}
	reg.Devices[1].Kind = "ADB"
	if err := ValidateRegistry(&reg); err == nil {
		t.Fatal("ValidateRegistry accepted kind=ADB")
	}
}

func TestStoreRejectsBadKindOnLoadAndUpdateKeepsOriginalBytes(t *testing.T) {
	root := t.TempDir()
	regP := filepath.Join(root, "registry.json")
	raw, _ := json.Marshal(Registry{
		Version: RegistrySchemaVersion,
		Devices: []Device{kindTestDevice(t, "phone", "127.0.1.9", "http")},
	})
	if err := os.WriteFile(regP, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(regP)
	st := NewStore(Paths{Registry: regP})
	if _, _, err := st.LoadRegistrySnapshot(); err == nil {
		t.Fatal("LoadRegistrySnapshot accepted kind=http")
	}
	if err := st.Update(func(r *Registry) (bool, error) {
		r.UpdatedAt = "should-not-commit"
		return true, nil
	}); err == nil {
		t.Fatal("Store.Update committed onto invalid-kind registry")
	}
	after, _ := os.ReadFile(regP)
	if !bytes.Equal(before, after) {
		t.Fatal("Store.Update modified invalid registry.json bytes")
	}
}

func TestStoreMixedKindsCoexistWithIndependentSlotsAndFingerprints(t *testing.T) {
	root := t.TempDir()
	regP := filepath.Join(root, "registry.json")
	st := NewStore(Paths{Registry: regP})
	devs := []Device{
		kindTestDevice(t, "pc", "127.0.1.1", ""),
		kindTestDevice(t, "srv2", "127.0.1.2", KindSSH),
		kindTestDevice(t, "phoneA", "127.0.1.3", KindADB),
		kindTestDevice(t, "phoneB", "127.0.1.4", KindADB),
	}
	if err := st.Update(func(r *Registry) (bool, error) {
		r.Devices = append(r.Devices, devs...)
		return true, nil
	}); err != nil {
		t.Fatalf("mixed kinds Update failed: %v", err)
	}
	diskRaw, _ := os.ReadFile(regP)
	var generic struct {
		Version int              `json:"version"`
		Devices []map[string]any `json:"devices"`
	}
	if err := json.Unmarshal(diskRaw, &generic); err != nil {
		t.Fatal(err)
	}
	if generic.Version != 1 || len(generic.Devices) != 4 {
		t.Fatalf("unexpected persisted registry shape: %s", diskRaw)
	}
	if _, ok := generic.Devices[0]["kind"]; ok {
		t.Fatalf("legacy empty-kind device wrote kind key to disk: %v", generic.Devices[0])
	}
	for _, idx := range []int{2, 3} {
		if generic.Devices[idx]["kind"] != KindADB {
			t.Fatalf("adb device %d missing persisted kind=adb: %v", idx, generic.Devices[idx])
		}
	}
	loaded, _, err := st.LoadRegistrySnapshot()
	if err != nil || len(loaded.Devices) != 4 {
		t.Fatalf("reload mixed registry failed: %+v err=%v", loaded, err)
	}
	seenFP, seenSlot := map[string]bool{}, map[string]bool{}
	for _, d := range loaded.Devices {
		if seenFP[d.Fingerprint] || seenSlot[d.Slot] {
			t.Fatalf("duplicate fp or slot in mixed registry: %+v", d)
		}
		seenFP[d.Fingerprint], seenSlot[d.Slot] = true, true
	}
}

func TestStoreUpdateSwitchKindPersistRoundTrip(t *testing.T) {
	root := t.TempDir()
	st := NewStore(Paths{Registry: filepath.Join(root, "registry.json")})
	d := kindTestDevice(t, "phone", "127.0.1.5", "")
	if err := st.Update(func(r *Registry) (bool, error) {
		r.Devices = append(r.Devices, d)
		return true, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.Update(func(r *Registry) (bool, error) {
		r.Devices[0].Kind = KindADB
		r.Devices[0].TargetPort = DefaultTargetPortADB
		r.Devices[0].SSHUser = ""
		r.Devices[0].IdentityFile = ""
		return true, nil
	}); err != nil {
		t.Fatalf("switch kind ssh->adb failed: %v", err)
	}
	got, _, err := st.LoadRegistrySnapshot()
	if err != nil || got.Devices[0].Kind != KindADB || got.Devices[0].TargetPort != 5555 || got.Devices[0].SSHUser != "" {
		t.Fatalf("reloaded switched device wrong: %+v err=%v", got.Devices[0], err)
	}
	if !strings.Contains(mustReadString(t, st.Paths.Registry), `"kind": "adb"`) {
		t.Fatal("persisted JSON missing indented kind field")
	}
}

func mustReadString(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
