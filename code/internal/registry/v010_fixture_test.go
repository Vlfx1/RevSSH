package registry

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"revssh/internal/contract"
)

// Verbatim v0.1.0 on-disk byte fixtures (OpenSSH-generated Ed25519 keys, exact
// v0.1.0 JSON field ordering and JSON tags). Public keys/fingerprints only.
const (
	fxPub1 = "AAAAC3NzaC1lZDI1NTE5AAAAILu3ALSp1Yb+guiP/GUzh2J0qyA+apo9m+LOM4tNMclf"
	fxFP1  = "SHA256:S4vbqubqHv8R+IHwe8em14jD+xbs36VHDWCjKR/Lsjg"
	fxHex1 = "4b8bdbaae6ea1eff11f881f07bc7a6d788c3fb16ecdfa5470d60a3291fcbb238"
	fxPub2 = "AAAAC3NzaC1lZDI1NTE5AAAAIInxd6Xf+StdSqKuMZtUuXlQowf/Ci9Q3wBcupeRylbp"
	fxFP2  = "SHA256:FEDrwwgdq5xDePC4I6ngrEfypqC+9MNz00HkeWjkoJc"
	fxHex2 = "1440ebc3081dab9c4378f0b823a9e0ac47f2a6a0bef4c373d341e47968e4a097"
	fxPub3 = "AAAAC3NzaC1lZDI1NTE5AAAAIGIKWCorr1TwkoCd+YSHw5gTsoB5N2ciUr+SlqG6M8Dy"
	fxFP3  = "SHA256:Q5ArbnojC7sszbEfZH+bzfigr8BHk5dN9uX2b4CtuIw"

	// v0.1.0 config.json on production cloud (fleet_pubkeys only).
	fxConfigV010 = `{"fleet_pubkeys":["` + fxPub3 + `"]}`

	// v0.1.0 config.json with v0.1.0 quota fields present.
	fxConfigWithQuota = `{"fleet_pubkeys":["` + fxPub3 + `"],"enrollment_rate_limit_per_min":20,"pending_cap":100,"pending_ttl_seconds":86400}`

	// v0.1.0 registry.json containing approved device pc (all optional fields
	// populated), minimal device node2 (optional fields omitted) and blacklist.
	fxRegistryV010 = `{"version":1,"updated_at":"2026-12-26T10:00:00Z","devices":[{"alias":"pc","fingerprint":"` + fxFP1 + `","pubkey":"` + fxPub1 + `","slot":"127.0.1.1","port":2222,"ssh_user":"Administrator","target_port":22,"identity_file":"/root/.ssh/pc_key","tags":["windows","fixed"],"state":"approved","created_at":"2026-12-25T20:00:00Z","updated_at":"2026-12-26T09:30:00Z","note":"desk pc"},{"alias":"node2","fingerprint":"` + fxFP2 + `","pubkey":"` + fxPub2 + `","slot":"127.0.1.2","port":2222,"target_port":22,"state":"approved","created_at":"2026-12-26T08:00:00Z","updated_at":"2026-12-26T08:00:00Z"}],"blacklist":[{"fingerprint":"` + fxFP3 + `","alias":"bad-old","reason":"rotated","blacklisted_at":"2026-12-26T09:00:00Z"},{"fingerprint":"SHA256:ck8JHdJL5d1cAWQg08UUglM2ObEITDi8PVVLfalsJU8"}]}`

	// v0.1.0 spool file pending/<fingerprint_hex>.json for fxPub2.
	fxPendingV010 = `{"fingerprint":"` + fxFP2 + `","pubkey":"` + fxPub2 + `","state":"pending","created_at":"2026-12-26T10:00:00Z","updated_at":"2026-12-26T10:00:00Z"}`

	// v0.1.0 blacklist_fps.txt lines (one SHA256 fingerprint per line, LF).
	fxBlacklistFPS = fxFP3 + "\n" + "SHA256:ck8JHdJL5d1cAWQg08UUglM2ObEITDi8PVVLfalsJU8\n"
)

func writeFixtureBytes(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir fixture parent: %v", err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write fixture %s: %v", path, err)
	}
}

func TestV010RealDiskByteFixturesCompatibility(t *testing.T) {
	root := t.TempDir()
	configP := filepath.Join(root, "etc", "config.json")
	regDir := filepath.Join(root, "lib")
	regP := filepath.Join(regDir, "registry.json")
	pendingDir := filepath.Join(regDir, "pending")
	pendingFile := filepath.Join(pendingDir, fxHex2+".json")
	blPath := filepath.Join(regDir, "blacklist_fps.txt")

	writeFixtureBytes(t, configP, fxConfigV010)
	writeFixtureBytes(t, regP, fxRegistryV010)
	writeFixtureBytes(t, pendingFile, fxPendingV010)
	writeFixtureBytes(t, blPath, fxBlacklistFPS)

	// 1) config.json compatibility (both minimal fleet_pubkeys-only and quota variant).
	cfg, err := LoadConfigFile(configP)
	if err != nil {
		t.Fatalf("v0.1.0 minimal config.json failed LoadConfigFile: %v", err)
	}
	if len(cfg.FleetPubkeys) != 1 || cfg.FleetPubkeys[0] != fxPub3 {
		t.Fatalf("config fleet_pubkeys read wrong: %+v", cfg.FleetPubkeys)
	}
	rate, capN, ttl := ConfigLimits(cfg)
	if rate != 20 || capN != 100 || ttl != 86400 {
		t.Fatalf("v0.1.0 quota defaults changed: %d/%d/%d", rate, capN, ttl)
	}
	cfg2Path := filepath.Join(root, "etc", "config-quota.json")
	writeFixtureBytes(t, cfg2Path, fxConfigWithQuota)
	cfg2, err := LoadConfigFile(cfg2Path)
	if err != nil || cfg2.PendingTTLSeconds != 86400 {
		t.Fatalf("v0.1.0 quota config load failed: %+v err=%v", cfg2, err)
	}

	// 2) registry.json strict load + field-by-field check + exact JSON round-trip.
	st := NewStore(Paths{
		Config:     configP,
		Registry:   regP,
		Blacklist:  blPath,
		PendingDir: pendingDir,
	})
	fixedNow, _ := time.Parse(time.RFC3339, "2026-12-26T12:00:00Z")
	st.Now = func() time.Time { return fixedNow }

	reg, exists, err := st.LoadRegistrySnapshot()
	if err != nil || !exists {
		t.Fatalf("LoadRegistrySnapshot v0.1.0 fixture failed: exists=%v err=%v", exists, err)
	}
	if err := ValidateRegistry(&reg); err != nil {
		t.Fatalf("ValidateRegistry v0.1.0 fixture failed: %v", err)
	}
	if reg.Version != 1 || reg.UpdatedAt != "2026-12-26T10:00:00Z" || len(reg.Devices) != 2 || len(reg.Blacklist) != 2 {
		t.Fatalf("registry top-level fields wrong: %+v", reg)
	}
	d0 := reg.Devices[0]
	if d0.Alias != "pc" || d0.Fingerprint != fxFP1 || d0.Pubkey != fxPub1 || d0.Slot != "127.0.1.1" ||
		d0.Port != 2222 || d0.SSHUser != "Administrator" || d0.TargetPort != 22 ||
		d0.IdentityFile != "/root/.ssh/pc_key" || strings.Join(d0.Tags, ",") != "windows,fixed" ||
		d0.State != "approved" || d0.CreatedAt != "2026-12-25T20:00:00Z" ||
		d0.UpdatedAt != "2026-12-26T09:30:00Z" || d0.Note != "desk pc" {
		t.Fatalf("device pc lost or corrupted fields: %+v", d0)
	}
	d1 := reg.Devices[1]
	if d1.Alias != "node2" || d1.SSHUser != "" || d1.IdentityFile != "" || len(d1.Tags) != 0 || d1.Note != "" {
		t.Fatalf("minimal device node2 optional field handling wrong: %+v", d1)
	}
	b0 := reg.Blacklist[0]
	if b0.Fingerprint != fxFP3 || b0.Alias != "bad-old" || b0.Reason != "rotated" || b0.BlacklistedAt != "2026-12-26T09:00:00Z" {
		t.Fatalf("blacklist entry lost fields: %+v", b0)
	}
	b1 := reg.Blacklist[1]
	if b1.Fingerprint != "SHA256:ck8JHdJL5d1cAWQg08UUglM2ObEITDi8PVVLfalsJU8" || b1.Alias != "" || b1.Reason != "" || b1.BlacklistedAt != "" {
		t.Fatalf("minimal blacklist entry optional fields wrong: %+v", b1)
	}

	// Byte-exact marshal equality proves zero JSON tag changes and zero omitempty drift.
	reMarshal, err := json.Marshal(reg)
	if err != nil {
		t.Fatalf("marshal loaded registry: %v", err)
	}
	var compactBuf bytes.Buffer
	if err := json.Compact(&compactBuf, []byte(fxRegistryV010)); err != nil {
		t.Fatalf("compact fixture json: %v", err)
	}
	if !bytes.Equal(reMarshal, compactBuf.Bytes()) {
		t.Fatalf("v0.1.0 registry JSON round-trip bytes differ:\ngot  %s\nwant %s", reMarshal, compactBuf.Bytes())
	}
	cfgMarshal, _ := json.Marshal(cfg)
	if string(cfgMarshal) != fxConfigV010 {
		t.Fatalf("v0.1.0 minimal config JSON round-trip bytes differ: got %s want %s", cfgMarshal, fxConfigV010)
	}

	// Snapshot load must be read-only: no lock file created, original bytes untouched.
	p := st.Paths.Resolve()
	if _, err := os.Stat(p.Lock); !os.IsNotExist(err) {
		t.Fatalf("LoadRegistrySnapshot created lock file %s (err=%v)", p.Lock, err)
	}
	if raw, _ := os.ReadFile(regP); string(raw) != fxRegistryV010 {
		t.Fatal("LoadRegistrySnapshot modified registry.json bytes on disk")
	}

	// 3) pending spool file compatibility (filename stem, JSON fields, TTL/list).
	pend, err := st.ListPending(cfg)
	if err != nil || len(pend) != 1 {
		t.Fatalf("ListPending on v0.1.0 spool fixture failed: len=%d err=%v", len(pend), err)
	}
	pe := pend[0]
	if pe.Fingerprint != fxFP2 || pe.Pubkey != fxPub2 || pe.State != "pending" ||
		pe.CreatedAt != "2026-12-26T10:00:00Z" || pe.UpdatedAt != "2026-12-26T10:00:00Z" {
		t.Fatalf("pending entry fields mismatch: %+v", pe)
	}
	found, ok, err := st.FindPending(cfg, strings.ToUpper(fxHex2))
	if err != nil || !ok || found.Fingerprint != fxFP2 {
		t.Fatalf("FindPending by uppercase hex failed: ok=%v err=%v", ok, err)
	}

	// 4) blacklist_fps.txt line format compatibility.
	blSet, err := ReadBlacklistSet(blPath)
	if err != nil || !blSet[fxFP3] || !blSet["SHA256:ck8JHdJL5d1cAWQg08UUglM2ObEITDi8PVVLfalsJU8"] || len(blSet) != 2 {
		t.Fatalf("ReadBlacklistSet on v0.1.0 blacklist_fps.txt failed: %v err=%v", blSet, err)
	}

	// 5) Writing via new code onto the v0.1.0 fixture directory preserves lock
	// inode across updates and keeps registry readable by old schema fields.
	lockP := p.Lock
	if err := st.Update(func(r *Registry) (bool, error) {
		r.Devices[0].Note = "updated-on-v020"
		return true, nil
	}); err != nil {
		t.Fatalf("first Update on v0.1.0 fixture dir failed: %v", err)
	}
	st1, err := os.Stat(lockP)
	if err != nil {
		t.Fatalf("stat lock after first update: %v", err)
	}
	if err := st.Update(func(r *Registry) (bool, error) {
		r.Devices[0].Note = "updated-again"
		return true, nil
	}); err != nil {
		t.Fatalf("second Update failed: %v", err)
	}
	st2, err := os.Stat(lockP)
	if err != nil {
		t.Fatalf("stat lock after second update: %v", err)
	}
	if !os.SameFile(st1, st2) {
		t.Fatal("registry.lock inode changed across sequential Store.Update calls")
	}
	reloaded, exists, err := st.LoadRegistrySnapshot()
	if err != nil || !exists || reloaded.Devices[0].Note != "updated-again" || len(reloaded.Blacklist) != 2 {
		t.Fatalf("reloaded registry after Update lost v0.1.0 data: %+v exists=%v err=%v", reloaded, exists, err)
	}
	// blacklist_fps.txt projection stays in sync with v0.1.0 blacklist entries.
	blAfter, err := ReadBlacklistSet(blPath)
	if err != nil || !blAfter[fxFP3] || !blAfter["SHA256:ck8JHdJL5d1cAWQg08UUglM2ObEITDi8PVVLfalsJU8"] || len(blAfter) != 2 {
		t.Fatalf("blacklist projection after Update wrong: %v err=%v", blAfter, err)
	}
	// Also verify hex helper consistency for fixture device 1.
	if k1, err := contract.ParseEd25519PublicKey(fxPub1); err != nil || k1.FingerprintHex != fxHex1 || k1.Fingerprint != fxFP1 {
		t.Fatalf("fixture pubkey1 hex/fp mismatch: %+v err=%v", k1, err)
	}
}

// T1 / V-5-1: legacy v0.1.0 fixture devices carry no "kind" key on disk, load
// with Kind=="" and EffectiveKind=="ssh", and Store.Update leaves omitted kind
// omitted on disk while RegistrySchemaVersion stays 1.
func TestV010FixtureKindOmittedStaysByteCompatibleAcrossUpdates(t *testing.T) {
	root := t.TempDir()
	regP := filepath.Join(root, "registry.json")
	writeFixtureBytes(t, regP, fxRegistryV010)
	st := NewStore(Paths{Registry: regP})

	reg, exists, err := st.LoadRegistrySnapshot()
	if err != nil || !exists {
		t.Fatalf("load v0.1.0 fixture failed: exists=%v err=%v", exists, err)
	}
	if RegistrySchemaVersion != 1 || reg.Version != 1 {
		t.Fatalf("RegistrySchemaVersion or fixture version drifted: const=%d reg=%d", RegistrySchemaVersion, reg.Version)
	}
	for i, d := range reg.Devices {
		if d.Kind != "" || EffectiveKind(d.Kind) != KindSSH || d.Port != 2222 {
			t.Fatalf("device[%d] %s kind normalization wrong: Kind=%q effective=%q port=%d", i, d.Alias, d.Kind, EffectiveKind(d.Kind), d.Port)
		}
	}

	if err := st.Update(func(r *Registry) (bool, error) {
		r.Devices[0].Note = "touched-by-v030-t1"
		return true, nil
	}); err != nil {
		t.Fatalf("Update on v0.1.0 fixture failed: %v", err)
	}
	rawAfter, err := os.ReadFile(regP)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Version int              `json:"version"`
		Devices []map[string]any `json:"devices"`
	}
	if err := json.Unmarshal(rawAfter, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Version != 1 || len(parsed.Devices) != 2 {
		t.Fatalf("persisted version/devices changed: %s", rawAfter)
	}
	for i, devMap := range parsed.Devices {
		if _, hasKind := devMap["kind"]; hasKind {
			t.Fatalf("legacy device[%d] gained persisted kind key after unrelated Update: %s", i, rawAfter)
		}
		if devMap["alias"] != reg.Devices[i].Alias {
			t.Fatalf("legacy device[%d] alias changed: %v", i, devMap["alias"])
		}
	}
}

// T1 / V-5-1: v0.2.0-style config.json (with optional SSHConfigPath /
// ManagedSSHConfigPath fields) plus a mixed registry containing both a legacy
// no-kind pc and a kind=adb phone load and validate together.
func TestV020ConfigFixtureWithMixedKindRegistryLoads(t *testing.T) {
	root := t.TempDir()
	cfgP := filepath.Join(root, "config.json")
	regP := filepath.Join(root, "registry.json")
	kA := fxPub1
	kB := fxPub2
	cfgV020 := `{"fleet_pubkeys":["` + fxPub3 + `"],"ssh_config_path":"/root/.ssh/config","managed_ssh_config_path":"/root/.ssh/config.d/revssh.conf"}`
	regV020 := `{"version":1,"updated_at":"2026-12-29T10:00:00Z","devices":[{"alias":"pc","fingerprint":"` + fxFP1 + `","pubkey":"` + kA + `","slot":"127.0.1.1","port":2222,"ssh_user":"Administrator","target_port":22,"identity_file":"/root/.ssh/pc_key","state":"approved","created_at":"2026-12-25T20:00:00Z","updated_at":"2026-12-26T09:30:00Z"},{"alias":"phone","fingerprint":"` + fxFP2 + `","pubkey":"` + kB + `","slot":"127.0.1.2","port":2222,"target_port":5555,"state":"approved","created_at":"2026-12-29T10:00:00Z","updated_at":"2026-12-29T10:00:00Z","kind":"adb"}]}`
	writeFixtureBytes(t, cfgP, cfgV020)
	writeFixtureBytes(t, regP, regV020)

	cfg, err := LoadConfigFile(cfgP)
	if err != nil || cfg.SSHConfigPath != "/root/.ssh/config" || cfg.ManagedSSHConfigPath != "/root/.ssh/config.d/revssh.conf" {
		t.Fatalf("v0.2.0 config optional fields failed: %+v err=%v", cfg, err)
	}
	st := NewStore(Paths{Config: cfgP, Registry: regP})
	reg, _, err := st.LoadRegistrySnapshot()
	if err != nil || len(reg.Devices) != 2 {
		t.Fatalf("mixed v0.2.0/kind registry load failed: %+v err=%v", reg, err)
	}
	if reg.Devices[0].Kind != "" || EffectiveKind(reg.Devices[0].Kind) != KindSSH {
		t.Fatalf("pc kind not defaulted to ssh: %+v", reg.Devices[0])
	}
	if reg.Devices[1].Kind != KindADB || EffectiveKind(reg.Devices[1].Kind) != KindADB || reg.Devices[1].TargetPort != 5555 {
		t.Fatalf("phone kind/target_port not preserved: %+v", reg.Devices[1])
	}
	if err := ValidateRegistry(&reg); err != nil {
		t.Fatalf("ValidateRegistry mixed kinds failed: %v", err)
	}
}

// T1 / V-5-1 red anchor: injecting an invalid kind into the verbatim v0.1.0
// fixture makes both snapshot load and Update fail closed without touching bytes.
func TestV010FixtureInvalidKindInjectionFailClosed(t *testing.T) {
	for _, badKind := range []string{"ADB", "http", "SSH"} {
		t.Run(badKind, func(t *testing.T) {
			root := t.TempDir()
			regP := filepath.Join(root, "registry.json")
			mutated := strings.Replace(fxRegistryV010, `"alias":"pc"`, `"alias":"pc","kind":"`+badKind+`"`, 1)
			if mutated == fxRegistryV010 {
				t.Fatal("fixture replacement did not apply")
			}
			writeFixtureBytes(t, regP, mutated)
			before, _ := os.ReadFile(regP)
			st := NewStore(Paths{Registry: regP})
			if _, _, err := st.LoadRegistrySnapshot(); err == nil {
				t.Fatalf("accepted invalid fixture kind %q", badKind)
			}
			if err := st.Update(func(r *Registry) (bool, error) {
				r.Devices[0].Note = "mutated"
				return true, nil
			}); err == nil {
				t.Fatalf("Store.Update modified registry with invalid kind %q", badKind)
			}
			after, _ := os.ReadFile(regP)
			if !bytes.Equal(before, after) {
				t.Fatal("original invalid-kind file bytes were altered by failed Update")
			}
		})
	}
}
