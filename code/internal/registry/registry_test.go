package registry

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"revssh/internal/contract"
)

func makeTestKey(t *testing.T) contract.Ed25519PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519 generate: %v", err)
	}
	blob := make([]byte, 0, contract.Ed25519WireSize)
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(contract.Ed25519KeyType)))
	blob = append(blob, n[:]...)
	blob = append(blob, contract.Ed25519KeyType...)
	binary.BigEndian.PutUint32(n[:], uint32(len(pub)))
	blob = append(blob, n[:]...)
	blob = append(blob, pub...)
	b64 := base64.StdEncoding.EncodeToString(blob)
	key, err := contract.ParseEd25519PublicKey(b64)
	if err != nil {
		t.Fatalf("ParseEd25519PublicKey: %v", err)
	}
	return key
}

func newTempStore(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	st := NewStore(Paths{
		Config:     filepath.Join(dir, "config.json"),
		Registry:   filepath.Join(dir, "registry.json"),
		Blacklist:  filepath.Join(dir, "blacklist_fps.txt"),
		PendingDir: filepath.Join(dir, "pending"),
	})
	st.Now = func() time.Time { return time.Date(2026, 12, 25, 22, 0, 0, 0, time.UTC) }
	return st
}

func writeJSONFile(t *testing.T, path string, v any) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0644); err != nil {
		t.Fatal(err)
	}
}

func devFor(key contract.Ed25519PublicKey, alias, slot string) Device {
	return Device{
		Alias: alias, Fingerprint: key.Fingerprint, Pubkey: key.Base64,
		Slot: slot, Port: 2222, TargetPort: 22, State: StateApproved,
		CreatedAt: "2026-12-25T22:00:00Z", UpdatedAt: "2026-12-25T22:00:00Z",
	}
}

func TestConfigLoadValidation(t *testing.T) {
	dir := t.TempDir()
	key := makeTestKey(t)
	cfgPath := filepath.Join(dir, "config.json")
	writeJSONFile(t, cfgPath, Config{FleetPubkeys: []string{key.Base64}, PendingCap: 50})
	cfg, err := LoadConfigFile(cfgPath)
	if err != nil || cfg.PendingCap != 50 || len(cfg.FleetPubkeys) != 1 {
		t.Fatalf("load config failed: %+v %v", cfg, err)
	}
	r, c, ttl := ConfigLimits(cfg)
	if r != DefaultEnrollmentRateLimitPerMin || c != 50 || ttl != DefaultPendingTTLSeconds {
		t.Fatalf("ConfigLimits = %d %d %d", r, c, ttl)
	}

	if err := os.WriteFile(cfgPath, []byte("{broken"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfigFile(cfgPath); err == nil {
		t.Fatal("corrupt config JSON did not fail closed")
	}
	// Malformed individual fleet entry does not corrupt the JSON container; gate
	// ignores non-matching malformed entries so approved devices stay reachable.
	writeJSONFile(t, cfgPath, Config{FleetPubkeys: []string{"not-a-key"}})
	cfg2, err := LoadConfigFile(cfgPath)
	if err != nil || len(cfg2.FleetPubkeys) != 1 {
		t.Fatalf("config container with non-matching entry failed: %+v %v", cfg2, err)
	}
}

func TestRegistryCRUDLockBackup(t *testing.T) {
	st := newTempStore(t)
	key := makeTestKey(t)

	if err := st.Update(func(r *Registry) (bool, error) {
		r.Devices = append(r.Devices, devFor(key, "pc", "127.0.1.1"))
		return true, nil
	}); err != nil {
		t.Fatalf("initial Update: %v", err)
	}
	p := st.Paths.Resolve()
	firstRaw, err := os.ReadFile(p.Registry)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(firstRaw, []byte("\n")) || bytes.Contains(firstRaw, []byte("\r")) {
		t.Fatalf("registry JSON must be LF terminated: %q", firstRaw)
	}
	if _, err := os.Stat(p.Lock); err != nil {
		t.Fatalf("dedicated lock file missing: %v", err)
	}

	if err := st.Update(func(r *Registry) (bool, error) {
		r.Devices[0].Note = "hello"
		return true, nil
	}); err != nil {
		t.Fatalf("second Update: %v", err)
	}
	bak, err := os.ReadFile(p.Backup)
	if err != nil {
		t.Fatalf("read .bak: %v", err)
	}
	if !bytes.Equal(bak, firstRaw) {
		t.Fatalf(".bak does not hold previous registry bytes")
	}

	beforeStat, _ := os.Stat(p.Registry)
	if err := st.Update(func(r *Registry) (bool, error) { return false, nil }); err != nil {
		t.Fatal(err)
	}
	afterStat, _ := os.Stat(p.Registry)
	if !beforeStat.ModTime().Equal(afterStat.ModTime()) {
		t.Fatal("no-op Update rewrote registry.json")
	}

	// Snapshot read is pure read: remove lock file, then snapshot read must not recreate it.
	if err := os.Remove(p.Lock); err != nil {
		t.Fatal(err)
	}
	reg, exists, err := st.LoadRegistrySnapshot()
	if err != nil || !exists || len(reg.Devices) != 1 || reg.Devices[0].Note != "hello" {
		t.Fatalf("LoadRegistrySnapshot = %+v %v %v", reg, exists, err)
	}
	if _, err := os.Stat(p.Lock); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("read-only snapshot created lock file side effect")
	}
}

func TestRegistryConcurrentUpdatesNoLostWrites(t *testing.T) {
	st := newTempStore(t)
	const N = 20
	keys := make([]contract.Ed25519PublicKey, N)
	for i := range keys {
		keys[i] = makeTestKey(t)
	}
	var wg sync.WaitGroup
	errs := make(chan error, N)
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			// Independent Store instance = independent file handle per writer.
			localStore := NewStore(st.Paths)
			errs <- localStore.Update(func(r *Registry) (bool, error) {
				slot, err := AllocateSlot(r.Devices, "", "")
				if err != nil {
					return false, err
				}
				r.Devices = append(r.Devices, devFor(keys[i], fmt.Sprintf("dev-%02d", i), slot))
				return true, nil
			})
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Update failed: %v", err)
		}
	}
	reg, exists, err := st.LoadRegistrySnapshot()
	if err != nil || !exists || len(reg.Devices) != N {
		t.Fatalf("after concurrency: count=%d exists=%v err=%v (want %d)", len(reg.Devices), exists, err, N)
	}
	seenSlot := make(map[string]bool)
	for _, d := range reg.Devices {
		if seenSlot[d.Slot] {
			t.Fatalf("duplicate slot allocated under concurrency: %s", d.Slot)
		}
		seenSlot[d.Slot] = true
	}
	// Contiguous 1..20 allocation from empty registry.
	for i := 1; i <= N; i++ {
		if !seenSlot[fmt.Sprintf("127.0.1.%d", i)] {
			t.Fatalf("expected contiguous slot 127.0.1.%d to be allocated", i)
		}
	}
}

func TestCorruptJSONFailClosedNeverOverwritten(t *testing.T) {
	corruptCases := map[string]string{
		"syntax broken":      `{"version":1,"devices":[`,
		"trailing garbage":   `{"version":1,"devices":[]} extra`,
		"wrong version":      `{"version":99,"devices":[]}`,
		"dup slot":           `{"version":1,"devices":[{"alias":"a","slot":"127.0.1.1"},{"alias":"b","slot":"127.0.1.1"}]}`,
		"fp pubkey mismatch": `{"version":1,"devices":[{"alias":"a","fingerprint":"SHA256:wrong","pubkey":"AAAA"}]}`,
	}
	for name, content := range corruptCases {
		t.Run(name, func(t *testing.T) {
			st := newTempStore(t)
			p := st.Paths.Resolve()
			if err := os.WriteFile(p.Registry, []byte(content), 0640); err != nil {
				t.Fatal(err)
			}
			if _, _, err := st.LoadRegistrySnapshot(); err == nil {
				t.Fatal("corrupt registry accepted by LoadRegistrySnapshot")
			}
			key := makeTestKey(t)
			updErr := st.Update(func(r *Registry) (bool, error) {
				r.Devices = append(r.Devices, devFor(key, "newdev", "127.0.1.10"))
				return true, nil
			})
			if updErr == nil {
				t.Fatal("Update overwrote corrupt registry instead of failing closed")
			}
			after, err := os.ReadFile(p.Registry)
			if err != nil {
				t.Fatal(err)
			}
			if string(after) != content {
				t.Fatalf("corrupt file was modified! before=%q after=%q", content, string(after))
			}
			if _, err := os.Stat(p.Backup); !errors.Is(err, os.ErrNotExist) {
				t.Fatal(".bak was written on failed corrupt update")
			}
		})
	}
}

func TestAllocateSlotBoundariesAndUniqueness(t *testing.T) {
	devs := []Device{{Alias: "a", Slot: "127.0.1.1"}, {Alias: "b", Slot: "127.0.1.3"}}
	got, err := AllocateSlot(devs, "", "")
	if err != nil || got != "127.0.1.2" {
		t.Fatalf("smallest free slot = %q, err=%v, want 127.0.1.2", got, err)
	}
	if _, err := AllocateSlot(devs, "127.0.1.1", ""); err == nil {
		t.Fatal("occupied slot accepted")
	}
	for _, bad := range []string{"127.0.1.0", "127.0.1.255", "127.0.0.1", "0.0.0.0", "127.0.1.256", "127.0.1.01", "10.0.0.1"} {
		if _, err := AllocateSlot(nil, bad, ""); err == nil {
			t.Fatalf("invalid slot %q accepted", bad)
		}
	}
	if got, err := AllocateSlot(nil, "127.0.1.254", ""); err != nil || got != "127.0.1.254" {
		t.Fatalf("boundary 127.0.1.254 rejected: %v", err)
	}
	// Exhaust all 254 slots -> error, never wrap to invalid address.
	full := make([]Device, 0, 254)
	for i := 1; i <= 254; i++ {
		full = append(full, Device{Alias: fmt.Sprintf("d%d", i), Slot: fmt.Sprintf("127.0.1.%d", i)})
	}
	if _, err := AllocateSlot(full, "", ""); err == nil {
		t.Fatal("exhausted slots did not return error")
	}
}

func TestBlacklistFileRoundTripAndFailClosed(t *testing.T) {
	dir := t.TempDir()
	blPath := filepath.Join(dir, "blacklist_fps.txt")
	if set, err := ReadBlacklistSet(blPath); err != nil || len(set) != 0 {
		t.Fatalf("missing blacklist should be empty non-error: %v %v", set, err)
	}
	ka, kb := makeTestKey(t), makeTestKey(t)
	fa, fb := ka.Fingerprint, kb.Fingerprint
	if fa > fb {
		fa, fb = fb, fa
	}
	fps := []string{fb, fa, fa}
	if err := WriteBlacklistSet(blPath, fps); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(blPath)
	if string(raw) != fa+"\n"+fb+"\n" {
		t.Fatalf("blacklist content unexpected: %q", string(raw))
	}

	// Unreadable blacklist (path is a directory) must error -> caller fails closed.
	dirAsFile := filepath.Join(dir, "bl-dir")
	if err := os.Mkdir(dirAsFile, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadBlacklistSet(dirAsFile); err == nil {
		t.Fatal("ReadBlacklistSet on directory did not return error")
	}

	// P2-5: blacklist_fps.txt is a FULL PROJECTION of authoritative Registry.Blacklist
	// (no union with stale file-only lines -> single source, zero drift).
	st := newTempStore(t)
	kc, kd := makeTestKey(t), makeTestKey(t)
	if err := WriteBlacklistSet(st.Paths.Blacklist, []string{kc.Fingerprint}); err != nil {
		t.Fatal(err)
	}
	if err := st.Update(func(r *Registry) (bool, error) {
		r.Blacklist = append(r.Blacklist, BlacklistEntry{Fingerprint: kd.Fingerprint})
		return true, nil
	}); err != nil {
		t.Fatal(err)
	}
	set, _ := ReadBlacklistSet(st.Paths.Blacklist)
	if set[kc.Fingerprint] || !set[kd.Fingerprint] || len(set) != 1 {
		t.Fatalf("blacklist must be exact projection of Registry.Blacklist (stale %s dropped, %s present): %+v", kc.Fingerprint, kd.Fingerprint, set)
	}
}

func TestResolveFingerprintHex(t *testing.T) {
	k := makeTestKey(t)
	hexFromFP, err := ResolveFingerprintHex(k.Fingerprint)
	if err != nil || hexFromFP != k.FingerprintHex || len(hexFromFP) != 64 {
		t.Fatalf("SHA256 fingerprint -> hex failed: %s %v", hexFromFP, err)
	}
	hex2, err := ResolveFingerprintHex(strings.ToUpper(hexFromFP))
	if err != nil || hex2 != hexFromFP {
		t.Fatalf("uppercase hex normalization failed: %q %v", hex2, err)
	}
	for _, bad := range []string{"", "SHA256:short", "../evil", strings.Repeat("z", 64)} {
		if _, err := ResolveFingerprintHex(bad); err == nil {
			t.Fatalf("invalid fingerprint %q accepted", bad)
		}
	}
}

func TestSpoolEnrollDedupRefreshAndListPurity(t *testing.T) {
	st := newTempStore(t)
	cfg := Config{EnrollmentRateLimitPerMin: 20, PendingCap: 5, PendingTTLSeconds: 3600}
	k1 := makeTestKey(t)
	cur := time.Date(2026, 12, 25, 22, 0, 0, 0, time.UTC)
	st.Now = func() time.Time { return cur }

	// Pure ListPending on non-existent spool creates zero files.
	list, err := st.ListPending(cfg)
	if err != nil || len(list) != 0 {
		t.Fatalf("empty spool list = %v %v", list, err)
	}
	if _, err := os.Stat(st.Paths.PendingDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("ListPending created spool directory")
	}

	pe1, isNew, err := st.Enroll(cfg, k1)
	if err != nil || !isNew || pe1.Fingerprint != k1.Fingerprint || pe1.State != StatePending {
		t.Fatalf("enroll 1 failed: %+v %v %v", pe1, isNew, err)
	}
	// Advance time and re-enroll same fingerprint: refresh, no new file/rate slot.
	cur = cur.Add(10 * time.Minute)
	pe2, isNew2, err := st.Enroll(cfg, k1)
	if err != nil || isNew2 {
		t.Fatalf("re-enroll should be refresh: isNew=%v err=%v", isNew2, err)
	}
	if pe2.CreatedAt != pe1.CreatedAt || pe2.UpdatedAt == pe1.UpdatedAt {
		t.Fatalf("refresh timestamps wrong: prev=%+v new=%+v", pe1, pe2)
	}
	list, err = st.ListPending(cfg)
	if err != nil || len(list) != 1 {
		t.Fatalf("duplicate spool entries appeared: %d %v", len(list), err)
	}
	// Spool filename must be <sha256_hex>.json and contain no private material.
	files, _ := filepath.Glob(filepath.Join(st.Paths.PendingDir, "*.json"))
	pendingFiles := make([]string, 0, len(files))
	for _, f := range files {
		if !strings.HasPrefix(filepath.Base(f), ".") {
			pendingFiles = append(pendingFiles, f)
		}
	}
	if len(pendingFiles) != 1 || filepath.Base(pendingFiles[0]) != k1.FingerprintHex+".json" {
		t.Fatalf("spool files unexpected: %v", files)
	}
}

func TestSpoolTTLRateLimitAndCapacity(t *testing.T) {
	st := newTempStore(t)
	cur := time.Date(2026, 12, 25, 22, 0, 0, 0, time.UTC)
	st.Now = func() time.Time { return cur }

	// Rate limit: 2 new fingerprints per minute.
	cfgRate := Config{EnrollmentRateLimitPerMin: 2, PendingCap: 100, PendingTTLSeconds: 3600}
	k1, k2, k3, k4 := makeTestKey(t), makeTestKey(t), makeTestKey(t), makeTestKey(t)
	if _, _, err := st.Enroll(cfgRate, k1); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.Enroll(cfgRate, k2); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.Enroll(cfgRate, k3); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited, got %v", err)
	}
	cur = cur.Add(61 * time.Second)
	if _, _, err := st.Enroll(cfgRate, k3); err != nil {
		t.Fatalf("rate window did not reset: %v", err)
	}
	if _, _, err := st.Enroll(cfgRate, k4); err != nil {
		t.Fatalf("second slot in reset window should succeed: %v", err)
	}

	// Capacity limit: 2 pending, refresh allowed at full capacity, new rejected.
	stCap := newTempStore(t)
	cfgCap := Config{EnrollmentRateLimitPerMin: 100, PendingCap: 2, PendingTTLSeconds: 3600}
	c1, c2, c3 := makeTestKey(t), makeTestKey(t), makeTestKey(t)
	if _, _, err := stCap.Enroll(cfgCap, c1); err != nil {
		t.Fatal(err)
	}
	if _, _, err := stCap.Enroll(cfgCap, c2); err != nil {
		t.Fatal(err)
	}
	if _, _, err := stCap.Enroll(cfgCap, c3); !errors.Is(err, ErrPendingCap) {
		t.Fatalf("expected ErrPendingCap, got %v", err)
	}
	if _, isNew, err := stCap.Enroll(cfgCap, c1); err != nil || isNew {
		t.Fatalf("refresh at full cap should succeed as non-new: %v %v", isNew, err)
	}

	// TTL expiry: advance past TTL and verify old entries cleaned & cap freed.
	stTTL := newTempStore(t)
	stTTL.Now = func() time.Time { return cur }
	cfgTTL := Config{EnrollmentRateLimitPerMin: 100, PendingCap: 2, PendingTTLSeconds: 100}
	t1, t2, t3 := makeTestKey(t), makeTestKey(t), makeTestKey(t)
	if _, _, err := stTTL.Enroll(cfgTTL, t1); err != nil {
		t.Fatal(err)
	}
	cur = cur.Add(101 * time.Second)
	list, err := stTTL.ListPending(cfgTTL)
	if err != nil || len(list) != 0 {
		t.Fatalf("expired entry still listed: %+v %v", list, err)
	}
	if _, _, err := stTTL.Enroll(cfgTTL, t2); err != nil {
		t.Fatal(err)
	}
	if _, _, err := stTTL.Enroll(cfgTTL, t3); err != nil {
		t.Fatalf("expired entry did not free capacity: %v", err)
	}
	// Disk also cleaned old file during Enroll under spool lock.
	if _, err := os.Stat(filepath.Join(stTTL.Paths.PendingDir, t1.FingerprintHex+".json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("expired spool file not removed from disk")
	}
}

func TestSpoolRejectsBlacklistedAndForgedEntries(t *testing.T) {
	st := newTempStore(t)
	k := makeTestKey(t)
	other := makeTestKey(t)
	if err := WriteBlacklistSet(st.Paths.Blacklist, []string{k.Fingerprint}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.Enroll(Config{}, k); !errors.Is(err, ErrBlacklisted) {
		t.Fatalf("blacklisted enroll error = %v, want ErrBlacklisted", err)
	}
	// Prefix/substring of a blacklisted fingerprint must NOT match (exact match only).
	if err := WriteBlacklistSet(st.Paths.Blacklist, []string{k.Fingerprint[:len(k.Fingerprint)-4]}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.Enroll(Config{}, k); err != nil {
		t.Fatalf("partial fingerprint falsely matched blacklist: %v", err)
	}

	// Forged spool file whose filename hex does not match its content fingerprint
	// must be excluded from ListPending and FindPending (fresh isolated spool).
	stForged := newTempStore(t)
	_ = os.MkdirAll(stForged.Paths.PendingDir, 0700)
	forged := PendingEntry{
		Fingerprint: other.Fingerprint, Pubkey: k.Base64,
		State: StatePending, CreatedAt: stForged.nowString(), UpdatedAt: stForged.nowString(),
	}
	raw, _ := json.Marshal(forged)
	_ = os.WriteFile(filepath.Join(stForged.Paths.PendingDir, other.FingerprintHex+".json"), raw, 0600)
	list, err := stForged.ListPending(Config{})
	if err != nil || len(list) != 0 {
		t.Fatalf("forged spool entry leaked into ListPending: %+v %v", list, err)
	}
}
