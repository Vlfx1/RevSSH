package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"revssh/internal/contract"
	"revssh/internal/registry"
)

func totalSentSignals(mb *mockProcBackend) int {
	n := 0
	for _, list := range mb.signals {
		n += len(list)
	}
	return n
}

func TestActiveRevokeP1_2FailClosedNoSignalCases(t *testing.T) {
	const tunnelUID = 997

	t.Run("listeners present but zero verified holders returns error and zero signals", func(t *testing.T) {
		mb := newMockBackend()
		mb.procs[501] = &mockProc{ip: "127.0.1.5", comm: "nginx", cmdline: "nginx: worker", uid: 33, startTime: "10", listening: true, alive: true}
		mb.procs[502] = &mockProc{ip: "127.0.1.5", comm: "sshd", cmdline: "sshd: root@pts/0", uid: 0, startTime: "11", listening: true, alive: true}
		mb.procs[503] = &mockProc{ip: "127.0.1.5", comm: "sshd", cmdline: "", uid: tunnelUID, startTime: "12", listening: true, alive: true} // tunnel-r empty cmdline must be rejected

		n, err := runActiveRevoke("127.0.1.5", mb, tunnelUID, time.Millisecond, time.Millisecond)
		if err == nil {
			t.Fatalf("expected non-nil error when listeners exist but all filtered (n=%d fake green)", n)
		}
		if totalSentSignals(mb) != 0 {
			t.Fatalf("signals sent to unverified holders: %+v", mb.signals)
		}
	})

	t.Run("startTime returns false or empty string sends zero signals and errors", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			noStartTime bool
			startVal    string
		}{
			{"false return", true, ""},
			{"empty string with ok=true", false, ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				mb := newMockBackend()
				mb.procs[101] = &mockProc{
					ip: "127.0.1.7", comm: "sshd", cmdline: "sshd: tunnel-r@notty",
					uid: tunnelUID, startTime: tc.startVal, noStartTime: tc.noStartTime,
					listening: true, alive: true,
				}
				_, err := runActiveRevoke("127.0.1.7", mb, tunnelUID, time.Millisecond, time.Millisecond)
				if err == nil {
					t.Fatal("expected error when startTime missing")
				}
				if totalSentSignals(mb) != 0 {
					t.Fatalf("signals were sent despite missing startTime: %+v", mb.signals)
				}
			})
		}
	})

	t.Run("identity mutation with unchanged startTime never gets SIGKILL", func(t *testing.T) {
		mb := newMockBackend()
		mb.procs[101] = &mockProc{
			ip: "127.0.1.8", comm: "sshd", cmdline: "sshd: tunnel-r@notty",
			uid: tunnelUID, startTime: "constant-start", listening: true, alive: true, ignoreTerm: true,
		}
		w := &identityMutateBackend{mockProcBackend: mb}
		_, err := runActiveRevoke("127.0.1.8", w, tunnelUID, time.Millisecond, time.Millisecond)
		if err == nil {
			t.Fatal("expected residual listener error after identity mutation block")
		}
		// Only the initial SIGTERM (sent before mutation) may exist; never SIGKILL after cmdline/uid change.
		sigs := mb.signals[101]
		for _, s := range sigs {
			if s == sigKill {
				t.Fatalf("SIGKILL sent to process whose cmdline/uid changed (startTime unchanged): %v", sigs)
			}
		}
	})

	t.Run("covers both root monitor and tunnel-r child fd ownership on same slot", func(t *testing.T) {
		mb := newMockBackend()
		mb.procs[201] = &mockProc{ip: "127.0.1.11", comm: "sshd", cmdline: "sshd: tunnel-r [priv]", uid: 0, startTime: "1001", listening: true, alive: true}
		mb.procs[202] = &mockProc{ip: "127.0.1.11", comm: "sshd", cmdline: "sshd: tunnel-r@notty", uid: tunnelUID, startTime: "1002", listening: true, alive: true}
		// Another slot's root monitor must never be touched.
		mb.procs[301] = &mockProc{ip: "127.0.1.12", comm: "sshd", cmdline: "sshd: tunnel-r [priv]", uid: 0, startTime: "2001", listening: true, alive: true}

		n, err := runActiveRevoke("127.0.1.11", mb, tunnelUID, time.Millisecond, time.Millisecond)
		if err != nil || n != 2 {
			t.Fatalf("expected clean revoke of both root monitor & tunnel-r child (n=%d, err=%v)", n, err)
		}
		if len(mb.signals[201]) == 0 || len(mb.signals[202]) == 0 {
			t.Fatalf("both root monitor and tunnel-r child should be signaled: %+v", mb.signals)
		}
		if len(mb.signals[301]) != 0 || !mb.procs[301].alive {
			t.Fatalf("other slot monitor 301 disturbed: %+v", mb.signals[301])
		}
	})

	t.Run("second scan still has listener returns error even if non-target", func(t *testing.T) {
		mb := newMockBackend()
		mb.procs[101] = &mockProc{ip: "127.0.1.20", comm: "sshd", cmdline: "sshd: tunnel-r@notty", uid: tunnelUID, startTime: "10", listening: true, alive: true}
		// Non-target holder occupies same slot (simulating race where slot re-bound or mismatch).
		mb.procs[199] = &mockProc{ip: "127.0.1.20", comm: "sshd", cmdline: "sshd: tunnel-r@other", uid: tunnelUID, startTime: "11", listening: true, alive: true, ignoreTerm: true, noStartTime: true}
		// Note: noStartTime on 199 causes pre-signal abort error (also fail-closed); use non-target comm to skip pre-check.
		mb.procs[199].comm = "socat"
		mb.procs[199].cmdline = "socat"
		mb.procs[199].noStartTime = false
		mb.procs[199].uid = 0
		// 199 is non-target (socat); initial holders include 199 -> filtered out, 101 IS target so initial targets non-empty.
		// 101 gets SIGTERM and dies; 199 (socat) never signaled and stays listening -> MUST return error.
		_, err := runActiveRevoke("127.0.1.20", mb, tunnelUID, time.Millisecond, time.Millisecond)
		if err == nil {
			t.Fatal("runActiveRevoke returned nil while residual socat listener still present on slot")
		}
		if len(mb.signals[199]) != 0 {
			t.Fatalf("non-target socat PID 199 received signals: %v", mb.signals[199])
		}
	})
}

type identityMutateBackend struct {
	*mockProcBackend
	mutated bool
}

func (w *identityMutateBackend) sleep(d time.Duration) {
	if !w.mutated {
		w.mutated = true
		p := w.procs[101]
		p.cmdline = "sshd: someone-else@pts/1" // changed cmdline, same startTime!
		p.uid = 0                              // also changed uid
		p.alive = true
		p.listening = true
	}
}

func TestStatusAndExecPassFConfigFlag(t *testing.T) {
	f := newCLIFixture(t)
	seedDevicesForProbe(t, f, nil)
	customMain := filepath.Join(f.dir, "custom-home", "my_ssh_config")
	_ = os.MkdirAll(filepath.Dir(customMain), 0700)
	_ = os.WriteFile(customMain, []byte("Include "+filepath.ToSlash(f.managedConfig)+"\n"), 0600)

	var mu sync.Mutex
	argvByHost := map[string][]string{}
	o := f.opts()
	o.ProbeListen = func(string, time.Duration) bool { return true }
	o.RunSSH = func(ctx context.Context, argv []string) (string, string, int, error) {
		mu.Lock()
		defer mu.Unlock()
		// Extract host (first token after -F/-o options).
		host := ""
		for i := 0; i < len(argv); i++ {
			if argv[i] == "-F" || argv[i] == "-o" {
				i++
				continue
			}
			host = argv[i]
			break
		}
		argvByHost[host] = append([]string(nil), argv...)
		return "ok", "", 0, nil
	}

	// status with --ssh-config override
	code, _, errS := runServerWithOpts([]string{
		"revssh", "status", "--registry", f.paths.Registry, "--ssh-config", customMain, "--timeout", "1s",
	}, o)
	if code != 0 {
		t.Fatalf("status failed: %d %s", code, errS)
	}
	for _, host := range []string{"alpha", "beta"} {
		av := argvByHost[host]
		if len(av) < 2 || av[0] != "-F" || av[1] != customMain {
			t.Fatalf("status ssh argv missing -F %s for %s: %v", customMain, host, av)
		}
	}

	// exec with --ssh-config override
	mu.Lock()
	argvByHost = map[string][]string{}
	mu.Unlock()
	code, _, errS = runServerWithOpts([]string{
		"revssh", "exec", "--all", "--registry", f.paths.Registry, "--ssh-config", customMain, "--timeout", "2s", "--", "hostname",
	}, o)
	if code != 0 {
		t.Fatalf("exec failed: %d %s", code, errS)
	}
	for _, host := range []string{"alpha", "beta", "gamma"} {
		av := argvByHost[host]
		if len(av) < 2 || av[0] != "-F" || av[1] != customMain {
			t.Fatalf("exec ssh argv missing -F %s for %s: %v", customMain, host, av)
		}
	}
}

func TestUpdateAtomicSyncFailureRollbackExactBytes(t *testing.T) {
	f := newCLIFixture(t)
	keyA := serverTestKey(t)
	f.enroll(t, keyA)
	if code, _, errS := f.run("approve", keyA.Fingerprint, "--alias", "alpha"); code != 0 {
		t.Fatalf("initial approve failed: %s", errS)
	}

	// Snapshot all registry-side files before failure injection.
	p := registry.Paths{Registry: f.paths.Registry}.Resolve()
	regBefore, _ := os.ReadFile(p.Registry)
	bakBefore, bakExistsBefore := func() ([]byte, bool) {
		b, e := os.ReadFile(p.Backup)
		return b, e == nil
	}()
	blBefore, blErr := os.ReadFile(f.paths.Blacklist)

	// Block managed config write AFTER Preflight: turn managed file path into a NON-EMPTY DIRECTORY.
	// Preflight only checks main Include + renders in memory (passes), but writeManagedAtomic rename fails.
	if err := os.Remove(f.managedConfig); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(f.managedConfig, 0755); err != nil {
		t.Fatal(err)
	}
	keepFile := filepath.Join(f.managedConfig, "blocker.keep")
	if err := os.WriteFile(keepFile, []byte("block"), 0644); err != nil {
		t.Fatal(err)
	}

	// 1) approve second key -> SyncManaged write fails -> full rollback under same lock.
	keyB := serverTestKey(t)
	f.enroll(t, keyB)
	code, _, errS := f.run("approve", keyB.Fingerprint, "--alias", "beta")
	if code == 0 {
		t.Fatalf("approve unexpectedly succeeded when managed path is blocked dir: %s", errS)
	}
	regAfter, _ := os.ReadFile(p.Registry)
	if !bytes.Equal(regAfter, regBefore) {
		t.Fatalf("registry.json NOT rolled back to exact prior bytes on SyncManaged write failure!\nbefore=%s\nafter=%s", regBefore, regAfter)
	}
	bakAfter, bakErr := os.ReadFile(p.Backup)
	if bakExistsBefore != (bakErr == nil) || (bakExistsBefore && !bytes.Equal(bakAfter, bakBefore)) {
		t.Fatal(".bak was not restored to prior bytes/state on rollback")
	}
	blAfter, _ := os.ReadFile(f.paths.Blacklist)
	if !bytes.Equal(blAfter, blBefore) {
		t.Fatalf("blacklist_fps.txt changed on rolled-back approve: before=%q after=%q (orig err %v)", blBefore, blAfter, blErr)
	}
	// Pending keyB must STILL be in spool (not consumed by failed approve).
	list, err := registry.NewStore(f.paths).ListPending(registry.Config{})
	if err != nil {
		t.Fatalf("ListPending after rollback failed: %v", err)
	}
	foundB := false
	for _, pe := range list {
		if pe.Fingerprint == keyB.Fingerprint {
			foundB = true
		}
	}
	if !foundB {
		t.Fatal("pending entry keyB disappeared after failed approve rollback")
	}

	// 2) set alpha --slot -> same write failure -> rollback exact.
	code, _, _ = f.run("set", "alpha", "--slot", "127.0.1.33")
	if code == 0 {
		t.Fatal("set --slot succeeded despite blocked managed path")
	}
	regAfterSet, _ := os.ReadFile(p.Registry)
	if !bytes.Equal(regAfterSet, regBefore) {
		t.Fatal("registry.json not byte-identical after failed set rollback")
	}
}

func TestConcurrentApproveSerializedManagedRender(t *testing.T) {
	f := newCLIFixture(t)
	const N = 6
	keys := make([]contract.Ed25519PublicKey, N)
	for i := 0; i < N; i++ {
		keys[i] = serverTestKey(t)
		f.enroll(t, keys[i])
	}

	var wg sync.WaitGroup
	codes := make([]int, N)
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var out, errB bytes.Buffer
			o := f.opts()
			o.Out = &out
			o.Err = &errB
			argv := []string{"revssh", "approve", keys[i].Fingerprint,
				"--alias", fmt.Sprintf("conc%d", i),
				"--config", f.paths.Config, "--registry", f.paths.Registry,
				"--blacklist-file", f.paths.Blacklist, "--pending-dir", f.paths.PendingDir,
				"--ssh-config", f.mainConfig, "--managed-ssh-config", f.managedConfig,
			}
			codes[i] = RunServerWithOptions(argv, o)
		}(i)
	}
	wg.Wait()
	for i, c := range codes {
		if c != 0 {
			t.Fatalf("concurrent approve %d failed: code=%d", i, c)
		}
	}
	managed, _ := os.ReadFile(f.managedConfig)
	for i := 0; i < N; i++ {
		wantHost := fmt.Sprintf("Host conc%d\n", i)
		if !strings.Contains(string(managed), wantHost) {
			t.Fatalf("managed config lost concurrent approve %d (stale snapshot overwrite!):\n%s", i, managed)
		}
	}
}

func TestP2_8FlagDefaultsInheritOptionsPaths(t *testing.T) {
	dir := t.TempDir()
	customBL := filepath.Join(dir, "my-custom-blacklist.list")
	customSpool := filepath.Join(dir, "my-custom-spool-dir")
	paths := registry.Paths{
		Config:     filepath.Join(dir, "cfg.json"),
		Registry:   filepath.Join(dir, "reg.json"),
		Blacklist:  customBL,
		PendingDir: customSpool,
	}
	_ = os.WriteFile(paths.Config, []byte(`{"fleet_pubkeys":[]}`), 0644)
	st := registry.NewStore(paths)
	if err := st.Update(func(r *registry.Registry) (bool, error) { return true, nil }); err != nil {
		t.Fatal(err)
	}

	// Manually write a valid pending spool file inside customSpool (non-derived name).
	key := serverTestKey(t)
	_ = os.MkdirAll(customSpool, 0700)
	pe := registry.PendingEntry{
		Fingerprint: key.Fingerprint, Pubkey: key.Base64, State: registry.StatePending,
		CreatedAt: time.Now().UTC().Format(time.RFC3339), UpdatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	peRaw, _ := json.Marshal(pe)
	_ = os.WriteFile(filepath.Join(customSpool, key.FingerprintHex+".json"), peRaw, 0600)

	// Run `pending` and `reject` WITHOUT explicit --blacklist-file or --pending-dir flags.
	// They must use o.Paths.Blacklist and o.Paths.PendingDir (P2-8 inheritance).
	var outB bytes.Buffer
	code := RunServerWithOptions([]string{"revssh", "pending", "--json"}, Options{Paths: paths, Out: &outB, Err: &outB})
	if code != 0 || !strings.Contains(outB.String(), key.Fingerprint) {
		t.Fatalf("pending did not read custom o.Paths.PendingDir: code=%d out=%s", code, outB.String())
	}
	outB.Reset()
	code = RunServerWithOptions([]string{"revssh", "reject", key.Fingerprint}, Options{Paths: paths, Out: &outB, Err: &outB})
	if code != 0 {
		t.Fatalf("reject with inherited paths failed: code=%d out=%s", code, outB.String())
	}
	// Blacklist file written to customBL, NOT the derived <dir>/blacklist_fps.txt!
	if _, err := os.Stat(customBL); err != nil {
		t.Fatalf("custom o.Paths.Blacklist file was not created: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "blacklist_fps.txt")); !os.IsNotExist(err) {
		t.Fatal("reject wrote to derived blacklist path instead of inherited o.Paths.Blacklist")
	}
	if _, err := os.Stat(filepath.Join(customSpool, key.FingerprintHex+".json")); !os.IsNotExist(err) {
		t.Fatal("pending spool entry in custom PendingDir was not removed")
	}
}
