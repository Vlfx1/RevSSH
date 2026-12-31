package client

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestParseSlotOutput(t *testing.T) {
	valid := map[string]string{
		"127.0.1.1:2222\n":   "127.0.1.1:2222",
		"127.0.1.254:2222":   "127.0.1.254:2222",
		"127.0.1.7:2222\r\n": "127.0.1.7:2222",
	}
	for in, want := range valid {
		got, err := parseSlotOutput([]byte(in))
		if err != nil || got != want {
			t.Errorf("parseSlotOutput(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	invalid := []string{
		"",
		"\n",
		"127.0.1.0:2222\n",
		"127.0.1.255:2222\n",
		"127.0.1.1:22\n",
		"127.0.1.1:2222 extra\n",
		"banner\n127.0.1.1:2222\n",
		"127.0.1.1:2222\n\n",
		" 127.0.1.1:2222\n",
		"127.0.1.1:2222 \n",
		"127.0.1.1:2222\rjunk",
	}
	for _, in := range invalid {
		if got, err := parseSlotOutput([]byte(in)); err == nil {
			t.Errorf("parseSlotOutput(%q) = %q, nil; want error", in, got)
		}
	}
}

func TestSlotCacheRoundTripAndPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cache dir")
	path := filepath.Join(dir, "slot cache")
	if err := writeSlotCache(path, "127.0.1.9:2222"); err != nil {
		t.Fatalf("writeSlotCache: %v", err)
	}
	got, err := readSlotCache(path)
	if err != nil || got != "127.0.1.9:2222" {
		t.Fatalf("readSlotCache = %q, %v", got, err)
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("cache mode = %04o, want 0600", st.Mode().Perm())
		}
	}
	if err := writeSlotCache(path, "bogus"); err == nil {
		t.Fatalf("writeSlotCache accepted bogus slot")
	}
	if _, err := readSlotCache(path); err != nil {
		t.Fatalf("cache corrupted after rejected write: %v", err)
	}
	if err := os.WriteFile(path, []byte("banner\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readSlotCache(path); err == nil {
		t.Fatalf("readSlotCache accepted banner")
	}
}

func TestSlotProviderManualRefreshCacheFallback(t *testing.T) {
	dir := t.TempDir()
	cache := filepath.Join(dir, "slot_cache")
	var fetchCalls int
	fetchSlot := "127.0.1.5:2222"
	fetchErr := error(nil)
	fetch := func(context.Context) (string, error) {
		fetchCalls++
		if fetchErr != nil {
			return "", fetchErr
		}
		return fetchSlot, nil
	}
	logs := 0
	p := &slotProvider{cachePath: cache, fetch: fetch, logf: func(string, ...any) { logs++ }}

	// Initial refresh=true fetches and populates cache.
	got, err := p.Resolve(context.Background(), true)
	if err != nil || got != "127.0.1.5:2222" || fetchCalls != 1 {
		t.Fatalf("initial resolve = %q, %v, calls=%d", got, err, fetchCalls)
	}
	// refresh=false uses cache without calling fetch.
	got, err = p.Resolve(context.Background(), false)
	if err != nil || got != "127.0.1.5:2222" || fetchCalls != 1 {
		t.Fatalf("cached resolve = %q, %v, calls=%d", got, err, fetchCalls)
	}
	// refresh=true fetches a moved slot and updates cache.
	fetchSlot = "127.0.1.11:2222"
	got, err = p.Resolve(context.Background(), true)
	if err != nil || got != "127.0.1.11:2222" || fetchCalls != 2 {
		t.Fatalf("refresh resolve = %q, %v, calls=%d", got, err, fetchCalls)
	}
	// fetch failure falls back to last cache.
	fetchErr = errors.New("temporary failure")
	got, err = p.Resolve(context.Background(), true)
	if err != nil || got != "127.0.1.11:2222" {
		t.Fatalf("fallback resolve = %q, %v", got, err)
	}
	if logs == 0 {
		t.Fatalf("expected warning log on cache fallback")
	}

	// No cache plus failing fetch returns error.
	p2 := &slotProvider{cachePath: filepath.Join(dir, "missing"), fetch: func(context.Context) (string, error) {
		return "", errors.New("down")
	}, logf: func(string, ...any) {}}
	if _, err := p2.Resolve(context.Background(), true); err == nil {
		t.Fatalf("expected error with no cache and failing fetch")
	}

	// Manual override wins without fetch/cache.
	calls := 0
	p3 := &slotProvider{
		manual:    "127.0.1.42:2222",
		cachePath: filepath.Join(dir, "other"),
		fetch: func(context.Context) (string, error) {
			calls++
			return "127.0.1.1:2222", nil
		},
		logf: func(string, ...any) {},
	}
	got, err = p3.Resolve(context.Background(), true)
	if err != nil || got != "127.0.1.42:2222" || calls != 0 {
		t.Fatalf("manual resolve = %q, %v, calls=%d", got, err, calls)
	}
}

func TestFetchSlotWithMockSSH(t *testing.T) {
	helper := helperBinary(t)
	logPath := filepath.Join(t.TempDir(), "mock.log")
	t.Setenv("REVSSH_MOCK_LOG", logPath)
	t.Setenv("REVSSH_MOCK_SLOT_OUTPUT", "127.0.1.7:2222\n")
	o := testOptions(t)
	o.acceptNewHostKey = false
	tools := sshTools{SSHPath: helper, SSHVersion: "mock", KeygenPath: helper}
	got, err := fetchSlot(context.Background(), tools, o, o.keyPath)
	if err != nil {
		t.Fatalf("fetchSlot: %v", err)
	}
	if got != "127.0.1.7:2222" {
		t.Fatalf("slot = %q", got)
	}
	logs := readMockLog(t, logPath)
	if len(logs) != 1 {
		t.Fatalf("mock log entries = %d, want 1", len(logs))
	}
	args := logs[0]
	if args[0] != "-T" || !containsArg(args, "get-slot") {
		t.Fatalf("get-slot args = %#v", args)
	}
	if got := argAfter(args, "-i"); got != o.keyPath {
		t.Fatalf("-i = %q, want %q", got, o.keyPath)
	}
	if !containsArg(args, "BatchMode=yes") || !containsArg(args, "StrictHostKeyChecking=yes") || !containsArg(args, "IdentitiesOnly=yes") {
		t.Fatalf("missing safety args: %#v", args)
	}
	if !containsArg(args, "UserKnownHostsFile="+o.knownHostsPath) {
		t.Fatalf("missing known hosts option: %#v", args)
	}
	if containsArg(args, "-N") || containsArg(args, "-R") {
		t.Fatalf("get-slot must not start tunnel: %#v", args)
	}

	// Banner pollution must fail.
	t.Setenv("REVSSH_MOCK_SLOT_OUTPUT", "Welcome\n127.0.1.7:2222\n")
	if _, err := fetchSlot(context.Background(), tools, o, o.keyPath); err == nil {
		t.Fatalf("fetchSlot accepted banner pollution")
	}

	// Non-zero exit carries stderr.
	t.Setenv("REVSSH_MOCK_SLOT_OUTPUT", "")
	t.Setenv("REVSSH_MOCK_SLOT_EXIT", "255")
	t.Setenv("REVSSH_MOCK_SLOT_STDERR", "Permission denied (publickey).\n")
	if _, err := fetchSlot(context.Background(), tools, o, o.keyPath); err == nil {
		t.Fatalf("fetchSlot accepted non-zero exit")
	}
}
