package client

import (
	"strings"
	"testing"
)

func TestExpandHome(t *testing.T) {
	home := homeDir()
	if home == "" {
		t.Skip("no home directory available")
	}
	got, err := expandHome("~/.ssh/id_test")
	if err != nil {
		t.Fatalf("expandHome: %v", err)
	}
	if !strings.HasPrefix(got, home) || !strings.HasSuffix(got, ".ssh") && !strings.Contains(got, ".ssh") {
		t.Fatalf("expandHome(%q) = %q (home %q)", "~/.ssh/id_test", got, home)
	}
	if _, err := expandHome(""); err != nil {
		t.Fatalf("expandHome empty: %v", err)
	}
}

func TestValidateHostUserPortLocalTarget(t *testing.T) {
	for _, h := range []string{"example.com", "cloud-host", "127.0.0.1", "host-01.example"} {
		if err := validateHost(h); err != nil {
			t.Errorf("validateHost(%q) = %v", h, err)
		}
	}
	for _, h := range []string{"", "-bad", "bad host", "bad;rm", "a/b", "host\n", strings.Repeat("a", 254)} {
		if err := validateHost(h); err == nil {
			t.Errorf("validateHost(%q) = nil, want error", h)
		}
	}
	for _, u := range []string{"tunnel-r", "root", "user_1"} {
		if err := validateUser(u); err != nil {
			t.Errorf("validateUser(%q) = %v", u, err)
		}
	}
	for _, u := range []string{"", "-root", "a b", "u@h"} {
		if err := validateUser(u); err == nil {
			t.Errorf("validateUser(%q) = nil", u)
		}
	}
	for _, p := range []int{1, 22, 65535} {
		if err := validatePort(p); err != nil {
			t.Errorf("validatePort(%d) = %v", p, err)
		}
	}
	for _, p := range []int{0, -1, 65536} {
		if err := validatePort(p); err == nil {
			t.Errorf("validatePort(%d) = nil", p)
		}
	}
	for _, target := range []string{"127.0.0.1:22", "localhost:8022", "[::1]:22"} {
		if err := validateLocalTarget(target); err != nil {
			t.Errorf("validateLocalTarget(%q) = %v", target, err)
		}
	}
	for _, target := range []string{"", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:70000", "bad host:22", "127.0.0.1:22 extra"} {
		if err := validateLocalTarget(target); err == nil {
			t.Errorf("validateLocalTarget(%q) = nil", target)
		}
	}
}

func TestNormalizeSlotFlag(t *testing.T) {
	cases := map[string]string{
		"127.0.1.1":      "127.0.1.1:2222",
		"127.0.1.254":    "127.0.1.254:2222",
		"127.0.1.7:2222": "127.0.1.7:2222",
	}
	for in, want := range cases {
		got, err := normalizeSlotFlag(in)
		if err != nil || got != want {
			t.Errorf("normalizeSlotFlag(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "127.0.1.0", "127.0.1.255", "127.0.1.1:22", "0.0.0.0:2222", "127.0.1.1:2222 bad"} {
		if _, err := normalizeSlotFlag(in); err == nil {
			t.Errorf("normalizeSlotFlag(%q) = nil error", in)
		}
	}
}
