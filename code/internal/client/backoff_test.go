package client

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestBackoffSequences(t *testing.T) {
	p := backoffPolicy{
		networkBase: time.Second,
		networkMax:  60 * time.Second,
		authBase:    30 * time.Second,
		authMax:     300 * time.Second,
		jitter:      func(d time.Duration) time.Duration { return d },
	}
	var st backoffState
	authWant := []time.Duration{30 * time.Second, 60 * time.Second, 120 * time.Second, 240 * time.Second, 300 * time.Second, 300 * time.Second}
	for i, want := range authWant {
		if got := p.Next(&st, failureAuth, false); got != want {
			t.Errorf("auth delay[%d] = %s, want %s", i, got, want)
		}
	}
	var nt backoffState
	netWant := []time.Duration{1 * time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 32 * time.Second, 60 * time.Second, 60 * time.Second}
	for i, want := range netWant {
		if got := p.Next(&nt, failureNetwork, false); got != want {
			t.Errorf("network delay[%d] = %s, want %s", i, got, want)
		}
	}
	var bt backoffState
	if got := p.Next(&bt, failureBind, false); got != time.Second {
		t.Errorf("bind treated as network: got %s", got)
	}
	// Stable >=60s resets attempt counters to base.
	var rt backoffState
	_ = p.Next(&rt, failureNetwork, false)
	_ = p.Next(&rt, failureNetwork, false)
	if got := p.Next(&rt, failureNetwork, true); got != time.Second {
		t.Errorf("stable reset delay = %s, want 1s", got)
	}
	var at backoffState
	_ = p.Next(&at, failureAuth, false)
	if got := p.Next(&at, failureAuth, true); got != 30*time.Second {
		t.Errorf("auth stable reset delay = %s, want 30s", got)
	}
}

func TestJitterBounds(t *testing.T) {
	for _, base := range []time.Duration{time.Second, 30 * time.Second, 300 * time.Second} {
		for i := 0; i < 200; i++ {
			got := jitter20(base)
			lo := time.Duration(float64(base) * 0.8)
			hi := time.Duration(float64(base)*1.2) + time.Millisecond
			if got < lo || got > hi {
				t.Fatalf("jitter20(%s) = %s outside [%s,%s]", base, got, lo, hi)
			}
		}
	}
	if jitter20(0) != 0 {
		t.Fatalf("jitter20(0) != 0")
	}
	// Cap is applied after jitter.
	p := defaultBackoffPolicy()
	var st backoffState
	for i := 0; i < 20; i++ {
		d := p.Next(&st, failureAuth, false)
		if d > 300*time.Second {
			t.Fatalf("auth delay %s exceeded cap", d)
		}
	}
	var nt backoffState
	for i := 0; i < 20; i++ {
		d := p.Next(&nt, failureNetwork, false)
		if d > 60*time.Second {
			t.Fatalf("network delay %s exceeded cap", d)
		}
	}
}

func TestAuthBackoffAttemptsWithin180s(t *testing.T) {
	// Even at the lower jitter bound, auth failures must stay <= 6 attempts
	// in 180 seconds.
	p := backoffPolicy{
		networkBase: time.Second,
		networkMax:  60 * time.Second,
		authBase:    30 * time.Second,
		authMax:     300 * time.Second,
		jitter:      func(d time.Duration) time.Duration { return time.Duration(float64(d) * 0.8) },
	}
	var st backoffState
	elapsed := time.Duration(0)
	attemptsAt := []time.Duration{elapsed}
	for i := 0; i < 10; i++ {
		d := p.Next(&st, failureAuth, false)
		elapsed += d
		attemptsAt = append(attemptsAt, elapsed)
	}
	count := 0
	for _, at := range attemptsAt {
		if at < 180*time.Second {
			count++
		}
	}
	if count > 6 {
		t.Fatalf("%d auth attempts before 180s, want <= 6 (times=%v)", count, attemptsAt)
	}
	if count < 3 {
		t.Fatalf("%d auth attempts before 180s, unexpectedly low (times=%v)", count, attemptsAt)
	}
}

func TestClassifyFailure(t *testing.T) {
	cases := []struct {
		stderr string
		err    error
		want   failureKind
	}{
		{"Permission denied (publickey).\n", errors.New("exit status 255"), failureAuth},
		{"Warning: remote port forwarding failed for listen port 2222\n", errors.New("exit status 255"), failureBind},
		{"Error: remote port forwarding failed for listen port 2222\n", errors.New("exit status 255"), failureBind},
		{"ssh: connect to host x port 22: Connection timed out\n", errors.New("exit status 255"), failureNetwork},
		{"Could not resolve hostname x\n", errors.New("exit status 255"), failureNetwork},
		{"", errors.New("exit status 255"), failureNetwork},
		{"Host key verification failed.\n", errors.New("exit status 255"), failureAuth},
		{"REMOTE HOST IDENTIFICATION HAS CHANGED!\n", errors.New("exit status 255"), failureAuth},
		{"bind [127.0.1.1]:2222: Address already in use\n", errors.New("exit status 255"), failureBind},
	}
	for _, tc := range cases {
		if got := classifyFailure(tc.stderr, tc.err); got != tc.want {
			t.Errorf("classifyFailure(%q, %v) = %s, want %s", tc.stderr, tc.err, got, tc.want)
		}
	}
}

func TestDefaultBackoffPolicyValues(t *testing.T) {
	p := defaultBackoffPolicy()
	if p.networkBase != time.Second || p.networkMax != 60*time.Second ||
		p.authBase != 30*time.Second || p.authMax != 300*time.Second {
		t.Fatalf("defaultBackoffPolicy = network[%s,%s] auth[%s,%s], want network[1s,60s] auth[30s,300s]",
			p.networkBase, p.networkMax, p.authBase, p.authMax)
	}
	if p.jitter == nil {
		t.Fatalf("defaultBackoffPolicy jitter is nil")
	}
}

func worstJitter08(d time.Duration) time.Duration {
	return time.Duration(float64(d) * 0.8)
}

// countAuthFailuresWithin drives the real runLoop with a virtual clock and
// returns how many startTunnel attempts occur before horizon.
func countAuthFailuresWithin(t *testing.T, policy backoffPolicy, horizon time.Duration) int {
	t.Helper()
	base := time.Unix(0, 0)
	clock := base
	var attempts []time.Duration
	deps := runLoopDeps{
		resolveSlot: func(context.Context, bool) (string, error) {
			return "127.0.1.1:2222", nil
		},
		startTunnel: func(string) (tunnelProcess, *safeBuffer, error) {
			attempts = append(attempts, clock.Sub(base))
			buf := newSafeBuffer(1024)
			_, _ = buf.Write([]byte("Permission denied (publickey).\n"))
			return &fakeTunnelProc{waitErr: errors.New("exit status 255")}, buf, nil
		},
		sleep: func(_ context.Context, d time.Duration) bool {
			clock = clock.Add(d)
			// Stop after the horizon plus several capped delays; the count is
			// evaluated strictly before horizon below.
			return clock.Sub(base) < 30*time.Minute
		},
		now:    func() time.Time { return clock },
		policy: policy,
		logf:   func(string, ...any) {},
	}
	if err := runLoop(context.Background(), deps); err != nil {
		t.Fatalf("runLoop: %v", err)
	}
	count := 0
	for _, at := range attempts {
		if at < horizon {
			count++
		}
	}
	return count
}

func TestDefaultBackoffPolicyRunLoopAuthAttemptsWithin180s(t *testing.T) {
	policy := defaultBackoffPolicy()
	policy.jitter = worstJitter08 // worst-case lower bound jitter 0.8
	count := countAuthFailuresWithin(t, policy, 180*time.Second)
	t.Logf("defaultBackoffPolicy worst-jitter auth attempts within 180s = %d", count)
	if count > 6 || count < 2 {
		t.Fatalf("defaultBackoffPolicy auth attempts within 180s = %d, want <=6 && >=2", count)
	}

	// Mutation red anchor: authBase=1s would produce >6 attempts in 180s and
	// must be caught by the same bound.
	mutant := defaultBackoffPolicy()
	mutant.authBase = time.Second
	mutant.jitter = worstJitter08
	mutantCount := countAuthFailuresWithin(t, mutant, 180*time.Second)
	t.Logf("mutant authBase=1s worst-jitter auth attempts within 180s = %d (must be >6)", mutantCount)
	if mutantCount <= 6 {
		t.Fatalf("mutation anchor failed: authBase=1s produced only %d attempts within 180s", mutantCount)
	}
}
