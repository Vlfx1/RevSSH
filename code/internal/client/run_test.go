package client

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type fakeTunnelProc struct {
	waitFn     func() error
	waitErr    error
	termOnce   sync.Once
	terminated chan struct{}
}

func (f *fakeTunnelProc) Wait() error {
	if f.waitFn != nil {
		return f.waitFn()
	}
	return f.waitErr
}

func (f *fakeTunnelProc) Terminate() error {
	if f.terminated != nil {
		f.termOnce.Do(func() { close(f.terminated) })
	}
	return nil
}

func testBackoff() backoffPolicy {
	return backoffPolicy{
		networkBase: time.Second,
		networkMax:  60 * time.Second,
		authBase:    30 * time.Second,
		authMax:     300 * time.Second,
		jitter:      func(d time.Duration) time.Duration { return d },
	}
}

func TestRunLoopAuthBackoffAndNoRefresh(t *testing.T) {
	var delays []time.Duration
	var refreshes []bool
	startCalls := 0

	deps := runLoopDeps{
		resolveSlot: func(ctx context.Context, refresh bool) (string, error) {
			refreshes = append(refreshes, refresh)
			if len(refreshes) >= 2 {
				return "", context.Canceled
			}
			return "127.0.1.1:2222", nil
		},
		startTunnel: func(slot string) (tunnelProcess, *safeBuffer, error) {
			startCalls++
			buf := newSafeBuffer(1024)
			_, _ = buf.Write([]byte("Permission denied (publickey).\n"))
			return &fakeTunnelProc{waitErr: errors.New("exit status 255")}, buf, nil
		},
		sleep: func(ctx context.Context, d time.Duration) bool {
			delays = append(delays, d)
			if len(delays) == 1 {
				return true
			}
			return false
		},
		now:    time.Now,
		policy: testBackoff(),
		logf:   func(string, ...any) {},
	}
	if err := runLoop(context.Background(), deps); err != nil {
		t.Fatalf("runLoop: %v", err)
	}
	if startCalls != 1 {
		t.Fatalf("startCalls = %d, want 1", startCalls)
	}
	if len(delays) == 0 || delays[0] != 30*time.Second {
		t.Fatalf("first auth delay = %v, want 30s", delays)
	}
	if len(refreshes) < 2 || !refreshes[0] || refreshes[1] {
		t.Fatalf("refreshes = %v, want [true false]", refreshes)
	}
}

func TestRunLoopAuthDelaysProgression(t *testing.T) {
	var delays []time.Duration
	clock := time.Unix(1000, 0)
	var attemptTimes []time.Duration
	base := clock

	deps := runLoopDeps{
		resolveSlot: func(ctx context.Context, refresh bool) (string, error) {
			return "127.0.1.1:2222", nil
		},
		startTunnel: func(slot string) (tunnelProcess, *safeBuffer, error) {
			attemptTimes = append(attemptTimes, clock.Sub(base))
			buf := newSafeBuffer(1024)
			_, _ = buf.Write([]byte("Permission denied (publickey).\n"))
			return &fakeTunnelProc{waitErr: errors.New("exit status 255")}, buf, nil
		},
		sleep: func(ctx context.Context, d time.Duration) bool {
			delays = append(delays, d)
			clock = clock.Add(d)
			return len(delays) < 8
		},
		now:    func() time.Time { return clock },
		policy: testBackoff(),
		logf:   func(string, ...any) {},
	}
	if err := runLoop(context.Background(), deps); err != nil {
		t.Fatalf("runLoop: %v", err)
	}
	want := []time.Duration{
		30 * time.Second, 60 * time.Second, 120 * time.Second, 240 * time.Second,
		300 * time.Second, 300 * time.Second, 300 * time.Second, 300 * time.Second,
	}
	if len(delays) != len(want) {
		t.Fatalf("delays = %v, want %v", delays, want)
	}
	for i := range want {
		if delays[i] != want[i] {
			t.Errorf("delay[%d] = %s, want %s", i, delays[i], want[i])
		}
	}
	countBefore180 := 0
	for _, at := range attemptTimes {
		if at < 180*time.Second {
			countBefore180++
		}
	}
	if countBefore180 > 6 {
		t.Fatalf("%d attempts within 180s, want <= 6 (times=%v)", countBefore180, attemptTimes)
	}
}

func TestRunLoopBindFailureForcesSlotRefresh(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var refreshes []bool
	startCalls := 0
	sleepCalls := 0
	deps := runLoopDeps{
		resolveSlot: func(c context.Context, refresh bool) (string, error) {
			refreshes = append(refreshes, refresh)
			if len(refreshes) >= 2 {
				cancel()
				return "", context.Canceled
			}
			return "127.0.1.1:2222", nil
		},
		startTunnel: func(slot string) (tunnelProcess, *safeBuffer, error) {
			startCalls++
			buf := newSafeBuffer(1024)
			_, _ = buf.Write([]byte("Warning: remote port forwarding failed for listen port 2222\n"))
			return &fakeTunnelProc{waitErr: errors.New("exit status 255")}, buf, nil
		},
		sleep: func(c context.Context, d time.Duration) bool {
			sleepCalls++
			return c.Err() == nil
		},
		now:    time.Now,
		policy: testBackoff(),
		logf:   func(string, ...any) {},
	}
	if err := runLoop(ctx, deps); err != nil {
		t.Fatalf("runLoop: %v", err)
	}
	if startCalls != 1 {
		t.Fatalf("startCalls = %d, want 1", startCalls)
	}
	if len(refreshes) < 2 || !refreshes[0] || !refreshes[1] {
		t.Fatalf("refreshes = %v, want [true true]", refreshes)
	}
	// First sleep is the bind backoff; the second is the cancelled resolve path.
	if sleepCalls < 1 {
		t.Fatalf("sleepCalls = %d, want >= 1", sleepCalls)
	}
}

func TestRunLoopStableTunnelResetsBackoff(t *testing.T) {
	var delays []time.Duration
	clock := time.Unix(2000, 0)
	startCalls := 0
	deps := runLoopDeps{
		resolveSlot: func(context.Context, bool) (string, error) { return "127.0.1.2:2222", nil },
		startTunnel: func(string) (tunnelProcess, *safeBuffer, error) {
			startCalls++
			buf := newSafeBuffer(1024)
			_, _ = buf.Write([]byte("ssh: connect to host x port 22: Connection timed out\n"))
			if startCalls == 1 {
				return &fakeTunnelProc{waitFn: func() error {
					clock = clock.Add(65 * time.Second)
					return errors.New("exit status 255")
				}}, buf, nil
			}
			return &fakeTunnelProc{waitErr: errors.New("exit status 255")}, buf, nil
		},
		sleep: func(ctx context.Context, d time.Duration) bool {
			delays = append(delays, d)
			clock = clock.Add(d)
			return len(delays) < 2
		},
		now:    func() time.Time { return clock },
		policy: testBackoff(),
		logf:   func(string, ...any) {},
	}
	if err := runLoop(context.Background(), deps); err != nil {
		t.Fatalf("runLoop: %v", err)
	}
	if len(delays) != 2 || delays[0] != time.Second || delays[1] != 2*time.Second {
		t.Fatalf("delays = %v, want [1s 2s]", delays)
	}
}

func TestRunLoopCancelTerminatesProcess(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{})
	proc := &fakeTunnelProc{terminated: make(chan struct{})}
	proc.waitFn = func() error {
		<-proc.terminated
		return errors.New("terminated")
	}
	done := make(chan error, 1)
	go func() {
		done <- runLoop(ctx, runLoopDeps{
			resolveSlot: func(context.Context, bool) (string, error) { return "127.0.1.3:2222", nil },
			startTunnel: func(string) (tunnelProcess, *safeBuffer, error) {
				close(started)
				return proc, newSafeBuffer(1024), nil
			},
			sleep:  func(context.Context, time.Duration) bool { return true },
			now:    time.Now,
			policy: testBackoff(),
			logf:   func(string, ...any) {},
		})
	}()
	<-started
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runLoop returned %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("runLoop did not stop after context cancellation")
	}
	select {
	case <-proc.terminated:
	case <-time.After(time.Second):
		t.Fatalf("Terminate was not called on cancellation")
	}
}

func TestRunLoopSlotResolveAndStartErrors(t *testing.T) {
	var delays []time.Duration
	resolveCalls := 0
	deps := runLoopDeps{
		resolveSlot: func(context.Context, bool) (string, error) {
			resolveCalls++
			return "", errors.New("get-slot down")
		},
		startTunnel: func(string) (tunnelProcess, *safeBuffer, error) {
			t.Fatalf("startTunnel should not be called when resolve fails")
			return nil, nil, nil
		},
		sleep: func(ctx context.Context, d time.Duration) bool {
			delays = append(delays, d)
			return len(delays) < 3
		},
		now:    time.Now,
		policy: testBackoff(),
		logf:   func(string, ...any) {},
	}
	if err := runLoop(context.Background(), deps); err != nil {
		t.Fatal(err)
	}
	if resolveCalls != 3 {
		t.Fatalf("resolveCalls = %d, want 3", resolveCalls)
	}
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}
	for i := range want {
		if delays[i] != want[i] {
			t.Fatalf("delays = %v, want %v", delays, want)
		}
	}

	var startDelays []time.Duration
	deps2 := runLoopDeps{
		resolveSlot: func(context.Context, bool) (string, error) { return "127.0.1.4:2222", nil },
		startTunnel: func(string) (tunnelProcess, *safeBuffer, error) {
			return nil, nil, errors.New("start failed")
		},
		sleep: func(ctx context.Context, d time.Duration) bool {
			startDelays = append(startDelays, d)
			return len(startDelays) < 2
		},
		now:    time.Now,
		policy: testBackoff(),
		logf:   func(string, ...any) {},
	}
	if err := runLoop(context.Background(), deps2); err != nil {
		t.Fatal(err)
	}
	if len(startDelays) != 2 || startDelays[0] != time.Second || startDelays[1] != 2*time.Second {
		t.Fatalf("startDelays = %v", startDelays)
	}
}
