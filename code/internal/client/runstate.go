package client

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"revssh/internal/contract"
)

const (
	serviceReadyTimeout  = 30 * time.Second
	serviceReadyPoll     = 100 * time.Millisecond
	serviceReadyMinAlive = 5 * time.Second
)

type runState struct {
	PID          int    `json:"pid"`
	Generation   string `json:"generation"`
	StartedAt    int64  `json:"started_at_unix_nano"`
	Slot         string `json:"slot,omitempty"`
	SSHPID       int    `json:"ssh_pid,omitempty"`
	SSHStartedAt int64  `json:"ssh_started_at_unix_nano,omitempty"`
	Ready        bool   `json:"ready"`
	UpdatedAt    int64  `json:"updated_at_unix_nano"`
}

func runStatePath(dataDir string) string {
	return filepath.Join(dataDir, "state", "run-state.json")
}

func newRunGeneration() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("%d-%d", time.Now().UnixNano(), os.Getpid())
}

func readRunState(path string) (*runState, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var st runState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("decode run state %s: %w", path, err)
	}
	return &st, nil
}

func readBaselineGeneration(path string) string {
	st, err := readRunState(path)
	if err != nil {
		return ""
	}
	return st.Generation
}

type runStateWriter struct {
	mu         sync.Mutex
	path       string
	generation string
	pid        int
	startedAt  time.Time
	readyDelay time.Duration
	now        func() time.Time
	alive      func(int) bool
	closed     bool
	seq        int
	timer      *time.Timer
	state      runState
}

func newRunStateWriter(dataDir string) (*runStateWriter, error) {
	return newRunStateWriterWithClock(dataDir, serviceReadyMinAlive, time.Now, processAlive)
}

func newRunStateWriterWithClock(dataDir string, readyDelay time.Duration, now func() time.Time, alive func(int) bool) (*runStateWriter, error) {
	if now == nil {
		now = time.Now
	}
	path := runStatePath(dataDir)
	if err := rejectReparsePath(path); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create run state dir: %w", err)
	}
	st := now()
	w := &runStateWriter{
		path:       path,
		generation: newRunGeneration(),
		pid:        os.Getpid(),
		startedAt:  st,
		readyDelay: readyDelay,
		now:        now,
		alive:      alive,
	}
	w.state = runState{
		PID:        w.pid,
		Generation: w.generation,
		StartedAt:  st.UnixNano(),
		UpdatedAt:  st.UnixNano(),
	}
	if err := w.writeLocked(); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *runStateWriter) writeLocked() error {
	w.state.UpdatedAt = w.now().UnixNano()
	data, err := json.Marshal(w.state)
	if err != nil {
		return err
	}
	dir := filepath.Dir(w.path)
	if err := rejectReparsePath(w.path); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".run-state-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, w.path); err != nil {
		return err
	}
	return nil
}

func (w *runStateWriter) TunnelStarted(slot string, sshPID int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return
	}
	w.seq++
	seq := w.seq
	if w.timer != nil {
		w.timer.Stop()
		w.timer = nil
	}
	now := w.now()
	w.state.Slot = slot
	w.state.SSHPID = sshPID
	w.state.SSHStartedAt = now.UnixNano()
	w.state.Ready = false
	_ = w.writeLocked()
	if sshPID > 0 && w.readyDelay >= 0 {
		w.timer = time.AfterFunc(w.readyDelay, func() { w.markReady(seq, sshPID) })
	}
}

func (w *runStateWriter) markReady(seq, sshPID int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || seq != w.seq || w.state.SSHPID != sshPID || w.state.Slot == "" {
		return
	}
	if !contract.IsValidSlotAddr(w.state.Slot) {
		return
	}
	if w.alive != nil && !w.alive(sshPID) {
		return
	}
	w.state.Ready = true
	_ = w.writeLocked()
}

func (w *runStateWriter) TunnelExited() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return
	}
	w.seq++
	if w.timer != nil {
		w.timer.Stop()
		w.timer = nil
	}
	w.state.Slot = ""
	w.state.SSHPID = 0
	w.state.SSHStartedAt = 0
	w.state.Ready = false
	_ = w.writeLocked()
}

func (w *runStateWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	w.seq++
	if w.timer != nil {
		w.timer.Stop()
		w.timer = nil
	}
	w.state.Slot = ""
	w.state.SSHPID = 0
	w.state.SSHStartedAt = 0
	w.state.Ready = false
	err := w.writeLocked()
	return err
}

func validateRunStateReady(st *runState, baselineGeneration string, notBefore, now time.Time, minSSHAlive time.Duration, alive func(int) bool) error {
	if st == nil {
		return fmt.Errorf("no run state")
	}
	if st.PID <= 0 {
		return fmt.Errorf("run state has invalid pid")
	}
	if alive != nil && !alive(st.PID) {
		return fmt.Errorf("service pid %d is not alive", st.PID)
	}
	if st.Generation == "" || st.Generation == baselineGeneration {
		return fmt.Errorf("service generation %q did not advance past baseline %q", st.Generation, baselineGeneration)
	}
	if !notBefore.IsZero() && st.StartedAt < notBefore.UnixNano() {
		return fmt.Errorf("service started_at predates this launch")
	}
	if !st.Ready {
		return fmt.Errorf("service has not reported tunnel ready")
	}
	if !contract.IsValidSlotAddr(st.Slot) {
		return fmt.Errorf("service reported invalid slot %q", st.Slot)
	}
	if st.SSHPID <= 0 {
		return fmt.Errorf("service reported invalid ssh pid")
	}
	if alive != nil && !alive(st.SSHPID) {
		return fmt.Errorf("service ssh pid %d is not alive", st.SSHPID)
	}
	if st.SSHStartedAt <= 0 {
		return fmt.Errorf("service reported missing ssh start time")
	}
	if elapsed := now.Sub(time.Unix(0, st.SSHStartedAt)); elapsed < minSSHAlive {
		return fmt.Errorf("ssh has only been alive for %s (want >= %s)", elapsed.Round(time.Millisecond), minSSHAlive)
	}
	return nil
}

type readyWaitDeps struct {
	now                func() time.Time
	alive              func(int) bool
	lockHeld           func() bool
	poll               time.Duration
	minAlive           time.Duration
	timeout            time.Duration
	statePath          string
	baselineGeneration string
	notBefore          time.Time
	logf               func(string, ...any)
}

func waitForServiceReady(ctx context.Context, deps readyWaitDeps) (*runState, error) {
	if deps.now == nil {
		deps.now = time.Now
	}
	if deps.poll <= 0 {
		deps.poll = serviceReadyPoll
	}
	if deps.minAlive <= 0 {
		deps.minAlive = serviceReadyMinAlive
	}
	if deps.timeout <= 0 {
		deps.timeout = serviceReadyTimeout
	}
	if deps.logf == nil {
		deps.logf = logClient
	}
	if deps.statePath == "" {
		return nil, fmt.Errorf("run state path is empty")
	}
	if deps.lockHeld != nil && !deps.lockHeld() {
		return nil, fmt.Errorf("service instance lock is not held")
	}
	baseline := deps.baselineGeneration
	notBefore := deps.notBefore
	if notBefore.IsZero() {
		notBefore = deps.now()
	}
	deadline := deps.now().Add(deps.timeout)
	var lastErr error
	for {
		st, err := readRunState(deps.statePath)
		if err == nil {
			if verr := validateRunStateReady(st, baseline, notBefore, deps.now(), deps.minAlive, deps.alive); verr == nil {
				if deps.lockHeld == nil || deps.lockHeld() {
					return st, nil
				}
				lastErr = fmt.Errorf("service instance lock is not held")
			} else {
				lastErr = verr
			}
		} else {
			lastErr = err
		}
		if !deps.now().Before(deadline) {
			if lastErr == nil {
				lastErr = errors.New("readiness timeout")
			}
			return nil, fmt.Errorf("service did not become ready within %s: %w", deps.timeout, lastErr)
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(deps.poll):
		}
	}
}
