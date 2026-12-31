//go:build windows

package client

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

var (
	procGetExitCodeProcess = kernel32DLL.NewProc("GetExitCodeProcess")
	windowsTestQueryProc   = syscall.NewLazyDLL("kernel32.dll").NewProc("OpenProcess")
)

func windowsProcessAlive(pid int) bool {
	const processQueryLimitedInformation = 0x1000
	if pid <= 0 {
		return false
	}
	h, _, _ := windowsTestQueryProc.Call(processQueryLimitedInformation, 0, uintptr(uint32(pid)))
	if h == 0 {
		return false
	}
	defer syscall.CloseHandle(syscall.Handle(h))
	var code uint32
	r1, _, _ := procGetExitCodeProcess.Call(h, uintptr(unsafe.Pointer(&code)))
	if r1 == 0 {
		return false
	}
	const stillActive = 259
	return code == stillActive
}

// TestWindowsJobObjectKillsProcessTree verifies that the Job Object created
// with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE terminates both the mock ssh process
// and its spawned child when the wrapper terminates the process tree.
func TestWindowsJobObjectKillsProcessTree(t *testing.T) {
	helper := helperBinary(t)
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	t.Setenv("REVSSH_MOCK_TUNNEL_MODE", "spawn-child")
	t.Setenv("REVSSH_MOCK_CHILD_PID_FILE", pidFile)

	proc, err := startManagedProcess(helper, []string{"-N", "-R", "127.0.1.9:2222:127.0.0.1:22", "dummy"}, nil, newSafeBuffer(4096))
	if err != nil {
		t.Fatalf("startManagedProcess: %v", err)
	}
	var childPID int
	deadline := time.Now().Add(5 * time.Second)
	for {
		data, err := os.ReadFile(pidFile)
		if err == nil {
			n, convErr := strconv.Atoi(strings.TrimSpace(string(data)))
			if convErr == nil && n > 0 {
				childPID = n
				break
			}
		}
		if time.Now().After(deadline) {
			_ = proc.Terminate()
			t.Fatalf("child pid file was not created: %v", err)
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !windowsProcessAlive(childPID) {
		_ = proc.Terminate()
		t.Fatalf("mock child %d is not alive before Terminate", childPID)
	}
	if err := proc.Terminate(); err != nil {
		t.Fatalf("Terminate: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- proc.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("mock ssh parent did not exit after Terminate")
	}
	deadline = time.Now().Add(3 * time.Second)
	for windowsProcessAlive(childPID) {
		if time.Now().After(deadline) {
			t.Fatalf("mock child %d survived Job Object termination", childPID)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func waitPIDFile(t *testing.T, path string) int {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		data, err := os.ReadFile(path)
		if err == nil {
			n, convErr := strconv.Atoi(strings.TrimSpace(string(data)))
			if convErr == nil && n > 0 {
				return n
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("pid file %s was not populated: %v", path, err)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// TestWindowsJobObjectKillOnJobCloseHardKillsTree is the P2-2 red anchor:
// an intermediate wrapper process calls startManagedProcess (which creates the
// job object with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) and stays alive. The
// test hard-kills only the wrapper with os.Process.Kill() (TerminateProcess,
// NOT proc.Terminate/TerminateJobObject). Windows closes the wrapper's job
// handle on process death, so the mock ssh process and its grandchild must
// also die within 3 seconds.
func TestWindowsJobObjectKillOnJobCloseHardKillsTree(t *testing.T) {
	helper := helperBinary(t)
	dir := t.TempDir()
	wrapperPIDFile := filepath.Join(dir, "wrapper.pid")
	sshPIDFile := filepath.Join(dir, "ssh.pid")
	childPIDFile := filepath.Join(dir, "child.pid")
	t.Setenv("REVSSH_MOCK_TUNNEL_MODE", "spawn-child")
	t.Setenv("REVSSH_WRAPPER_PID_FILE", wrapperPIDFile)
	t.Setenv("REVSSH_MOCK_SSH_PID_FILE", sshPIDFile)
	t.Setenv("REVSSH_MOCK_CHILD_PID_FILE", childPIDFile)

	cmd := exec.Command(helper, "--wrapper")
	cmd.Env = os.Environ()
	if err := cmd.Start(); err != nil {
		t.Fatalf("start wrapper helper: %v", err)
	}
	wrapperPID := cmd.Process.Pid
	sshPID := waitPIDFile(t, sshPIDFile)
	childPID := waitPIDFile(t, childPIDFile)
	defer func() {
		// Ensure mutation-failure runs do not leave sleeping helpers behind.
		for _, pid := range []int{wrapperPID, sshPID, childPID} {
			if windowsProcessAlive(pid) {
				if p, err := os.FindProcess(pid); err == nil && p != nil {
					_ = p.Kill()
				}
			}
		}
	}()
	for name, pid := range map[string]int{"wrapper": wrapperPID, "mock ssh": sshPID, "grandchild": childPID} {
		if !windowsProcessAlive(pid) {
			t.Fatalf("%s pid %d is not alive before hard kill", name, pid)
		}
	}

	// Hard-kill only the wrapper process (TerminateProcess, not job API).
	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("hard kill wrapper: %v", err)
	}
	_ = cmd.Wait()

	deadline := time.Now().Add(3 * time.Second)
	for {
		alive := make([]string, 0, 3)
		for name, pid := range map[string]int{"wrapper": wrapperPID, "mock ssh": sshPID, "grandchild": childPID} {
			if windowsProcessAlive(pid) {
				alive = append(alive, name+"="+strconv.Itoa(pid))
			}
		}
		if len(alive) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("processes survived hard-kill of wrapper beyond 3s: %s", strings.Join(alive, ", "))
		}
		time.Sleep(25 * time.Millisecond)
	}
}
