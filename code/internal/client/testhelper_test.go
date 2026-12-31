package client

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if os.Getenv("REVSSH_TEST_HELPER") == "1" {
		if v := os.Getenv("REVSSH_TEST_MANAGED_DATA_DIR"); v != "" {
			managedDataDirFunc = func() string { return v }
		}
		os.Exit(runMockHelper(os.Args[1:]))
	}
	os.Exit(m.Run())
}

func envInt(key string, def int) int {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

// runMockHelper is the child-process side of the mock ssh/ssh-keygen
// executable test stub. It is reached through TestMain when
// REVSSH_TEST_HELPER=1.
func runMockHelper(args []string) int {
	if len(args) == 1 && args[0] == "--child-sleep" {
		time.Sleep(120 * time.Second)
		return 0
	}
	if len(args) > 0 && args[0] == "--wrapper" {
		return runWrapperHelper()
	}
	if len(args) >= 4 && args[0] == "--lock-holder" {
		opts := &commonOptions{keyPath: args[1], dataDir: args[2]}
		lock, err := acquireInstanceLock(opts)
		if err != nil {
			fmt.Fprintln(os.Stderr, "lock-holder:", err)
			return 1
		}
		if err := os.WriteFile(args[3], []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
			_ = lock.Release()
			return 1
		}
		time.Sleep(120 * time.Second)
		_ = lock.Release()
		return 0
	}
	if len(args) > 0 && args[0] == "-V" {
		fmt.Fprintln(os.Stderr, "OpenSSH_mock_9.5p2")
		return 0
	}
	if len(args) >= 2 && args[0] == "-t" && args[1] == "ed25519" {
		keyPath := ""
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "-f" {
				keyPath = args[i+1]
			}
		}
		if keyPath == "" {
			return 2
		}
		_ = os.Remove(keyPath)
		_ = os.Remove(keyPath + ".pub")
		if err := os.WriteFile(keyPath, []byte("dummy mock private key\n"), 0o600); err != nil {
			return 1
		}
		if err := os.WriteFile(keyPath+".pub", []byte("ssh-ed25519 "+testVectorPub+" revssh-client\n"), 0o644); err != nil {
			return 1
		}
		return 0
	}
	if len(args) > 0 && args[0] == "-y" {
		keyPath := ""
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "-f" {
				keyPath = args[i+1]
			}
		}
		if keyPath == "" {
			return 2
		}
		fmt.Fprint(os.Stdout, "ssh-ed25519 "+testVectorPub+"\n")
		return 0
	}
	if logPath := os.Getenv("REVSSH_MOCK_LOG"); logPath != "" {
		data, _ := json.Marshal(args)
		if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
			_, _ = f.Write(append(data, '\n'))
			_ = f.Close()
		}
	}
	joined := strings.Join(args, " ")
	switch {
	case strings.Contains(joined, "get-slot"):
		if s := os.Getenv("REVSSH_MOCK_SLOT_STDERR"); s != "" {
			fmt.Fprint(os.Stderr, s)
		}
		fmt.Fprint(os.Stdout, os.Getenv("REVSSH_MOCK_SLOT_OUTPUT"))
		return envInt("REVSSH_MOCK_SLOT_EXIT", 0)
	case strings.Contains(joined, "enroll ssh-ed25519"):
		if s := os.Getenv("REVSSH_MOCK_ENROLL_OUTPUT"); s != "" {
			fmt.Fprint(os.Stdout, s)
		}
		if s := os.Getenv("REVSSH_MOCK_ENROLL_STDERR"); s != "" {
			fmt.Fprint(os.Stderr, s)
		}
		return envInt("REVSSH_MOCK_ENROLL_EXIT", 0)
	case strings.Contains(joined, "-N "):
		switch os.Getenv("REVSSH_MOCK_TUNNEL_MODE") {
		case "spawn-child":
			child := exec.Command(os.Args[0], "--child-sleep")
			child.Env = os.Environ()
			if err := child.Start(); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
			if pidPath := os.Getenv("REVSSH_MOCK_CHILD_PID_FILE"); pidPath != "" {
				_ = os.WriteFile(pidPath, []byte(strconv.Itoa(child.Process.Pid)), 0o600)
			}
			time.Sleep(120 * time.Second)
			return 0
		case "sleep":
			time.Sleep(120 * time.Second)
			return 0
		}
		if s := os.Getenv("REVSSH_MOCK_TUNNEL_STDERR"); s != "" {
			fmt.Fprint(os.Stderr, s)
		}
		if s := os.Getenv("REVSSH_MOCK_TUNNEL_OUTPUT"); s != "" {
			fmt.Fprint(os.Stdout, s)
		}
		return envInt("REVSSH_MOCK_TUNNEL_EXIT", 255)
	default:
		fmt.Fprintln(os.Stderr, "mock helper: unexpected args: "+joined)
		return 2
	}
}

func helperBinary(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("REVSSH_TEST_HELPER", "1")
	return exe
}

// runWrapperHelper is an intermediate wrapper process for the Job Object
// KILL_ON_JOB_CLOSE test: it calls startManagedProcess (creating the job) and
// then stays alive until the test hard-kills this wrapper process.
func runWrapperHelper() int {
	if p := os.Getenv("REVSSH_WRAPPER_PID_FILE"); p != "" {
		_ = os.WriteFile(p, []byte(strconv.Itoa(os.Getpid())), 0o600)
	}
	proc, err := startManagedProcess(os.Args[0], []string{"-N", "-R", "127.0.1.9:2222:127.0.0.1:22", "wrapper-mock"}, nil, newSafeBuffer(1024))
	if err != nil {
		fmt.Fprintln(os.Stderr, "wrapper: startManagedProcess:", err)
		return 1
	}
	if p := os.Getenv("REVSSH_MOCK_SSH_PID_FILE"); p != "" && proc.cmd != nil && proc.cmd.Process != nil {
		_ = os.WriteFile(p, []byte(strconv.Itoa(proc.cmd.Process.Pid)), 0o600)
	}
	time.Sleep(120 * time.Second)
	return 0
}

func readMockLog(t *testing.T, path string) [][]string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read mock log %s: %v", path, err)
	}
	var out [][]string
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var args []string
		if err := json.Unmarshal([]byte(line), &args); err != nil {
			t.Fatalf("unmarshal mock log line %q: %v", line, err)
		}
		out = append(out, args)
	}
	return out
}

func argAfter(args []string, flag string) string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag {
			return args[i+1]
		}
	}
	return ""
}

func containsArg(args []string, want string) bool {
	for _, a := range args {
		if a == want {
			return true
		}
	}
	return false
}
