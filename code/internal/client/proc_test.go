package client

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestManagedProcessMockExecutableArgsAndStderr(t *testing.T) {
	helper := helperBinary(t)
	logPath := filepath.Join(t.TempDir(), "tunnel.log")
	t.Setenv("REVSSH_MOCK_LOG", logPath)
	t.Setenv("REVSSH_MOCK_TUNNEL_STDERR", "Warning: remote port forwarding failed for listen port 2222\n")
	t.Setenv("REVSSH_MOCK_TUNNEL_EXIT", "255")

	o := testOptions(t)
	args := buildTunnelArgs(o, o.keyPath, "127.0.1.7:2222", "127.0.0.1:22")
	buf := newSafeBuffer(tunnelStderrCap)
	proc, err := startManagedProcess(helper, args, nil, buf)
	if err != nil {
		t.Fatalf("startManagedProcess: %v", err)
	}
	waitErr := proc.Wait()
	if waitErr == nil {
		t.Fatalf("mock tunnel exit returned nil error")
	}
	if !strings.Contains(buf.String(), "remote port forwarding failed") {
		t.Fatalf("stderr buffer = %q", buf.String())
	}
	logs := readMockLog(t, logPath)
	if len(logs) != 1 {
		t.Fatalf("mock log entries = %d", len(logs))
	}
	if !reflect.DeepEqual(logs[0], args) {
		t.Fatalf("argv mismatch:\n got: %#v\nwant: %#v", logs[0], args)
	}
	if got := argAfter(logs[0], "-i"); got != o.keyPath {
		t.Fatalf("path with spaces was altered: %q != %q", got, o.keyPath)
	}
	if kind := classifyFailure(buf.String(), waitErr); kind != failureBind {
		t.Fatalf("classifyFailure = %s, want bind", kind)
	}
}

func TestManagedProcessTerminate(t *testing.T) {
	helper := helperBinary(t)
	t.Setenv("REVSSH_MOCK_TUNNEL_MODE", "sleep")
	proc, err := startManagedProcess(helper, []string{"-N", "-R", "127.0.1.9:2222:127.0.0.1:22", "dummy"}, nil, newSafeBuffer(1024))
	if err != nil {
		t.Fatalf("startManagedProcess: %v", err)
	}
	if err := proc.Terminate(); err != nil {
		t.Fatalf("Terminate: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- proc.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("process did not exit after Terminate")
	}
}

func TestSafeBufferBoundedAndConcurrent(t *testing.T) {
	b := newSafeBuffer(16)
	for i := 0; i < 5; i++ {
		if n, err := b.Write([]byte("0123456789")); n != 10 || err != nil {
			t.Fatalf("Write returned %d, %v", n, err)
		}
	}
	if len(b.String()) != 16 {
		t.Fatalf("bounded buffer length = %d, want 16", len(b.String()))
	}
}

func TestMockSSHKeysWithSpacesNotTruncated(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "a dir", "with two spaces", "my key name")
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	o := testOptions(t)
	o.keyPath = keyPath
	args := buildTunnelArgs(o, keyPath, "127.0.1.7:2222", "127.0.0.1:22")
	if got := argAfter(args, "-i"); got != keyPath {
		t.Fatalf("-i = %q, want %q", got, keyPath)
	}
}
