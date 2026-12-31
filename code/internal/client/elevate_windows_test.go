//go:build windows

package client

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestWaitProcessWithTimeoutContextHonorsCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if _, err := waitProcessWithTimeoutContext(ctx, 0, 10*time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled wait error = %v, want context.Canceled", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("cancelled wait did not return promptly: %s", time.Since(start))
	}
}

func TestElevationGateRedAnchors(t *testing.T) {
	envEmpty := func(string) string { return "" }
	env := func(k string) string {
		switch k {
		case "REVSSH_NO_ELEVATE":
			return "1"
		case "CI":
			return "true"
		}
		return ""
	}
	cases := []struct {
		name      string
		noElevate bool
		session   uint32
		console   bool
		getenv    func(string) string
		want      bool
	}{
		{"interactive admin desktop allowed", false, 1, true, envEmpty, true},
		{"--no-elevate", true, 1, true, envEmpty, false},
		{"REVSSH_NO_ELEVATE=1", false, 1, true, env, false},
		{"CI", false, 1, true, env, false},
		{"session 0", false, 0, true, envEmpty, false},
		{"redirected console", false, 1, false, envEmpty, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, reason := evaluateElevationGate(tc.noElevate, tc.session, tc.console, tc.getenv)
			if got != tc.want {
				t.Fatalf("gate = %v (%s), want %v", got, reason, tc.want)
			}
		})
	}
}

func TestElevationCommandLineEscapesAndForcesNoElevate(t *testing.T) {
	req := elevationRequest{
		Op:   "install",
		Args: []string{"service", "install", "--host", "example.test", "--key", `C:\Users\Test User\.ssh\key with space`},
	}
	params, err := buildElevatedCommandLine(req, `C:\Temp\revssh elev\receipt.json`, "abcdef0123456789")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(params, "--no-elevate") {
		t.Fatalf("elevated command line missing forced --no-elevate: %s", params)
	}
	if strings.Count(params, "--no-elevate") != 1 {
		t.Fatalf("expected exactly one --no-elevate, got: %s", params)
	}
	if !strings.Contains(params, "--elevate-receipt") || !strings.Contains(params, "--elevate-nonce abcdef0123456789") {
		t.Fatalf("elevated command line missing receipt args: %s", params)
	}
	if !strings.Contains(params, `"C:\Users\Test User\.ssh\key with space"`) {
		t.Fatalf("path with spaces was not escaped: %s", params)
	}
	// An already-present --no-elevate must not be duplicated.
	req.Args = append(req.Args, "--no-elevate")
	params2, err := buildElevatedCommandLine(req, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(params2, "--no-elevate") != 1 {
		t.Fatalf("duplicate --no-elevate when already present: %s", params2)
	}
	if _, err := buildElevatedCommandLine(elevationRequest{}, "", ""); err == nil {
		t.Fatalf("empty elevation args accepted")
	}
}

func TestElevationReceiptSecurityBoundaries(t *testing.T) {
	dir, _, err := createElevationPrivateDir()
	if err != nil {
		t.Fatalf("createElevationPrivateDir: %v", err)
	}
	defer os.RemoveAll(dir)
	receipt := filepath.Join(dir, "receipt.json")
	if err := validateElevationReceiptPath(receipt); err != nil {
		t.Fatalf("private receipt path rejected: %v", err)
	}
	// Non-absolute paths rejected.
	if err := validateElevationReceiptPath("relative/receipt.json"); err == nil {
		t.Fatalf("relative receipt path accepted")
	}
	// Pre-existing file rejected (parent creates dir, child must create O_EXCL).
	pre := filepath.Join(dir, "pre.json")
	if err := os.WriteFile(pre, []byte(`{"nonce":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateElevationReceiptPath(pre); err == nil {
		t.Fatalf("pre-existing receipt path accepted")
	}
	if err := writeElevationReceipt(pre, "n", 0, "ok"); err == nil {
		t.Fatalf("writeElevationReceipt overwrote pre-existing file")
	}
	// Directory at receipt path rejected.
	subdir := filepath.Join(dir, "as-dir")
	if err := os.Mkdir(subdir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := validateElevationReceiptPath(subdir); err == nil {
		t.Fatalf("directory receipt path accepted")
	}
	// Untrusted (non-private, non-protected) directory rejected.
	publicDir := t.TempDir()
	if err := validateElevationReceiptPath(filepath.Join(publicDir, "receipt.json")); err == nil {
		t.Fatalf("receipt in untrusted directory accepted")
	}

	nonce := "deadbeef0123456789abcdef"
	if err := writeElevationReceipt(receipt, nonce, 0, "installed"); err != nil {
		t.Fatalf("writeElevationReceipt: %v", err)
	}
	if err := readElevationReceipt(receipt, nonce, 0); err != nil {
		t.Fatalf("readElevationReceipt valid: %v", err)
	}
	if err := readElevationReceipt(receipt, "wrong-nonce", 0); err == nil {
		t.Fatalf("receipt with wrong nonce accepted")
	}
	if err := readElevationReceipt(receipt, nonce, 1); err == nil {
		t.Fatalf("receipt with mismatched exit code accepted")
	}
	// Oversized receipt rejected.
	bigPath := filepath.Join(dir, "big.json")
	if err := os.WriteFile(bigPath, []byte(strings.Repeat("x", maxElevationReceiptBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := readElevationReceipt(bigPath, nonce, 0); err == nil {
		t.Fatalf("oversized receipt accepted")
	}
	// Receipt containing private key material rejected even with matching nonce.
	privPath := filepath.Join(dir, "priv.json")
	privData := `{"nonce":"` + nonce + `","exit_code":0,"message":"-----BEGIN ` + `PRIVATE KEY-----"}`
	if err := os.WriteFile(privPath, []byte(privData), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := readElevationReceipt(privPath, nonce, 0); err == nil {
		t.Fatalf("receipt containing private key marker accepted")
	}
	// Symlink receipt rejected (skip when symlink creation is not permitted).
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(receipt, link); err != nil {
		t.Logf("symlink test skipped: %v", err)
	} else {
		if err := validateElevationReceiptPath(link); err == nil {
			t.Fatalf("symlink receipt path accepted")
		}
		if err := readElevationReceipt(link, nonce, 0); err == nil {
			t.Fatalf("symlink receipt read accepted")
		}
	}
}

func TestElevationReceiptJunctionRejected(t *testing.T) {
	realDir, _, err := createElevationPrivateDir()
	if err != nil {
		t.Fatalf("createElevationPrivateDir: %v", err)
	}
	defer os.RemoveAll(realDir)
	parent := t.TempDir()
	link := filepath.Join(parent, "junction")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, realDir).CombinedOutput(); err != nil {
		t.Skipf("junction creation unavailable: %v: %s", err, out)
	}
	defer exec.Command("cmd", "/c", "rmdir", link).Run()
	receipt := filepath.Join(link, "receipt.json")
	if err := validateElevationReceiptPath(receipt); err == nil {
		t.Fatalf("receipt path through junction was accepted")
	}
	if err := readElevationReceipt(receipt, "nonce", 0); err == nil {
		t.Fatalf("receipt path through junction was read")
	}
}

func TestRunElevatedUACCancelledAndNoElevate(t *testing.T) {
	oldGate := canElevateInteractiveFunc
	oldHook := shellExecuteExHook
	t.Cleanup(func() {
		canElevateInteractiveFunc = oldGate
		shellExecuteExHook = oldHook
	})
	req := elevationRequest{Op: "install", Args: []string{"service", "install"}}
	if handled, code, err := runElevatedWindowsCommand(context.Background(), elevationRequest{Op: "install", Args: req.Args, NoElevate: true}); handled || code != 0 || err != nil {
		t.Fatalf("NoElevate result = handled %v code %d err %v, want false/0/nil", handled, code, err)
	}
	canElevateInteractiveFunc = func(bool) (bool, string) { return true, "" }
	shellExecuteExHook = func(exePath, params, workDir string) (syscall.Handle, error) {
		if !strings.Contains(params, "--no-elevate") {
			t.Fatalf("hook params missing --no-elevate: %s", params)
		}
		return 0, errors.New("UAC elevation cancelled (ERROR_CANCELLED 1223)")
	}
	handled, code, err := runElevatedWindowsCommand(context.Background(), req)
	if !handled || code != 0 || err == nil || !strings.Contains(err.Error(), "cancelled") {
		t.Fatalf("UAC cancel result = handled %v code %d err %v", handled, code, err)
	}
}
