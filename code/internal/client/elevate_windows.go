//go:build windows

package client

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	shellExecuteMaskNoCloseProcess = 0x00000040
	shellExecuteMaskNoAsync        = 0x00000100
	swHide                         = 0
	waitObject0                    = 0x00000000
	waitTimeout                    = 0x00000102
	waitFailed                     = 0xFFFFFFFF
	errorCancelled                 = syscall.Errno(1223)
	errorElevationTimeout          = 120 * time.Second
	maxElevationReceiptBytes       = 64 * 1024
	seeMaskNoCloseProcess          = shellExecuteMaskNoCloseProcess
)

var (
	shellExecuteExWProc        = syscall.NewLazyDLL("shell32.dll").NewProc("ShellExecuteExW")
	procWaitForSingleObject    = aclKernel32.NewProc("WaitForSingleObject")
	procGetExitCodeProcessElev = aclKernel32.NewProc("GetExitCodeProcess")
	procTerminateProcessElev   = aclKernel32.NewProc("TerminateProcess")
	procProcessIdToSessionId   = aclKernel32.NewProc("ProcessIdToSessionId")
	procGetCurrentProcessId    = aclKernel32.NewProc("GetCurrentProcessId")
	procGetStdHandle           = aclKernel32.NewProc("GetStdHandle")
	procGetConsoleMode         = aclKernel32.NewProc("GetConsoleMode")
	procCheckTokenMembership   = aclAdvapi32.NewProc("CheckTokenMembership")
	procConvertStringSidToSidW = aclAdvapi32.NewProc("ConvertStringSidToSidW")

	// Test seam: allows unit tests to exercise UAC cancel/exit/timeout paths
	// without launching a real elevated process.
	shellExecuteExHook func(exePath, params, workDir string) (syscall.Handle, error)
	// Test seam for the interactive UAC gate.
	canElevateInteractiveFunc = canElevateInteractive
)

type shellExecuteInfoW struct {
	cbSize         uint32
	fMask          uint32
	hwnd           uintptr
	lpVerb         *uint16
	lpFile         *uint16
	lpParameters   *uint16
	lpDirectory    *uint16
	nShow          int32
	hInstApp       uintptr
	lpIDList       uintptr
	lpClass        *uint16
	hkeyClass      uintptr
	dwHotKey       uint32
	hIconOrMonitor uintptr
	hProcess       syscall.Handle
}

func isCurrentUserAdmin() (bool, error) {
	sidPtr, err := syscall.UTF16PtrFromString("S-1-5-32-544")
	if err != nil {
		return false, err
	}
	var sid uintptr
	r1, _, lastErr := procConvertStringSidToSidW.Call(uintptr(unsafe.Pointer(sidPtr)), uintptr(unsafe.Pointer(&sid)))
	if r1 == 0 {
		return false, fmt.Errorf("ConvertStringSidToSidW failed: %v", lastErr)
	}
	defer procACLLocalFree.Call(sid)
	var member int32
	r1, _, lastErr = procCheckTokenMembership.Call(0, sid, uintptr(unsafe.Pointer(&member)))
	if r1 == 0 {
		return false, fmt.Errorf("CheckTokenMembership failed: %v", lastErr)
	}
	return member != 0, nil
}

func currentSessionID() (uint32, error) {
	pid, _, _ := procGetCurrentProcessId.Call()
	var session uint32
	r1, _, lastErr := procProcessIdToSessionId.Call(pid, uintptr(unsafe.Pointer(&session)))
	if r1 == 0 {
		return 0, fmt.Errorf("ProcessIdToSessionId failed: %v", lastErr)
	}
	return session, nil
}

func stdoutIsInteractiveConsole() bool {
	const stdOutputHandle = ^uintptr(10) // -11
	h, _, _ := procGetStdHandle.Call(stdOutputHandle)
	if h == 0 || h == ^uintptr(0) {
		return false
	}
	var mode uint32
	r1, _, _ := procGetConsoleMode.Call(h, uintptr(unsafe.Pointer(&mode)))
	return r1 != 0
}

// evaluateElevationGate is the pure, unit-testable UAC gate.
func evaluateElevationGate(noElevate bool, sessionID uint32, consoleInteractive bool, getenv func(string) string) (bool, string) {
	if noElevate {
		return false, "--no-elevate"
	}
	if getenv("REVSSH_NO_ELEVATE") == "1" {
		return false, "REVSSH_NO_ELEVATE=1"
	}
	if strings.TrimSpace(getenv("CI")) != "" {
		return false, "CI environment"
	}
	if sessionID == 0 {
		return false, "session 0 (non-interactive service context)"
	}
	if !consoleInteractive {
		return false, "non-interactive/redirected console"
	}
	return true, ""
}

func canElevateInteractive(noElevate bool) (bool, string) {
	session, err := currentSessionID()
	if err != nil {
		session = 0
	}
	return evaluateElevationGate(noElevate, session, stdoutIsInteractiveConsole(), os.Getenv)
}

func currentExecutablePath() (string, error) {
	p, err := executablePathFunc()
	if err != nil {
		return "", err
	}
	if p == "" {
		return "", fmt.Errorf("empty current executable path")
	}
	return filepath.Abs(p)
}

func buildElevatedCommandLine(req elevationRequest, receiptPath, nonce string) (string, error) {
	args := append([]string{}, req.Args...)
	if len(args) == 0 {
		return "", fmt.Errorf("empty elevated command arguments")
	}
	foundNoElevate := false
	for _, a := range args {
		if a == "--no-elevate" {
			foundNoElevate = true
		}
	}
	if !foundNoElevate {
		args = append(args, "--no-elevate")
	}
	if receiptPath != "" {
		args = append(args, "--elevate-receipt", receiptPath, "--elevate-nonce", nonce)
	}
	parts := make([]string, len(args))
	for i, a := range args {
		parts[i] = syscall.EscapeArg(a)
	}
	return strings.Join(parts, " "), nil
}

func newElevationNonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func validateElevationReceiptPath(path string) error {
	if path == "" {
		return nil
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("receipt path must be absolute: %s", path)
	}
	if err := rejectReparsePath(path); err != nil {
		return err
	}
	if st, err := os.Lstat(path); err == nil {
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("receipt path is a pre-existing symlink: %s", path)
		}
		return fmt.Errorf("receipt path must not pre-exist: %s", path)
	} else if !os.IsNotExist(err) {
		return err
	}
	dir := filepath.Dir(path)
	st, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("receipt directory unavailable: %w", err)
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		return fmt.Errorf("receipt directory must be a real directory: %s", dir)
	}
	if err := validateElevationPrivateDirACL(dir); err != nil {
		return err
	}
	return nil
}

func validateElevationPrivateDirACL(dir string) error {
	entries, protected, err := inspectFileDACL(dir)
	if err != nil {
		return err
	}
	if !protected {
		return fmt.Errorf("receipt directory DACL is not protected: %s", dir)
	}
	seenSys, seenAdm := false, false
	nonBuiltin := 0
	for _, e := range entries {
		if e.AceType != windowsAccessAllowedACEType {
			return fmt.Errorf("receipt directory has non-allow ACE type %d", e.AceType)
		}
		if e.AceFlags&windowsInheritedACEFlag != 0 {
			return fmt.Errorf("receipt directory has inherited ACE flags 0x%02x", e.AceFlags)
		}
		if e.AceFlags&^byte(windowsObjectInheritFlags) != 0 {
			return fmt.Errorf("receipt directory has unexpected ACE flags 0x%02x", e.AceFlags)
		}
		if e.Mask&windowsFileAllAccess != windowsFileAllAccess {
			return fmt.Errorf("receipt directory ACE %s lacks full access (mask 0x%x)", e.Sid, e.Mask)
		}
		sid := normalizedSID(e.Sid)
		switch sid {
		case "S-1-5-18":
			seenSys = true
		case "S-1-5-32-544":
			seenAdm = true
		case "S-1-1-0", "S-1-5-32-545", "S-1-5-11", "S-1-5-32-546", "S-1-5-32-547", "S-1-5-7":
			return fmt.Errorf("receipt directory grants broad principal %s", e.Sid)
		default:
			nonBuiltin++
		}
	}
	if !seenSys || !seenAdm {
		return fmt.Errorf("receipt directory missing SYSTEM/Administrators ACL")
	}
	if nonBuiltin > 1 {
		return fmt.Errorf("receipt directory grants too many user principals (%d)", nonBuiltin)
	}
	return nil
}

func protectElevationPrivateDir(dir, ownerSID string) error {
	if err := rejectReparsePath(dir); err != nil {
		return err
	}
	if _, err := runICACLS(context.Background(), dir, "/reset"); err != nil {
		return err
	}
	args := []string{
		dir,
		"/inheritance:r",
		"/grant:r", "*S-1-5-18:(OI)(CI)F",
		"/grant:r", "*S-1-5-32-544:(OI)(CI)F",
	}
	if sid := normalizedSID(ownerSID); sid != "" && sid != "S-1-5-18" && sid != "S-1-5-32-544" {
		args = append(args, "/grant:r", "*"+sid+":(OI)(CI)F")
	}
	if _, err := runICACLS(context.Background(), args...); err != nil {
		return err
	}
	return validateElevationPrivateDirACL(dir)
}

func createElevationPrivateDir() (string, string, error) {
	owner, err := currentUserSID()
	if err != nil {
		return "", "", err
	}
	dir, err := os.MkdirTemp("", "revssh-elevate-*")
	if err != nil {
		return "", "", err
	}
	if err := protectElevationPrivateDir(dir, owner); err != nil {
		_ = os.RemoveAll(dir)
		return "", "", err
	}
	return dir, owner, nil
}

func writeElevationReceipt(path, nonce string, code int, msg string) error {
	if err := validateElevationReceiptPath(path); err != nil {
		return err
	}
	if len(msg) > 2048 {
		msg = msg[:2048]
	}
	data, err := json.Marshal(elevationReceipt{Nonce: nonce, ExitCode: code, Message: msg})
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if len(data) > maxElevationReceiptBytes {
		return fmt.Errorf("receipt content exceeds %d bytes", maxElevationReceiptBytes)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func readElevationReceipt(path, nonce string, expectedExit int) error {
	_, err := readElevationReceiptData(path, nonce, expectedExit)
	return err
}

func readElevationReceiptData(path, nonce string, expectedExit int) (elevationReceipt, error) {
	var rc elevationReceipt
	if err := rejectReparsePath(path); err != nil {
		return rc, err
	}
	st, err := os.Lstat(path)
	if err != nil {
		return rc, fmt.Errorf("elevation receipt missing: %w", err)
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return rc, fmt.Errorf("elevation receipt is not a regular non-symlink file")
	}
	if st.Size() > maxElevationReceiptBytes {
		return rc, fmt.Errorf("elevation receipt too large: %d bytes", st.Size())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return rc, err
	}
	if len(data) > maxElevationReceiptBytes {
		return rc, fmt.Errorf("elevation receipt too large: %d bytes", len(data))
	}
	if strings.Contains(string(data), "PRIVATE KEY") {
		return rc, fmt.Errorf("elevation receipt unexpectedly contains private key material")
	}
	if err := json.Unmarshal(data, &rc); err != nil {
		return rc, fmt.Errorf("decode elevation receipt: %w", err)
	}
	if rc.Nonce == "" || rc.Nonce != nonce {
		return rc, fmt.Errorf("elevation receipt nonce mismatch")
	}
	if rc.ExitCode != expectedExit {
		return rc, fmt.Errorf("elevation receipt exit_code=%d != process exit=%d", rc.ExitCode, expectedExit)
	}
	return rc, nil
}

func shellExecuteExRunasReal(exePath, params, workDir string) (syscall.Handle, error) {
	verb, err := syscall.UTF16PtrFromString("runas")
	if err != nil {
		return 0, err
	}
	file, err := syscall.UTF16PtrFromString(exePath)
	if err != nil {
		return 0, err
	}
	paramsPtr, err := syscall.UTF16PtrFromString(params)
	if err != nil {
		return 0, err
	}
	var dirPtr *uint16
	if workDir != "" {
		dirPtr, err = syscall.UTF16PtrFromString(workDir)
		if err != nil {
			return 0, err
		}
	}
	info := shellExecuteInfoW{
		cbSize:       uint32(unsafe.Sizeof(shellExecuteInfoW{})),
		fMask:        shellExecuteMaskNoCloseProcess | shellExecuteMaskNoAsync,
		lpVerb:       verb,
		lpFile:       file,
		lpParameters: paramsPtr,
		lpDirectory:  dirPtr,
		nShow:        swHide,
	}
	r1, _, lastErr := shellExecuteExWProc.Call(uintptr(unsafe.Pointer(&info)))
	if r1 == 0 {
		if errno, ok := lastErr.(syscall.Errno); ok && errno == errorCancelled {
			return 0, fmt.Errorf("UAC elevation cancelled (ERROR_CANCELLED 1223)")
		}
		return 0, fmt.Errorf("ShellExecuteExW(runas) failed: %v", lastErr)
	}
	if info.hProcess == 0 {
		return 0, fmt.Errorf("ShellExecuteExW(runas) returned no process handle")
	}
	return info.hProcess, nil
}

func waitProcessWithTimeout(handle syscall.Handle, timeout time.Duration) (int, error) {
	return waitProcessWithTimeoutContext(context.Background(), handle, timeout)
}

// waitProcessWithTimeoutContext waits in short slices so a cancelled context
// can terminate/wait promptly instead of blocking for the full timeout.
func waitProcessWithTimeoutContext(ctx context.Context, handle syscall.Handle, timeout time.Duration) (int, error) {
	deadline := time.Now().Add(timeout)
	terminate := func() {
		if handle == 0 || handle == ^syscall.Handle(0) {
			return
		}
		_, _, _ = procTerminateProcessElev.Call(uintptr(handle), 1)
		_, _, _ = procWaitForSingleObject.Call(uintptr(handle), 5000)
	}
	for {
		if err := ctx.Err(); err != nil {
			terminate()
			return 0, err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			terminate()
			return 0, fmt.Errorf("elevated helper timed out after %s", timeout)
		}
		slice := 500 * time.Millisecond
		if remaining < slice {
			slice = remaining
		}
		ms := slice / time.Millisecond
		if ms < 1 {
			ms = 1
		}
		r1, _, _ := procWaitForSingleObject.Call(uintptr(handle), uintptr(ms))
		switch uint32(r1) {
		case waitObject0:
			var code uint32
			cr, _, lastErr := procGetExitCodeProcessElev.Call(uintptr(handle), uintptr(unsafe.Pointer(&code)))
			if cr == 0 {
				return 0, fmt.Errorf("GetExitCodeProcess failed: %v", lastErr)
			}
			return int(code), nil
		case waitTimeout:
			continue
		case waitFailed:
			return 0, fmt.Errorf("WaitForSingleObject failed")
		default:
			return 0, fmt.Errorf("unexpected WaitForSingleObject result 0x%x", uint32(r1))
		}
	}
}

func runElevatedWindowsCommand(ctx context.Context, req elevationRequest) (bool, int, error) {
	if req.NoElevate {
		return false, 0, nil
	}
	if ok, _ := canElevateInteractiveFunc(req.NoElevate); !ok {
		return false, 0, nil
	}
	exePath, err := currentExecutablePath()
	if err != nil {
		return true, 0, err
	}
	dir, _, err := createElevationPrivateDir()
	if err != nil {
		return true, 0, fmt.Errorf("create private elevation receipt dir: %w", err)
	}
	defer os.RemoveAll(dir)
	nonce, err := newElevationNonce()
	if err != nil {
		return true, 0, err
	}
	receiptPath := filepath.Join(dir, "receipt.json")
	params, err := buildElevatedCommandLine(req, receiptPath, nonce)
	if err != nil {
		return true, 0, err
	}
	workDir := windowsSystem32Path("")
	exec := shellExecuteExRunasReal
	if shellExecuteExHook != nil {
		exec = shellExecuteExHook
	}
	handle, err := exec(exePath, params, workDir)
	if err != nil {
		return true, 0, err
	}
	defer syscall.CloseHandle(handle)
	exitCode, err := waitProcessWithTimeoutContext(ctx, handle, errorElevationTimeout)
	if err != nil {
		return true, 0, err
	}
	rc, rerr := readElevationReceiptData(receiptPath, nonce, exitCode)
	if rerr != nil {
		return true, exitCode, fmt.Errorf("elevated helper exit=%d: %w", exitCode, rerr)
	}
	if exitCode != 0 {
		msg := strings.TrimSpace(rc.Message)
		if msg == "" {
			msg = "no error summary in receipt"
		}
		return true, exitCode, fmt.Errorf("elevated helper failed (exit %d): %s", exitCode, msg)
	}
	if ctx.Err() != nil {
		return true, exitCode, ctx.Err()
	}
	return true, exitCode, nil
}
