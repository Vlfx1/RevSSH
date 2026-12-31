//go:build windows

package client

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"
)

var (
	taskXMLKernel32             = syscall.NewLazyDLL("kernel32.dll")
	procTaskGetOEMCP            = taskXMLKernel32.NewProc("GetOEMCP")
	procTaskMultiByteToWideChar = taskXMLKernel32.NewProc("MultiByteToWideChar")
	// taskXMLDeclEncodingRe matches the encoding pseudo-attribute in the XML
	// declaration. The declaration is normalized before every UTF-16LE write so
	// the BOM and the declared encoding always agree.
	taskXMLDeclEncodingRe = regexp.MustCompile(`(?i)(<\?xml[^>]*?\bencoding\s*=\s*)(["'])[^"']*(["'])`)
)

type windowsDeps struct {
	run                runCommandFunc
	execPath           func() (string, error)
	ensureDirFn        func(path, ownerSID string) error
	writeManagedFn     func(path string, data []byte, ownerSID string) error
	copyExecutableFn   func(src, dst, ownerSID string) error
	ensureLockFn       func(paths servicePaths, opts *commonOptions, ownerSID string) error
	copyPrivateKeyFn   func(src, dst, ownerSID string) error
	copyManagedFn      func(src, dst, ownerSID string) error
	writeManagedKeyFn  func(path string, data []byte, ownerSID string) error
	writeManagedCopyFn func(path string, data []byte, ownerSID string) error
	readManagedFileFn  func(path string) ([]byte, bool, error)
}

func defaultWindowsDeps() windowsDeps {
	return windowsDeps{
		run:               runExternalCommand,
		execPath:          executablePathFunc,
		ensureDirFn:       ensureManagedDir,
		writeManagedFn:    writeManagedBytesAtomic,
		copyExecutableFn:  copyManagedExecutableAtomic,
		ensureLockFn:      ensureWindowsLockFile,
		copyPrivateKeyFn:  copyManagedPrivateKeyAtomic,
		copyManagedFn:     copyManagedFileAtomic,
		writeManagedKeyFn: writeManagedPrivateKeyAtomic,
		readManagedFileFn: readRegularFileIfExists,
	}
}

func (d windowsDeps) ensureManagedDir(path, ownerSID string) error {
	if d.ensureDirFn != nil {
		return d.ensureDirFn(path, ownerSID)
	}
	return ensureManagedDir(path, ownerSID)
}

func (d windowsDeps) writeManaged(path string, data []byte, ownerSID string) error {
	if d.writeManagedFn != nil {
		return d.writeManagedFn(path, data, ownerSID)
	}
	return writeManagedBytesAtomic(path, data, ownerSID)
}

func (d windowsDeps) copyExecutable(src, dst, ownerSID string) error {
	if d.copyExecutableFn != nil {
		return d.copyExecutableFn(src, dst, ownerSID)
	}
	return copyManagedExecutableAtomic(src, dst, ownerSID)
}

func (d windowsDeps) ensureLock(paths servicePaths, opts *commonOptions, ownerSID string) error {
	if d.ensureLockFn != nil {
		return d.ensureLockFn(paths, opts, ownerSID)
	}
	return ensureWindowsLockFile(paths, opts, ownerSID)
}

func (d windowsDeps) copyPrivateKey(src, dst, ownerSID string) error {
	if d.copyPrivateKeyFn != nil {
		return d.copyPrivateKeyFn(src, dst, ownerSID)
	}
	return copyManagedPrivateKeyAtomicWith(src, dst, ownerSID, d.ensureManagedDir)
}

func (d windowsDeps) copyManaged(src, dst, ownerSID string) error {
	if d.copyManagedFn != nil {
		return d.copyManagedFn(src, dst, ownerSID)
	}
	return copyManagedFileAtomicWith(src, dst, ownerSID, d.ensureManagedDir)
}

func (d windowsDeps) writeManagedKey(path string, data []byte, ownerSID string) error {
	if d.writeManagedKeyFn != nil {
		return d.writeManagedKeyFn(path, data, ownerSID)
	}
	return writeManagedPrivateKeyAtomicWith(path, data, ownerSID, d.ensureManagedDir)
}

func (d windowsDeps) writeManagedCopy(path string, data []byte, ownerSID string) error {
	if d.writeManagedCopyFn != nil {
		return d.writeManagedCopyFn(path, data, ownerSID)
	}
	return writeManagedBytesProtectedAtomic(path, data, ownerSID, d.ensureManagedDir, func(file string) error {
		return protectManagedPath(file, false, ownerSID)
	})
}

func (d windowsDeps) readManagedFile(path string) ([]byte, bool, error) {
	if d.readManagedFileFn != nil {
		return d.readManagedFileFn(path)
	}
	return readRegularFileIfExists(path)
}

func runExternalCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, name, args...)
	cmd.Stdin = nil
	return cmd.CombinedOutput()
}

type windowsService struct{}

func newPlatformServiceController() serviceController { return &windowsService{} }

func (w *windowsService) Paths() servicePaths {
	dataDir := managedDataDirFunc()
	if dataDir == "" {
		dataDir = defaultManagedDataDir()
	}
	configPath := managedConfigPathFunc()
	if configPath == "" {
		configPath = defaultManagedConfigPath()
	}
	return servicePaths{
		ConfigPath: configPath,
		DataDir:    dataDir,
		InstallExe: defaultManagedExecutablePath(),
		UnitPath:   "",
		TaskName:   defaultTaskName(),
		LogPath:    defaultServiceLogPath(dataDir),
	}
}

func (w *windowsService) IsAdmin() (bool, error) { return isCurrentUserAdmin() }

func (w *windowsService) Elevate(ctx context.Context, req elevationRequest) (bool, int, error) {
	return runElevatedWindowsCommand(ctx, req)
}

func (w *windowsService) Probe(ctx context.Context) (serviceState, error) {
	return probeWindowsService(ctx, w.Paths(), defaultWindowsDeps())
}

func (w *windowsService) Install(ctx context.Context, opts *commonOptions, force bool) error {
	return installWindowsService(ctx, w.Paths(), opts, force, defaultWindowsDeps())
}

func (w *windowsService) Uninstall(ctx context.Context) error {
	return uninstallWindowsService(ctx, w.Paths(), defaultWindowsDeps())
}

func (w *windowsService) Start(ctx context.Context) error {
	return startWindowsService(ctx, w.Paths(), defaultWindowsDeps())
}

func (w *windowsService) Stop(ctx context.Context) error {
	return stopWindowsService(ctx, w.Paths(), defaultWindowsDeps())
}

func (w *windowsService) LoadManagedOptions() (*commonOptions, error) {
	return loadManagedOptionsFromPaths(w.Paths())
}

func (w *windowsService) ValidateManagedRuntime(ctx context.Context, opts *commonOptions) error {
	paths := w.Paths()
	if err := validateManagedRuntimeOptions(opts, paths); err != nil {
		return err
	}
	if opts.logPath != "" {
		if !isPathUnder(opts.logPath, paths.DataDir) {
			return fmt.Errorf("log_path %s must be inside managed data dir %s", opts.logPath, paths.DataDir)
		}
		if err := rejectReparsePath(opts.logPath); err != nil {
			return fmt.Errorf("log_path: %w", err)
		}
		if ok, detail, err := checkManagedPathACL(filepath.Dir(opts.logPath), true, opts.ownerSID); err != nil {
			return fmt.Errorf("log directory ACL check: %w", err)
		} else if !ok {
			return fmt.Errorf("log directory ACL rejected: %s", detail)
		}
	}
	if !isPathUnder(opts.slotCachePath, paths.DataDir) {
		return fmt.Errorf("slot_cache_path %s must be inside managed data dir %s", opts.slotCachePath, paths.DataDir)
	}
	stateDir := filepath.Join(paths.DataDir, "state")
	for _, dir := range []string{stateDir, filepath.Join(stateDir, "locks"), filepath.Join(paths.DataDir, "keys")} {
		if err := rejectReparsePath(dir); err != nil {
			return fmt.Errorf("managed directory %s: %w", dir, err)
		}
		if ok, detail, err := checkManagedPathACL(dir, true, opts.ownerSID); err != nil {
			return fmt.Errorf("managed directory ACL check %s: %w", dir, err)
		} else if !ok {
			return fmt.Errorf("managed directory ACL rejected %s: %s", dir, detail)
		}
	}
	return nil
}

func (w *windowsService) RenderUnit() (string, error) {
	return "", errServiceUnsupported
}

func schtasksPath() string {
	return windowsSystem32Path("schtasks.exe")
}

var errTaskQueryAccessDenied = errors.New("task query access denied")

func looksLikeAccessDenied(out []byte) bool {
	s := strings.ToLower(string(out))
	return strings.Contains(s, "access is denied") || strings.Contains(s, "access denied") || strings.Contains(string(out), "拒绝访问")
}

func windowsTaskFileExists(taskName string) (bool, error) {
	rel := strings.TrimPrefix(taskName, `\`)
	rel = strings.ReplaceAll(rel, `\`, string(filepath.Separator))
	path := filepath.Join(windowsSystem32Path("Tasks"), rel)
	_, err := os.Lstat(path)
	if err == nil {
		return true, nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	if errors.Is(err, os.ErrPermission) {
		return false, errTaskQueryAccessDenied
	}
	return false, err
}

func windowsQueryTaskXML(ctx context.Context, paths servicePaths, deps windowsDeps) ([]byte, bool, error) {
	if paths.TaskName == "" {
		return nil, false, fmt.Errorf("empty task name")
	}
	out, err := deps.run(ctx, schtasksPath(), "/Query", "/TN", paths.TaskName, "/XML")
	if err == nil {
		return out, true, nil
	}
	if looksLikeAccessDenied(out) || strings.Contains(strings.ToLower(err.Error()), "access is denied") {
		return nil, false, errTaskQueryAccessDenied
	}
	if errors.Is(err, exec.ErrNotFound) {
		return nil, false, err
	}
	// Locale-independent fallback: distinguish access denied from a missing
	// task via the registered task file instead of localized schtasks text.
	exists, ferr := windowsTaskFileExists(paths.TaskName)
	if ferr != nil {
		return nil, false, ferr
	}
	if exists {
		return nil, false, errTaskQueryAccessDenied
	}
	return nil, false, nil
}

func readableRegularFile(path string) bool {
	if path == "" {
		return false
	}
	if err := rejectReparsePath(path); err != nil {
		return false
	}
	st, err := os.Lstat(path)
	if err != nil || st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

// probeWindowsServiceAfterQueryDenied infers state from the managed layout
// when a non-elevated user cannot query the SYSTEM task XML. Only a readable
// managed config/exe plus a successful lock probe can produce running/stopped;
// missing/unreadable files or lock permission errors stay unknown.
func probeWindowsServiceAfterQueryDenied(paths servicePaths) (serviceState, error) {
	if !readableRegularFile(paths.ConfigPath) || !readableRegularFile(paths.InstallExe) {
		return serviceUnknownAccessDenied, nil
	}
	opts, err := loadManagedOptionsFromPaths(paths)
	if err != nil {
		return serviceUnknownAccessDenied, nil
	}
	held, err := probeInstanceLockForOptions(paths, opts)
	if err != nil {
		if errors.Is(err, errLockAccessDenied) || errors.Is(err, os.ErrPermission) {
			return serviceUnknownAccessDenied, nil
		}
		return serviceUnknownAccessDenied, err
	}
	if held {
		return serviceRunning, nil
	}
	return serviceStopped, nil
}

func probeWindowsService(ctx context.Context, paths servicePaths, deps windowsDeps) (serviceState, error) {
	_, exists, err := windowsQueryTaskXML(ctx, paths, deps)
	if err != nil {
		if errors.Is(err, errTaskQueryAccessDenied) {
			return probeWindowsServiceAfterQueryDenied(paths)
		}
		return serviceUnknownAccessDenied, err
	}
	if !exists {
		return serviceNotInstalled, nil
	}
	opts, err := loadManagedOptionsFromPaths(paths)
	if err != nil {
		if errors.Is(err, os.ErrPermission) || strings.Contains(strings.ToLower(err.Error()), "access is denied") {
			return serviceUnknownAccessDenied, nil
		}
		return serviceStopped, nil
	}
	held, err := probeInstanceLockForOptions(paths, opts)
	if err != nil {
		if errors.Is(err, errLockAccessDenied) || errors.Is(err, os.ErrPermission) {
			return serviceUnknownAccessDenied, nil
		}
		return serviceUnknownAccessDenied, err
	}
	if held {
		return serviceRunning, nil
	}
	return serviceStopped, nil
}

func windowsStartTask(ctx context.Context, paths servicePaths, deps windowsDeps) error {
	out, err := deps.run(ctx, schtasksPath(), "/Run", "/TN", paths.TaskName)
	if err != nil {
		return fmt.Errorf("register task run failed: %w: %s", err, trimOneLine(string(out), 300))
	}
	return nil
}

func windowsEndTask(ctx context.Context, paths servicePaths, deps windowsDeps) error {
	out, err := deps.run(ctx, schtasksPath(), "/End", "/TN", paths.TaskName)
	if err != nil {
		return fmt.Errorf("register task end failed: %w: %s", err, trimOneLine(string(out), 300))
	}
	return nil
}

func windowsDeleteTask(ctx context.Context, paths servicePaths, deps windowsDeps) error {
	out, err := deps.run(ctx, schtasksPath(), "/Delete", "/TN", paths.TaskName, "/F")
	if err != nil {
		return fmt.Errorf("register task delete failed: %w: %s", err, trimOneLine(string(out), 300))
	}
	return nil
}

func encodeTaskXMLUTF16(text string) []byte {
	u := utf16.Encode([]rune(text))
	out := make([]byte, 2+len(u)*2)
	out[0] = 0xFF
	out[1] = 0xFE
	for i, v := range u {
		out[2+i*2] = byte(v)
		out[2+i*2+1] = byte(v >> 8)
	}
	return out
}

func decodeTaskXML(data []byte) ([]byte, error) {
	text, err := decodeTaskXMLText(data)
	if err != nil {
		return nil, err
	}
	return []byte(text), nil
}

// decodeTaskXMLText accepts UTF-16 (BOM) and UTF-8 (with/without BOM). A common
// schtasks /Query /XML quirk is a UTF-16 declaration in a single-byte OEM/ANSI
// byte stream with no BOM: those bytes are converted through GetOEMCP +
// MultiByteToWideChar instead of being fed raw to the XML parser or /Create.
func decodeTaskXMLText(data []byte) (string, error) {
	if len(data) >= 2 {
		if data[0] == 0xFF && data[1] == 0xFE {
			decoded, err := decodeUTF16(data[2:], false)
			if err != nil {
				return "", err
			}
			return string(decoded), nil
		}
		if data[0] == 0xFE && data[1] == 0xFF {
			decoded, err := decodeUTF16(data[2:], true)
			if err != nil {
				return "", err
			}
			return string(decoded), nil
		}
	}
	if len(data) >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF {
		return string(data[3:]), nil
	}
	if len(data) == 0 {
		return "", nil
	}
	if utf8.Valid(data) {
		return string(data), nil
	}
	return decodeOEMBytes(data)
}

func decodeOEMBytes(data []byte) (string, error) {
	if len(data) == 0 {
		return "", nil
	}
	cp, _, _ := procTaskGetOEMCP.Call()
	if cp == 0 {
		return "", fmt.Errorf("GetOEMCP failed")
	}
	need, _, lastErr := procTaskMultiByteToWideChar.Call(
		cp, 0,
		uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)),
		0, 0,
	)
	if need == 0 {
		return "", fmt.Errorf("MultiByteToWideChar size query failed: %v", lastErr)
	}
	buf := make([]uint16, int(need))
	got, _, lastErr := procTaskMultiByteToWideChar.Call(
		cp, 0,
		uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)),
	)
	if got == 0 {
		return "", fmt.Errorf("MultiByteToWideChar decode failed: %v", lastErr)
	}
	return syscall.UTF16ToString(buf[:int(got)]), nil
}

func normalizeTaskXMLEncodingForUTF16(text string) string {
	text = strings.TrimPrefix(text, "\ufeff")
	if taskXMLDeclEncodingRe.MatchString(text) {
		return taskXMLDeclEncodingRe.ReplaceAllString(text, `${1}"UTF-16"`)
	}
	if start := strings.Index(text, "<?xml"); start >= 0 {
		if endRel := strings.Index(text[start:], "?>"); endRel >= 0 {
			end := start + endRel
			if !strings.Contains(strings.ToLower(text[start:end]), "encoding") {
				return text[:end] + ` encoding="UTF-16"` + text[end:]
			}
		}
	}
	return text
}

// canonicalTaskXMLBytes converts any /Query /XML stream to the one canonical
// form used for snapshots and /Create: UTF-16LE BOM + matching UTF-16
// declaration.
func canonicalTaskXMLBytes(raw []byte) ([]byte, error) {
	text, err := decodeTaskXMLText(raw)
	if err != nil {
		return nil, err
	}
	return encodeTaskXMLUTF16(normalizeTaskXMLEncodingForUTF16(text)), nil
}

func decodeUTF16(b []byte, bigEndian bool) ([]byte, error) {
	if len(b)%2 != 0 {
		return nil, fmt.Errorf("odd UTF-16 byte length %d", len(b))
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		if bigEndian {
			u[i] = uint16(b[i*2])<<8 | uint16(b[i*2+1])
		} else {
			u[i] = uint16(b[i*2]) | uint16(b[i*2+1])<<8
		}
	}
	return []byte(string(utf16.Decode(u))), nil
}

func xmlEscapeText(s string) string {
	replacer := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	return replacer.Replace(s)
}

func quoteWindowsTaskArg(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}

// renderWindowsTaskXML renders the ONSTART+SYSTEM task XML required by the
// spec: BootTrigger, S-1-5-18/HighestAvailable, no execution timeout, battery
// settings false, IgnoreNew, RestartOnFailure, direct exe.
//
// Task Scheduler 1.2 XML rejects the literal <LogonType>ServiceAccount</LogonType>
// value ("out of range value" from schtasks /Create /XML). Exporting a real
// SYSTEM task omits LogonType; Task Scheduler then reports the principal as
// ServiceAccount (verified with Get-ScheduledTask). validateWindowsTaskXML
// accepts omitted LogonType for S-1-5-18 as well as an explicit ServiceAccount
// value for compatibility with schema variants.
func renderWindowsTaskXML(paths servicePaths) (string, error) {
	if strings.TrimSpace(paths.InstallExe) == "" || strings.TrimSpace(paths.ConfigPath) == "" {
		return "", fmt.Errorf("install path and managed config path are required")
	}
	if strings.ContainsAny(paths.InstallExe, "\r\n") || strings.ContainsAny(paths.ConfigPath, "\r\n") {
		return "", fmt.Errorf("task paths must not contain newlines")
	}
	command := xmlEscapeText(paths.InstallExe)
	args := xmlEscapeText("run --as-service --config " + quoteWindowsTaskArg(paths.ConfigPath))
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-16"?>` + "\r\n")
	b.WriteString(`<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">` + "\r\n")
	b.WriteString("  <RegistrationInfo>\r\n")
	b.WriteString("    <Description>RevSSH unattended reverse tunnel client</Description>\r\n")
	b.WriteString("  </RegistrationInfo>\r\n")
	b.WriteString("  <Triggers>\r\n")
	b.WriteString("    <BootTrigger>\r\n")
	b.WriteString("      <Enabled>true</Enabled>\r\n")
	b.WriteString("    </BootTrigger>\r\n")
	b.WriteString("  </Triggers>\r\n")
	b.WriteString("  <Principals>\r\n")
	b.WriteString(`    <Principal id="Author">` + "\r\n")
	b.WriteString("      <UserId>S-1-5-18</UserId>\r\n")
	b.WriteString("      <RunLevel>HighestAvailable</RunLevel>\r\n")
	b.WriteString("    </Principal>\r\n")
	b.WriteString("  </Principals>\r\n")
	b.WriteString("  <Settings>\r\n")
	b.WriteString("    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n")
	b.WriteString("    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n")
	b.WriteString("    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n")
	b.WriteString("    <AllowHardTerminate>true</AllowHardTerminate>\r\n")
	b.WriteString("    <StartWhenAvailable>true</StartWhenAvailable>\r\n")
	b.WriteString("    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n")
	b.WriteString("    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n")
	b.WriteString("    <Enabled>true</Enabled>\r\n")
	b.WriteString("    <Hidden>false</Hidden>\r\n")
	b.WriteString("    <RunOnlyIfIdle>false</RunOnlyIfIdle>\r\n")
	b.WriteString("    <WakeToRun>false</WakeToRun>\r\n")
	b.WriteString("    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n")
	b.WriteString("    <Priority>7</Priority>\r\n")
	b.WriteString("    <RestartOnFailure>\r\n")
	b.WriteString("      <Interval>PT1M</Interval>\r\n")
	b.WriteString("      <Count>999</Count>\r\n")
	b.WriteString("    </RestartOnFailure>\r\n")
	b.WriteString("  </Settings>\r\n")
	b.WriteString(`  <Actions Context="Author">` + "\r\n")
	b.WriteString("    <Exec>\r\n")
	b.WriteString("      <Command>" + command + "</Command>\r\n")
	b.WriteString("      <Arguments>" + args + "</Arguments>\r\n")
	b.WriteString("    </Exec>\r\n")
	b.WriteString("  </Actions>\r\n")
	b.WriteString("</Task>\r\n")
	return b.String(), nil
}

type taskXMLDoc struct {
	XMLName  xml.Name `xml:"Task"`
	Triggers struct {
		BootTrigger *struct {
			Enabled string `xml:"Enabled"`
		} `xml:"BootTrigger"`
	} `xml:"Triggers"`
	Principals struct {
		Principal struct {
			UserID    string `xml:"UserId"`
			LogonType string `xml:"LogonType"`
			RunLevel  string `xml:"RunLevel"`
		} `xml:"Principal"`
	} `xml:"Principals"`
	Settings struct {
		MultipleInstancesPolicy    string `xml:"MultipleInstancesPolicy"`
		DisallowStartIfOnBatteries string `xml:"DisallowStartIfOnBatteries"`
		StopIfGoingOnBatteries     string `xml:"StopIfGoingOnBatteries"`
		AllowHardTerminate         string `xml:"AllowHardTerminate"`
		StartWhenAvailable         string `xml:"StartWhenAvailable"`
		Enabled                    string `xml:"Enabled"`
		ExecutionTimeLimit         string `xml:"ExecutionTimeLimit"`
		RestartOnFailure           *struct {
			Interval string `xml:"Interval"`
			Count    int    `xml:"Count"`
		} `xml:"RestartOnFailure"`
	} `xml:"Settings"`
	Actions struct {
		Exec struct {
			Command   string `xml:"Command"`
			Arguments string `xml:"Arguments"`
		} `xml:"Exec"`
	} `xml:"Actions"`
}

func validateWindowsTaskXML(data []byte, paths servicePaths) error {
	decoded, err := decodeTaskXML(data)
	if err != nil {
		return err
	}
	text := string(decoded)
	text = strings.ReplaceAll(text, `encoding="UTF-16"`, `encoding="UTF-8"`)
	text = strings.ReplaceAll(text, `encoding='UTF-16'`, `encoding='UTF-8'`)
	var doc taskXMLDoc
	if err := xml.Unmarshal([]byte(text), &doc); err != nil {
		return fmt.Errorf("parse task XML: %w", err)
	}
	if doc.Triggers.BootTrigger == nil {
		return fmt.Errorf("task XML missing BootTrigger")
	}
	bootEnabled := strings.TrimSpace(doc.Triggers.BootTrigger.Enabled)
	if bootEnabled != "" && !strings.EqualFold(bootEnabled, "true") {
		return fmt.Errorf("BootTrigger.Enabled = %q, want true", doc.Triggers.BootTrigger.Enabled)
	}
	if !strings.EqualFold(strings.TrimSpace(doc.Principals.Principal.UserID), "S-1-5-18") {
		return fmt.Errorf("task principal UserId = %q, want S-1-5-18", doc.Principals.Principal.UserID)
	}
	lt := strings.TrimSpace(doc.Principals.Principal.LogonType)
	if lt != "" && !strings.EqualFold(lt, "ServiceAccount") {
		return fmt.Errorf("task principal LogonType = %q, want ServiceAccount (or omitted for S-1-5-18)", doc.Principals.Principal.LogonType)
	}
	if !strings.EqualFold(strings.TrimSpace(doc.Principals.Principal.RunLevel), "HighestAvailable") {
		return fmt.Errorf("task principal RunLevel = %q, want HighestAvailable", doc.Principals.Principal.RunLevel)
	}
	s := doc.Settings
	if !strings.EqualFold(strings.TrimSpace(s.MultipleInstancesPolicy), "IgnoreNew") {
		return fmt.Errorf("MultipleInstancesPolicy = %q, want IgnoreNew", s.MultipleInstancesPolicy)
	}
	if !strings.EqualFold(strings.TrimSpace(s.DisallowStartIfOnBatteries), "false") {
		return fmt.Errorf("DisallowStartIfOnBatteries = %q, want false", s.DisallowStartIfOnBatteries)
	}
	if !strings.EqualFold(strings.TrimSpace(s.StopIfGoingOnBatteries), "false") {
		return fmt.Errorf("StopIfGoingOnBatteries = %q, want false", s.StopIfGoingOnBatteries)
	}
	if !strings.EqualFold(strings.TrimSpace(s.StartWhenAvailable), "true") {
		return fmt.Errorf("StartWhenAvailable = %q, want true", s.StartWhenAvailable)
	}
	settingsEnabled := strings.TrimSpace(s.Enabled)
	if settingsEnabled != "" && !strings.EqualFold(settingsEnabled, "true") {
		return fmt.Errorf("Settings.Enabled = %q, want true", s.Enabled)
	}
	if strings.TrimSpace(s.ExecutionTimeLimit) != "PT0S" {
		return fmt.Errorf("ExecutionTimeLimit = %q, want PT0S", s.ExecutionTimeLimit)
	}
	if s.RestartOnFailure == nil || strings.TrimSpace(s.RestartOnFailure.Interval) == "" || s.RestartOnFailure.Count <= 0 {
		return fmt.Errorf("RestartOnFailure missing or invalid")
	}
	cmd := strings.Trim(strings.TrimSpace(doc.Actions.Exec.Command), `"`)
	if !sameWindowsPath(cmd, paths.InstallExe) {
		return fmt.Errorf("task command %q != installed exe %q", cmd, paths.InstallExe)
	}
	args := strings.TrimSpace(doc.Actions.Exec.Arguments)
	lowerArgs := strings.ToLower(args)
	if strings.Contains(lowerArgs, "cmd.exe") || strings.Contains(lowerArgs, "powershell") {
		return fmt.Errorf("task arguments must not wrap cmd/powershell: %q", args)
	}
	if strings.Contains(lowerArgs, "--accept-new-host-key") {
		return fmt.Errorf("task arguments must not include --accept-new-host-key")
	}
	if !strings.Contains(args, "run") || !strings.Contains(args, "--as-service") || !strings.Contains(args, "--config") {
		return fmt.Errorf("task arguments missing run --as-service --config: %q", args)
	}
	if !strings.Contains(strings.ToLower(args), strings.ToLower(paths.ConfigPath)) {
		return fmt.Errorf("task arguments missing managed config path %q: %q", paths.ConfigPath, args)
	}
	return nil
}

func sameWindowsPath(a, b string) bool {
	return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
}

func ensureManagedDir(dir, ownerSID string) error {
	if dir == "" {
		return fmt.Errorf("empty managed directory")
	}
	if err := rejectReparsePath(dir); err != nil {
		return err
	}
	if st, err := os.Lstat(dir); err == nil {
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("managed directory is a symlink: %s", dir)
		}
		if !st.IsDir() {
			return fmt.Errorf("managed path is not a directory: %s", dir)
		}
	} else if !os.IsNotExist(err) {
		return err
	} else if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create managed directory %s: %w", dir, err)
	}
	return protectManagedPath(dir, true, ownerSID)
}

func writeManagedBytesAtomic(path string, data []byte, ownerSID string) error {
	return writeManagedBytesProtectedAtomic(path, data, ownerSID, ensureManagedDir, func(tmp string) error {
		return protectManagedPath(tmp, false, ownerSID)
	})
}

func writeManagedPrivateKeyAtomic(path string, data []byte, ownerSID string) error {
	return writeManagedPrivateKeyAtomicWith(path, data, ownerSID, ensureManagedDir)
}

func writeManagedPrivateKeyAtomicWith(path string, data []byte, ownerSID string, ensureDir func(string, string) error) error {
	return writeManagedBytesProtectedAtomic(path, data, ownerSID, ensureDir, protectServicePrivateKey)
}

func writeManagedBytesProtectedAtomic(path string, data []byte, ownerSID string, ensureDir func(string, string) error, protect func(string) error) error {
	if err := rejectReparsePath(path); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := ensureDir(dir, ownerSID); err != nil {
		return err
	}
	if st, err := os.Lstat(path); err == nil {
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("managed file is a symlink: %s", path)
		}
		if st.IsDir() {
			return fmt.Errorf("managed file path is a directory: %s", path)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".revssh-managed-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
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
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	if err := protect(path); err != nil {
		return err
	}
	return nil
}

func copyManagedPrivateKeyAtomic(src, dst, ownerSID string) error {
	return copyManagedPrivateKeyAtomicWith(src, dst, ownerSID, ensureManagedDir)
}

func copyManagedPrivateKeyAtomicWith(src, dst, ownerSID string, ensureDir func(string, string) error) error {
	return copyManagedFileProtectedAtomic(src, dst, ownerSID, ensureDir, protectServicePrivateKey)
}

func copyManagedFileAtomic(src, dst, ownerSID string) error {
	return copyManagedFileAtomicWith(src, dst, ownerSID, ensureManagedDir)
}

func copyManagedFileAtomicWith(src, dst, ownerSID string, ensureDir func(string, string) error) error {
	return copyManagedFileProtectedAtomic(src, dst, ownerSID, ensureDir, func(tmp string) error {
		return protectManagedPath(tmp, false, ownerSID)
	})
}

func copyManagedFileProtectedAtomic(src, dst, ownerSID string, ensureDir func(string, string) error, protect func(string) error) error {
	if err := rejectReparsePath(src); err != nil {
		return fmt.Errorf("source path: %w", err)
	}
	srcStat, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if srcStat.Mode()&os.ModeSymlink != 0 || !srcStat.Mode().IsRegular() {
		return fmt.Errorf("source is not a regular non-symlink file: %s", src)
	}
	if sameWindowsPath(src, dst) {
		return protect(dst)
	}
	if err := rejectReparsePath(dst); err != nil {
		return err
	}
	dir := filepath.Dir(dst)
	if err := ensureDir(dir, ownerSID); err != nil {
		return err
	}
	if st, err := os.Lstat(dst); err == nil {
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("managed file is a symlink: %s", dst)
		}
		if st.IsDir() {
			return fmt.Errorf("managed file path is a directory: %s", dst)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(dir, ".revssh-managed-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := io.Copy(tmp, in); err != nil {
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
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	if err := protect(dst); err != nil {
		return err
	}
	return nil
}

func copyManagedExecutableAtomic(src, dst, ownerSID string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	st, err := in.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("executable source is not a regular file: %s", src)
	}
	dir := filepath.Dir(dst)
	if err := ensureManagedDir(dir, ownerSID); err != nil {
		return err
	}
	if st, err := os.Lstat(dst); err == nil {
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("installed executable path is a symlink: %s", dst)
		}
		if st.IsDir() {
			return fmt.Errorf("installed executable path is a directory: %s", dst)
		}
	}
	tmp, err := os.CreateTemp(dir, ".revssh-client-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := io.Copy(tmp, in); err != nil {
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
	if err := protectManagedPath(tmpName, false, ownerSID); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	return nil
}

func ensureWindowsLockFile(paths servicePaths, opts *commonOptions, ownerSID string) error {
	fingerprint, err := instanceFingerprint(opts.keyPath)
	if err != nil {
		return err
	}
	locksDir := filepath.Join(paths.DataDir, "state", "locks")
	if err := ensureManagedDir(locksDir, ownerSID); err != nil {
		return err
	}
	lockPath := instanceLockPath(paths.DataDir, fingerprint)
	if err := rejectReparsePath(lockPath); err != nil {
		return err
	}
	if _, err := os.Lstat(lockPath); os.IsNotExist(err) {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
		if err != nil {
			return fmt.Errorf("create lock file %s: %w", lockPath, err)
		}
		_, _ = f.Write([]byte("\n"))
		_ = f.Close()
	} else if err != nil {
		return err
	}
	return protectManagedPath(lockPath, false, ownerSID)
}

type windowsInstallSnapshot struct {
	taskExisted       bool
	taskXML           []byte
	configExisted     bool
	configData        []byte
	exeExisted        bool
	exeData           []byte
	keyExisted        bool
	keyData           []byte
	pubExisted        bool
	pubData           []byte
	knownHostsExisted bool
	knownHostsData    []byte
	dataDirExisted    bool
	installDirExisted bool
	wasRunning        bool
	oldOptions        *commonOptions
}

func readRegularFileIfExists(path string) ([]byte, bool, error) {
	st, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return nil, false, fmt.Errorf("path is not a regular non-symlink file: %s", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

func windowsWaitLockFree(ctx context.Context, paths servicePaths, opts *commonOptions, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		held, err := probeInstanceLockForOptions(paths, opts)
		if err != nil {
			return err
		} else if !held {
			if st, rerr := readRunState(runStatePath(paths.DataDir)); rerr == nil && st.SSHPID > 0 && processAlive(st.SSHPID) {
				// Wait for the Job Object (KILL_ON_JOB_CLOSE) to reap ssh.
			} else {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("service process did not stop within %s", timeout)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func installWindowsService(ctx context.Context, paths servicePaths, opts *commonOptions, force bool, deps windowsDeps) error {
	request := frozenSourceOptions(opts, paths)
	if err := preflightServiceInstall(request, paths); err != nil {
		return err
	}
	if _, err := readPublicKeyFile(request.keyPath + ".pub"); err != nil {
		return fmt.Errorf("device public key unavailable: %w", err)
	}
	frozen := *request
	freezeManagedServicePaths(&frozen, paths)
	oldXML, taskExisted, err := windowsQueryTaskXML(ctx, paths, deps)
	if err != nil {
		return err
	}
	if taskExisted && !force {
		return fmt.Errorf("service task %s already installed; use --force to replace", paths.TaskName)
	}
	if taskExisted {
		canonical, cerr := canonicalTaskXMLBytes(oldXML)
		if cerr != nil {
			return fmt.Errorf("normalize existing task XML snapshot: %w", cerr)
		}
		oldXML = canonical
	}
	snap := windowsInstallSnapshot{
		taskExisted:       taskExisted,
		taskXML:           oldXML,
		dataDirExisted:    pathExists(paths.DataDir),
		installDirExisted: pathExists(filepath.Dir(paths.InstallExe)),
	}
	if taskExisted {
		if oldOpts, oerr := loadManagedOptionsFromPaths(paths); oerr == nil {
			snap.oldOptions = oldOpts
			if held, herr := probeInstanceLockForOptions(paths, oldOpts); herr == nil && held {
				snap.wasRunning = true
			}
		} else if held, herr := probeInstanceLockForOptions(paths, &frozen); herr == nil && held {
			snap.wasRunning = true
		}
	}
	if cfgData, ok, err := readRegularFileIfExists(paths.ConfigPath); err != nil {
		return err
	} else {
		snap.configExisted = ok
		snap.configData = cfgData
	}
	if exeData, ok, err := readRegularFileIfExists(paths.InstallExe); err != nil {
		return err
	} else {
		snap.exeExisted = ok
		snap.exeData = exeData
	}
	if err := snapshotWindowsManagedCopy(&snap, paths, request, deps); err != nil {
		return fmt.Errorf("snapshot managed key/known_hosts: %w", err)
	}
	if taskExisted {
		endErr := windowsEndTask(ctx, paths, deps)
		if snap.wasRunning {
			if endErr != nil {
				return fmt.Errorf("stop existing service before --force install: %w", endErr)
			}
			waitOpts := snap.oldOptions
			if waitOpts == nil {
				waitOpts = &frozen
			}
			if err := windowsWaitLockFree(ctx, paths, waitOpts, 10*time.Second); err != nil {
				// Best effort: bring the old task back if we stopped it.
				_, _ = deps.run(ctx, schtasksPath(), "/Run", "/TN", paths.TaskName)
				return fmt.Errorf("old service did not stop cleanly: %w", err)
			}
		}
	}
	err = performWindowsInstall(ctx, paths, request, deps)
	if err != nil {
		rbErr := rollbackWindowsInstall(ctx, paths, &snap, deps, &frozen)
		if rbErr != nil {
			return fmt.Errorf("%w (rollback also failed: %v)", err, rbErr)
		}
		return err
	}
	return nil
}

func snapshotOneManagedCopy(path string, deps windowsDeps) ([]byte, bool, error) {
	return deps.readManagedFile(path)
}

func snapshotWindowsManagedCopy(snap *windowsInstallSnapshot, paths servicePaths, source *commonOptions, deps windowsDeps) error {
	managedKey := managedKeyPathFor(paths)
	managedPub := managedPubKeyPathFor(paths)
	managedKnownHosts := managedKnownHostsPathFor(paths)
	if managedKey != "" {
		data, ok, err := snapshotOneManagedCopy(managedKey, deps)
		if err != nil {
			// A non-elevated fixture cannot read an existing strict 2-SID key.
			// If its .pub matches the source key's public fingerprint, the source
			// private key is a byte-equivalent rollback snapshot.
			if errors.Is(err, os.ErrPermission) && !ok {
				if sameManagedKeyAsSource(managedKey, source.keyPath) {
					if src, srcOK, rerr := readRegularFileIfExists(source.keyPath); rerr == nil && srcOK {
						data, ok, err = src, true, nil
					}
				}
			}
			if err != nil {
				return fmt.Errorf("read managed private key %s: %w", managedKey, err)
			}
		}
		snap.keyExisted, snap.keyData = ok, data
	}
	if managedPub != "" {
		data, ok, err := snapshotOneManagedCopy(managedPub, deps)
		if err != nil {
			return fmt.Errorf("read managed public key %s: %w", managedPub, err)
		}
		snap.pubExisted, snap.pubData = ok, data
	}
	if managedKnownHosts != "" {
		data, ok, err := snapshotOneManagedCopy(managedKnownHosts, deps)
		if err != nil {
			return fmt.Errorf("read managed known_hosts %s: %w", managedKnownHosts, err)
		}
		snap.knownHostsExisted, snap.knownHostsData = ok, data
	}
	return nil
}

func sameManagedKeyAsSource(managedKey, sourceKey string) bool {
	if managedKey == "" || sourceKey == "" {
		return false
	}
	managedPub, mErr := readPublicKeyFile(managedKey + ".pub")
	sourcePub, sErr := readPublicKeyFile(sourceKey + ".pub")
	return mErr == nil && sErr == nil && managedPub.Fingerprint == sourcePub.Fingerprint
}

func performWindowsInstall(ctx context.Context, paths servicePaths, opts *commonOptions, deps windowsDeps) error {
	owner := opts.ownerSID
	dirs := []string{
		paths.DataDir,
		filepath.Join(paths.DataDir, "keys"),
		filepath.Join(paths.DataDir, "state"),
		filepath.Join(paths.DataDir, "state", "locks"),
		filepath.Dir(paths.LogPath),
		filepath.Dir(paths.InstallExe),
	}
	for _, d := range dirs {
		if d == "" || d == "." {
			continue
		}
		if err := deps.ensureManagedDir(d, owner); err != nil {
			return err
		}
	}
	managedKey := managedKeyPathFor(paths)
	managedPub := managedPubKeyPathFor(paths)
	managedKnownHosts := managedKnownHostsPathFor(paths)
	if err := deps.copyPrivateKey(opts.keyPath, managedKey, owner); err != nil {
		return fmt.Errorf("copy managed device private key: %w", err)
	}
	if st, err := os.Lstat(managedKey); err != nil || st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return fmt.Errorf("managed device private key %s unavailable after copy", managedKey)
	}
	if _, err := readPublicKeyFile(opts.keyPath + ".pub"); err != nil {
		return fmt.Errorf("device public key unavailable: %w", err)
	}
	if err := deps.copyManaged(opts.keyPath+".pub", managedPub, owner); err != nil {
		return fmt.Errorf("copy managed device public key: %w", err)
	}
	if _, err := readPublicKeyFile(managedPub); err != nil {
		return fmt.Errorf("managed device public key unavailable: %w", err)
	}
	if err := deps.copyManaged(opts.knownHostsPath, managedKnownHosts, owner); err != nil {
		return fmt.Errorf("copy managed known_hosts: %w", err)
	}
	if st, err := os.Lstat(managedKnownHosts); err != nil || st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return fmt.Errorf("managed known_hosts %s unavailable after copy", managedKnownHosts)
	}
	cfgOpts := *opts
	freezeManagedServicePaths(&cfgOpts, paths)
	cfgBytes, err := managedConfigJSON(&cfgOpts)
	if err != nil {
		return err
	}
	if err := deps.writeManaged(paths.ConfigPath, cfgBytes, owner); err != nil {
		return fmt.Errorf("write managed config: %w", err)
	}
	src, err := deps.execPath()
	if err != nil {
		return fmt.Errorf("determine current executable: %w", err)
	}
	if !sameWindowsPath(src, paths.InstallExe) {
		if err := deps.copyExecutable(src, paths.InstallExe, owner); err != nil {
			return fmt.Errorf("install executable copy: %w", err)
		}
	}
	xmlText, err := renderWindowsTaskXML(paths)
	if err != nil {
		return err
	}
	stateDir := filepath.Join(paths.DataDir, "state")
	tmp, err := os.CreateTemp(stateDir, ".revssh-task-*.xml")
	if err != nil {
		return fmt.Errorf("create task XML temp: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(encodeTaskXMLUTF16(xmlText)); err != nil {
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
	_ = os.Chmod(tmpName, 0o600)
	out, err := deps.run(ctx, schtasksPath(), "/Create", "/TN", paths.TaskName, "/XML", tmpName, "/F")
	if err != nil {
		return fmt.Errorf("task registration failed: %w: %s", err, trimOneLine(string(out), 300))
	}
	qout, exists, err := windowsQueryTaskXML(ctx, paths, deps)
	if err != nil {
		return fmt.Errorf("task verification query failed: %w", err)
	}
	if !exists {
		return fmt.Errorf("task registration did not produce %s", paths.TaskName)
	}
	if err := validateWindowsTaskXML(qout, paths); err != nil {
		return fmt.Errorf("task XML verification failed: %w", err)
	}
	if err := deps.ensureLock(paths, &cfgOpts, owner); err != nil {
		return err
	}
	out, err = deps.run(ctx, schtasksPath(), "/Run", "/TN", paths.TaskName)
	if err != nil {
		return fmt.Errorf("task start failed: %w: %s", err, trimOneLine(string(out), 300))
	}
	return nil
}

func removeManagedFileIfExists(path string) error {
	if path == "" {
		return nil
	}
	if err := rejectReparsePath(path); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func rollbackWindowsInstall(ctx context.Context, paths servicePaths, snap *windowsInstallSnapshot, deps windowsDeps, fallbackOpts *commonOptions) error {
	var errs []string
	owner := fallbackOpts.ownerSID

	// Restore files/config/directories FIRST so a restored task can never start
	// against the new (or missing) executable/config. Only then restore the old
	// task, and only start it when it was running before the failed upgrade.
	managedKey := managedKeyPathFor(paths)
	if managedKey != "" {
		if snap.keyExisted {
			if err := deps.writeManagedKey(managedKey, snap.keyData, owner); err != nil {
				errs = append(errs, fmt.Sprintf("restore managed private key: %v", err))
			}
		} else if err := removeManagedFileIfExists(managedKey); err != nil {
			errs = append(errs, fmt.Sprintf("remove new managed private key: %v", err))
		}
	}
	if managedPub := managedPubKeyPathFor(paths); managedPub != "" {
		if snap.pubExisted {
			if err := deps.writeManagedCopy(managedPub, snap.pubData, owner); err != nil {
				errs = append(errs, fmt.Sprintf("restore managed public key: %v", err))
			}
		} else if err := removeManagedFileIfExists(managedPub); err != nil {
			errs = append(errs, fmt.Sprintf("remove new managed public key: %v", err))
		}
	}
	if managedKnownHosts := managedKnownHostsPathFor(paths); managedKnownHosts != "" {
		if snap.knownHostsExisted {
			if err := deps.writeManagedCopy(managedKnownHosts, snap.knownHostsData, owner); err != nil {
				errs = append(errs, fmt.Sprintf("restore managed known_hosts: %v", err))
			}
		} else if err := removeManagedFileIfExists(managedKnownHosts); err != nil {
			errs = append(errs, fmt.Sprintf("remove new managed known_hosts: %v", err))
		}
	}
	if snap.configExisted {
		if err := deps.writeManaged(paths.ConfigPath, snap.configData, owner); err != nil {
			errs = append(errs, fmt.Sprintf("restore config: %v", err))
		}
	} else {
		if err := removeManagedFileIfExists(paths.ConfigPath); err != nil {
			errs = append(errs, fmt.Sprintf("remove new config: %v", err))
		}
	}
	if snap.exeExisted {
		if err := deps.writeManaged(paths.InstallExe, snap.exeData, owner); err != nil {
			errs = append(errs, fmt.Sprintf("restore executable: %v", err))
		}
	} else {
		if err := removeManagedFileIfExists(paths.InstallExe); err != nil {
			errs = append(errs, fmt.Sprintf("remove new executable: %v", err))
		}
	}
	if !snap.dataDirExisted {
		_ = os.RemoveAll(paths.DataDir)
	}
	if !snap.installDirExisted {
		_ = os.RemoveAll(filepath.Dir(paths.InstallExe))
	}

	taskRestored := false
	if snap.taskExisted {
		restoreXML, cerr := canonicalTaskXMLBytes(snap.taskXML)
		if cerr != nil {
			errs = append(errs, fmt.Sprintf("normalize old task snapshot: %v", cerr))
		} else {
			tmp, err := os.CreateTemp(os.TempDir(), "revssh-old-task-*.xml")
			if err == nil {
				tmpName := tmp.Name()
				_, werr := tmp.Write(restoreXML)
				cerr := tmp.Close()
				if werr == nil && cerr == nil {
					if out, rerr := deps.run(ctx, schtasksPath(), "/Create", "/TN", paths.TaskName, "/XML", tmpName, "/F"); rerr != nil {
						errs = append(errs, fmt.Sprintf("restore old task: %v %s", rerr, trimOneLine(string(out), 200)))
					} else {
						taskRestored = true
					}
				} else {
					errs = append(errs, "write old task snapshot")
				}
				_ = os.Remove(tmpName)
			} else {
				errs = append(errs, "create old task snapshot file")
			}
		}
	} else {
		out, derr := deps.run(ctx, schtasksPath(), "/Delete", "/TN", paths.TaskName, "/F")
		_, still, qerr := windowsQueryTaskXML(ctx, paths, deps)
		if qerr != nil {
			errs = append(errs, fmt.Sprintf("verify new task removal: %v", qerr))
		} else if still {
			errs = append(errs, fmt.Sprintf("delete new task: %v %s", derr, trimOneLine(string(out), 200)))
		}
	}

	if snap.taskExisted && snap.wasRunning && taskRestored {
		if _, rerr := deps.run(ctx, schtasksPath(), "/Run", "/TN", paths.TaskName); rerr != nil {
			errs = append(errs, fmt.Sprintf("restart old task: %v", rerr))
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func startWindowsService(ctx context.Context, paths servicePaths, deps windowsDeps) error {
	_, exists, err := windowsQueryTaskXML(ctx, paths, deps)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("service task %s is not installed", paths.TaskName)
	}
	state, err := probeWindowsService(ctx, paths, deps)
	if err != nil {
		return err
	}
	if state == serviceRunning {
		return nil
	}
	return windowsStartTask(ctx, paths, deps)
}

func stopWindowsService(ctx context.Context, paths servicePaths, deps windowsDeps) error {
	state, err := probeWindowsService(ctx, paths, deps)
	if err != nil {
		return err
	}
	if state == serviceNotInstalled {
		return fmt.Errorf("service task %s is not installed", paths.TaskName)
	}
	if state == serviceUnknownAccessDenied {
		return fmt.Errorf("cannot determine service state: access denied")
	}
	if state == serviceStopped {
		// Best effort: close a start/stop race where the task was between
		// launch and lock acquisition when Probe ran.
		_, _ = deps.run(ctx, schtasksPath(), "/End", "/TN", paths.TaskName)
		return nil
	}
	if err := windowsEndTask(ctx, paths, deps); err != nil {
		return err
	}
	opts, err := loadManagedOptionsFromPaths(paths)
	if err != nil {
		return fmt.Errorf("load managed config to wait for stop: %w", err)
	}
	return windowsWaitLockFree(ctx, paths, opts, 10*time.Second)
}

func uninstallWindowsService(ctx context.Context, paths servicePaths, deps windowsDeps) error {
	_, exists, err := windowsQueryTaskXML(ctx, paths, deps)
	if err != nil {
		return err
	}
	if exists {
		if state, perr := probeWindowsService(ctx, paths, deps); perr == nil && state == serviceRunning {
			if err := windowsEndTask(ctx, paths, deps); err != nil {
				return err
			}
			if opts, oerr := loadManagedOptionsFromPaths(paths); oerr == nil {
				if err := windowsWaitLockFree(ctx, paths, opts, 10*time.Second); err != nil {
					return err
				}
			}
		} else {
			// Best effort against a task starting between Probe and Delete.
			_, _ = deps.run(ctx, schtasksPath(), "/End", "/TN", paths.TaskName)
		}
		if err := windowsDeleteTask(ctx, paths, deps); err != nil {
			return err
		}
	}
	if _, still, qerr := windowsQueryTaskXML(ctx, paths, deps); qerr != nil {
		return qerr
	} else if still {
		return fmt.Errorf("task %s still exists after uninstall", paths.TaskName)
	}
	removePaths := []string{paths.ConfigPath, paths.InstallExe}
	if managedKey := managedKeyPathFor(paths); managedKey != "" {
		removePaths = append(removePaths, managedKey, managedPubKeyPathFor(paths), managedKnownHostsPathFor(paths))
	}
	for _, p := range removePaths {
		if err := rejectReparsePath(p); err != nil {
			return err
		}
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove %s: %w", p, err)
		}
	}
	if paths.DataDir != "" {
		if err := rejectReparsePath(paths.DataDir); err != nil {
			return err
		}
		if err := os.RemoveAll(paths.DataDir); err != nil {
			return fmt.Errorf("remove managed data dir: %w", err)
		}
	}
	if dir := filepath.Dir(paths.InstallExe); dir != "" && dir != "." {
		if err := rejectReparsePath(dir); err != nil {
			return err
		}
		if err := os.Remove(dir); err != nil && !os.IsNotExist(err) {
			// Leave non-empty Program Files\RevSSH (e.g. unrelated files) alone.
			if entries, rerr := os.ReadDir(dir); rerr != nil || len(entries) > 0 {
				_ = err
			} else {
				return fmt.Errorf("remove install dir: %w", err)
			}
		}
	}
	return nil
}

func pathExists(path string) bool {
	if path == "" {
		return false
	}
	_, err := os.Lstat(path)
	return err == nil
}

func (s windowsInstallSnapshot) String() string {
	return fmt.Sprintf("taskExisted=%v configExisted=%v exeExisted=%v wasRunning=%v", s.taskExisted, s.configExisted, s.exeExisted, s.wasRunning)
}
