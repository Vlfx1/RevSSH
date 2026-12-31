//go:build windows

package client

import (
	"path/filepath"
	"syscall"
	"unsafe"
)

const (
	windowsManagedDataDir  = `C:\ProgramData\RevSSH`
	windowsManagedConfig   = `C:\ProgramData\RevSSH\client.json`
	windowsInstallExe      = `C:\Program Files\RevSSH\revssh-client.exe`
	windowsTaskName        = `\RevSSHClient`
	windowsSystemOpenSSH   = `OpenSSH`
	windowsSystemToolsDir  = "System32"
	windowsProgramDataName = "RevSSH"
)

var procGetSystemDirectoryW = syscall.NewLazyDLL("kernel32.dll").NewProc("GetSystemDirectoryW")

func defaultManagedConfigPath() string { return windowsManagedConfig }
func defaultManagedDataDir() string    { return windowsManagedDataDir }
func defaultManagedExecutablePath() string {
	return windowsInstallExe
}

func defaultServiceLogPath(dataDir string) string {
	return filepath.Join(dataDir, "logs", "revssh-client.log")
}

// windowsSystem32Path resolves System32 through GetSystemDirectoryW, never
// through attacker-influenceable environment variables such as SystemRoot.
func windowsSystem32Path(name string) string {
	var buf [260]uint16
	n, _, _ := procGetSystemDirectoryW.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	sysDir := `C:\Windows\System32`
	if n > 0 && int(n) < len(buf) {
		sysDir = syscall.UTF16ToString(buf[:n])
	}
	if name == "" {
		return sysDir
	}
	return filepath.Join(sysDir, name)
}

func defaultTrustedSSHPath() string {
	return filepath.Join(windowsSystem32Path(""), windowsSystemOpenSSH, "ssh.exe")
}

func defaultTaskName() string { return windowsTaskName }
func defaultUnitPath() string { return "" }
func quoteCommandArg(arg string) string {
	return syscall.EscapeArg(arg)
}
func adminHintPrefix() string { return "Run as Administrator: " }
