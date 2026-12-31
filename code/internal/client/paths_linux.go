//go:build linux

package client

import (
	"path/filepath"
	"strings"
)

const (
	linuxManagedDataDir = "/var/lib/revssh-client"
	linuxManagedConfig  = "/etc/revssh-client/client.json"
	linuxInstallExe     = "/usr/local/bin/revssh-client"
	linuxUnitPath       = "/etc/systemd/system/revssh-client.service"
)

func defaultManagedConfigPath() string { return linuxManagedConfig }
func defaultManagedDataDir() string    { return linuxManagedDataDir }
func defaultManagedExecutablePath() string {
	return linuxInstallExe
}
func defaultServiceLogPath(string) string { return "" }
func defaultTrustedSSHPath() string       { return "/usr/bin/ssh" }

func defaultLinuxStatePath(dataDir string) string {
	return filepath.Join(dataDir, "state")
}

func defaultTaskName() string { return "" }
func defaultUnitPath() string { return linuxUnitPath }
func quoteCommandArg(arg string) string {
	if arg != "" && !strings.ContainsAny(arg, " \t'\"$`\\!") {
		return arg
	}
	return "'" + strings.ReplaceAll(arg, "'", `'\''`) + "'"
}
func adminHintPrefix() string { return "Run as root (sudo): sudo " }
