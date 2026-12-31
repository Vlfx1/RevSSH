//go:build !windows && !linux

package client

import (
	"errors"
	"strings"
)

func defaultManagedConfigPath() string     { return "" }
func defaultManagedDataDir() string        { return "" }
func defaultManagedExecutablePath() string { return "" }
func defaultServiceLogPath(string) string  { return "" }
func defaultTrustedSSHPath() string        { return "" }
func defaultTaskName() string              { return "" }
func defaultUnitPath() string              { return "" }
func quoteCommandArg(arg string) string {
	if !strings.ContainsAny(arg, " \t'\"") {
		return arg
	}
	return "'" + strings.ReplaceAll(arg, "'", `'\''`) + "'"
}
func adminHintPrefix() string { return "Run as administrator: " }

var errUnsupportedPlatform = errors.New("service management is supported only on Windows and Linux")
