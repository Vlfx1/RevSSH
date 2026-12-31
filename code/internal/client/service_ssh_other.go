//go:build !windows && !linux

package client

import "fmt"

func resolveServiceSSHPath(string) (string, error) {
	return "", fmt.Errorf("service management is not supported on this platform")
}

func resolveServiceKeygenPath(string, string) (string, error) {
	return "", fmt.Errorf("service management is not supported on this platform")
}
