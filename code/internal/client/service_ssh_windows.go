//go:build windows

package client

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// resolveServiceSSHPath locks unattended/service execution to the trusted
// absolute native ssh path and never falls back to a user PATH lookup.
func resolveServiceSSHPath(override string) (string, error) {
	trusted := defaultTrustedSSHPath()
	if strings.TrimSpace(override) != "" && !strings.EqualFold(filepath.Clean(override), filepath.Clean(trusted)) {
		return "", fmt.Errorf("service ssh_bin must be the trusted system path %s (got %s)", trusted, override)
	}
	if st, err := os.Lstat(trusted); err != nil || st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("trusted system ssh not available at %s", trusted)
	}
	if err := rejectReparsePath(trusted); err != nil {
		return "", fmt.Errorf("trusted system ssh path rejected: %w", err)
	}
	return trusted, nil
}

// resolveServiceKeygenPath rejects a custom ssh_keygen_bin in service mode;
// an empty override keeps the existing trusted-keygen fallback used by
// known_hosts verification.
func resolveServiceKeygenPath(override, sshPath string) (string, error) {
	if strings.TrimSpace(override) == "" {
		return "", nil
	}
	trusted := trustedKeygenPath(sshPath)
	if trusted == "" || !sameWindowsPath(override, trusted) {
		return "", fmt.Errorf("service ssh_keygen_bin must be the trusted system path %q (got %s)", trusted, override)
	}
	return trusted, nil
}
