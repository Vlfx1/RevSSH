package client

import (
	"fmt"
	"os"
	"path"
	"strings"
)

// trustedPathStat is the platform-neutral view needed to validate the fixed
// Linux service executables and their ancestor directory chain.
type trustedPathStat struct {
	Mode   os.FileMode
	UID    uint32
	HasUID bool
}

// resolveLinuxTrustedServiceBinary allows an empty override (fixed trusted
// path) or a path that resolves exactly to the fixed trusted system path.
func resolveLinuxTrustedServiceBinary(override, trusted, label string) (string, error) {
	if strings.TrimSpace(override) == "" {
		return trusted, nil
	}
	cleaned := path.Clean(override)
	if !strings.HasPrefix(cleaned, "/") || cleaned != trusted {
		return "", fmt.Errorf("service %s must be the trusted system path %s (got %s)", label, trusted, override)
	}
	return trusted, nil
}

// validateLinuxTrustedBinaryChain validates a root-owned, non-symlink regular
// executable plus every ancestor directory using lstat-compatible data:
// uid must be 0 and group/other write bits must be clear at every level.
func validateLinuxTrustedBinaryChain(binaryPath string, lstat func(string) (trustedPathStat, error)) error {
	if !strings.HasPrefix(binaryPath, "/") {
		return fmt.Errorf("trusted binary path must be absolute: %s", binaryPath)
	}
	clean := path.Clean(binaryPath)
	st, err := lstat(clean)
	if err != nil {
		return fmt.Errorf("%s unavailable: %w", clean, err)
	}
	if st.Mode&os.ModeSymlink != 0 || !st.Mode.IsRegular() {
		return fmt.Errorf("%s must be a regular non-symlink file", clean)
	}
	if st.Mode.Perm()&0o022 != 0 {
		return fmt.Errorf("%s is group/other writable (mode %04o)", clean, st.Mode.Perm())
	}
	if !st.HasUID || st.UID != 0 {
		return fmt.Errorf("%s is not owned by root", clean)
	}

	dir := path.Dir(clean)
	for {
		dst, err := lstat(dir)
		if err != nil {
			return fmt.Errorf("trusted parent directory %s unavailable: %w", dir, err)
		}
		if dst.Mode&os.ModeSymlink != 0 || !dst.Mode.IsDir() {
			return fmt.Errorf("trusted parent %s must be a real directory (no symlink)", dir)
		}
		if dst.Mode.Perm()&0o022 != 0 {
			return fmt.Errorf("trusted parent directory %s is group/other writable (mode %04o)", dir, dst.Mode.Perm())
		}
		if !dst.HasUID || dst.UID != 0 {
			return fmt.Errorf("trusted parent directory %s is not owned by root", dir)
		}
		if dir == "/" {
			break
		}
		next := path.Dir(dir)
		if next == dir {
			break
		}
		dir = next
	}
	return nil
}
