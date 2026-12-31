//go:build !windows

package client

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func protectPrivateKey(keyPath, ownerSID string) error {
	if err := rejectReparsePath(keyPath); err != nil {
		return err
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		return fmt.Errorf("chmod 600 %s: %w", keyPath, err)
	}
	ok, detail, err := checkPrivateKeyProtection(keyPath, ownerSID)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("private key permissions not tightened: %s", detail)
	}
	return nil
}

func checkPrivateKeyProtection(keyPath, ownerSID string) (bool, string, error) {
	st, err := os.Lstat(keyPath)
	if err != nil {
		return false, "", err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Sprintf("%s is a symlink", keyPath), nil
	}
	if !st.Mode().IsRegular() {
		return false, fmt.Sprintf("%s is not a regular file", keyPath), nil
	}
	mode := st.Mode().Perm()
	if mode&0o077 != 0 {
		return false, fmt.Sprintf("%s has permissions %04o; run chmod 600", keyPath, mode), nil
	}
	uid := fileOwnerUID(st)
	if uid != uint32(os.Geteuid()) {
		return false, fmt.Sprintf("%s is owned by uid %d, current euid is %d", keyPath, uid, os.Geteuid()), nil
	}
	return true, fmt.Sprintf("%s mode %04o owner uid %d", keyPath, mode, uid), nil
}

func fileOwnerUID(st os.FileInfo) uint32 {
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		return sys.Uid
	}
	return ^uint32(0)
}

func rejectReparsePath(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	cur := string(filepath.Separator)
	parts := strings.Split(strings.TrimPrefix(abs, cur), cur)
	for _, part := range parts {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		st, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return fmt.Errorf("inspect %s: %w", cur, err)
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink/reparse point rejected: %s", cur)
		}
	}
	return nil
}

func protectManagedPath(path string, isDir bool, ownerSID string) error {
	if err := rejectReparsePath(path); err != nil {
		return err
	}
	mode := os.FileMode(0o600)
	if isDir {
		mode = 0o700
	}
	if err := os.Chmod(path, mode); err != nil {
		return fmt.Errorf("chmod %04o %s: %w", mode, path, err)
	}
	ok, detail, err := checkManagedPathACL(path, isDir, ownerSID)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("managed permissions not tightened: %s", detail)
	}
	return nil
}

func checkManagedPathACL(path string, isDir bool, ownerSID string) (bool, string, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return false, "", err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Sprintf("%s is a symlink", path), nil
	}
	if isDir && !st.IsDir() {
		return false, fmt.Sprintf("%s is not a directory", path), nil
	}
	if !isDir && !st.Mode().IsRegular() {
		return false, fmt.Sprintf("%s is not a regular file", path), nil
	}
	if st.Mode().Perm()&0o077 != 0 {
		return false, fmt.Sprintf("%s permissions %04o expose group/other", path, st.Mode().Perm()), nil
	}
	uid := fileOwnerUID(st)
	if uid != uint32(os.Geteuid()) {
		return false, fmt.Sprintf("%s owned by uid %d, current euid %d", path, uid, os.Geteuid()), nil
	}
	return true, fmt.Sprintf("%s mode %04o owner uid %d", path, st.Mode().Perm(), uid), nil
}

func checkKnownHostsNotWritableByOthers(path, ownerSID string) (bool, string, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return false, "", err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Sprintf("%s is a symlink", path), nil
	}
	if !st.Mode().IsRegular() {
		return false, fmt.Sprintf("%s is not a regular file", path), nil
	}
	if st.Mode().Perm()&0o022 != 0 {
		return false, fmt.Sprintf("%s permissions %04o allow group/other write", path, st.Mode().Perm()), nil
	}
	if uid := fileOwnerUID(st); uid != uint32(os.Geteuid()) {
		return false, fmt.Sprintf("%s is owned by uid %d, current euid %d", path, uid, os.Geteuid()), nil
	}
	return true, fmt.Sprintf("%s mode %04o owned by uid %d has no group/other write", path, st.Mode().Perm(), fileOwnerUID(st)), nil
}

// precheckManagedConfigRead rejects reparse/symlink paths and non-tightened
// permissions before --as-service reads client.json.
func precheckManagedConfigRead(path string) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("managed config path is empty")
	}
	if err := rejectReparsePath(path); err != nil {
		return err
	}
	ok, detail, err := checkManagedPathACL(path, false, "")
	if err != nil {
		return fmt.Errorf("managed config %s: %w", path, err)
	}
	if !ok {
		return fmt.Errorf("managed config %s ACL rejected: %s", path, detail)
	}
	return nil
}

func resolveInstallOwnerSID(opts *commonOptions) (string, error) {
	return "", nil
}

func effectiveOwnerSID(opts *commonOptions, keyPath string) (string, error) {
	return "", nil
}

func isPathUnder(path, dir string) bool {
	if dir == "" {
		return false
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(absDir, absPath)
	if err != nil {
		return false
	}
	return rel != "." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != ".."
}
