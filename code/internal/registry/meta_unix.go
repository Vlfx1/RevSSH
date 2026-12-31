//go:build !windows

package registry

import (
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"strconv"
	"syscall"
)

func applyFileMeta(f *os.File, uid, gid int) error {
	if uid >= 0 || gid >= 0 {
		if err := f.Chown(uid, gid); err != nil {
			return fmt.Errorf("chown fd: %w", err)
		}
	}
	return nil
}

func fileOwner(st fs.FileInfo) (uid, gid int, ok bool) {
	if st == nil {
		return -1, -1, false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || sys == nil {
		return -1, -1, false
	}
	return int(sys.Uid), int(sys.Gid), true
}

func groupGID(name string) (int, error) {
	g, err := user.LookupGroup(name)
	if err != nil {
		return -1, err
	}
	gid, err := strconv.Atoi(g.Gid)
	if err != nil {
		return -1, err
	}
	return gid, nil
}

// chownFileToUser applies ownership via f.Chown on an already-verified open fd
// (fchown syscall semantics: never follows symlinks). No-op for non-root.
func chownFileToUser(f *os.File, userName string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	u, err := user.Lookup(userName)
	if err != nil {
		return err
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err1 != nil || err2 != nil {
		return fmt.Errorf("non-numeric uid/gid for %s", userName)
	}
	return f.Chown(uid, gid)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
