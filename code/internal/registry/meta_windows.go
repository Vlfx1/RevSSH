//go:build windows

package registry

import (
	"io/fs"
	"os"
)

func applyFileMeta(f *os.File, uid, gid int) error {
	_ = f
	_ = uid
	_ = gid
	return nil
}

func fileOwner(st fs.FileInfo) (uid, gid int, ok bool) {
	_ = st
	return -1, -1, false
}

func groupGID(name string) (int, error) {
	_ = name
	return -1, nil
}

func chownFileToUser(f *os.File, userName string) error {
	_ = f
	_ = userName
	return nil
}

func syncDir(dir string) error {
	// Opening a directory handle for FlushFileBuffers is not supported by
	// plain os.Open on Windows; NTFS journals metadata on MoveFileEx rename.
	_ = dir
	return nil
}
