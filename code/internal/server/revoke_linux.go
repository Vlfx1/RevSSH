//go:build linux

package server

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"revssh/internal/registry"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type linuxProcBackend struct {
	procRoot string // "/proc"
}

func (b *linuxProcBackend) listListenerPIDs(ip string, port int) ([]int, error) {
	wantHex, err := procNetHexLocalAddr(ip, port)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(b.procRoot, "net", "tcp"))
	if err != nil {
		return nil, fmt.Errorf("read /proc/net/tcp: %w", err)
	}
	inodes := parseProcNetTCPListenerInodes(raw, wantHex)
	if len(inodes) == 0 {
		return []int{}, nil
	}
	entries, err := os.ReadDir(b.procRoot)
	if err != nil {
		return nil, err
	}
	out := make([]int, 0)
	for _, de := range entries {
		pid, err := strconv.Atoi(de.Name())
		if err != nil || pid <= 0 {
			continue
		}
		fdDir := filepath.Join(b.procRoot, de.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		found := false
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil {
				continue
			}
			if !strings.HasPrefix(link, "socket:[") || !strings.HasSuffix(link, "]") {
				continue
			}
			ino, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]"), 10, 64)
			if err == nil && inodes[ino] {
				found = true
				break
			}
		}
		if found {
			out = append(out, pid)
		}
	}
	return out, nil
}

func (b *linuxProcBackend) comm(pid int) (string, bool) {
	raw, err := os.ReadFile(filepath.Join(b.procRoot, strconv.Itoa(pid), "comm"))
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(raw)), true
}

func (b *linuxProcBackend) cmdline(pid int) string {
	raw, err := os.ReadFile(filepath.Join(b.procRoot, strconv.Itoa(pid), "cmdline"))
	if err != nil {
		return ""
	}
	// sshd uses setproctitle so cmdline is "sshd: tunnel-r@notty\x00..."; join with spaces.
	parts := strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
	return strings.TrimSpace(strings.Join(parts, " "))
}

func (b *linuxProcBackend) realUID(pid int) (int, bool) {
	raw, err := os.ReadFile(filepath.Join(b.procRoot, strconv.Itoa(pid), "status"))
	if err != nil {
		return 0, false
	}
	return parseProcStatusUID(string(raw))
}

func (b *linuxProcBackend) startTime(pid int) (string, bool) {
	raw, err := os.ReadFile(filepath.Join(b.procRoot, strconv.Itoa(pid), "stat"))
	if err != nil {
		return "", false
	}
	return parseProcStatStartTime(string(raw))
}

func (b *linuxProcBackend) signal(pid int, sig procSignal) error {
	return syscall.Kill(pid, syscall.Signal(sig))
}

func (b *linuxProcBackend) sleep(d time.Duration) {
	time.Sleep(d)
}

// defaultActiveRevoke runs real active revoke on the Linux host using the
// spec-mandated 1.5s SIGTERM grace -> SIGKILL -> 300ms settle second scan.
func defaultActiveRevoke(slotIP string) error {
	tunnelUID := -1
	if u, err := user.Lookup(registry.TunnelUserName); err == nil {
		if id, cerr := strconv.Atoi(u.Uid); cerr == nil {
			tunnelUID = id
		}
	}
	b := &linuxProcBackend{procRoot: "/proc"}
	_, err := runActiveRevoke(slotIP, b, tunnelUID, 1500*time.Millisecond, 300*time.Millisecond)
	return err
}
