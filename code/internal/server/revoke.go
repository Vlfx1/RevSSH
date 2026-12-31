package server

import (
	"fmt"
	"regexp"
	"revssh/internal/registry"
	"sort"
	"strconv"
	"strings"
	"time"
	"unsafe"
)

type procSignal int

const (
	sigTerm procSignal = 15
	sigKill procSignal = 9
)

// procBackend abstracts /proc + signal operations so active-revoke matching and
// state machine are 100% unit-testable cross-platform with mock processes.
type procBackend interface {
	listListenerPIDs(ip string, port int) ([]int, error)
	comm(pid int) (string, bool)
	cmdline(pid int) string
	realUID(pid int) (int, bool)
	startTime(pid int) (string, bool)
	signal(pid int, sig procSignal) error
	sleep(d time.Duration)
}

type trackedProc struct {
	startTime string
	comm      string
	uid       int
	cmdline   string
}

// procNetHexLocalAddr converts an IPv4 string and port to /proc/net/tcp hex form
// (e.g. 127.0.0.1:22 -> "0100007F:0016" on little-endian hosts).
func procNetHexLocalAddr(ip string, port int) (string, error) {
	b4 := parseIPv4To4(ip)
	if b4 == nil {
		return "", fmt.Errorf("invalid IPv4 address %q", ip)
	}
	var x uint16 = 0x0102
	isLittle := *(*byte)(unsafe.Pointer(&x)) == 0x02
	var v uint32
	if isLittle {
		v = uint32(b4[0]) | uint32(b4[1])<<8 | uint32(b4[2])<<16 | uint32(b4[3])<<24
	} else {
		v = uint32(b4[0])<<24 | uint32(b4[1])<<16 | uint32(b4[2])<<8 | uint32(b4[3])
	}
	return fmt.Sprintf("%08X:%04X", v, port), nil
}

func parseIPv4To4(ip string) []byte {
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return nil
	}
	out := make([]byte, 4)
	for i, p := range parts {
		if p == "" || (len(p) > 1 && p[0] == '0') {
			// Reject non-canonical leading zeros so "010" cannot spoof "1".
			return nil
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return nil
		}
		out[i] = byte(n)
	}
	return out
}

// parseProcNetTCPListenerInodes extracts socket inodes for LISTEN (0A) sockets
// whose local_address exactly equals wantLocalHex (case-insensitive).
func parseProcNetTCPListenerInodes(data []byte, wantLocalHex string) map[uint64]bool {
	out := make(map[uint64]bool)
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 || fields[0] == "sl" {
			continue
		}
		if !strings.EqualFold(fields[1], wantLocalHex) {
			continue
		}
		if !strings.EqualFold(fields[3], "0A") { // 0A = TCP_LISTEN
			continue
		}
		inode, err := strconv.ParseUint(fields[9], 10, 64)
		if err != nil || inode == 0 {
			continue
		}
		out[inode] = true
	}
	return out
}

// parseProcStatusUID parses real UID (first integer after "Uid:") from /proc/<pid>/status.
func parseProcStatusUID(text string) (int, bool) {
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "Uid:") {
			fields := strings.Fields(strings.TrimPrefix(line, "Uid:"))
			if len(fields) < 1 {
				return 0, false
			}
			uid, err := strconv.Atoi(fields[0])
			return uid, err == nil
		}
	}
	return 0, false
}

// parseProcStatStartTime extracts field 22 (starttime) from /proc/<pid>/stat,
// tolerating spaces/parentheses inside comm enclosed in (...).
func parseProcStatStartTime(text string) (string, bool) {
	rp := strings.LastIndex(text, ")")
	if rp < 0 {
		return "", false
	}
	rest := strings.Fields(text[rp+1:])
	// rest[0] is field 3 (state); field 22 is rest[19].
	if len(rest) < 20 {
		return "", false
	}
	return rest[19], true
}

// parseSSListenerPIDs parses `ss -ltnp` output lines for exact ip:port and
// extracts pid=NNN values from the process column (pure parser for tests/tools).
func parseSSListenerPIDs(ssOutput, ip string, port int) []int {
	wantAddr := fmt.Sprintf("%s:%d", ip, port)
	pidRe := regexp.MustCompile(`pid=(\d+)`)
	seen := make(map[int]bool)
	out := make([]int, 0)
	for _, line := range strings.Split(ssOutput, "\n") {
		fields := strings.Fields(line)
		// ss columns: State(0) Recv-Q(1) Send-Q(2) LocalAddr:Port(3) PeerAddr:Port(4) ...
		if len(fields) < 5 || !strings.EqualFold(fields[0], "LISTEN") {
			continue
		}
		if fields[3] != wantAddr {
			continue
		}
		for _, m := range pidRe.FindAllStringSubmatch(line, -1) {
			if pid, err := strconv.Atoi(m[1]); err == nil && !seen[pid] {
				seen[pid] = true
				out = append(out, pid)
			}
		}
	}
	return out
}

// holderIdentityMatches is the single fail-closed identity rule for a listener
// holder process. Reused at both scan time and signal time.
func holderIdentityMatches(comm string, uid int, cmd string, tunnelUID int) bool {
	if strings.TrimSpace(comm) != "sshd" {
		return false
	}
	switch {
	case tunnelUID >= 0 && uid == tunnelUID:
		// tunnel-r child process: never accept empty cmdline; must explicitly
		// reference sshd (e.g. "sshd: tunnel-r@notty").
		return strings.TrimSpace(cmd) != "" && strings.Contains(cmd, "sshd")
	case uid == 0:
		// Root privileged monitor: must start with sshd and name tunnel-r.
		return strings.HasPrefix(cmd, "sshd") && strings.Contains(cmd, registry.TunnelUserName)
	default:
		return false
	}
}

// filterTargetPIDs filters candidate PIDs to verified sshd tunnel-r holders and
// captures full identity + mandatory non-empty startTime for PID-reuse checks.
// If an otherwise-matching holder lacks a readable non-empty startTime, it
// returns an error BEFORE any signal is ever sent (fail closed, zero signals).
func filterTargetPIDs(pids []int, b procBackend, tunnelUID int) (map[int]trackedProc, error) {
	sorted := append([]int(nil), pids...)
	sort.Ints(sorted)
	out := make(map[int]trackedProc)
	for _, pid := range sorted {
		if pid <= 1 {
			continue
		}
		if _, dup := out[pid]; dup {
			continue
		}
		commStr, ok := b.comm(pid)
		if !ok {
			continue // process exited between scans
		}
		uid, ok := b.realUID(pid)
		if !ok {
			continue
		}
		cmd := b.cmdline(pid)
		if !holderIdentityMatches(commStr, uid, cmd, tunnelUID) {
			continue
		}
		st, stOK := b.startTime(pid)
		if !stOK || st == "" {
			return nil, fmt.Errorf("active revoke refused: pid %d startTime missing/unreadable; refusing signals to avoid PID-reuse kill", pid)
		}
		out[pid] = trackedProc{startTime: st, comm: strings.TrimSpace(commStr), uid: uid, cmdline: cmd}
	}
	return out, nil
}

// selectTargetPIDs returns the verified subset of current listener holders.
func selectTargetPIDs(slotIP string, b procBackend, tunnelUID int) (map[int]trackedProc, error) {
	if err := registry.ValidateSlot(slotIP); err != nil {
		return nil, err
	}
	pids, err := b.listListenerPIDs(slotIP, registry.TunnelListenPort)
	if err != nil {
		return nil, err
	}
	return filterTargetPIDs(pids, b, tunnelUID)
}

// signalTracked re-verifies startTime AND comm/UID/cmdline equality with the
// scan-time snapshot (plus identity policy) right before sending any signal.
// Any mismatch skips the signal completely (never signals a recycled PID).
func signalTracked(b procBackend, targets map[int]trackedProc, sig procSignal, tunnelUID int) {
	pids := make([]int, 0, len(targets))
	for pid := range targets {
		pids = append(pids, pid)
	}
	sort.Ints(pids)
	for _, pid := range pids {
		meta := targets[pid]
		if meta.startTime == "" {
			continue
		}
		curStart, ok := b.startTime(pid)
		if !ok || curStart == "" || curStart != meta.startTime {
			continue
		}
		curComm, ok := b.comm(pid)
		if !ok || strings.TrimSpace(curComm) != "sshd" || strings.TrimSpace(curComm) != meta.comm {
			continue
		}
		curUID, ok := b.realUID(pid)
		if !ok || curUID != meta.uid {
			continue
		}
		curCmd := b.cmdline(pid)
		if curCmd == "" || curCmd != meta.cmdline {
			continue
		}
		if !holderIdentityMatches(curComm, curUID, curCmd, tunnelUID) {
			continue
		}
		_ = b.signal(pid, sig)
	}
}

// runActiveRevoke performs precise SIGTERM -> wait -> SIGKILL -> settle -> second
// scan against the exact listener on slotIP:2222. It never uses pkill -u and
// NEVER reports success while ANY listener still exists on the slot, or when
// existing listener holders matched zero verified tunnel-r sshd processes.
func runActiveRevoke(slotIP string, b procBackend, tunnelUID int, termWait, settleDelay time.Duration) (int, error) {
	if err := registry.ValidateSlot(slotIP); err != nil {
		return 0, err
	}
	initialHolders, err := b.listListenerPIDs(slotIP, registry.TunnelListenPort)
	if err != nil {
		return 0, err
	}
	if len(initialHolders) == 0 {
		return 0, nil // genuinely no listener -> idempotent success
	}

	targets, err := filterTargetPIDs(initialHolders, b, tunnelUID)
	if err != nil {
		return 0, err // e.g. missing startTime -> abort with ZERO signals sent
	}
	if len(targets) == 0 {
		// P1-2 fail-closed: listeners exist on this slot but none could be
		// verified as this device's sshd tunnel-r process. Never fake-green.
		return 0, fmt.Errorf("active revoke refused: %d listener process(es) on %s:2222 matched zero verified sshd tunnel-r holders; refusing silent fake-green", len(initialHolders), slotIP)
	}

	signalTracked(b, targets, sigTerm, tunnelUID)
	b.sleep(termWait)

	remainingHolders, lerr := b.listListenerPIDs(slotIP, registry.TunnelListenPort)
	if lerr != nil {
		return len(targets), fmt.Errorf("active revoke mid-scan failed: %w", lerr)
	}
	holderSet := make(map[int]bool, len(remainingHolders))
	for _, p := range remainingHolders {
		holderSet[p] = true
	}
	survivors := make(map[int]trackedProc)
	for pid, meta := range targets {
		if holderSet[pid] {
			survivors[pid] = meta
		}
	}
	if len(survivors) > 0 {
		signalTracked(b, survivors, sigKill, tunnelUID)
	}

	b.sleep(settleDelay)

	// Second verification scan after settle delay.
	secondHolders, err := b.listListenerPIDs(slotIP, registry.TunnelListenPort)
	if err != nil {
		return len(targets), fmt.Errorf("active revoke post-scan failed: %w", err)
	}
	if len(secondHolders) > 0 {
		last, ferr := filterTargetPIDs(secondHolders, b, tunnelUID)
		if ferr != nil {
			return len(targets), ferr
		}
		if len(last) > 0 {
			signalTracked(b, last, sigKill, tunnelUID)
			b.sleep(50 * time.Millisecond)
		}
	}

	// Mandatory final check: success is impossible while ANY listener remains.
	finalHolders, ferr := b.listListenerPIDs(slotIP, registry.TunnelListenPort)
	if ferr != nil {
		return len(targets), fmt.Errorf("active revoke final scan failed: %w", ferr)
	}
	if len(finalHolders) > 0 {
		return len(targets), fmt.Errorf("active revoke failed: %d listener process(es) still listening on %s:2222 after cleanup", len(finalHolders), slotIP)
	}
	return len(targets), nil
}
