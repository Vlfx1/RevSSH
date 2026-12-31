package server

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

type mockProc struct {
	ip          string
	comm        string
	cmdline     string
	uid         int
	startTime   string
	listening   bool
	ignoreTerm  bool
	noStartTime bool
	alive       bool
}

type mockProcBackend struct {
	procs     map[int]*mockProc
	signals   map[int][]procSignal
	listCalls int
}

func newMockBackend() *mockProcBackend {
	return &mockProcBackend{
		procs:   make(map[int]*mockProc),
		signals: make(map[int][]procSignal),
	}
}

func (m *mockProcBackend) listListenerPIDs(ip string, port int) ([]int, error) {
	m.listCalls++
	out := make([]int, 0)
	for pid, p := range m.procs {
		if p.listening && p.alive && p.ip == ip {
			out = append(out, pid)
		}
	}
	return out, nil
}

func (m *mockProcBackend) comm(pid int) (string, bool) {
	p, ok := m.procs[pid]
	if !ok || !p.alive {
		return "", false
	}
	return p.comm, true
}

func (m *mockProcBackend) cmdline(pid int) string {
	p, ok := m.procs[pid]
	if !ok || !p.alive {
		return ""
	}
	return p.cmdline
}

func (m *mockProcBackend) realUID(pid int) (int, bool) {
	p, ok := m.procs[pid]
	if !ok || !p.alive {
		return 0, false
	}
	return p.uid, true
}

func (m *mockProcBackend) startTime(pid int) (string, bool) {
	p, ok := m.procs[pid]
	if !ok || !p.alive || p.noStartTime {
		return "", false
	}
	return p.startTime, true
}

func (m *mockProcBackend) signal(pid int, sig procSignal) error {
	p, ok := m.procs[pid]
	if !ok || !p.alive {
		return fmt.Errorf("process %d dead", pid)
	}
	m.signals[pid] = append(m.signals[pid], sig)
	if sig == sigTerm && p.ignoreTerm {
		return nil
	}
	p.alive = false
	p.listening = false
	return nil
}

func (m *mockProcBackend) sleep(d time.Duration) {
	_ = d
}

func TestProcNetHexLocalAddrVectors(t *testing.T) {
	vecs := []struct {
		ip   string
		port int
		want string
	}{
		{"127.0.0.1", 22, "0100007F:0016"},
		{"127.0.1.1", 2222, "0101007F:08AE"},
		{"127.0.1.2", 2222, "0201007F:08AE"},
		{"127.0.1.254", 2222, "FE01007F:08AE"},
	}
	for _, v := range vecs {
		got, err := procNetHexLocalAddr(v.ip, v.port)
		if err != nil || got != v.want {
			t.Fatalf("procNetHexLocalAddr(%s, %d) = %q, %v (want %q)", v.ip, v.port, got, err, v.want)
		}
	}
	if _, err := procNetHexLocalAddr("010.0.0.1", 22); err == nil {
		t.Fatal("leading-zero IP accepted")
	}
}

func TestPureParsers(t *testing.T) {
	tcpTable := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 11111 1 0000000000000000 100 0 0 10 0
   1: 0101007F:08AE 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 55555 1 0000000000000000 100 0 0 10 0
   2: 0101007F:08AE 0200007F:8A3F 01 00000000:00000000 00:00000000 00000000     0        0 66666 1 0000000000000000 20 4 30 10 -1
   3: 0201007F:08AE 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 77777 1 0000000000000000 100 0 0 10 0
   4: 00000000:08AE 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 88888 1 0000000000000000 100 0 0 10 0
`
	wantHex, err := procNetHexLocalAddr("127.0.1.1", 2222)
	if err != nil {
		t.Fatal(err)
	}
	inodes := parseProcNetTCPListenerInodes([]byte(tcpTable), wantHex)
	if len(inodes) != 1 || !inodes[55555] {
		t.Fatalf("expected only inode 55555 (exact LISTEN on 127.0.1.1:2222), got %+v", inodes)
	}

	uid, ok := parseProcStatusUID("Name:\tsshd\nState:\tS (sleeping)\nUid:\t997\t997\t997\t997\nGid:\t997\n")
	if !ok || uid != 997 {
		t.Fatalf("parseProcStatusUID = %d %v", uid, ok)
	}
	if _, ok := parseProcStatusUID("Name:\tsshd\n"); ok {
		t.Fatal("missing Uid line accepted")
	}

	rest := make([]string, 25)
	for i := range rest {
		rest[i] = "x"
	}
	rest[0] = "S"
	rest[19] = "987654"
	statLine := "4321 (sshd: tunnel-r (work)) " + strings.Join(rest, " ") + " 0 0"
	st, ok := parseProcStatStartTime(statLine)
	if !ok || st != "987654" {
		t.Fatalf("parseProcStatStartTime = %q %v (want 987654)", st, ok)
	}

	ssOut := `State   Recv-Q  Send-Q  Local Address:Port   Peer Address:Port Process
LISTEN  0       128     127.0.1.1:2222          0.0.0.0:*          users:(("sshd",pid=4321,fd=9))
LISTEN  0       128     127.0.1.2:2222          0.0.0.0:*          users:(("sshd",pid=9999,fd=9))
LISTEN  0       128     0.0.0.0:22              0.0.0.0:*          users:(("sshd",pid=111,fd=3))
`
	pids := parseSSListenerPIDs(ssOut, "127.0.1.1", 2222)
	if len(pids) != 1 || pids[0] != 4321 {
		t.Fatalf("parseSSListenerPIDs = %+v, want [4321]", pids)
	}
}

func TestSelectTargetPIDsSecurityRedAnchors(t *testing.T) {
	const tunnelUID = 997
	mb := newMockBackend()
	mb.procs[301] = &mockProc{ip: "127.0.1.9", comm: "sshd", cmdline: "sshd: tunnel-r [priv]", uid: 0, startTime: "10", listening: true, alive: true}
	mb.procs[302] = &mockProc{ip: "127.0.1.9", comm: "sshd", cmdline: "sshd: root@pts/0", uid: 0, startTime: "11", listening: true, alive: true}
	mb.procs[303] = &mockProc{ip: "127.0.1.9", comm: "sshd", cmdline: "", uid: 0, startTime: "12", listening: true, alive: true}
	mb.procs[304] = &mockProc{ip: "127.0.1.9", comm: "nginx", cmdline: "sshd: tunnel-r fake", uid: tunnelUID, startTime: "13", listening: true, alive: true}
	mb.procs[305] = &mockProc{ip: "127.0.1.9", comm: "sshd", cmdline: "sshd: tunnel-r@notty", uid: 12345, startTime: "14", listening: true, alive: true}
	mb.procs[306] = &mockProc{ip: "127.0.1.9", comm: "notsshd", cmdline: "sshd: tunnel-r", uid: tunnelUID, startTime: "15", listening: true, alive: true}

	targets, err := selectTargetPIDs("127.0.1.9", mb, tunnelUID)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 1 {
		t.Fatalf("expected exactly 1 verified target PID (301), got %+v", targets)
	}
	if _, ok := targets[301]; !ok {
		t.Fatalf("verified root tunnel-r monitor 301 missing: %+v", targets)
	}
}

func TestActiveRevokeIsolationAndSignals(t *testing.T) {
	const tunnelUID = 997

	t.Run("kills only target slot never other device", func(t *testing.T) {
		mb := newMockBackend()
		mb.procs[101] = &mockProc{ip: "127.0.1.1", comm: "sshd", cmdline: "sshd: tunnel-r@notty", uid: tunnelUID, startTime: "100", listening: true, alive: true}
		mb.procs[202] = &mockProc{ip: "127.0.1.2", comm: "sshd", cmdline: "sshd: tunnel-r@notty", uid: tunnelUID, startTime: "200", listening: true, alive: true}

		n, err := runActiveRevoke("127.0.1.1", mb, tunnelUID, time.Millisecond, time.Millisecond)
		if err != nil || n != 1 {
			t.Fatalf("runActiveRevoke = n=%d err=%v", n, err)
		}
		if len(mb.signals[101]) == 0 || mb.procs[101].alive {
			t.Fatalf("target PID 101 was not terminated: %+v", mb.signals[101])
		}
		if len(mb.signals[202]) != 0 || !mb.procs[202].alive {
			t.Fatalf("other device PID 202 was disturbed! signals=%v alive=%v", mb.signals[202], mb.procs[202].alive)
		}
	})

	t.Run("SIGTERM ignored escalates to SIGKILL", func(t *testing.T) {
		mb := newMockBackend()
		mb.procs[101] = &mockProc{ip: "127.0.1.1", comm: "sshd", cmdline: "sshd: tunnel-r@notty", uid: tunnelUID, startTime: "100", listening: true, alive: true, ignoreTerm: true}
		_, err := runActiveRevoke("127.0.1.1", mb, tunnelUID, time.Millisecond, time.Millisecond)
		if err != nil {
			t.Fatalf("expected success after SIGKILL: %v", err)
		}
		sigs := mb.signals[101]
		if len(sigs) != 2 || sigs[0] != sigTerm || sigs[1] != sigKill {
			t.Fatalf("expected [SIGTERM, SIGKILL], got %v", sigs)
		}
	})

	t.Run("PID reuse protection avoids killing recycled PID", func(t *testing.T) {
		mb := newMockBackend()
		mb.procs[101] = &mockProc{ip: "127.0.1.1", comm: "sshd", cmdline: "sshd: tunnel-r@notty", uid: tunnelUID, startTime: "start-1", listening: true, alive: true, ignoreTerm: true}
		wrapper := &recyclingBackend{mockProcBackend: mb}
		_, _ = runActiveRevoke("127.0.1.1", wrapper, tunnelUID, time.Millisecond, time.Millisecond)
		sigs := mb.signals[101]
		if len(sigs) != 1 || sigs[0] != sigTerm {
			t.Fatalf("expected only initial SIGTERM, no SIGKILL to recycled PID; got %v", sigs)
		}
	})

	t.Run("invalid slot never queries backend", func(t *testing.T) {
		mb := newMockBackend()
		for _, bad := range []string{"0.0.0.0", "127.0.0.1", "127.0.1.0", "127.0.1.255", "10.0.0.1", ""} {
			if _, err := runActiveRevoke(bad, mb, tunnelUID, time.Millisecond, time.Millisecond); err == nil {
				t.Fatalf("invalid slot %q accepted by runActiveRevoke", bad)
			}
		}
		if mb.listCalls != 0 {
			t.Fatalf("backend queried %d times for invalid slots", mb.listCalls)
		}
	})

	t.Run("residual listener after SIGKILL returns error not fake green", func(t *testing.T) {
		mb := newMockBackend()
		mb.procs[101] = &mockProc{ip: "127.0.1.1", comm: "sshd", cmdline: "sshd: tunnel-r@notty", uid: tunnelUID, startTime: "100", listening: true, alive: true, ignoreTerm: true}
		mb.procs[102] = &mockProc{ip: "127.0.1.1", comm: "sshd", cmdline: "sshd: tunnel-r@notty", uid: tunnelUID, startTime: "101", listening: true, alive: true, ignoreTerm: true}
		// Make 102 immortal even to signals by replacing signal via ignoreTerm and resetting alive in sleep.
		im := &immortalBackend{mockProcBackend: mb, immortalPID: 102}
		if _, err := runActiveRevoke("127.0.1.1", im, tunnelUID, time.Millisecond, time.Millisecond); err == nil {
			t.Fatal("unkillable residual listener did not return error")
		}
	})
}

type recyclingBackend struct {
	*mockProcBackend
	recycled bool
}

func (r *recyclingBackend) sleep(d time.Duration) {
	if !r.recycled {
		r.recycled = true
		if p, ok := r.procs[101]; ok {
			p.startTime = "start-2"
			p.cmdline = "some-new-process"
			p.comm = "bash"
		}
	}
}

type immortalBackend struct {
	*mockProcBackend
	immortalPID int
}

func (i *immortalBackend) sleep(d time.Duration) {
	if p, ok := i.procs[i.immortalPID]; ok {
		p.alive = true
		p.listening = true
	}
}

func (i *immortalBackend) signal(pid int, sig procSignal) error {
	if pid == i.immortalPID {
		i.signals[pid] = append(i.signals[pid], sig)
		return nil
	}
	return i.mockProcBackend.signal(pid, sig)
}
