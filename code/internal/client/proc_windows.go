//go:build windows

package client

import (
	"fmt"
	"os/exec"
	"sync"
	"syscall"
	"unsafe"
)

const (
	windowsCreateNoWindow = 0x08000000

	jobObjectExtendedLimitInformation = 9
	jobObjectLimitKillOnJobClose      = 0x2000

	windowsProcessSetQuota  = 0x0100
	windowsProcessTerminate = 0x0001
)

type jobObjectBasicLimitInformation struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobObjectExtendedLimitInformationStruct struct {
	BasicLimitInformation jobObjectBasicLimitInformation
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

var (
	kernel32DLL                  = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObjectW         = kernel32DLL.NewProc("CreateJobObjectW")
	procSetInformationJobObject  = kernel32DLL.NewProc("SetInformationJobObject")
	procAssignProcessToJobObject = kernel32DLL.NewProc("AssignProcessToJobObject")
	procTerminateJobObject       = kernel32DLL.NewProc("TerminateJobObject")
)

func configurePlatformCommand(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= windowsCreateNoWindow
	cmd.SysProcAttr.HideWindow = true
}

type winJobHandle struct {
	mu     sync.Mutex
	job    syscall.Handle
	closed bool
}

func attachPlatformProcess(cmd *exec.Cmd) (platformProcessHandle, error) {
	if cmd.Process == nil {
		return nil, fmt.Errorf("process was not started")
	}
	r1, _, lastErr := procCreateJobObjectW.Call(0, 0)
	if r1 == 0 {
		return nil, fmt.Errorf("CreateJobObjectW failed: %v", lastErr)
	}
	job := syscall.Handle(r1)

	var info jobObjectExtendedLimitInformationStruct
	info.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose
	r1, _, lastErr = procSetInformationJobObject.Call(
		uintptr(job),
		uintptr(jobObjectExtendedLimitInformation),
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
	)
	if r1 == 0 {
		_ = syscall.CloseHandle(job)
		return nil, fmt.Errorf("SetInformationJobObject failed: %v", lastErr)
	}

	procHandle, err := syscall.OpenProcess(windowsProcessSetQuota|windowsProcessTerminate, false, uint32(cmd.Process.Pid))
	if err != nil {
		_ = syscall.CloseHandle(job)
		return nil, fmt.Errorf("OpenProcess(%d): %w", cmd.Process.Pid, err)
	}
	r1, _, lastErr = procAssignProcessToJobObject.Call(uintptr(job), uintptr(procHandle))
	_ = syscall.CloseHandle(procHandle)
	if r1 == 0 {
		_ = syscall.CloseHandle(job)
		return nil, fmt.Errorf("AssignProcessToJobObject failed: %v", lastErr)
	}
	return &winJobHandle{job: job}, nil
}

func (h *winJobHandle) Terminate() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil
	}
	r1, _, lastErr := procTerminateJobObject.Call(uintptr(h.job), 1)
	if r1 == 0 {
		return fmt.Errorf("TerminateJobObject failed: %v", lastErr)
	}
	return nil
}

func (h *winJobHandle) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil
	}
	h.closed = true
	return syscall.CloseHandle(h.job)
}
