//go:build windows

package client

import (
	"os"
	"syscall"
	"unsafe"
)

const (
	lockfileFailImmediately = 0x00000001
	lockfileExclusiveLock   = 0x00000002
	errorLockViolation      = syscall.Errno(33)
	errorAccessDenied       = syscall.Errno(5)
)

var (
	lockKernel32       = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx     = lockKernel32.NewProc("LockFileEx")
	procProcessAlive   = lockKernel32.NewProc("OpenProcess")
	procGetExitCodeAlv = lockKernel32.NewProc("GetExitCodeProcess")
)

func lockFileExclusiveNB(f *os.File) (bool, error) {
	var ol syscall.Overlapped
	r1, _, err := procLockFileEx.Call(
		f.Fd(),
		uintptr(lockfileFailImmediately|lockfileExclusiveLock),
		0,
		0xFFFFFFFF,
		0xFFFFFFFF,
		uintptr(unsafe.Pointer(&ol)),
	)
	if r1 != 0 {
		return true, nil
	}
	if errno, ok := err.(syscall.Errno); ok {
		if errno == errorLockViolation {
			return false, nil
		}
		if errno == errorAccessDenied {
			return false, errLockAccessDenied
		}
	}
	return false, err
}

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	const processQueryLimitedInformation = 0x1000
	h, _, openErr := procProcessAlive.Call(processQueryLimitedInformation, 0, uintptr(uint32(pid)))
	if h == 0 {
		// A live SYSTEM service/ssh process may refuse PROCESS_QUERY_LIMITED_INFORMATION
		// to a filtered user token; access denied means it may still be alive.
		if errno, ok := openErr.(syscall.Errno); ok && errno == errorAccessDenied {
			return true
		}
		return false
	}
	defer syscall.CloseHandle(syscall.Handle(h))
	var code uint32
	r1, _, _ := procGetExitCodeAlv.Call(h, uintptr(unsafe.Pointer(&code)))
	if r1 == 0 {
		return false
	}
	const stillActive = 259
	return code == stillActive
}
