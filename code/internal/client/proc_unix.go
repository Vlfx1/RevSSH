//go:build !windows

package client

import (
	"fmt"
	"os/exec"
	"syscall"
)

func configurePlatformCommand(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
}

type unixProcessHandle struct {
	pid int
}

func attachPlatformProcess(cmd *exec.Cmd) (platformProcessHandle, error) {
	if cmd.Process == nil {
		return nil, fmt.Errorf("process was not started")
	}
	return &unixProcessHandle{pid: cmd.Process.Pid}, nil
}

func (h *unixProcessHandle) Terminate() error {
	if h == nil || h.pid <= 0 {
		return nil
	}
	// Kill the entire process group so no child of ssh survives.
	if err := syscall.Kill(-h.pid, syscall.SIGKILL); err != nil && err != syscall.ESRCH {
		return err
	}
	return nil
}

func (h *unixProcessHandle) Close() error { return nil }
