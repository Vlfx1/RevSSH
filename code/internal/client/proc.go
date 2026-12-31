package client

import (
	"io"
	"os/exec"
)

type platformProcessHandle interface {
	Terminate() error
	Close() error
}

type managedProcess struct {
	cmd     *exec.Cmd
	handle  platformProcessHandle
	done    chan error
	started bool
}

func startManagedProcess(bin string, args []string, stdout, stderr io.Writer) (*managedProcess, error) {
	cmd := exec.Command(bin, args...)
	cmd.Stdin = nil
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	configurePlatformCommand(cmd)
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	handle, err := attachPlatformProcess(cmd)
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, err
	}
	p := &managedProcess{cmd: cmd, handle: handle, done: make(chan error, 1), started: true}
	go func() {
		err := cmd.Wait()
		if handle != nil {
			_ = handle.Close()
		}
		p.done <- err
		close(p.done)
	}()
	return p, nil
}

func (p *managedProcess) Wait() error {
	if p == nil || !p.started {
		return nil
	}
	return <-p.done
}

func (p *managedProcess) PID() int {
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return 0
	}
	return p.cmd.Process.Pid
}

func (p *managedProcess) Terminate() error {
	if p == nil {
		return nil
	}
	if p.handle != nil {
		return p.handle.Terminate()
	}
	if p.cmd != nil && p.cmd.Process != nil {
		return p.cmd.Process.Kill()
	}
	return nil
}
