//go:build !windows

package client

import (
	"os"
	"syscall"
)

func platformExtraSignals() []os.Signal {
	return []os.Signal{syscall.SIGTERM}
}
