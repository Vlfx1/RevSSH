//go:build windows

package client

import "os"

func platformExtraSignals() []os.Signal {
	return nil
}
