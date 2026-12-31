//go:build !windows

package client

import "fmt"

func validateElevationReceiptPath(path string) error {
	if path == "" {
		return nil
	}
	return fmt.Errorf("elevation receipts are only supported on Windows")
}

func writeElevationReceipt(path, nonce string, code int, msg string) error {
	if path == "" {
		return nil
	}
	return fmt.Errorf("elevation receipts are only supported on Windows")
}
