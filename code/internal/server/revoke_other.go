//go:build !linux

package server

// defaultActiveRevoke on non-Linux hosts is a no-op: `revoke` is a cloud-side
// command executed on the Linux server. All matching/orchestration logic lives
// in runActiveRevoke and is unit-tested cross-platform via mock procBackend.
func defaultActiveRevoke(slotIP string) error {
	_ = slotIP
	return nil
}
