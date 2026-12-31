//go:build !windows

package client

import "testing"

func testOwnerSID(t *testing.T) string {
	t.Helper()
	return ""
}
