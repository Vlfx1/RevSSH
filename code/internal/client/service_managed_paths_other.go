//go:build !windows

package client

func managedKeyPathFor(paths servicePaths) string            { return "" }
func managedPubKeyPathFor(paths servicePaths) string         { return "" }
func managedKnownHostsPathFor(paths servicePaths) string     { return "" }
func freezeManagedServicePaths(*commonOptions, servicePaths) {}

func checkManagedRuntimeKey(opts *commonOptions, keyOwnerSID string) (bool, string, error) {
	return checkPrivateKeyProtection(opts.keyPath, keyOwnerSID)
}
