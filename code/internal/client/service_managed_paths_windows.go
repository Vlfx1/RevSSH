//go:build windows

package client

import "path/filepath"

func managedKeyPathFor(paths servicePaths) string {
	if paths.DataDir == "" {
		return ""
	}
	return filepath.Join(paths.DataDir, "keys", deviceKeyFileName)
}

func managedPubKeyPathFor(paths servicePaths) string {
	keyPath := managedKeyPathFor(paths)
	if keyPath == "" {
		return ""
	}
	return keyPath + ".pub"
}

func managedKnownHostsPathFor(paths servicePaths) string {
	if paths.DataDir == "" {
		return ""
	}
	return filepath.Join(paths.DataDir, knownHostsFileName)
}

// freezeManagedServicePaths points the persisted managed config at the
// self-contained copies under DataDir. The source user files remain untouched.
func freezeManagedServicePaths(opts *commonOptions, paths servicePaths) {
	if keyPath := managedKeyPathFor(paths); keyPath != "" {
		opts.keyPath = keyPath
	}
	if knownHostsPath := managedKnownHostsPathFor(paths); knownHostsPath != "" {
		opts.knownHostsPath = knownHostsPath
	}
}

func checkManagedRuntimeKey(opts *commonOptions, keyOwnerSID string) (bool, string, error) {
	return checkServicePrivateKeyProtection(opts.keyPath)
}
