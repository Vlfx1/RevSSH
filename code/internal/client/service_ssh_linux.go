//go:build linux

package client

import (
	"fmt"
	"os"
)

const (
	linuxServiceSSHPath    = "/usr/bin/ssh"
	linuxServiceKeygenPath = "/usr/bin/ssh-keygen"
)

// Test seam for the root-ownership/ancestor-chain checks.
var linuxTrustedPathLstat = lstatLinuxTrustedPath

func resolveServiceSSHPath(override string) (string, error) {
	p, err := resolveLinuxTrustedServiceBinary(override, linuxServiceSSHPath, "ssh_bin")
	if err != nil {
		return "", err
	}
	if err := validateLinuxTrustedBinaryChain(p, linuxTrustedPathLstat); err != nil {
		return "", fmt.Errorf("service ssh_bin rejected: %w", err)
	}
	return p, nil
}

func resolveServiceKeygenPath(override, sshPath string) (string, error) {
	p, err := resolveLinuxTrustedServiceBinary(override, linuxServiceKeygenPath, "ssh_keygen_bin")
	if err != nil {
		return "", err
	}
	if err := validateLinuxTrustedBinaryChain(p, linuxTrustedPathLstat); err != nil {
		return "", fmt.Errorf("service ssh_keygen_bin rejected: %w", err)
	}
	return p, nil
}

func lstatLinuxTrustedPath(p string) (trustedPathStat, error) {
	st, err := os.Lstat(p)
	if err != nil {
		return trustedPathStat{}, err
	}
	uid := fileOwnerUID(st)
	return trustedPathStat{Mode: st.Mode(), UID: uid, HasUID: uid != ^uint32(0)}, nil
}
