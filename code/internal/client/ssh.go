package client

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type sshTools struct {
	SSHPath    string
	SSHVersion string
	KeygenPath string
}

func fileExistsRegular(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}

func absClean(path string) (string, error) {
	p, err := expandHome(path)
	if err != nil {
		return "", err
	}
	if p == "" {
		return "", fmt.Errorf("empty path")
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	return abs, nil
}

func resolveSSHPath(override string) (string, error) {
	if strings.TrimSpace(override) != "" {
		p, err := absClean(override)
		if err != nil {
			return "", err
		}
		if !fileExistsRegular(p) {
			return "", fmt.Errorf("ssh binary not found: %s", p)
		}
		return p, nil
	}
	if runtime.GOOS == "windows" {
		candidate := defaultTrustedSSHPath()
		if fileExistsRegular(candidate) && rejectReparsePath(candidate) == nil {
			return candidate, nil
		}
	}
	p, err := exec.LookPath("ssh")
	if err != nil {
		return "", fmt.Errorf("native ssh executable not found in PATH (use --ssh-bin): %w", err)
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return p, nil
	}
	return abs, nil
}

func resolveKeygenPath(override, sshPath string) (string, error) {
	if strings.TrimSpace(override) != "" {
		p, err := absClean(override)
		if err != nil {
			return "", err
		}
		if !fileExistsRegular(p) {
			return "", fmt.Errorf("ssh-keygen binary not found: %s", p)
		}
		return p, nil
	}
	exe := ""
	if runtime.GOOS == "windows" {
		exe = ".exe"
	}
	if sshPath != "" {
		sibling := filepath.Join(filepath.Dir(sshPath), "ssh-keygen"+exe)
		if fileExistsRegular(sibling) {
			return sibling, nil
		}
	}
	if runtime.GOOS == "windows" {
		candidate := filepath.Join(filepath.Dir(defaultTrustedSSHPath()), "ssh-keygen.exe")
		if fileExistsRegular(candidate) && rejectReparsePath(candidate) == nil {
			return candidate, nil
		}
	}
	p, err := exec.LookPath("ssh-keygen")
	if err != nil {
		return "", fmt.Errorf("native ssh-keygen executable not found in PATH (use --ssh-keygen-bin): %w", err)
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return p, nil
	}
	return abs, nil
}

func querySSHVersion(ctx context.Context, sshPath string) (string, error) {
	vctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(vctx, sshPath, "-V").CombinedOutput()
	text := strings.TrimSpace(string(out))
	if text == "" {
		if err != nil {
			return "", fmt.Errorf("ssh -V failed: %w", err)
		}
		return "", fmt.Errorf("ssh -V produced no version output")
	}
	line := strings.SplitN(text, "\n", 2)[0]
	line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
	if line == "" {
		return "", fmt.Errorf("ssh -V produced empty version line")
	}
	return line, nil
}

func resolveSSHTools(ctx context.Context, opts commonOptions) (sshTools, error) {
	sshPath, err := resolveSSHPath(opts.sshBin)
	if err != nil {
		return sshTools{}, err
	}
	keygenPath, err := resolveKeygenPath(opts.sshKeygenBin, sshPath)
	if err != nil {
		return sshTools{}, err
	}
	ver, err := querySSHVersion(ctx, sshPath)
	if err != nil {
		return sshTools{}, err
	}
	return sshTools{SSHPath: sshPath, SSHVersion: ver, KeygenPath: keygenPath}, nil
}

func hostKeyPolicy(opts commonOptions) string {
	if opts.acceptNewHostKey {
		return "accept-new"
	}
	return "yes"
}

func sshDestination(opts commonOptions) string {
	return opts.user + "@" + opts.host
}

// baseAuthArgs returns safe, non-interactive authentication-related options
// shared by enroll/get-slot. StrictHostKeyChecking is always "yes" or
// "accept-new"; "no" is never emitted.
func baseAuthArgs(opts commonOptions, identityPath string) []string {
	return []string{
		"-i", identityPath,
		"-o", "IdentitiesOnly=yes",
		"-o", "BatchMode=yes",
		"-o", "UserKnownHostsFile=" + opts.knownHostsPath,
		"-o", "StrictHostKeyChecking=" + hostKeyPolicy(opts),
		"-o", "ConnectTimeout=" + strconv.Itoa(defaultConnectLimitS),
	}
}

func buildEnrollArgs(opts commonOptions, fleetKey, pubB64 string) []string {
	args := baseAuthArgs(opts, fleetKey)
	args = append(args,
		"-p", strconv.Itoa(opts.port),
		sshDestination(opts),
		"enroll ssh-ed25519 "+pubB64,
	)
	return args
}

func buildGetSlotArgs(opts commonOptions, deviceKey string) []string {
	args := []string{"-T"}
	args = append(args, baseAuthArgs(opts, deviceKey)...)
	args = append(args,
		"-p", strconv.Itoa(opts.port),
		sshDestination(opts),
		"get-slot",
	)
	return args
}

func buildTunnelArgs(opts commonOptions, deviceKey, slotAddr, localTarget string) []string {
	remoteSpec := slotAddr + ":" + localTarget
	return []string{
		"-N",
		"-R", remoteSpec,
		"-o", "ExitOnForwardFailure=yes",
		"-o", "ServerAliveInterval=15",
		"-o", "ServerAliveCountMax=3",
		"-o", "BatchMode=yes",
		"-o", "IdentitiesOnly=yes",
		"-o", "ConnectTimeout=" + strconv.Itoa(defaultConnectLimitS),
		"-i", deviceKey,
		"-o", "UserKnownHostsFile=" + opts.knownHostsPath,
		"-o", "StrictHostKeyChecking=" + hostKeyPolicy(opts),
		"-p", strconv.Itoa(opts.port),
		sshDestination(opts),
	}
}

// runCommandSimple runs a short-lived child with direct stdio (no shell, argv
// slice only) and returns the error unchanged.
func runCommandSimple(ctx context.Context, bin string, args []string, stdout, stderr io.Writer) error {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.Stdin = nil
	return cmd.Run()
}
