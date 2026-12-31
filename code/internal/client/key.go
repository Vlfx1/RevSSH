package client

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"revssh/internal/contract"
)

func readPublicKeyFile(pubPath string) (contract.Ed25519PublicKey, error) {
	var zero contract.Ed25519PublicKey
	data, err := os.ReadFile(pubPath)
	if err != nil {
		return zero, err
	}
	if len(data) > 16*1024 {
		return zero, fmt.Errorf("public key file too large: %s", pubPath)
	}
	line := strings.TrimSpace(string(data))
	if line == "" {
		return zero, fmt.Errorf("empty public key file: %s", pubPath)
	}
	if strings.ContainsAny(line, "\r\n") {
		return zero, fmt.Errorf("public key file must contain exactly one key line: %s", pubPath)
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return zero, fmt.Errorf("malformed public key file: %s", pubPath)
	}
	if fields[0] != contract.Ed25519KeyType {
		return zero, fmt.Errorf("unsupported public key type %q in %s (want %s)", fields[0], pubPath, contract.Ed25519KeyType)
	}
	key, err := contract.ParseEd25519PublicKey(fields[1])
	if err != nil {
		return zero, fmt.Errorf("invalid public key in %s: %w", pubPath, err)
	}
	return key, nil
}

func derivePublicKey(ctx context.Context, keygenPath, keyPath string) (string, error) {
	kctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(kctx, keygenPath, "-y", "-f", keyPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("ssh-keygen -y failed: %w: %s", err, trimOneLine(string(out), 300))
	}
	fields := strings.Fields(strings.TrimSpace(string(out)))
	if len(fields) < 2 || fields[0] != contract.Ed25519KeyType {
		return "", fmt.Errorf("ssh-keygen -y returned unexpected public key: %s", trimOneLine(string(out), 200))
	}
	if _, err := contract.ParseEd25519PublicKey(fields[1]); err != nil {
		return "", fmt.Errorf("ssh-keygen -y returned invalid Ed25519 key: %w", err)
	}
	return fields[0] + " " + fields[1] + " revssh-client\n", nil
}

func generateKeyPair(ctx context.Context, keygenPath, keyPath string) error {
	kctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(kctx, keygenPath,
		"-t", "ed25519",
		"-f", keyPath,
		"-N", "",
		"-C", "revssh-client",
	)
	cmd.Stdin = nil
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("ssh-keygen failed: %w: %s", err, trimOneLine(string(out), 300))
	}
	return nil
}

// ensureDeviceKey is idempotent: an existing private key is never overwritten.
// A missing or malformed .pub file is re-derived from the private key using
// native ssh-keygen. The private key is then protected according to the OS and
// explicit ownerSID (empty means service-managed SYSTEM+Administrators only).
func ensureDeviceKey(ctx context.Context, keyPath, keygenPath, ownerSID string) (contract.Ed25519PublicKey, bool, error) {
	var zero contract.Ed25519PublicKey
	absKey, err := absClean(keyPath)
	if err != nil {
		return zero, false, err
	}
	if err := rejectReparsePath(absKey); err != nil {
		return zero, false, err
	}
	if err := os.MkdirAll(filepath.Dir(absKey), 0o700); err != nil {
		return zero, false, fmt.Errorf("create key directory: %w", err)
	}
	pubPath := absKey + ".pub"
	created := false

	st, statErr := os.Lstat(absKey)
	switch {
	case statErr == nil:
		if st.Mode()&os.ModeSymlink != 0 {
			return zero, false, fmt.Errorf("key path is a symlink: %s", absKey)
		}
		if st.IsDir() {
			return zero, false, fmt.Errorf("key path is a directory: %s", absKey)
		}
	case os.IsNotExist(statErr):
		if st, perr := os.Lstat(pubPath); perr == nil {
			if st.Mode()&os.ModeSymlink != 0 {
				return zero, false, fmt.Errorf("public key path is a symlink: %s", pubPath)
			}
			if err := os.Remove(pubPath); err != nil {
				return zero, false, fmt.Errorf("remove stale public key %s: %w", pubPath, err)
			}
		}
		if err := generateKeyPair(ctx, keygenPath, absKey); err != nil {
			return zero, false, err
		}
		if _, err := os.Lstat(absKey); err != nil {
			return zero, false, fmt.Errorf("ssh-keygen did not create private key %s: %w", absKey, err)
		}
		created = true
	default:
		return zero, false, fmt.Errorf("stat key: %w", statErr)
	}

	key, pubErr := readPublicKeyFile(pubPath)
	if pubErr != nil {
		if err := rejectReparsePath(pubPath); err != nil {
			return zero, false, err
		}
		if st, err := os.Lstat(pubPath); err == nil && st.Mode()&os.ModeSymlink != 0 {
			return zero, false, fmt.Errorf("public key path is a symlink: %s", pubPath)
		}
		pubData, err := derivePublicKey(ctx, keygenPath, absKey)
		if err != nil {
			return zero, false, fmt.Errorf("derive public key for existing private key: %w", err)
		}
		if err := os.WriteFile(pubPath, []byte(pubData), 0o644); err != nil {
			return zero, false, fmt.Errorf("write public key %s: %w", pubPath, err)
		}
		key, err = readPublicKeyFile(pubPath)
		if err != nil {
			return zero, false, err
		}
	}

	if err := protectPrivateKey(absKey, ownerSID); err != nil {
		return zero, false, err
	}
	_ = os.Chmod(pubPath, 0o644)
	return key, created, nil
}

func cmdInit(args []string) int {
	opts := defaultCommonOptions()
	fs := flag.NewFlagSet("revssh-client init", flag.ContinueOnError)
	fs.SetOutput(cliErr)
	registerBaseFlags(fs, &opts)
	if err := fs.Parse(args); err != nil {
		return contract.ExitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(cliErr, "revssh-client init: unexpected arguments: %v\n", fs.Args())
		return contract.ExitUsage
	}
	if err := resolveOptions("init", fs, &opts); err != nil {
		logError("init: %v", err)
		return contract.ExitError
	}
	ctx, cancel := signalContext(context.Background())
	defer cancel()

	tools, err := resolveSSHTools(ctx, opts)
	if err != nil {
		logError("%v", err)
		return contract.ExitError
	}
	ownerSID, err := effectiveOwnerSID(&opts, opts.keyPath)
	if err != nil {
		logError("init: determine key owner SID: %v", err)
		return contract.ExitError
	}
	key, created, err := ensureDeviceKey(ctx, opts.keyPath, tools.KeygenPath, ownerSID)
	if err != nil {
		logError("init: %v", err)
		return contract.ExitError
	}
	logClient("ssh: %s (%s)", tools.SSHPath, tools.SSHVersion)
	absKey, _ := absClean(opts.keyPath)
	if created {
		fmt.Fprintf(cliOut, "created key: %s\n", absKey)
	} else {
		fmt.Fprintf(cliOut, "key already exists: %s\n", absKey)
	}
	fmt.Fprintf(cliOut, "public key: %s.pub\n", absKey)
	fmt.Fprintf(cliOut, "fingerprint: %s\n", key.Fingerprint)
	ok, detail, err := checkPrivateKeyProtection(absKey, ownerSID)
	if err != nil {
		logError("verify key permissions: %v", err)
		return contract.ExitError
	}
	if !ok {
		logError("key permissions are not tightened: %s", detail)
		return contract.ExitError
	}
	logClient("key permissions: %s", detail)
	return contract.ExitOK
}
