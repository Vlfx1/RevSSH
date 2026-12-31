package client

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"revssh/internal/contract"
)

func validateTargetOptions(opts *commonOptions) error {
	if err := validateHost(opts.host); err != nil {
		return err
	}
	if err := validateUser(opts.user); err != nil {
		return err
	}
	if err := validatePort(opts.port); err != nil {
		return err
	}
	return nil
}

func ensureKnownHostsParent(path string) error {
	dir := filepath.Dir(path)
	if err := rejectReparsePath(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create known_hosts directory: %w", err)
	}
	return nil
}

func cmdEnroll(args []string) int {
	opts := defaultCommonOptions()
	fs := flag.NewFlagSet("revssh-client enroll", flag.ContinueOnError)
	fs.SetOutput(cliErr)
	registerBaseFlags(fs, &opts)
	registerTargetFlags(fs, &opts)
	registerFleetKeyFlag(fs, &opts)
	if err := fs.Parse(args); err != nil {
		return contract.ExitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(cliErr, "revssh-client enroll: unexpected arguments: %v\n", fs.Args())
		return contract.ExitUsage
	}
	if err := resolveOptions("enroll", fs, &opts); err != nil {
		logError("enroll: %v", err)
		return contract.ExitUsage
	}
	if err := validateTargetOptions(&opts); err != nil {
		logError("enroll: %v", err)
		return contract.ExitUsage
	}

	ctx, cancel := signalContext(context.Background())
	defer cancel()
	tools, err := resolveSSHTools(ctx, opts)
	if err != nil {
		logError("enroll: %v", err)
		return contract.ExitError
	}
	logClient("ssh: %s (%s)", tools.SSHPath, tools.SSHVersion)

	ownerSID, err := effectiveOwnerSID(&opts, opts.keyPath)
	if err != nil {
		logError("enroll: determine key owner SID: %v", err)
		return contract.ExitError
	}
	pubKey, created, err := ensureDeviceKey(ctx, opts.keyPath, tools.KeygenPath, ownerSID)
	if err != nil {
		logError("enroll: prepare device key %s: %v", opts.keyPath, err)
		return contract.ExitError
	}
	if created {
		logClient("created device key: %s", opts.keyPath)
	}

	st, err := os.Lstat(opts.fleetKeyPath)
	if err != nil || st.IsDir() {
		if err == nil {
			err = fmt.Errorf("is a directory")
		}
		logError("enroll: fleet key %s unavailable: %v", opts.fleetKeyPath, err)
		return contract.ExitError
	}
	if st.Mode()&os.ModeSymlink != 0 {
		logError("enroll: fleet key %s is a symlink", opts.fleetKeyPath)
		return contract.ExitError
	}
	if !fileExistsRegular(opts.knownHostsPath) && !opts.acceptNewHostKey {
		logError("enroll: known_hosts file %s does not exist; first connection requires explicit --accept-new-host-key", opts.knownHostsPath)
		return contract.ExitError
	}
	if opts.acceptNewHostKey {
		if err := ensureKnownHostsParent(opts.knownHostsPath); err != nil {
			logError("enroll: %v", err)
			return contract.ExitError
		}
	}

	sshArgs := buildEnrollArgs(opts, opts.fleetKeyPath, pubKey.Base64)
	logClient("enrolling device %s (%s) with %s@%s:%d", opts.keyPath, pubKey.Fingerprint, opts.user, opts.host, opts.port)
	ectx, ecancel := context.WithTimeout(ctx, 60*time.Second)
	defer ecancel()
	if err := runCommandSimple(ectx, tools.SSHPath, sshArgs, cliOut, cliErr); err != nil {
		if ectx.Err() != nil {
			logError("enroll: timed out or cancelled: %v", ectx.Err())
		} else {
			logError("enroll: ssh failed: %v", err)
		}
		return contract.ExitError
	}
	logClient("enroll request sent; wait for approval on the cloud server")
	return contract.ExitOK
}
