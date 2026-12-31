package client

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"time"

	"revssh/internal/contract"
)

func cmdDoctor(args []string) int {
	opts := defaultCommonOptions()
	fs := flag.NewFlagSet("revssh-client doctor", flag.ContinueOnError)
	fs.SetOutput(cliErr)
	registerBaseFlags(fs, &opts)
	registerTargetFlags(fs, &opts)
	fs.StringVar(&opts.localTarget, "local-target", opts.localTarget, "local device sshd target host:port")
	if err := fs.Parse(args); err != nil {
		return contract.ExitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(cliErr, "revssh-client doctor: unexpected arguments: %v\n", fs.Args())
		return contract.ExitUsage
	}
	if err := resolveOptions("doctor", fs, &opts); err != nil {
		logError("doctor: %v", err)
		return contract.ExitUsage
	}
	if err := validateTargetOptions(&opts); err != nil {
		logError("doctor: %v", err)
		return contract.ExitUsage
	}
	if err := validateLocalTarget(opts.localTarget); err != nil {
		logError("doctor: %v", err)
		return contract.ExitUsage
	}

	okAll := true
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. Native ssh path and version.
	sshPath, err := resolveSSHPath(opts.sshBin)
	if err != nil {
		fmt.Fprintf(cliOut, "[FAIL] ssh: %v\n", err)
		okAll = false
	} else if ver, verr := querySSHVersion(ctx, sshPath); verr != nil {
		fmt.Fprintf(cliOut, "[FAIL] ssh: %s (%v)\n", sshPath, verr)
		okAll = false
	} else {
		fmt.Fprintf(cliOut, "[OK] ssh: %s (%s)\n", sshPath, ver)
	}

	// 2. Device key presence, parseability and protection.
	st, statErr := os.Lstat(opts.keyPath)
	if statErr != nil || st.IsDir() {
		if statErr == nil {
			statErr = fmt.Errorf("is a directory")
		}
		fmt.Fprintf(cliOut, "[FAIL] key: %s unavailable (%v); run `revssh-client init`\n", opts.keyPath, statErr)
		okAll = false
	} else if pubKey, pubErr := readPublicKeyFile(opts.keyPath + ".pub"); pubErr != nil {
		fmt.Fprintf(cliOut, "[FAIL] key: %s public key unreadable (%v); run `revssh-client init`\n", opts.keyPath, pubErr)
		okAll = false
	} else if ownerSID, oerr := effectiveOwnerSID(&opts, opts.keyPath); oerr != nil {
		fmt.Fprintf(cliOut, "[FAIL] key: %s cannot determine owner SID (%v)\n", opts.keyPath, oerr)
		okAll = false
	} else if ok, detail, perr := checkPrivateKeyProtection(opts.keyPath, ownerSID); perr != nil {
		fmt.Fprintf(cliOut, "[FAIL] key: %s permission check failed (%v)\n", opts.keyPath, perr)
		okAll = false
	} else if !ok {
		fmt.Fprintf(cliOut, "[FAIL] key: %s fingerprint %s permissions not tightened: %s (run `revssh-client init`)\n", opts.keyPath, pubKey.Fingerprint, detail)
		okAll = false
	} else {
		fmt.Fprintf(cliOut, "[OK] key: %s fingerprint %s (%s)\n", opts.keyPath, pubKey.Fingerprint, detail)
	}

	// 3. known_hosts presence (warning only; first connect needs explicit opt-in).
	if fileExistsRegular(opts.knownHostsPath) {
		fmt.Fprintf(cliOut, "[OK] known_hosts: %s\n", opts.knownHostsPath)
	} else {
		fmt.Fprintf(cliOut, "[WARN] known_hosts: %s missing; first connection requires --accept-new-host-key\n", opts.knownHostsPath)
	}

	// 4. Local target reachability.
	conn, derr := net.DialTimeout("tcp", opts.localTarget, 3*time.Second)
	if derr != nil {
		fmt.Fprintf(cliOut, "[FAIL] local-target: %s unreachable (%v); enable local sshd or set --local-target\n", opts.localTarget, derr)
		okAll = false
	} else {
		_ = conn.Close()
		fmt.Fprintf(cliOut, "[OK] local-target: %s reachable\n", opts.localTarget)
	}

	// 5. Cloud endpoint reachability.
	cloudAddr := net.JoinHostPort(opts.host, strconv.Itoa(opts.port))
	conn, derr = net.DialTimeout("tcp", cloudAddr, 5*time.Second)
	if derr != nil {
		fmt.Fprintf(cliOut, "[FAIL] cloud: %s unreachable (%v)\n", cloudAddr, derr)
		okAll = false
	} else {
		_ = conn.Close()
		fmt.Fprintf(cliOut, "[OK] cloud: %s TCP reachable\n", cloudAddr)
	}

	if !okAll {
		return contract.ExitError
	}
	return contract.ExitOK
}
