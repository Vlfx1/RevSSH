package server

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"revssh/internal/contract"
	"revssh/internal/gate"
)

// isShellInvocation reports whether argv[0] basename selects the restricted
// login shell entry point (/usr/local/libexec/revssh-shell on cloud).
func isShellInvocation(argv0 string) bool {
	base := filepath.Base(argv0)
	return strings.EqualFold(base, "revssh-shell") || strings.EqualFold(base, "revssh-shell.exe")
}

// Main is the production entry point for the standalone server binary
// (cmd/revssh calls os.Exit(server.Main(os.Args))). args is the complete os.Args
// slice with argv[0] at index 0.
//
// Routing rules (frozen for v0.2.0 server):
//  1. argv0 basename revssh-shell[.exe] -> gate.RunShell(args)
//  2. args[1] == "akc"                  -> gate.RunAKC(args)
//  3. args[1] == "client"               -> migration hint + ExitUsage (2)
//  4. otherwise                         -> RunServer(args) management commands
func Main(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "revssh: missing argv[0]")
		return contract.ExitUsage
	}
	if isShellInvocation(args[0]) {
		return gate.RunShell(args)
	}
	if len(args) >= 2 {
		switch args[1] {
		case "akc":
			return gate.RunAKC(args)
		case "client":
			fmt.Fprintln(os.Stderr, "revssh: the 'client' subcommand has moved to the standalone revssh-client binary; use 'revssh-client <init|enroll|run|doctor|service> ...' instead")
			return contract.ExitUsage
		}
	}
	return RunServer(args)
}
