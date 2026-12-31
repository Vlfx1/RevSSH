package client

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"

	"revssh/internal/contract"
)

// Package-level CLI streams; tests may redirect these.
var (
	cliOut io.Writer = os.Stdout
	cliErr io.Writer = os.Stderr
)

// Main is the production entry point for the standalone revssh-client binary
// (cmd/revssh-client delegates via os.Exit(client.Main(os.Args[1:]))).
// args holds arguments after argv[0], so args[0] is the top-level subcommand.
func Main(args []string) int {
	if len(args) == 0 {
		printClientUsage(cliErr)
		return contract.ExitUsage
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "help", "-h", "--help":
		printClientUsage(cliOut)
		return contract.ExitOK
	case "init":
		return cmdInit(rest)
	case "enroll":
		return cmdEnroll(rest)
	case "run":
		return cmdRun(rest)
	case "doctor":
		return cmdDoctor(rest)
	case "service":
		return cmdService(rest)
	default:
		fmt.Fprintf(cliErr, "revssh-client: unknown subcommand %q\n", sub)
		printClientUsage(cliErr)
		return contract.ExitUsage
	}
}

func printClientUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: revssh-client <command> [flags]

Commands:
  init     Generate (idempotently) the device Ed25519 key and protect it
  enroll   Enroll the device public key using the restricted fleet key
  run      Resolve the device slot and maintain the native ssh reverse tunnel
  doctor   Check ssh binary/version, key permissions, local target and cloud reachability
  service  Manage unattended boot service: install | uninstall | status | start | stop

Common flags:
  --config <path>           client.json path (default: exe-dir client.json, then managed config)
  --ssh-bin <path>          Override the native ssh executable (service mode is locked to trusted system ssh)
  --ssh-keygen-bin <path>   Override the native ssh-keygen executable
  --host <host>             Cloud server host
  --port <port>             Cloud server SSH port (default 22)
  --user <user>             Cloud SSH user (default tunnel-r)
  --key <path>              Device private key (default: <config_dir>/keys/device_ed25519)
  --known-hosts <path>      UserKnownHostsFile path (default: <config_dir>/known_hosts)
  --accept-new-host-key     First-run opt-in for StrictHostKeyChecking=accept-new

Run "revssh-client <command> --help" for command-specific flags.
`)
}

// signalContext returns a context cancelled on interrupt/SIGTERM (platform
// specific implementation in signal_*.go).
func signalContext(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt)
	extraSignals := platformExtraSignals()
	if len(extraSignals) > 0 {
		signal.Notify(ch, extraSignals...)
	}
	go func() {
		select {
		case <-ch:
			cancel()
		case <-ctx.Done():
		}
		signal.Stop(ch)
	}()
	return ctx, cancel
}

func logClient(format string, args ...any) {
	msg := fmt.Sprintf("[revssh-client] "+format+"\n", args...)
	fmt.Fprint(cliErr, msg)
	writeLogSink(msg)
}

func logError(format string, args ...any) {
	msg := fmt.Sprintf("[revssh-client] ERROR: "+format+"\n", args...)
	fmt.Fprint(cliErr, msg)
	writeLogSink(msg)
}

func trimOneLine(s string, max int) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	if max > 0 && len(s) > max {
		s = s[:max] + "..."
	}
	return s
}
