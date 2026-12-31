package client

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"revssh/internal/contract"
)

func parseSlotOutput(out []byte) (string, error) {
	s := string(out)
	s = strings.TrimSuffix(s, "\n")
	s = strings.TrimSuffix(s, "\r")
	if s == "" {
		return "", fmt.Errorf("empty get-slot response")
	}
	if strings.ContainsAny(s, "\r\n \t") {
		return "", fmt.Errorf("unexpected get-slot output (banner or extra text): %q", trimOneLine(s, 200))
	}
	if !contract.IsValidSlotAddr(s) {
		return "", fmt.Errorf("invalid slot address from server: %q", s)
	}
	return s, nil
}

func fetchSlot(ctx context.Context, tools sshTools, opts commonOptions, deviceKey string) (string, error) {
	args := buildGetSlotArgs(opts, deviceKey)
	var stdout, stderr bytes.Buffer
	fctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(fctx, tools.SSHPath, args...)
	cmd.Stdin = nil
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("get-slot ssh failed: %v: %s", err, trimOneLine(stderr.String(), 300))
	}
	return parseSlotOutput(stdout.Bytes())
}

func readSlotCache(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return parseSlotOutput(data)
}

func writeSlotCache(path, slotAddr string) error {
	if !contract.IsValidSlotAddr(slotAddr) {
		return fmt.Errorf("refusing to cache invalid slot %q", slotAddr)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".revssh_slot_cache-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(slotAddr + "\n"); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	return nil
}

type slotProvider struct {
	manual    string
	cachePath string
	fetch     func(context.Context) (string, error)
	logf      func(string, ...any)
}

// Resolve returns the device slot:
//   - --slot manual override always wins;
//   - refresh=false may use a valid local cache first;
//   - refresh=true (startup after restart, or after a forward bind failure)
//     always asks the server via get-slot first, falling back to cache only
//     when the server is unreachable.
func (p *slotProvider) Resolve(ctx context.Context, refresh bool) (string, error) {
	if p.manual != "" {
		return p.manual, nil
	}
	if !refresh {
		if cached, err := readSlotCache(p.cachePath); err == nil {
			return cached, nil
		}
	}
	slot, fetchErr := p.fetch(ctx)
	if fetchErr == nil {
		if err := writeSlotCache(p.cachePath, slot); err != nil {
			p.logf("warning: cannot write slot cache %s: %v", p.cachePath, err)
		}
		return slot, nil
	}
	if cached, err := readSlotCache(p.cachePath); err == nil {
		p.logf("warning: get-slot failed (%v); using cached slot %s", fetchErr, cached)
		return cached, nil
	}
	return "", fmt.Errorf("get-slot failed and no valid cache: %w", fetchErr)
}
