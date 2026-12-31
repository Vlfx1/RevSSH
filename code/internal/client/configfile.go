package client

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const maxClientConfigBytes = 64 * 1024

// clientConfigFile mirrors docs/examples/client.example.json. Pointer fields
// distinguish "absent" from an explicitly configured zero value so the
// precedence rule flag.Visit > client.json > built-in default stays exact.
type clientConfigFile struct {
	Host           *string `json:"host,omitempty"`
	Port           *int    `json:"port,omitempty"`
	User           *string `json:"user,omitempty"`
	KeyPath        *string `json:"key_path,omitempty"`
	FleetKeyPath   *string `json:"fleet_key_path,omitempty"`
	KnownHostsPath *string `json:"known_hosts_path,omitempty"`
	Slot           *string `json:"slot,omitempty"`
	SlotCachePath  *string `json:"slot_cache_path,omitempty"`
	LocalTarget    *string `json:"local_target,omitempty"`
	SSHBinary      *string `json:"ssh_bin,omitempty"`
	SSHKeygenBin   *string `json:"ssh_keygen_bin,omitempty"`
	LogPath        *string `json:"log_path,omitempty"`
	DataDir        *string `json:"data_dir,omitempty"`
	OwnerSID       *string `json:"owner_sid,omitempty"`
}

func readClientConfigFile(path string) (*clientConfigFile, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.IsDir() {
		return nil, fmt.Errorf("config path is a directory: %s", path)
	}
	if st.Size() > maxClientConfigBytes {
		return nil, fmt.Errorf("config file %s is %d bytes (limit %d bytes)", path, st.Size(), maxClientConfigBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxClientConfigBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxClientConfigBytes {
		return nil, fmt.Errorf("config file %s exceeds %d bytes", path, maxClientConfigBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var cfg clientConfigFile
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("decode %s: trailing JSON value after object", path)
		}
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	return &cfg, nil
}

// configPath resolves a path/value taken from client.json relative to the
// directory containing that file. Tilde expansion is intentionally rejected
// here: a portable client.json must not depend on a user profile.
func configPath(configDir, raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if raw == "~" || len(raw) >= 2 && raw[0] == '~' && (raw[1] == '/' || raw[1] == '\\') {
		return "", fmt.Errorf("client.json paths must be absolute or relative to client.json, not depend on ~: %q", raw)
	}
	if filepath.IsAbs(raw) {
		return filepath.Clean(raw), nil
	}
	return filepath.Clean(filepath.Join(configDir, raw)), nil
}
