// Package contract holds the minimal, pure cross-end wire contract shared by
// the standalone revssh server binary and revssh-client binary.
//
// It contains only exit codes, strict OpenSSH Ed25519 public-key parsing and
// SHA256 fingerprinting, slot address validation and the shared wire identity
// constants. It has zero init() functions, zero global variables, zero function
// pointer registries, and no server-only schemas, paths or routing tables.
package contract
