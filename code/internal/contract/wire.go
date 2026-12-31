package contract

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
)

// ParseEd25519PublicKey strictly parses a single OpenSSH base64 public-key
// blob (%k) as produced by sshd's AuthorizedKeysCommand substitutions.
//
// It rejects options prefixes, comments, whitespace/newlines, multiple keys,
// non-canonical base64, wrong algorithms, truncated lengths and trailing data.
func ParseEd25519PublicKey(b64 string) (Ed25519PublicKey, error) {
	var zero Ed25519PublicKey
	// readSSHString reads one RFC 4251 / OpenSSH wire "string": a uint32
	// big-endian length followed by that many bytes. Kept as a local closure so
	// package contract has zero top-level declarations outside its whitelist.
	readSSHString := func(b []byte) (value, rest []byte, err error) {
		if len(b) < 4 {
			return nil, nil, errors.New("truncated wire string length")
		}
		n := binary.BigEndian.Uint32(b[:4])
		if uint64(n) > uint64(len(b)-4) {
			return nil, nil, fmt.Errorf("wire string length %d exceeds remaining %d bytes", n, len(b)-4)
		}
		end := 4 + int(n)
		return b[4:end], b[end:], nil
	}

	if b64 == "" {
		return zero, errors.New("empty public key blob")
	}
	// Ed25519 wire blob is exactly 51 bytes -> 68 canonical base64 chars,
	// never padded. Reject anything else before decoding so Go's tolerant
	// base64 decoder can never accept whitespace or options.
	if len(b64) != 68 {
		return zero, fmt.Errorf("invalid ed25519 public key base64 length %d (want 68)", len(b64))
	}
	for i := 0; i < len(b64); i++ {
		c := b64[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/') {
			return zero, fmt.Errorf("invalid base64 character at offset %d", i)
		}
	}
	blob, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return zero, fmt.Errorf("invalid base64 public key blob: %w", err)
	}
	if len(blob) != Ed25519WireSize {
		return zero, fmt.Errorf("invalid ed25519 wire length %d (want %d)", len(blob), Ed25519WireSize)
	}
	if base64.StdEncoding.EncodeToString(blob) != b64 {
		return zero, errors.New("non-canonical base64 public key blob")
	}

	keyTypeBytes, rest, err := readSSHString(blob)
	if err != nil {
		return zero, fmt.Errorf("invalid key type wire string: %w", err)
	}
	if string(keyTypeBytes) != Ed25519KeyType {
		return zero, fmt.Errorf("unsupported key type %q (want %q)", string(keyTypeBytes), Ed25519KeyType)
	}
	keyBytes, rest, err := readSSHString(rest)
	if err != nil {
		return zero, fmt.Errorf("invalid key material wire string: %w", err)
	}
	if len(rest) != 0 {
		return zero, fmt.Errorf("trailing bytes after ed25519 public key: %d", len(rest))
	}
	if len(keyBytes) != Ed25519PublicKeySize {
		return zero, fmt.Errorf("invalid ed25519 public key length %d (want %d)", len(keyBytes), Ed25519PublicKeySize)
	}

	fpSum := sha256.Sum256(blob)
	out := Ed25519PublicKey{
		KeyType:        Ed25519KeyType,
		Blob:           append([]byte(nil), blob...),
		Base64:         b64,
		Fingerprint:    SHA256Fingerprint(blob),
		FingerprintHex: hex.EncodeToString(fpSum[:]),
	}
	copy(out.PublicKey[:], keyBytes)
	return out, nil
}
