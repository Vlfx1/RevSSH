package contract

import (
	"crypto/sha256"
	"encoding/base64"
)

const (
	Ed25519KeyType       = "ssh-ed25519"
	Ed25519PublicKeySize = 32
	// Ed25519WireSize is the exact OpenSSH wire length for an Ed25519 key:
	// uint32(11) + "ssh-ed25519" + uint32(32) + 32 key bytes.
	Ed25519WireSize = 4 + len(Ed25519KeyType) + 4 + Ed25519PublicKeySize
)

// Ed25519PublicKey is a validated OpenSSH ssh-ed25519 public key.
type Ed25519PublicKey struct {
	KeyType        string
	Blob           []byte
	Base64         string
	PublicKey      [Ed25519PublicKeySize]byte
	Fingerprint    string // "SHA256:<unpadded-std-base64>" (matches ssh-keygen -lf)
	FingerprintHex string // lowercase hex of SHA256(Blob), for spool filenames
}

// SHA256Fingerprint returns the OpenSSH SHA256 fingerprint of a wire blob.
func SHA256Fingerprint(blob []byte) string {
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}
