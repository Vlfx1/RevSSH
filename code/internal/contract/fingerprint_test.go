package contract

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	// Generated with OpenSSH ssh-keygen (comment "vector-comment") and
	// verified against ssh-keygen -lf on both Git 10.5p1 and Win32-OpenSSH 9.5p2.
	vectorPubBase64 = "AAAAC3NzaC1lZDI1NTE5AAAAILkovDsxLwDOFN7UYMKsmJgS6xe81cQRuf3siwf/UHbJ"
	vectorFP        = "SHA256:ck8JHdJL5d1cAWQg08UUglM2ObEITDi8PVVLfalsJU8"
	vectorFpHex     = "724f091dd24be5dd5c016420d3c51482533639b1084c38bc3d554b7da96c254f"
)

func buildWireKey(keyType string, key []byte) []byte {
	out := make([]byte, 0, 4+len(keyType)+4+len(key))
	out = binary.BigEndian.AppendUint32(out, uint32(len(keyType)))
	out = append(out, keyType...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(key)))
	out = append(out, key...)
	return out
}

func buildEd25519Wire(pub ed25519.PublicKey) []byte {
	return buildWireKey(Ed25519KeyType, pub)
}

func TestParseEd25519PublicKeyFixedVector(t *testing.T) {
	key, err := ParseEd25519PublicKey(vectorPubBase64)
	if err != nil {
		t.Fatalf("parse fixed vector: %v", err)
	}
	if key.KeyType != Ed25519KeyType {
		t.Fatalf("KeyType = %q, want %q", key.KeyType, Ed25519KeyType)
	}
	if key.Base64 != vectorPubBase64 {
		t.Fatalf("Base64 round-trip = %q, want %q", key.Base64, vectorPubBase64)
	}
	if len(key.Blob) != Ed25519WireSize {
		t.Fatalf("blob length = %d, want %d", len(key.Blob), Ed25519WireSize)
	}
	if key.Fingerprint != vectorFP {
		t.Fatalf("Fingerprint = %q, want %q", key.Fingerprint, vectorFP)
	}
	if key.FingerprintHex != vectorFpHex {
		t.Fatalf("FingerprintHex = %q, want %q", key.FingerprintHex, vectorFpHex)
	}
	if got := Ed25519KeyType + " " + key.Base64; got != Ed25519KeyType+" "+vectorPubBase64 {
		t.Fatalf("canonical authorized key line = %q", got)
	}
	if SHA256Fingerprint(key.Blob) != vectorFP {
		t.Fatal("SHA256Fingerprint(blob) mismatch on fixed vector")
	}
	fpSum := sha256.Sum256(key.Blob)
	if hex.EncodeToString(fpSum[:]) != vectorFpHex {
		t.Fatal("hex SHA256(blob) mismatch on fixed vector")
	}
	var zero [32]byte
	if key.PublicKey == zero {
		t.Fatal("PublicKey unexpectedly all zero")
	}
}

func TestEd25519FingerprintMatchesSSHKeygen(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	b64 := base64.StdEncoding.EncodeToString(buildEd25519Wire(pub))
	key, err := ParseEd25519PublicKey(b64)
	if err != nil {
		t.Fatalf("parse generated key: %v", err)
	}

	sshKeygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Log("ssh-keygen not on PATH; fixed OpenSSH vector assertions remain in force")
		return
	}
	dir := t.TempDir()
	pubPath := filepath.Join(dir, "key.pub")
	if err := os.WriteFile(pubPath, []byte(Ed25519KeyType+" "+key.Base64+" test@vector\n"), 0o600); err != nil {
		t.Fatalf("write pub: %v", err)
	}
	out, err := exec.Command(sshKeygen, "-lf", pubPath).CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen -lf failed: %v: %s", err, out)
	}
	fields := strings.Fields(string(out))
	if len(fields) < 2 {
		t.Fatalf("unexpected ssh-keygen output: %q", out)
	}
	if fields[1] != key.Fingerprint {
		t.Fatalf("fingerprint mismatch: ssh-keygen=%q contract=%q", fields[1], key.Fingerprint)
	}
	if fields[0] != "256" {
		t.Fatalf("key bits = %q, want 256", fields[0])
	}
}

func TestParseEd25519PublicKeyRejectsInvalid(t *testing.T) {
	validBlob, err := base64.StdEncoding.DecodeString(vectorPubBase64)
	if err != nil {
		t.Fatal(err)
	}
	rsaBlob := buildWireKey("ssh-rsa", make([]byte, 32))
	rsaB64 := base64.StdEncoding.EncodeToString(rsaBlob)
	shortKey := buildWireKey(Ed25519KeyType, make([]byte, 31))
	shortKeyB64 := base64.StdEncoding.EncodeToString(shortKey)
	longKey := buildWireKey(Ed25519KeyType, make([]byte, 33))
	longKeyB64 := base64.StdEncoding.EncodeToString(longKey)
	truncated := validBlob[:len(validBlob)-1]
	trailing := append(append([]byte(nil), validBlob...), 0x00)
	badTypeLen := make([]byte, 0)
	badTypeLen = append(badTypeLen, 0xff, 0xff, 0xff, 0xff)
	badTypeLen = append(badTypeLen, validBlob[4:]...)

	cases := map[string]string{
		"empty":               "",
		"space":               " ",
		"leading space":       " " + vectorPubBase64,
		"trailing space":      vectorPubBase64 + " ",
		"trailing newline":    vectorPubBase64 + "\n",
		"options prefix":      `command="enroll-option" ` + vectorPubBase64,
		"options no space":    `restrict,command="x"` + vectorPubBase64,
		"full key line":       Ed25519KeyType + " " + vectorPubBase64,
		"comment":             vectorPubBase64 + " comment",
		"two keys same line":  vectorPubBase64 + " " + vectorPubBase64,
		"two keys lines":      vectorPubBase64 + "\n" + vectorPubBase64,
		"invalid base64 char": strings.Repeat("A", 67) + "!",
		"url safe base64":     strings.ReplaceAll(strings.ReplaceAll(vectorPubBase64, "+", "-"), "/", "_"),
		"rsa algorithm":       rsaB64,
		"short key":           shortKeyB64,
		"long key":            longKeyB64,
		"truncated blob":      base64.StdEncoding.EncodeToString(truncated),
		"trailing wire byte":  base64.StdEncoding.EncodeToString(trailing),
		"bad type length":     base64.StdEncoding.EncodeToString(badTypeLen),
		"random bytes":        base64.StdEncoding.EncodeToString(make([]byte, 51)),
		"base64 padding":      vectorPubBase64 + "=",
		"tabs":                vectorPubBase64 + "\t",
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			if got, err := ParseEd25519PublicKey(input); err == nil {
				t.Fatalf("expected error, got key %+v", got)
			}
		})
	}
}
