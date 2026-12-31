package gate

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"

	"revssh/internal/contract"
)

const (
	gateVectorPub = "AAAAC3NzaC1lZDI1NTE5AAAAILkovDsxLwDOFN7UYMKsmJgS6xe81cQRuf3siwf/UHbJ"
	gateVectorFP  = "SHA256:ck8JHdJL5d1cAWQg08UUglM2ObEITDi8PVVLfalsJU8"
	gateVectorHex = "724f091dd24be5dd5c016420d3c51482533639b1084c38bc3d554b7da96c254f"
)

func gateBuildWireKey(keyType string, key []byte) []byte {
	out := make([]byte, 0, 4+len(keyType)+4+len(key))
	out = binary.BigEndian.AppendUint32(out, uint32(len(keyType)))
	out = append(out, keyType...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(key)))
	out = append(out, key...)
	return out
}

func TestT0FrozenGateConstantsAndVectors(t *testing.T) {
	if GateShellCommandEnroll != "revssh-gate enroll" {
		t.Fatalf("GateShellCommandEnroll = %q, want %q", GateShellCommandEnroll, "revssh-gate enroll")
	}
	if GateShellGetSlotPrefix != "revssh-gate get-slot " {
		t.Fatalf("GateShellGetSlotPrefix = %q, want %q", GateShellGetSlotPrefix, "revssh-gate get-slot ")
	}
	key, err := ParseEnrollCommand("enroll ssh-ed25519 " + gateVectorPub)
	if err != nil {
		t.Fatalf("frozen enroll vector failed: %v", err)
	}
	if key.Fingerprint != gateVectorFP || key.FingerprintHex != gateVectorHex {
		t.Fatalf("frozen fingerprint mismatch: %q / %q", key.Fingerprint, key.FingerprintHex)
	}
	if slot, ok := ParseGateGetSlotCommand(GateShellGetSlotPrefix + "127.0.1.42:2222"); !ok || slot != "127.0.1.42:2222" {
		t.Fatalf("frozen get-slot vector failed: %q %v", slot, ok)
	}

	// Exact stderr text preserved on revssh-shell -c negative paths.
	negatives := [][]string{
		{"/usr/local/libexec/revssh-shell", "-c", "id"},
		{"/usr/local/libexec/revssh-shell", "-c", "revssh-gate get-slot 127.0.1.0:2222"},
		{"/usr/local/libexec/revssh-shell", "-c", "revssh-gate get-slot 127.0.1.1:2222"},
		{"revssh-shell"},
		{"revssh-shell", "enroll"},
		{"revssh-shell", "-c"},
	}
	for _, argv := range negatives {
		// For get-slot forced command without SSH_ORIGINAL_COMMAND set, Getenv
		// injection returns "unexpected-cmd" so it is denied deterministically.
		var outB, errB bytes.Buffer
		o := Options{
			Out:    &outB,
			Err:    &errB,
			Getenv: func(string) string { return "untrusted-orig-command" },
		}
		code := RunGateWithOptions(GateShell, argv, o)
		if code != contract.ExitError {
			t.Fatalf("RunShell(%v) exit = %d, want ExitError(1)", argv, code)
		}
		if outB.Len() != 0 {
			t.Fatalf("RunShell(%v) wrote unexpected stdout %q", argv, outB.String())
		}
		if got := errB.String(); got != "revssh-shell: command denied\n" || strings.TrimRight(got, "\n") != "revssh-shell: command denied" {
			t.Fatalf("RunShell(%v) stderr = %q, want exact %q", argv, got, "revssh-shell: command denied\n")
		}
	}
}

func TestParseGateGetSlotCommand(t *testing.T) {
	valid := map[string]string{
		"revssh-gate get-slot 127.0.1.1:2222":   "127.0.1.1:2222",
		"revssh-gate get-slot 127.0.1.254:2222": "127.0.1.254:2222",
	}
	for cmd, want := range valid {
		got, ok := ParseGateGetSlotCommand(cmd)
		if !ok || got != want {
			t.Errorf("ParseGateGetSlotCommand(%q) = %q,%v; want %q,true", cmd, got, ok, want)
		}
	}
	invalid := []string{
		"",
		"revssh-gate get-slot",
		"revssh-gate get-slot ",
		"revssh-gate get-slot 127.0.1.1:2222 extra",
		"revssh-gate get-slot 127.0.1.1:2222\n",
		"revssh-gate get-slot 127.0.1.0:2222",
		"revssh-gate get-slot 127.0.1.255:2222",
		"revssh-gate get-slot 127.0.1.1:2223",
		"revssh-gate get-slot 0.0.0.0:2222",
		"revssh-gate get-slot 127.0.1.1:2222 ",
		"revssh-shell -c get-slot 127.0.1.1:2222",
	}
	for _, cmd := range invalid {
		if got, ok := ParseGateGetSlotCommand(cmd); ok {
			t.Errorf("ParseGateGetSlotCommand(%q) = %q,true; want false", cmd, got)
		}
	}
}

func TestParseEnrollCommand(t *testing.T) {
	key, err := ParseEnrollCommand("enroll ssh-ed25519 " + gateVectorPub)
	if err != nil {
		t.Fatalf("valid enroll command failed: %v", err)
	}
	if key.Fingerprint != gateVectorFP {
		t.Fatalf("fingerprint = %q, want %q", key.Fingerprint, gateVectorFP)
	}

	rsaBlob := gateBuildWireKey("ssh-rsa", make([]byte, 32))
	rsaB64 := base64.StdEncoding.EncodeToString(rsaBlob)
	invalid := map[string]string{
		"empty":                "",
		"missing key":          "enroll ssh-ed25519",
		"wrong command":        "register ssh-ed25519 " + gateVectorPub,
		"uppercase command":    "ENROLL ssh-ed25519 " + gateVectorPub,
		"wrong key type":       "enroll ssh-rsa " + gateVectorPub,
		"options prefix":       `enroll command="x" ssh-ed25519 ` + gateVectorPub,
		"extra token":          "enroll ssh-ed25519 " + gateVectorPub + " extra",
		"two keys":             "enroll ssh-ed25519 " + gateVectorPub + " " + gateVectorPub,
		"leading space":        " enroll ssh-ed25519 " + gateVectorPub,
		"trailing space":       "enroll ssh-ed25519 " + gateVectorPub + " ",
		"double space":         "enroll  ssh-ed25519 " + gateVectorPub,
		"tab separator":        "enroll\tssh-ed25519\t" + gateVectorPub,
		"newline suffix":       "enroll ssh-ed25519 " + gateVectorPub + "\n",
		"crlf suffix":          "enroll ssh-ed25519 " + gateVectorPub + "\r\n",
		"quoted key":           `enroll ssh-ed25519 "` + gateVectorPub + `"`,
		"non-ed25519 wire key": "enroll ssh-ed25519 " + rsaB64,
		"invalid base64":       "enroll ssh-ed25519 not-base64",
		"semicolon injection":  "enroll ssh-ed25519 " + gateVectorPub + ";id",
		"backtick injection":   "enroll ssh-ed25519 `" + gateVectorPub + "`",
	}
	for name, cmd := range invalid {
		t.Run(name, func(t *testing.T) {
			if got, err := ParseEnrollCommand(cmd); err == nil {
				t.Fatalf("expected error, got key %+v", got)
			}
		})
	}
}
