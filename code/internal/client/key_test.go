package client

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"revssh/internal/contract"
)

const testVectorPub = "AAAAC3NzaC1lZDI1NTE5AAAAILkovDsxLwDOFN7UYMKsmJgS6xe81cQRuf3siwf/UHbJ"
const testVectorFP = "SHA256:ck8JHdJL5d1cAWQg08UUglM2ObEITDi8PVVLfalsJU8"

func TestReadPublicKeyFile(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "key.pub")
	if err := os.WriteFile(good, []byte("ssh-ed25519 "+testVectorPub+" comment here\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	key, err := readPublicKeyFile(good)
	if err != nil {
		t.Fatalf("readPublicKeyFile good: %v", err)
	}
	if key.Fingerprint != testVectorFP || key.Base64 != testVectorPub {
		t.Fatalf("parsed key = %+v", key)
	}

	cases := map[string]string{
		"empty":       "",
		"two lines":   "ssh-ed25519 " + testVectorPub + "\nssh-ed25519 " + testVectorPub + "\n",
		"rsa":         "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ== comment\n",
		"options":     `command="x" ssh-ed25519 ` + testVectorPub + "\n",
		"bad base64":  "ssh-ed25519 not-base64\n",
		"one field":   "ssh-ed25519\n",
		"other token": "nonsense " + testVectorPub + "\n",
	}
	for name, content := range cases {
		p := filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+".pub")
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := readPublicKeyFile(p); err == nil {
			t.Errorf("readPublicKeyFile(%s) = nil error, want error", name)
		}
	}
	if _, err := readPublicKeyFile(filepath.Join(dir, "missing.pub")); err == nil {
		t.Errorf("missing pub returned nil error")
	}
}

func TestEnsureDeviceKeyIdempotentAndPermissions(t *testing.T) {
	sshPath, err := resolveSSHPath("")
	if err != nil {
		t.Skipf("native ssh unavailable: %v", err)
	}
	keygen, err := resolveKeygenPath("", sshPath)
	if err != nil {
		t.Skipf("native ssh-keygen unavailable: %v", err)
	}
	dir := filepath.Join(t.TempDir(), "dir with space")
	keyPath := filepath.Join(dir, "revssh key")
	ctx := context.Background()
	owner := testOwnerSID(t)

	key1, created, err := ensureDeviceKey(ctx, keyPath, keygen, owner)
	if err != nil {
		t.Fatalf("ensureDeviceKey first: %v", err)
	}
	if !created {
		t.Fatalf("first ensureDeviceKey created = false, want true")
	}
	if key1.Fingerprint == "" || !strings.HasPrefix(key1.Fingerprint, "SHA256:") {
		t.Fatalf("fingerprint = %q", key1.Fingerprint)
	}
	priv1, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read private key: %v", err)
	}
	if _, err := os.Stat(keyPath + ".pub"); err != nil {
		t.Fatalf("public key missing: %v", err)
	}
	// Cross-check fingerprint with ssh-keygen -lf.
	out, err := exec.Command(keygen, "-lf", keyPath+".pub").CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen -lf: %v: %s", err, out)
	}
	if !strings.Contains(string(out), key1.Fingerprint) {
		t.Fatalf("ssh-keygen -lf output %q does not contain %q", out, key1.Fingerprint)
	}

	key2, created2, err := ensureDeviceKey(ctx, keyPath, keygen, owner)
	if err != nil {
		t.Fatalf("ensureDeviceKey second: %v", err)
	}
	if created2 {
		t.Fatalf("second ensureDeviceKey created = true, want false")
	}
	if key2.Fingerprint != key1.Fingerprint {
		t.Fatalf("fingerprint changed on idempotent run: %q -> %q", key1.Fingerprint, key2.Fingerprint)
	}
	priv2, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(priv1) != string(priv2) {
		t.Fatalf("private key content changed on idempotent run")
	}

	ok, detail, err := checkPrivateKeyProtection(keyPath, owner)
	if err != nil || !ok {
		t.Fatalf("checkPrivateKeyProtection = %v, %q, %v", ok, detail, err)
	}
	if _, err := contract.ParseEd25519PublicKey(key2.Base64); err != nil {
		t.Fatalf("returned key not parseable: %v", err)
	}

	// Missing .pub on existing key must be re-derived without replacing key.
	if err := os.Remove(keyPath + ".pub"); err != nil {
		t.Fatal(err)
	}
	key3, created3, err := ensureDeviceKey(ctx, keyPath, keygen, owner)
	if err != nil {
		t.Fatalf("ensureDeviceKey derive pub: %v", err)
	}
	if created3 || key3.Fingerprint != key1.Fingerprint {
		t.Fatalf("derive pub created=%v fp=%q want false/%q", created3, key3.Fingerprint, key1.Fingerprint)
	}
	priv3, _ := os.ReadFile(keyPath)
	if string(priv3) != string(priv1) {
		t.Fatalf("private key changed while deriving pub")
	}
}

func TestEnsureDeviceKeyRejectsDirectory(t *testing.T) {
	keygen := "ssh-keygen"
	dir := t.TempDir()
	if _, _, err := ensureDeviceKey(context.Background(), dir, keygen, testOwnerSID(t)); err == nil {
		t.Fatalf("ensureDeviceKey on directory returned nil error")
	}
}
