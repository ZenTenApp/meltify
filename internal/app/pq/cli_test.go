package pq

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ZenTenApp/meltify/internal/cliutil"
	"github.com/ZenTenApp/meltify/internal/sshkey"
	"golang.org/x/crypto/ssh"
)

func writeSourceKey(t *testing.T, path, passphrase, comment string) []byte {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	key := ed25519.NewKeyFromSeed(seed)
	block, err := ssh.MarshalPrivateKeyWithPassphrase(key, comment, []byte(passphrase))
	if err != nil {
		t.Fatalf("marshal source key: %v", err)
	}
	if err := os.WriteFile(path, sshkeyPEM(t, block), 0o600); err != nil {
		t.Fatalf("write source key: %v", err)
	}
	return seed
}

func sshkeyPEM(t *testing.T, block *pem.Block) []byte {
	t.Helper()
	out := pem.EncodeToMemory(block)
	if out == nil {
		t.Fatal("PEM encode returned nil")
	}
	return out
}

func TestRunWritesCompositeKey(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	sourcePath := filepath.Join(dir, "id_ed25519")
	const (
		sourcePass = "source-passphrase"
		comment    = "alice@example.com"
	)
	seed := writeSourceKey(t, sourcePath, sourcePass, comment)

	var stdout, stderr bytes.Buffer
	err := run(runOptions{
		keyPath:    sourcePath,
		passphrase: sourcePass,
	}, strings.NewReader(""), &stdout, &stderr)
	if err != nil {
		t.Fatalf("run: %v", err)
	}

	expected, err := sshkey.BuildMldsa44Ed25519Key(seed, sshkey.Mldsa44Ed25519Options{Comment: comment})
	if err != nil {
		t.Fatalf("build expected key: %v", err)
	}
	if strings.TrimSpace(stdout.String()) != expected.PublicKeyLine {
		t.Fatalf("stdout = %q, want %q", stdout.String(), expected.PublicKeyLine)
	}
	fingerprint := sshkey.Fingerprint(expected.PublicKeyBlob)
	if !strings.Contains(stderr.String(), fingerprint) {
		t.Fatalf("stderr does not contain fingerprint %s: %s", fingerprint, stderr.String())
	}

	privatePath := sourcePath + derivedKeyNameSuffix
	publicPath := privatePath + publicKeyFileExtension
	privateInfo, err := os.Stat(privatePath)
	if err != nil {
		t.Fatalf("stat private output: %v", err)
	}
	if privateInfo.Mode().Perm() != privateKeyFileMode {
		t.Fatalf("private mode = %o, want %o", privateInfo.Mode().Perm(), privateKeyFileMode)
	}
	publicInfo, err := os.Stat(publicPath)
	if err != nil {
		t.Fatalf("stat public output: %v", err)
	}
	if publicInfo.Mode().Perm() != publicKeyFileMode {
		t.Fatalf("public mode = %o, want %o", publicInfo.Mode().Perm(), publicKeyFileMode)
	}
	publicBytes, err := os.ReadFile(publicPath)
	if err != nil {
		t.Fatalf("read public output: %v", err)
	}
	if string(publicBytes) != expected.PublicKeyLine+"\n" {
		t.Fatalf("public output = %q", publicBytes)
	}
	privateBytes, err := os.ReadFile(privatePath)
	if err != nil {
		t.Fatalf("read private output: %v", err)
	}
	if !bytes.Contains(privateBytes, []byte("BEGIN OPENSSH PRIVATE KEY")) {
		t.Fatal("private output is not an OpenSSH private key")
	}
	if bytes.Contains(stdout.Bytes(), privateBytes) || bytes.Contains(stderr.Bytes(), privateBytes) {
		t.Fatal("private key text was printed")
	}
}

func TestRunRefusesOverwriteUnlessForced(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	sourcePath := filepath.Join(dir, "id_ed25519")
	const sourcePass = "source-passphrase"
	writeSourceKey(t, sourcePath, sourcePass, "")

	opts := runOptions{keyPath: sourcePath, passphrase: sourcePass}
	if err := run(opts, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatalf("first run: %v", err)
	}
	if err := run(opts, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("second run without force = %v", err)
	}

	opts.force = true
	if err := run(opts, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatalf("forced run: %v", err)
	}
}

func TestRunJSONAndCommentOverride(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	sourcePath := filepath.Join(dir, "id_ed25519")
	const sourcePass = "source-passphrase"
	writeSourceKey(t, sourcePath, sourcePass, "source comment")

	var stdout bytes.Buffer
	err := run(runOptions{
		keyPath:       sourcePath,
		passphrase:    sourcePass,
		newPassphrase: "new-passphrase",
		comment:       "override comment",
		commentSet:    true,
		json:          true,
	}, strings.NewReader(""), &stdout, &bytes.Buffer{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}

	var result struct {
		Algorithm      string `json:"algorithm"`
		Fingerprint    string `json:"fingerprint"`
		PublicKey      string `json:"publicKey"`
		PrivateKeyPath string `json:"privateKeyPath"`
		PublicKeyPath  string `json:"publicKeyPath"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	if result.Algorithm != sshkey.Mldsa44Ed25519Algorithm {
		t.Fatalf("algorithm = %q", result.Algorithm)
	}
	if !strings.HasPrefix(result.Fingerprint, "SHA256:") {
		t.Fatalf("fingerprint = %q", result.Fingerprint)
	}
	if !strings.HasSuffix(result.PublicKey, " override comment") {
		t.Fatalf("public key = %q", result.PublicKey)
	}
	if result.PrivateKeyPath != sourcePath+derivedKeyNameSuffix {
		t.Fatalf("private path = %q", result.PrivateKeyPath)
	}
	if result.PublicKeyPath != result.PrivateKeyPath+publicKeyFileExtension {
		t.Fatalf("public path = %q", result.PublicKeyPath)
	}
}

func TestCommandAcceptsPositionalKeyPath(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	sourcePath := filepath.Join(dir, "id_ed25519")
	const sourcePass = "source-passphrase"
	writeSourceKey(t, sourcePath, sourcePass, "positional comment")

	cmd := newRootCommand(strings.NewReader(""), cliutil.VersionInfo{})
	cmd.SetArgs([]string{sourcePath, "--passphrase", sourcePass})
	var stdout, stderr bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	if err := cmd.Execute(); err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !strings.HasSuffix(strings.TrimSpace(stdout.String()), " positional comment") {
		t.Fatalf("stdout = %q", stdout.String())
	}
	if _, err := os.Stat(sourcePath + derivedKeyNameSuffix); err != nil {
		t.Fatalf("private output missing: %v", err)
	}
	if _, err := os.Stat(sourcePath + derivedKeyNameSuffix + publicKeyFileExtension); err != nil {
		t.Fatalf("public output missing: %v", err)
	}
}
