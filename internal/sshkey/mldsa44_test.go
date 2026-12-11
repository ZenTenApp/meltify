package sshkey

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatalf("decode hex: %v", err)
	}
	return b
}

func TestDeriveMldsa44Ed25519SeedVector(t *testing.T) {
	t.Parallel()
	seed := make([]byte, Ed25519SeedBytes)
	for i := range seed {
		seed[i] = byte(i)
	}
	got, err := DeriveMldsa44Ed25519Seed(seed)
	if err != nil {
		t.Fatalf("DeriveMldsa44Ed25519Seed: %v", err)
	}
	want := mustHex(t, "0e915dfb8b4138e5dff4ce911e971bd4c55b64e9edadca833b2ab3f27099d998")
	if !bytes.Equal(got, want) {
		t.Fatalf("derived ML-DSA-44 seed = %x, want %x", got, want)
	}
}

func TestBuildMldsa44Ed25519OpenSSHVector(t *testing.T) {
	t.Parallel()
	mldsaSeed := mustHex(t, "7653e062e98ae9dc387c3c501288f4533e5369a2aec64460e702d9cd33945ad0")
	ed25519Seed := mustHex(t, "7b90c43655382ca5f565a1e5c84a7e467ce05daa8af5e0e059321382344cebce")

	key, err := BuildMldsa44Ed25519Key(ed25519Seed, Mldsa44Ed25519Options{MldsaSeed: mldsaSeed})
	if err != nil {
		t.Fatalf("BuildMldsa44Ed25519Key: %v", err)
	}

	const wantFingerprint = "SHA256:PwdCORll4fc1VZuqA0RN3k0MLS16G7vc0KffRBzIiHw"
	if got := Fingerprint(key.PublicKeyBlob); got != wantFingerprint {
		t.Fatalf("fingerprint = %s, want %s", got, wantFingerprint)
	}
	if !bytes.Equal(key.MldsaSeed, mldsaSeed) {
		t.Fatal("ML-DSA-44 seed mismatch")
	}
	if !bytes.Equal(key.Ed25519Seed, ed25519Seed) {
		t.Fatal("Ed25519 seed mismatch")
	}
	if len(key.MldsaPublicKey) != Mldsa44PublicKeyBytes {
		t.Fatalf("ML-DSA-44 public key length = %d", len(key.MldsaPublicKey))
	}
	if len(key.PublicKey) != Mldsa44Ed25519PublicKeyBytes {
		t.Fatalf("composite public key length = %d", len(key.PublicKey))
	}
	if len(key.PrivateKey) != Mldsa44Ed25519PrivateKeyBytes {
		t.Fatalf("composite private key length = %d", len(key.PrivateKey))
	}
	if !bytes.Equal(key.PrivateKey[:Mldsa44SeedBytes], mldsaSeed) {
		t.Fatal("private key does not start with ML-DSA-44 seed")
	}
	if !bytes.Equal(key.PrivateKey[Mldsa44SeedBytes:], ed25519Seed) {
		t.Fatal("private key does not end with Ed25519 seed")
	}
}

func TestBuildMldsa44Ed25519Deterministic(t *testing.T) {
	t.Parallel()
	seed := make([]byte, Ed25519SeedBytes)
	for i := range seed {
		seed[i] = byte(i)
	}

	first, err := BuildMldsa44Ed25519Key(seed, Mldsa44Ed25519Options{Comment: " test key "})
	if err != nil {
		t.Fatalf("first build: %v", err)
	}
	second, err := BuildMldsa44Ed25519Key(seed, Mldsa44Ed25519Options{Comment: "test key"})
	if err != nil {
		t.Fatalf("second build: %v", err)
	}

	if !bytes.Equal(first.PublicKey, second.PublicKey) {
		t.Fatal("public key is not deterministic")
	}
	if !bytes.Equal(first.PrivateKey, second.PrivateKey) {
		t.Fatal("private key is not deterministic")
	}
	if first.PublicKeyLine != second.PublicKeyLine {
		t.Fatalf("public key line = %q, want %q", first.PublicKeyLine, second.PublicKeyLine)
	}
	if !strings.HasSuffix(first.PublicKeyLine, " test key") {
		t.Fatalf("public key line does not end with the trimmed comment: %q", first.PublicKeyLine)
	}
}

func TestBuildMldsa44Ed25519EmptyCommentHasNoTrailingSpace(t *testing.T) {
	t.Parallel()
	key, err := BuildMldsa44Ed25519Key(make([]byte, Ed25519SeedBytes), Mldsa44Ed25519Options{})
	if err != nil {
		t.Fatalf("BuildMldsa44Ed25519Key: %v", err)
	}
	if strings.HasSuffix(key.PublicKeyLine, " ") {
		t.Fatalf("public key line has trailing space: %q", key.PublicKeyLine)
	}
}

func TestBuildMldsa44Ed25519RejectsBadSeedLengths(t *testing.T) {
	t.Parallel()
	if _, err := BuildMldsa44Ed25519Key(make([]byte, Ed25519SeedBytes-1), Mldsa44Ed25519Options{}); err == nil {
		t.Fatal("short Ed25519 seed accepted")
	}
	if _, err := BuildMldsa44Ed25519Key(make([]byte, Ed25519SeedBytes), Mldsa44Ed25519Options{MldsaSeed: make([]byte, Mldsa44SeedBytes-1)}); err == nil {
		t.Fatal("short ML-DSA-44 seed accepted")
	}
}

func TestMarshalOpenSSHMldsa44Ed25519RoundTrip(t *testing.T) {
	t.Parallel()
	seed := make([]byte, Ed25519SeedBytes)
	for i := range seed {
		seed[i] = byte(i)
	}
	checkBytes := []byte{0xde, 0xad, 0xbe, 0xef}
	salt := make([]byte, openSSHPrivateKeyBcryptSaltLength)
	for i := range salt {
		salt[i] = byte(0xa0 + i)
	}
	const (
		passphrase = "test-passphrase"
		comment    = "round-trip key"
	)
	marshaled, err := MarshalOpenSSHMldsa44Ed25519Key(seed, []byte(passphrase), Mldsa44Ed25519MarshalOptions{
		Comment:    comment,
		Rounds:     16,
		CheckBytes: checkBytes,
		Salt:       salt,
	})
	if err != nil {
		t.Fatalf("MarshalOpenSSHMldsa44Ed25519Key: %v", err)
	}

	block, rest := pem.Decode(marshaled.PEM)
	if block == nil {
		t.Fatal("PEM decode returned nil")
	}
	if len(rest) != 0 {
		t.Fatalf("PEM decode left %d trailing bytes", len(rest))
	}
	if block.Type != openSSHPrivateKeyBlockType {
		t.Fatalf("PEM type = %q", block.Type)
	}
	magic := []byte(openSSHPrivateKeyAuthMagic)
	if !bytes.HasPrefix(block.Bytes, magic) {
		t.Fatal("DER does not start with openssh-key-v1 magic")
	}
	if !bytes.Equal(marshaled.DER, block.Bytes) {
		t.Fatal("returned DER differs from PEM contents")
	}
	if marshaled.KeyBodyB64 != base64Encoding(marshaled.DER) {
		t.Fatal("key body base64 mismatch")
	}

	var outer openSSHEncryptedPrivateKeyWithKDF
	if err := ssh.Unmarshal(block.Bytes[len(magic):], &outer); err != nil {
		t.Fatalf("parse outer block: %v", err)
	}
	if outer.CipherName != "aes256-ctr" || outer.KdfName != "bcrypt" {
		t.Fatalf("cipher/kdf = %q/%q", outer.CipherName, outer.KdfName)
	}
	if outer.NumKeys != 1 {
		t.Fatalf("num keys = %d", outer.NumKeys)
	}
	if !bytes.Equal(outer.PubKey, marshaled.Key.PublicKeyBlob) {
		t.Fatal("outer public key blob mismatch")
	}

	plain, err := decryptOpenSSHPrivateBlock(outer, []byte(passphrase))
	if err != nil {
		t.Fatalf("decrypt private block: %v", err)
	}
	if len(plain)%16 != 0 {
		t.Fatalf("private block length %d is not 16-byte aligned", len(plain))
	}

	var inner struct {
		Check1     uint32
		Check2     uint32
		KeyType    string
		PublicKey  []byte
		PrivateKey []byte
		Comment    string
		Padding    []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(plain, &inner); err != nil {
		t.Fatalf("parse private block: %v", err)
	}
	if inner.Check1 != inner.Check2 {
		t.Fatal("check bytes differ")
	}
	if inner.Check1 != 0xdeadbeef {
		t.Fatalf("check value = %#x", inner.Check1)
	}
	if inner.KeyType != Mldsa44Ed25519Algorithm {
		t.Fatalf("key type = %q", inner.KeyType)
	}
	if !bytes.Equal(inner.PublicKey, marshaled.Key.PublicKey) {
		t.Fatal("inner public key mismatch")
	}
	if !bytes.Equal(inner.PrivateKey, marshaled.Key.PrivateKey) {
		t.Fatal("inner private key mismatch")
	}
	if inner.Comment != comment {
		t.Fatalf("comment = %q", inner.Comment)
	}
	for i, b := range inner.Padding {
		if b != byte(i+1) {
			t.Fatalf("padding byte %d = %d", i, b)
		}
	}

	rebuilt, err := BuildMldsa44Ed25519Key(inner.PrivateKey[Ed25519SeedBytes:], Mldsa44Ed25519Options{
		MldsaSeed: inner.PrivateKey[:Mldsa44SeedBytes],
	})
	if err != nil {
		t.Fatalf("rebuild from private key halves: %v", err)
	}
	if !bytes.Equal(rebuilt.PublicKey, marshaled.Key.PublicKey) {
		t.Fatal("rebuilt public key mismatch")
	}
}

func base64Encoding(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}
