package sshkey

import (
	"bytes"
	"crypto/ed25519"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func testEd25519Key(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func marshalOpenSSH(t *testing.T, key ed25519.PrivateKey, passphrase []byte) []byte {
	t.Helper()
	var (
		block *pem.Block
		err   error
	)
	if len(passphrase) == 0 {
		block, err = ssh.MarshalPrivateKey(key, "")
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(key, "", passphrase)
	}
	if err != nil {
		t.Fatalf("marshal OpenSSH key: %v", err)
	}
	out := pem.EncodeToMemory(block)
	if out == nil {
		t.Fatal("PEM encode returned nil")
	}
	return out
}

func marshalOpenSSHWithRounds(t *testing.T, key ed25519.PrivateKey, passphrase []byte, rounds int) []byte {
	t.Helper()
	block, err := MarshalOpenSSHEd25519PrivateKeyWithPassphraseKDFRounds(key, "", passphrase, rounds)
	if err != nil {
		t.Fatalf("marshal OpenSSH key with rounds: %v", err)
	}
	out := pem.EncodeToMemory(block)
	if out == nil {
		t.Fatal("PEM encode returned nil")
	}
	return out
}

func TestMaterialSourceKDFRoundsPreserved(t *testing.T) {
	t.Parallel()
	key := testEd25519Key(t)
	pass := []byte("test-passphrase")

	for _, rounds := range []int{1, 16, 64} {
		pemBytes := marshalOpenSSHWithRounds(t, key, pass, rounds)
		sourceRounds, err := openSSHPrivateKeyKDFRounds(pemBytes)
		if err != nil {
			t.Fatalf("source rounds %d: openSSHPrivateKeyKDFRounds: %v", rounds, err)
		}
		if sourceRounds != rounds {
			t.Fatalf("source rounds = %d, want %d", sourceRounds, rounds)
		}

		material := &Material{
			Key:             &key,
			PrivateKeyPEM:   pemBytes,
			SourcePass:      pass,
			SourceKDFRounds: sourceRounds,
		}
		if err := material.ActivateSubaccount("subaccount"); err != nil {
			t.Fatalf("rounds %d: ActivateSubaccount: %v", rounds, err)
		}

		derivedRounds, err := openSSHPrivateKeyKDFRounds(material.PrivateKeyPEM)
		if err != nil {
			t.Fatalf("rounds %d: derived openSSHPrivateKeyKDFRounds: %v", rounds, err)
		}
		if derivedRounds != rounds {
			t.Fatalf("derived rounds = %d, want source rounds %d", derivedRounds, rounds)
		}
		if _, err := ParseEncryptedEd25519Key(material.PrivateKeyPEM, pass); err != nil {
			t.Fatalf("rounds %d: derived key does not open with source passphrase: %v", rounds, err)
		}
		if _, err := ParseEncryptedEd25519Key(material.PrivateKeyPEM, []byte("wrong")); err == nil {
			t.Fatalf("rounds %d: derived key opened with wrong passphrase", rounds)
		}
	}
}

func TestActivateSubaccountRejectsUnknownKDFRounds(t *testing.T) {
	t.Parallel()
	key := testEd25519Key(t)
	pass := []byte("test-passphrase")
	pemBytes := marshalOpenSSH(t, key, pass)

	material := &Material{Key: &key, PrivateKeyPEM: pemBytes, SourcePass: pass}
	err := material.ActivateSubaccount("subaccount")
	if err == nil || !strings.Contains(err.Error(), "KDF rounds") {
		t.Fatalf("ActivateSubaccount unknown rounds = %v, want KDF rounds error", err)
	}
}

func TestOpenSSHPrivateKeyKDFRoundsRejectsUnprotected(t *testing.T) {
	t.Parallel()
	key := testEd25519Key(t)
	pemBytes := marshalOpenSSH(t, key, nil)

	_, err := openSSHPrivateKeyKDFRounds(pemBytes)
	if !errors.Is(err, errKeyNotPasswordProtected) {
		t.Fatalf("openSSHPrivateKeyKDFRounds unprotected = %v, want %v", err, errKeyNotPasswordProtected)
	}
}

func TestLoadEd25519KeyRejectsUnprotected(t *testing.T) {
	t.Parallel()
	key := testEd25519Key(t)
	pemBytes := marshalOpenSSH(t, key, nil)
	path := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	_, err := LoadEd25519Key(path, nil)
	if !errors.Is(err, errKeyNotPasswordProtected) {
		t.Fatalf("LoadEd25519Key unprotected = %v, want %v", err, errKeyNotPasswordProtected)
	}
}

func TestLoadEd25519KeyRejectsUnprotectedStdin(t *testing.T) {
	t.Parallel()
	key := testEd25519Key(t)
	pemBytes := marshalOpenSSH(t, key, nil)

	_, err := LoadEd25519Key("-", bytes.NewReader(pemBytes))
	if !errors.Is(err, errKeyNotPasswordProtected) {
		t.Fatalf("LoadEd25519Key stdin unprotected = %v, want %v", err, errKeyNotPasswordProtected)
	}
}

func TestLoadEd25519KeyRejectsGarbageWithoutPrompt(t *testing.T) {
	t.Parallel()
	_, err := LoadEd25519Key("-", strings.NewReader("not a key"))
	if err == nil {
		t.Fatal("garbage key succeeded")
	}
	if errors.Is(err, errKeyNotPasswordProtected) {
		t.Fatalf("garbage key = unprotected, want parse error: %v", err)
	}
	if !strings.Contains(err.Error(), "could not parse key") {
		t.Fatalf("garbage key error = %v", err)
	}
}

func TestParseEncryptedEd25519Key(t *testing.T) {
	t.Parallel()
	key := testEd25519Key(t)
	const pass = "test-passphrase"
	pemBytes := marshalOpenSSH(t, key, []byte(pass))

	got, err := ParseEncryptedEd25519Key(pemBytes, []byte(pass))
	if err != nil {
		t.Fatalf("ParseEncryptedEd25519Key: %v", err)
	}
	if !bytes.Equal(got.Seed(), key.Seed()) {
		t.Fatal("parsed key seed mismatch")
	}
}

func TestParseEncryptedEd25519KeyRejectsUnprotected(t *testing.T) {
	t.Parallel()
	key := testEd25519Key(t)
	pemBytes := marshalOpenSSH(t, key, nil)

	_, err := ParseEncryptedEd25519Key(pemBytes, []byte("unused"))
	if !errors.Is(err, errKeyNotPasswordProtected) {
		t.Fatalf("ParseEncryptedEd25519Key unprotected = %v, want %v", err, errKeyNotPasswordProtected)
	}
}

func TestParseEncryptedEd25519KeyRejectsEmptyPassphrase(t *testing.T) {
	t.Parallel()
	key := testEd25519Key(t)
	pemBytes := marshalOpenSSH(t, key, []byte("test-passphrase"))

	_, err := ParseEncryptedEd25519Key(pemBytes, nil)
	if err == nil || !strings.Contains(err.Error(), "passphrase is required") {
		t.Fatalf("empty passphrase = %v", err)
	}
}

func TestParseEncryptedEd25519KeyWrongPassphrase(t *testing.T) {
	t.Parallel()
	key := testEd25519Key(t)
	pemBytes := marshalOpenSSH(t, key, []byte("test-passphrase"))

	_, err := ParseEncryptedEd25519Key(pemBytes, []byte("wrong"))
	if err == nil {
		t.Fatal("wrong passphrase succeeded")
	}
	if !strings.Contains(err.Error(), "could not parse key with passphrase") {
		t.Fatalf("wrong passphrase error = %v", err)
	}
}

func TestParseEncryptedEd25519KeyRejectsGarbage(t *testing.T) {
	t.Parallel()
	_, err := ParseEncryptedEd25519Key([]byte("not a key"), []byte("x"))
	if err == nil {
		t.Fatal("garbage key succeeded")
	}
	if errors.Is(err, errKeyNotPasswordProtected) {
		t.Fatalf("garbage key = unprotected, want parse error: %v", err)
	}
	if !strings.Contains(err.Error(), "could not parse key") {
		t.Fatalf("garbage key error = %v", err)
	}
}
