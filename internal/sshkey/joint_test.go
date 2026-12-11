package sshkey

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"testing"

	"golang.org/x/crypto/ssh"
)

const (
	jointSeedHex = "9090af9b38ecb1b5b831b87b1461d534f7657a2688b9068803a1f1daed5be3da"
	jointKeyBody = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZWQyNTUxOQAAACApQA/otpXyhKlK1mB/rDSIBDb2N0QyvS25BsUMO1vrIAAAAKBKT0lOSk9JTgAAAAtzc2gtZWQyNTUxOQAAACApQA/otpXyhKlK1mB/rDSIBDb2N0QyvS25BsUMO1vrIAAAAECQkK+bOOyxtbgxuHsUYdU092V6Joi5BogDofHa7Vvj2ilAD+i2lfKEqUrWYH+sNIgENvY3RDK9LbkGxQw7W+sgAAAAFm1lbHRpZnkgam9pbnQgaWRlbnRpdHkBAgMEBQYH"
)

func TestUnencryptedOpenSSHEd25519KeyBodyVector(t *testing.T) {
	seed, err := hexDecode(jointSeedHex)
	if err != nil {
		t.Fatalf("decode seed: %v", err)
	}
	body, err := UnencryptedOpenSSHEd25519KeyBody(seed)
	if err != nil {
		t.Fatalf("UnencryptedOpenSSHEd25519KeyBody: %v", err)
	}
	if body != jointKeyBody {
		t.Fatalf("body = %s, want %s", body, jointKeyBody)
	}

	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: mustBase64(t, body)})
	parsed, err := ssh.ParseRawPrivateKey(pemBytes)
	if err != nil {
		t.Fatalf("ssh.ParseRawPrivateKey: %v", err)
	}
	key, ok := parsed.(*ed25519.PrivateKey)
	if !ok {
		t.Fatalf("parsed key type = %T", parsed)
	}
	if !bytes.Equal(key.Seed(), seed) {
		t.Fatal("parsed key seed mismatch")
	}
}

func TestUnencryptedOpenSSHEd25519KeyBodyRejectsWrongLength(t *testing.T) {
	if _, err := UnencryptedOpenSSHEd25519KeyBody(make([]byte, 31)); err == nil {
		t.Fatal("31-byte seed accepted")
	}
}

func TestMarshalJointOpenSSHEd25519KeyBodyUsesSourcePassphraseAndRounds(t *testing.T) {
	seed, err := hexDecode(jointSeedHex)
	if err != nil {
		t.Fatalf("decode seed: %v", err)
	}
	pass := []byte("test-passphrase")
	const rounds = 8

	body, err := MarshalJointOpenSSHEd25519KeyBody(seed, pass, rounds)
	if err != nil {
		t.Fatalf("MarshalJointOpenSSHEd25519KeyBody: %v", err)
	}
	der, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		t.Fatalf("base64 decode: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: der})

	gotRounds, err := openSSHPrivateKeyKDFRounds(pemBytes)
	if err != nil {
		t.Fatalf("openSSHPrivateKeyKDFRounds: %v", err)
	}
	if gotRounds != rounds {
		t.Fatalf("rounds = %d, want %d", gotRounds, rounds)
	}

	key, err := ParseEncryptedEd25519Key(pemBytes, pass)
	if err != nil {
		t.Fatalf("ParseEncryptedEd25519Key: %v", err)
	}
	if !bytes.Equal(key.Seed(), seed) {
		t.Fatal("parsed key seed mismatch")
	}
	comment, err := OpenSSHEd25519Comment(pemBytes, pass)
	if err != nil {
		t.Fatalf("OpenSSHEd25519Comment: %v", err)
	}
	if comment != jointKeyComment {
		t.Fatalf("comment = %q, want %q", comment, jointKeyComment)
	}
	if _, err := ParseEncryptedEd25519Key(pemBytes, []byte("wrong")); err == nil {
		t.Fatal("joint key opened with wrong passphrase")
	}
}

func TestMarshalJointOpenSSHEd25519KeyBodyRejectsBadInput(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := MarshalJointOpenSSHEd25519KeyBody(make([]byte, 31), []byte("pass"), 1); err == nil {
		t.Fatal("31-byte seed accepted")
	}
	if _, err := MarshalJointOpenSSHEd25519KeyBody(seed, nil, 1); err == nil {
		t.Fatal("empty passphrase accepted")
	}
	if _, err := MarshalJointOpenSSHEd25519KeyBody(seed, []byte("pass"), 0); err == nil {
		t.Fatal("zero KDF rounds accepted")
	}
}

func hexDecode(s string) ([]byte, error) { return hex.DecodeString(s) }

func mustBase64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("base64 decode: %v", err)
	}
	return b
}
