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

func TestMarshalJointOpenSSHEd25519KeyBodyIsDeterministic(t *testing.T) {
	seed, err := hexDecode(jointSeedHex)
	if err != nil {
		t.Fatalf("decode seed: %v", err)
	}
	pass := []byte("test-passphrase")

	first, err := MarshalJointOpenSSHEd25519KeyBody(seed, pass, 8)
	if err != nil {
		t.Fatalf("MarshalJointOpenSSHEd25519KeyBody: %v", err)
	}
	second, err := MarshalJointOpenSSHEd25519KeyBody(seed, pass, 8)
	if err != nil {
		t.Fatalf("MarshalJointOpenSSHEd25519KeyBody: %v", err)
	}
	if first != second {
		t.Fatal("joint key body differs between runs")
	}

	otherPass, err := MarshalJointOpenSSHEd25519KeyBody(seed, []byte("other-passphrase"), 8)
	if err != nil {
		t.Fatalf("MarshalJointOpenSSHEd25519KeyBody: %v", err)
	}
	if first == otherPass {
		t.Fatal("joint key body does not depend on the passphrase")
	}
}

// TestMarshalJointOpenSSHEd25519KeyBodyVectors pins the deterministic bodies to
// values produced by meltify-ts 1.16.0. If these fail, the two implementations
// no longer agree on the joint report.
func TestMarshalJointOpenSSHEd25519KeyBodyVectors(t *testing.T) {
	seed, err := hexDecode(jointSeedHex)
	if err != nil {
		t.Fatalf("decode seed: %v", err)
	}
	pass := []byte("test-passphrase")

	vectors := []struct {
		rounds int
		body   string
	}{
		{
			rounds: 8,
			body:   "b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABCLMHIvFQQrN3AmVjRiWWLuAAAACAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIClAD+i2lfKEqUrWYH+sNIgENvY3RDK9LbkGxQw7W+sgAAAAoD4QZFjflM9Ohcatw1FIBa3UEeElXNfVGvEUg2zCXKngOQ9DDEV+GBaCU2qYuV3DyHjuLkLtolOfDniim81d/f6sTwsvOdxO6tVv3W13DZYzzHoJQaoO1ZKVJpesF2YNK/ia7/Oq+ibPNXPx1MJNd0T/1X3kgobQTv9M/MEeFZKtBNBw10H97ZJj6RMnE8HYZfCad3xsEPr2gIAnIdjz+G4=",
		},
		{
			rounds: 16,
			body:   "b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABCLMHIvFQQrN3AmVjRiWWLuAAAAEAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIClAD+i2lfKEqUrWYH+sNIgENvY3RDK9LbkGxQw7W+sgAAAAoIUwXYIyWYA0b8CtOMio7zVf5+caN7LIP2dsO9FSSbgaKnztTOKE3ilWtmyYCP3WyCTWAle+buPJFYr3Kd0K72cJk/Bj6MXNhQGcVpGsHLWlwoorQKdws6iC9a7XVuwR6iti8OhzJnvpc8npOlqOoqR+EHSaXnNXKUTUy2FNpwW73E0T0CWj65NXicLAIBcVczRa32d3AjdrQhb41D1I9Yk=",
		},
	}
	for _, vector := range vectors {
		body, err := MarshalJointOpenSSHEd25519KeyBody(seed, pass, vector.rounds)
		if err != nil {
			t.Fatalf("rounds %d: MarshalJointOpenSSHEd25519KeyBody: %v", vector.rounds, err)
		}
		if body != vector.body {
			t.Errorf("rounds %d: body = %s, want %s", vector.rounds, body, vector.body)
		}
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
