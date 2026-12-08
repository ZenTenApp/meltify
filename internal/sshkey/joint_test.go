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

func hexDecode(s string) ([]byte, error) { return hex.DecodeString(s) }

func mustBase64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("base64 decode: %v", err)
	}
	return b
}
