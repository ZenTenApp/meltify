package sshkey

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

const (
	// openSSHPrivateSectionBlockSize is the padding block size for an
	// unencrypted OpenSSH private-key section.
	openSSHPrivateSectionBlockSize = 8
	// openSSHJointCheckBytes is the ASCII value "JOIN", repeated twice as the
	// OpenSSH check value. It is fixed so the legacy unencrypted joint key block
	// is deterministic.
	openSSHJointCheckBytes uint32 = 0x4a4f494e
	jointKeyComment               = "meltify joint identity"
	// jointSaltLabel domain-separates the joint bcrypt salt from every other use
	// of the shared seed. It must match meltify-ts byte for byte.
	jointSaltLabel = "meltify joint identity salt"
)

// jointCheckBytes is the fixed encrypted-block check value, the ASCII value
// "JOIN". A random check value would make the encrypted body differ between the
// two parties, which the joint contract forbids.
var jointCheckBytes = []byte("JOIN")

// jointSalt derives the 16-byte bcrypt salt for the joint key body.
//
// A fixed salt would repeat across identities. Deriving it from the shared seed
// and passphrase keeps it unique per joint identity and keeps the key body
// identical on both sides, which is what makes the two reports match.
func jointSalt(seed, passphrase []byte) []byte {
	h := sha256.New()
	h.Write([]byte(jointSaltLabel)) //nolint:errcheck // hash.Hash Write never returns an error.
	h.Write(seed)                   //nolint:errcheck // hash.Hash Write never returns an error.
	h.Write(passphrase)             //nolint:errcheck // hash.Hash Write never returns an error.
	return h.Sum(nil)[:openSSHPrivateKeyBcryptSaltLength]
}

// MarshalJointOpenSSHEd25519KeyBody returns the base64 openssh-key-v1 body for
// a 32-byte joint seed, encrypted with the source key's passphrase and bcrypt
// KDF rounds. The comment is fixed to "meltify joint identity", the bcrypt
// salt is derived from the seed and passphrase, and the check value is fixed to
// "JOIN", so both parties get a byte-identical body and therefore a
// byte-identical report. The key material inside it is unchanged either way.
func MarshalJointOpenSSHEd25519KeyBody(seed, passphrase []byte, rounds int) (string, error) {
	if len(seed) != ed25519.SeedSize {
		return "", fmt.Errorf("expected a 32-byte Ed25519 seed, got %d", len(seed))
	}
	if len(passphrase) == 0 {
		return "", errors.New("passphrase must not be empty")
	}
	if rounds < 1 {
		return "", errors.New("ssh: bcrypt KDF rounds must be at least 1")
	}
	key := ed25519.NewKeyFromSeed(seed)
	pub := key.Public().(ed25519.PublicKey)
	pubKey := struct {
		KeyType string
		Pub     []byte
	}{
		KeyType: ssh.KeyAlgoED25519,
		Pub:     pub,
	}
	result, err := marshalOpenSSHPrivateKey(openSSHPrivateKeyMarshalOptions{
		keyType:       ssh.KeyAlgoED25519,
		publicKey:     pub,
		privateKey:    []byte(key),
		publicKeyBlob: ssh.Marshal(pubKey),
		comment:       jointKeyComment,
		passphrase:    passphrase,
		rounds:        rounds,
		checkBytes:    jointCheckBytes,
		salt:          jointSalt(seed, passphrase),
	})
	if err != nil {
		return "", err
	}
	return result.KeyBodyB64, nil
}

// UnencryptedOpenSSHEd25519KeyBody returns the base64 openssh-key-v1 body for a
// 32-byte Ed25519 seed with no passphrase protection. The check value, comment,
// and padding are fixed, so the same seed always produces the same string.
func UnencryptedOpenSSHEd25519KeyBody(seed []byte) (string, error) {
	if len(seed) != ed25519.SeedSize {
		return "", fmt.Errorf("expected a 32-byte Ed25519 seed, got %d", len(seed))
	}
	key := ed25519.NewKeyFromSeed(seed)
	pub := key.Public().(ed25519.PublicKey)

	pubKey := struct {
		KeyType string
		Pub     []byte
	}{
		KeyType: ssh.KeyAlgoED25519,
		Pub:     pub,
	}
	privateSection := openSSHPrivateKeyWithKDF{
		Check1:  openSSHJointCheckBytes,
		Check2:  openSSHJointCheckBytes,
		Keytype: ssh.KeyAlgoED25519,
		Rest: ssh.Marshal(openSSHEd25519PrivateKeyWithKDF{
			Pub:     pub,
			Priv:    []byte(key),
			Comment: jointKeyComment,
		}),
	}
	padded := generateOpenSSHPaddingForKDF(ssh.Marshal(privateSection), openSSHPrivateSectionBlockSize)
	body := openSSHEncryptedPrivateKeyWithKDF{
		CipherName:   "none",
		KdfName:      "none",
		KdfOpts:      "",
		NumKeys:      1,
		PubKey:       ssh.Marshal(pubKey),
		PrivKeyBlock: padded,
	}
	der := append([]byte(openSSHPrivateKeyAuthMagic), ssh.Marshal(body)...)
	return base64.StdEncoding.EncodeToString(der), nil
}
