package sshkey

import (
	"crypto/ed25519"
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
)

// MarshalJointOpenSSHEd25519KeyBody returns the base64 openssh-key-v1 body for
// a 32-byte joint seed, encrypted with the source key's passphrase and bcrypt
// KDF rounds. The comment is fixed to "meltify joint identity". Encryption uses
// a random salt and check value, so the body is not deterministic; the key
// material inside it is.
func MarshalJointOpenSSHEd25519KeyBody(seed, passphrase []byte, rounds int) (string, error) {
	if len(seed) != ed25519.SeedSize {
		return "", fmt.Errorf("expected a 32-byte Ed25519 seed, got %d", len(seed))
	}
	if len(passphrase) == 0 {
		return "", errors.New("passphrase must not be empty")
	}
	key := ed25519.NewKeyFromSeed(seed)
	block, err := MarshalOpenSSHEd25519PrivateKeyWithPassphraseKDFRounds(key, jointKeyComment, passphrase, rounds)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(block.Bytes), nil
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
