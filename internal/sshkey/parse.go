package sshkey

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/pem"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

const openSSHPrivateKeyBlockType = "OPENSSH PRIVATE KEY"

// OpenSSHEd25519Comment returns the comment stored inside a password-protected
// or unencrypted Ed25519 OpenSSH private key.
func OpenSSHEd25519Comment(keyBytes, passphrase []byte) (string, error) {
	block, _ := pem.Decode(keyBytes)
	if block == nil || block.Type != openSSHPrivateKeyBlockType {
		return "", errors.New("not an OpenSSH private key PEM block")
	}
	magic := []byte(openSSHPrivateKeyAuthMagic)
	if !bytes.HasPrefix(block.Bytes, magic) {
		return "", errors.New("missing openssh-key-v1 magic")
	}

	var outer openSSHEncryptedPrivateKeyWithKDF
	if err := ssh.Unmarshal(block.Bytes[len(magic):], &outer); err != nil {
		return "", fmt.Errorf("could not parse OpenSSH private key wrapper: %w", err)
	}
	if outer.NumKeys != 1 {
		return "", fmt.Errorf("expected 1 key in OpenSSH private key, got %d", outer.NumKeys)
	}

	privateBlock, err := decryptOpenSSHPrivateBlock(outer, passphrase)
	if err != nil {
		return "", err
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
	if err := ssh.Unmarshal(privateBlock, &inner); err != nil {
		return "", fmt.Errorf("could not parse OpenSSH private key block: %w", err)
	}
	if inner.Check1 != inner.Check2 {
		return "", errors.New("OpenSSH private key check bytes do not match")
	}
	if inner.KeyType != ssh.KeyAlgoED25519 {
		return "", fmt.Errorf("only Ed25519 SSH keys are supported (got %s)", inner.KeyType)
	}
	return inner.Comment, nil
}

type openSSHKDFOptions struct {
	Salt   []byte
	Rounds uint32
}

// parseOpenSSHKDFOptions validates and decodes the bcrypt KDF options stored in
// an encrypted OpenSSH private key.
func parseOpenSSHKDFOptions(kdfName, kdfOpts string) (openSSHKDFOptions, error) {
	if kdfName != "bcrypt" {
		return openSSHKDFOptions{}, fmt.Errorf("unsupported OpenSSH KDF %q", kdfName)
	}
	var opts openSSHKDFOptions
	if err := ssh.Unmarshal([]byte(kdfOpts), &opts); err != nil {
		return openSSHKDFOptions{}, fmt.Errorf("could not parse OpenSSH bcrypt options: %w", err)
	}
	if opts.Rounds < 1 {
		return openSSHKDFOptions{}, errors.New("OpenSSH bcrypt KDF rounds must be at least 1")
	}
	if uint64(opts.Rounds) > uint64(^uint(0)>>1) {
		return openSSHKDFOptions{}, errors.New("OpenSSH bcrypt KDF rounds exceed the supported range")
	}
	return opts, nil
}

// openSSHPrivateKeyKDFRounds returns the bcrypt_pbkdf round count of an
// encrypted OpenSSH private key. Unprotected keys are rejected.
func openSSHPrivateKeyKDFRounds(keyBytes []byte) (int, error) {
	block, _ := pem.Decode(keyBytes)
	if block == nil || block.Type != openSSHPrivateKeyBlockType {
		return 0, errors.New("not an OpenSSH private key PEM block")
	}
	magic := []byte(openSSHPrivateKeyAuthMagic)
	if !bytes.HasPrefix(block.Bytes, magic) {
		return 0, errors.New("missing openssh-key-v1 magic")
	}

	var outer openSSHEncryptedPrivateKeyWithKDF
	if err := ssh.Unmarshal(block.Bytes[len(magic):], &outer); err != nil {
		return 0, fmt.Errorf("could not parse OpenSSH private key wrapper: %w", err)
	}
	if outer.CipherName == "none" {
		return 0, errKeyNotPasswordProtected
	}
	opts, err := parseOpenSSHKDFOptions(outer.KdfName, outer.KdfOpts)
	if err != nil {
		return 0, fmt.Errorf("could not read OpenSSH KDF options: %w", err)
	}
	return int(opts.Rounds), nil
}

func decryptOpenSSHPrivateBlock(outer openSSHEncryptedPrivateKeyWithKDF, passphrase []byte) ([]byte, error) {
	switch outer.CipherName {
	case "none":
		return outer.PrivKeyBlock, nil
	case "aes256-ctr":
		if len(passphrase) == 0 {
			return nil, errors.New("passphrase is required")
		}

		kdfOptions, err := parseOpenSSHKDFOptions(outer.KdfName, outer.KdfOpts)
		if err != nil {
			return nil, err
		}
		k, err := bcryptPBKDFKey(passphrase, kdfOptions.Salt, int(kdfOptions.Rounds), openSSHPrivateKeyCipherKeySize+aes.BlockSize)
		if err != nil {
			return nil, fmt.Errorf("could not derive OpenSSH private key encryption key: %w", err)
		}
		block, err := aes.NewCipher(k[:openSSHPrivateKeyCipherKeySize])
		if err != nil {
			return nil, fmt.Errorf("could not create OpenSSH private-key cipher: %w", err)
		}
		plain := make([]byte, len(outer.PrivKeyBlock))
		cipher.NewCTR(block, k[openSSHPrivateKeyCipherKeySize:]).XORKeyStream(plain, outer.PrivKeyBlock)
		return plain, nil
	default:
		return nil, fmt.Errorf("unsupported OpenSSH cipher %q", outer.CipherName)
	}
}
