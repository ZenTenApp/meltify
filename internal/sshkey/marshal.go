package sshkey

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/ssh"
)

const (
	openSSHCheckBytesSize      = 4
	openSSHDefaultBcryptRounds = 16
	openSSHPEMBase64LineLength = 70
)

type openSSHPrivateKeyMarshalOptions struct {
	keyType       string
	publicKey     []byte
	privateKey    []byte
	publicKeyBlob []byte
	comment       string
	passphrase    []byte
	rounds        int
	random        io.Reader
	checkBytes    []byte
	salt          []byte
}

type openSSHPrivateKeyMarshalResult struct {
	DER        []byte
	PEM        []byte
	KeyBodyB64 string
}

// Mldsa44Ed25519MarshalOptions controls OpenSSH private-key marshalling for a
// composite ML-DSA-44 and Ed25519 key.
type Mldsa44Ed25519MarshalOptions struct {
	// MldsaSeed overrides the HKDF-derived ML-DSA-44 seed.
	MldsaSeed []byte
	// Comment is written into both the private block and the public key line.
	Comment string
	// Rounds is the bcrypt_pbkdf round count. Zero means the OpenSSH default,
	// 16; values below 1 are rejected.
	Rounds int
	// RNG supplies random bytes for check bytes and, when Salt is nil, the
	// bcrypt salt. Nil means crypto/rand.Reader.
	RNG io.Reader
	// CheckBytes fixes the repeated OpenSSH check value. Nil means random.
	CheckBytes []byte
	// Salt fixes the 16-byte bcrypt salt. Nil means random.
	Salt []byte
}

// Mldsa44Ed25519MarshaledKey is the result of marshalling a composite key.
type Mldsa44Ed25519MarshaledKey struct {
	PEM        []byte
	DER        []byte
	KeyBodyB64 string
	Key        *Mldsa44Ed25519Key
}

// MarshalOpenSSHMldsa44Ed25519Key builds a composite key from an Ed25519 seed
// and serializes it as an encrypted openssh-key-v1 private key with aes256-ctr
// and bcrypt_pbkdf.
func MarshalOpenSSHMldsa44Ed25519Key(seed, passphrase []byte, opts Mldsa44Ed25519MarshalOptions) (*Mldsa44Ed25519MarshaledKey, error) {
	key, err := BuildMldsa44Ed25519Key(seed, Mldsa44Ed25519Options{
		MldsaSeed: opts.MldsaSeed,
		Comment:   opts.Comment,
	})
	if err != nil {
		return nil, err
	}

	result, err := marshalOpenSSHPrivateKey(openSSHPrivateKeyMarshalOptions{
		keyType:       Mldsa44Ed25519Algorithm,
		publicKey:     key.PublicKey,
		privateKey:    key.PrivateKey,
		publicKeyBlob: key.PublicKeyBlob,
		comment:       opts.Comment,
		passphrase:    passphrase,
		rounds:        opts.Rounds,
		random:        opts.RNG,
		checkBytes:    opts.CheckBytes,
		salt:          opts.Salt,
	})
	if err != nil {
		return nil, err
	}

	return &Mldsa44Ed25519MarshaledKey{
		PEM:        result.PEM,
		DER:        result.DER,
		KeyBodyB64: result.KeyBodyB64,
		Key:        key,
	}, nil
}

func marshalOpenSSHPrivateKey(opts openSSHPrivateKeyMarshalOptions) (*openSSHPrivateKeyMarshalResult, error) {
	if len(opts.passphrase) == 0 {
		return nil, errors.New("passphrase must not be empty")
	}
	if opts.keyType == "" {
		return nil, errors.New("OpenSSH key type must not be empty")
	}
	if opts.rounds == 0 {
		opts.rounds = openSSHDefaultBcryptRounds
	}
	if opts.rounds < 1 {
		return nil, errors.New("OpenSSH bcrypt KDF rounds must be at least 1")
	}
	if opts.random == nil {
		opts.random = rand.Reader
	}

	check, err := openSSHCheckValue(opts.checkBytes, opts.random)
	if err != nil {
		return nil, err
	}

	privateBlock := struct {
		Check1     uint32
		Check2     uint32
		KeyType    string
		PublicKey  []byte
		PrivateKey []byte
		Comment    string
	}{
		Check1:     check,
		Check2:     check,
		KeyType:    opts.keyType,
		PublicKey:  opts.publicKey,
		PrivateKey: opts.privateKey,
		Comment:    opts.comment,
	}
	protected, kdfOptions, err := encryptOpenSSHPrivateKeyBlock(ssh.Marshal(privateBlock), opts.passphrase, opts.rounds, opts.salt, opts.random)
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt OpenSSH private key block: %w", err)
	}

	wrapped := openSSHEncryptedPrivateKeyWithKDF{
		CipherName:   "aes256-ctr",
		KdfName:      "bcrypt",
		KdfOpts:      string(kdfOptions),
		NumKeys:      1,
		PubKey:       opts.publicKeyBlob,
		PrivKeyBlock: protected,
	}
	der := append([]byte(openSSHPrivateKeyAuthMagic), ssh.Marshal(wrapped)...)

	return &openSSHPrivateKeyMarshalResult{
		DER:        der,
		PEM:        encodeOpenSSHPrivateKeyPEM(der),
		KeyBodyB64: base64.StdEncoding.EncodeToString(der),
	}, nil
}

func openSSHCheckValue(provided []byte, random io.Reader) (uint32, error) {
	checkBytes := provided
	if checkBytes == nil {
		checkBytes = make([]byte, openSSHCheckBytesSize)
		if _, err := io.ReadFull(random, checkBytes); err != nil {
			return 0, fmt.Errorf("failed to read OpenSSH check bytes: %w", err)
		}
	} else if len(checkBytes) != openSSHCheckBytesSize {
		return 0, fmt.Errorf("OpenSSH check bytes must be %d bytes, got %d", openSSHCheckBytesSize, len(checkBytes))
	}
	return binary.BigEndian.Uint32(checkBytes), nil
}

func encodeOpenSSHPrivateKeyPEM(der []byte) []byte {
	body := base64.StdEncoding.EncodeToString(der)
	var out strings.Builder
	out.WriteString("-----BEGIN OPENSSH PRIVATE KEY-----\n")
	for len(body) > openSSHPEMBase64LineLength {
		out.WriteString(body[:openSSHPEMBase64LineLength])
		out.WriteByte('\n')
		body = body[openSSHPEMBase64LineLength:]
	}
	if body != "" {
		out.WriteString(body)
		out.WriteByte('\n')
	}
	out.WriteString("-----END OPENSSH PRIVATE KEY-----\n")
	return []byte(out.String())
}
