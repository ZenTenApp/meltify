package sshkey

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"strings"

	mldsa44 "github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"golang.org/x/crypto/hkdf"
)

const (
	// Mldsa44Ed25519Algorithm is the OpenSSH key algorithm name for a composite
	// ML-DSA-44 and Ed25519 key.
	Mldsa44Ed25519Algorithm = "ssh-mldsa44-ed25519"

	// Mldsa44Ed25519DerivationInfo is the HKDF info string that binds a derived
	// ML-DSA-44 seed to this key type. Changing it changes every derived key.
	Mldsa44Ed25519DerivationInfo = "meltify/mldsa44-ed25519/v1"

	// Mldsa44SeedBytes is the FIPS 204 ML-DSA-44 seed size.
	Mldsa44SeedBytes = 32
	// Mldsa44PublicKeyBytes is the packed ML-DSA-44 public key size.
	Mldsa44PublicKeyBytes = 1312
	// Ed25519SeedBytes is the Ed25519 seed size.
	Ed25519SeedBytes = 32
	// Ed25519PublicKeyBytes is the Ed25519 public key size.
	Ed25519PublicKeyBytes = 32
	// Mldsa44Ed25519PrivateKeyBytes is mldsaSeed || ed25519Seed.
	Mldsa44Ed25519PrivateKeyBytes = 64
	// Mldsa44Ed25519PublicKeyBytes is mldsaPublicKey || ed25519PublicKey.
	Mldsa44Ed25519PublicKeyBytes = 1344
)

// Mldsa44Ed25519Key is a composite ML-DSA-44 and Ed25519 OpenSSH key.
type Mldsa44Ed25519Key struct {
	Ed25519Seed      []byte
	MldsaSeed        []byte
	Ed25519PublicKey []byte
	MldsaPublicKey   []byte
	PublicKey        []byte
	PrivateKey       []byte
	PublicKeyBlob    []byte
	PublicKeyLine    string
}

// Mldsa44Ed25519Options controls construction of a composite key.
type Mldsa44Ed25519Options struct {
	// MldsaSeed overrides the HKDF-derived ML-DSA-44 seed. Tests and interop
	// tools use it to supply a known FIPS 204 seed.
	MldsaSeed []byte
	// Comment is appended to the public key line. Surrounding whitespace is
	// trimmed; an empty comment leaves no trailing space.
	Comment string
}

// DeriveMldsa44Ed25519Seed derives the 32-byte ML-DSA-44 seed from an Ed25519
// seed with HKDF-SHA256 and a nil salt.
func DeriveMldsa44Ed25519Seed(ed25519Seed []byte) ([]byte, error) {
	if len(ed25519Seed) != Ed25519SeedBytes {
		return nil, fmt.Errorf("expected a %d-byte Ed25519 seed, got %d", Ed25519SeedBytes, len(ed25519Seed))
	}
	reader := hkdf.New(sha256.New, ed25519Seed, nil, []byte(Mldsa44Ed25519DerivationInfo))
	out := make([]byte, Mldsa44SeedBytes)
	if _, err := io.ReadFull(reader, out); err != nil {
		return nil, fmt.Errorf("could not derive ML-DSA-44 seed: %w", err)
	}
	return out, nil
}

// BuildMldsa44Ed25519Key builds a composite key from a 32-byte Ed25519 seed.
// The ML-DSA-44 half is derived from the Ed25519 seed unless opts.MldsaSeed is
// set. The function builds and marshals keys only; it does not sign.
func BuildMldsa44Ed25519Key(ed25519Seed []byte, opts Mldsa44Ed25519Options) (*Mldsa44Ed25519Key, error) {
	if len(ed25519Seed) != Ed25519SeedBytes {
		return nil, fmt.Errorf("expected a %d-byte Ed25519 seed, got %d", Ed25519SeedBytes, len(ed25519Seed))
	}

	var mldsaSeed []byte
	if opts.MldsaSeed != nil {
		if len(opts.MldsaSeed) != Mldsa44SeedBytes {
			return nil, fmt.Errorf("expected a %d-byte ML-DSA-44 seed, got %d", Mldsa44SeedBytes, len(opts.MldsaSeed))
		}
		mldsaSeed = append([]byte(nil), opts.MldsaSeed...)
	} else {
		derived, err := DeriveMldsa44Ed25519Seed(ed25519Seed)
		if err != nil {
			return nil, err
		}
		mldsaSeed = derived
	}

	var seed [Mldsa44SeedBytes]byte
	copy(seed[:], mldsaSeed)
	mldsaPublic, _ := mldsa44.NewKeyFromSeed(&seed)
	mldsaPublicKey := mldsaPublic.Bytes()
	if len(mldsaPublicKey) != Mldsa44PublicKeyBytes {
		return nil, fmt.Errorf("unexpected ML-DSA-44 public key length %d", len(mldsaPublicKey))
	}

	ed25519Private := ed25519.NewKeyFromSeed(ed25519Seed)
	ed25519PublicKey := append([]byte(nil), ed25519Private.Public().(ed25519.PublicKey)...)

	publicKey := make([]byte, 0, Mldsa44Ed25519PublicKeyBytes)
	publicKey = append(publicKey, mldsaPublicKey...)
	publicKey = append(publicKey, ed25519PublicKey...)

	privateKey := make([]byte, 0, Mldsa44Ed25519PrivateKeyBytes)
	privateKey = append(privateKey, mldsaSeed...)
	privateKey = append(privateKey, ed25519Seed...)

	publicKeyBlob := make([]byte, 0, sshStringLengthPrefixBytes+len(Mldsa44Ed25519Algorithm)+sshStringLengthPrefixBytes+len(publicKey))
	publicKeyBlob = append(publicKeyBlob, sshStringUTF8(Mldsa44Ed25519Algorithm)...)
	publicKeyBlob = append(publicKeyBlob, sshString(publicKey)...)

	publicKeyLine := Mldsa44Ed25519Algorithm + " " + base64.StdEncoding.EncodeToString(publicKeyBlob)
	if comment := strings.TrimSpace(opts.Comment); comment != "" {
		publicKeyLine += " " + comment
	}

	return &Mldsa44Ed25519Key{
		Ed25519Seed:      append([]byte(nil), ed25519Seed...),
		MldsaSeed:        append([]byte(nil), mldsaSeed...),
		Ed25519PublicKey: ed25519PublicKey,
		MldsaPublicKey:   append([]byte(nil), mldsaPublicKey...),
		PublicKey:        publicKey,
		PrivateKey:       privateKey,
		PublicKeyBlob:    publicKeyBlob,
		PublicKeyLine:    publicKeyLine,
	}, nil
}
