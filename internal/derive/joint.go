package derive

import (
	"bytes"
	"encoding/hex"
	"fmt"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/nbd-wtf/go-nostr/nip19"
)

const jointKeySize = 32

// DecodeNpub decodes a NIP-19 npub into its 32-byte x-only secp256k1 public key.
func DecodeNpub(npub string) ([]byte, error) {
	prefix, value, err := nip19.Decode(npub)
	if err != nil {
		return nil, fmt.Errorf("invalid npub: bad bech32 value or checksum: %w", err)
	}
	if prefix != "npub" {
		return nil, fmt.Errorf("invalid npub: expected a value with the npub prefix")
	}
	hexKey, ok := value.(string)
	if !ok {
		return nil, fmt.Errorf("invalid npub: bad bech32 payload")
	}
	key, err := hex.DecodeString(hexKey)
	if err != nil {
		return nil, fmt.Errorf("invalid npub: bad bech32 payload: %w", err)
	}
	if len(key) != jointKeySize {
		return nil, fmt.Errorf("invalid npub: expected 32 bytes, got %d", len(key))
	}
	return key, nil
}

// JointSeed derives the shared 32-byte seed for a joint identity.
//
// Each side multiplies its own Nostr secp256k1 secret by the other side's
// x-only public key lifted to even y (the BIP340 convention). Both products
// have the same x-coordinate, so both sides get the same seed. The result is
// not hashed.
func JointSeed(privKeyHex, npub string) ([]byte, error) {
	privBytes, err := hex.DecodeString(privKeyHex)
	if err != nil {
		return nil, fmt.Errorf("invalid secret key: expected 32 bytes of secp256k1 scalar: %w", err)
	}
	if len(privBytes) != jointKeySize {
		return nil, fmt.Errorf("invalid secret key: expected 32 bytes of secp256k1 scalar")
	}
	priv := secp256k1.PrivKeyFromBytes(privBytes)
	serialized := priv.Key.Bytes()
	if priv.Key.IsZeroBit() != 0 || !bytes.Equal(serialized[:], privBytes) {
		return nil, fmt.Errorf("invalid secret key: expected 32 bytes of secp256k1 scalar")
	}

	otherX, err := DecodeNpub(npub)
	if err != nil {
		return nil, err
	}
	compressed := make([]byte, secp256k1.PubKeyBytesLenCompressed)
	compressed[0] = secp256k1.PubKeyFormatCompressedEven
	copy(compressed[1:], otherX)
	otherPub, err := secp256k1.ParsePubKey(compressed)
	if err != nil {
		return nil, fmt.Errorf("invalid npub: not a secp256k1 public key: %w", err)
	}

	sharedX := secp256k1.GenerateSharedSecret(priv, otherPub)
	if len(sharedX) != jointKeySize {
		return nil, fmt.Errorf("invalid shared secret: expected 32 bytes, got %d", len(sharedX))
	}
	return sharedX, nil
}
