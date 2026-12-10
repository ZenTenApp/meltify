package sshkey

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
)

const sshStringLengthPrefixBytes = 4

// sshString encodes b as an SSH wire-format string: a big-endian uint32 length
// followed by the bytes.
func sshString(b []byte) []byte {
	out := make([]byte, sshStringLengthPrefixBytes+len(b))
	binary.BigEndian.PutUint32(out[:sshStringLengthPrefixBytes], uint32(len(b))) //nolint:gosec // SSH strings are length-prefixed by uint32.
	copy(out[sshStringLengthPrefixBytes:], b)
	return out
}

// sshStringUTF8 encodes s as an SSH wire-format string.
func sshStringUTF8(s string) []byte {
	return sshString([]byte(s))
}

// Fingerprint returns the OpenSSH SHA256 fingerprint of a public key blob.
func Fingerprint(publicKeyBlob []byte) string {
	sum := sha256.Sum256(publicKeyBlob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}
