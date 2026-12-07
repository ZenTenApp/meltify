package derive

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/nbd-wtf/go-nostr/nip19"
	"golang.org/x/crypto/ssh"
)

const (
	jointAlicePrivate = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
	jointAliceNpub    = "npub1sjlh2c3x9w7kjsqg2ay080n2lff2uvt325vpan33ke34rn8l5jcqawh57m"
	jointBobPrivate   = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
	jointBobNpub      = "npub1kxp3d6alkxx206jgnky6ufssgqwlwrm4ntetvyee5c87326lvh9q0xy0z6"

	jointSeedHex      = "9090af9b38ecb1b5b831b87b1461d534f7657a2688b9068803a1f1daed5be3da"
	jointMnemonic24   = "mountain lyrics traffic impact slam suspect this damage kitchen perfect inspire hazard iron rug olive blame alley divorce trick together put pupil month excite"
	jointNsec         = "nsec132p63s4twju867kz7s7d7r5m8n8yjqm08yltfffg2pg2ffqcuccqy2f6vl"
	jointNpub         = "npub1l0exd0nxk39ddrm0ng0ps77zdr6e8lvsujzy8rrukxuvcmtrh6zs5xprl5"
	jointPubKeyHex    = "fbf266be66b44ad68f6f9a1e187bc268f593fd90e484438c7cb1b8cc6d63be85"
	jointFingerprint  = "SHA256:otGJM82mmU0sI6juriT1ehj9GirmI9aoq8qnKgeVewc"
	jointBitcoin      = "bc1qhye9sp2n9y8l96kcy9exf679mzy23x08csvem5"
	jointEthereum     = "0x83cf5580D07E3ecA31fc5EFb3d2DeF9D173F648c"
	jointPrivateBlock = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZWQyNTUxOQAAACApQA/otpXyhKlK1mB/rDSIBDb2N0QyvS25BsUMO1vrIAAAAKBKT0lOSk9JTgAAAAtzc2gtZWQyNTUxOQAAACApQA/otpXyhKlK1mB/rDSIBDb2N0QyvS25BsUMO1vrIAAAAECQkK+bOOyxtbgxuHsUYdU092V6Joi5BogDofHa7Vvj2ilAD+i2lfKEqUrWYH+sNIgENvY3RDK9LbkGxQw7W+sgAAAAFm1lbHRpZnkgam9pbnQgaWRlbnRpdHkBAgMEBQYH"
)

func TestJointSeedVector(t *testing.T) {
	alice, err := JointSeed(jointAlicePrivate, jointBobNpub)
	if err != nil {
		t.Fatalf("JointSeed alice: %v", err)
	}
	bob, err := JointSeed(jointBobPrivate, jointAliceNpub)
	if err != nil {
		t.Fatalf("JointSeed bob: %v", err)
	}
	if hex.EncodeToString(alice) != jointSeedHex {
		t.Fatalf("alice seed = %s, want %s", hex.EncodeToString(alice), jointSeedHex)
	}
	if hex.EncodeToString(bob) != jointSeedHex {
		t.Fatalf("bob seed = %s, want %s", hex.EncodeToString(bob), jointSeedHex)
	}

	key := ed25519.NewKeyFromSeed(alice)
	mnemonic, err := Mnemonic24(&key)
	if err != nil {
		t.Fatalf("Mnemonic24: %v", err)
	}
	if mnemonic != jointMnemonic24 {
		t.Errorf("mnemonic = %s, want %s", mnemonic, jointMnemonic24)
	}
	nostrKeys, err := NostrKeysFromMnemonic(mnemonic, "")
	if err != nil {
		t.Fatalf("NostrKeysFromMnemonic: %v", err)
	}
	if nostrKeys.Nsec != jointNsec || nostrKeys.Npub != jointNpub || nostrKeys.PubKeyHex != jointPubKeyHex {
		t.Errorf("nostr keys = %+v", nostrKeys)
	}
	pub, err := ssh.NewPublicKey(key.Public())
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}
	if got := ssh.FingerprintSHA256(pub); got != jointFingerprint {
		t.Errorf("fingerprint = %s, want %s", got, jointFingerprint)
	}
	btc, err := BitcoinNativeSegwit(mnemonic, "")
	if err != nil {
		t.Fatalf("BitcoinNativeSegwit: %v", err)
	}
	if btc != jointBitcoin {
		t.Errorf("bitcoin = %s, want %s", btc, jointBitcoin)
	}
	eth, err := Ethereum(mnemonic, "")
	if err != nil {
		t.Fatalf("Ethereum: %v", err)
	}
	if eth != jointEthereum {
		t.Errorf("ethereum = %s, want %s", eth, jointEthereum)
	}
}

func TestJointSeedRejectsBadInput(t *testing.T) {
	if _, err := JointSeed(strings.Repeat("00", 32), jointBobNpub); err == nil {
		t.Error("zero secret key accepted")
	}
	if _, err := JointSeed(strings.Repeat("ff", 32), jointBobNpub); err == nil {
		t.Error("overflow secret key accepted")
	}
	if _, err := JointSeed(jointAlicePrivate, "nsec1invalid"); err == nil {
		t.Error("nsec accepted")
	}
	if _, err := JointSeed(jointAlicePrivate, jointAliceNpub[:len(jointAliceNpub)-1]); err == nil {
		t.Error("bad checksum accepted")
	}
	offCurve, err := nip19.EncodePublicKey(strings.Repeat("ff", 32))
	if err != nil {
		t.Fatalf("encode off-curve npub: %v", err)
	}
	if _, err := JointSeed(jointAlicePrivate, offCurve); err == nil {
		t.Error("off-curve npub accepted")
	}
}
