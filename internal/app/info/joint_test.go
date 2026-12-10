package info

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/ZenTenApp/meltify/internal/cliutil"
	"github.com/ZenTenApp/meltify/internal/derive"
	"github.com/ZenTenApp/meltify/internal/sshkey"
)

func TestPrintJointReportUsesSharedSeed(t *testing.T) {
	t.Setenv("NO_COLOR", "1")

	const bobNpub = "npub1kxp3d6alkxx206jgnky6ufssgqwlwrm4ntetvyee5c87326lvh9q0xy0z6"
	sourceSeed := []byte{
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
		0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
		0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
	}
	key := ed25519.NewKeyFromSeed(sourceSeed)
	material := &sshkey.Material{Key: &key}

	mnemonic, err := derive.Mnemonic24(&key)
	if err != nil {
		t.Fatalf("Mnemonic24: %v", err)
	}
	sourceNostr, err := derive.NostrKeysFromMnemonic(mnemonic, "")
	if err != nil {
		t.Fatalf("NostrKeysFromMnemonic: %v", err)
	}
	sharedSeed, err := derive.JointSeed(sourceNostr.PrivKeyHex, bobNpub)
	if err != nil {
		t.Fatalf("JointSeed: %v", err)
	}
	sharedKey := ed25519.NewKeyFromSeed(sharedSeed)
	sharedMnemonic, err := derive.Mnemonic24(&sharedKey)
	if err != nil {
		t.Fatalf("Mnemonic24 shared: %v", err)
	}
	sharedNostr, err := derive.NostrKeysFromMnemonic(sharedMnemonic, "")
	if err != nil {
		t.Fatalf("NostrKeysFromMnemonic shared: %v", err)
	}
	keyBody, err := sshkey.UnencryptedOpenSSHEd25519KeyBody(sharedSeed)
	if err != nil {
		t.Fatalf("UnencryptedOpenSSHEd25519KeyBody: %v", err)
	}

	captured := captureStdout(func() {
		if printErr := printJointReport(material, "", bobNpub); printErr != nil {
			t.Errorf("printJointReport: %v", printErr)
		}
	})

	markers := []string{
		keyBody,
		hex.EncodeToString(sharedSeed),
		sharedMnemonic,
		sharedNostr.Nsec,
		sharedNostr.Npub,
		sharedNostr.PubKeyHex,
	}
	for _, marker := range markers {
		if !strings.Contains(captured, marker) {
			t.Errorf("output missing %q\nfull output:\n%s", marker, captured)
		}
	}
	if strings.Contains(captured, sourceNostr.Npub) {
		t.Error("shared report contains the source identity npub")
	}
	if strings.Contains(captured, "BIP39 PASSPHRASE") {
		t.Error("shared report printed a BIP39 passphrase block")
	}
}

func TestJointFlagShorthand(t *testing.T) {
	cmd := newRootCommand(strings.NewReader(""), cliutil.VersionInfo{})
	flag := cmd.Flags().ShorthandLookup("j")
	if flag == nil || flag.Name != "joint" {
		t.Fatalf("shorthand -j does not resolve to --joint")
	}
}
