package info

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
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
	const (
		passphrase = "test-passphrase"
		kdfRounds  = 8
	)
	material := &sshkey.Material{
		Key:             &key,
		SourcePass:      []byte(passphrase),
		SourceKDFRounds: kdfRounds,
	}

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

	captured := captureStdout(func() {
		if printErr := printJointReport(material, "", bobNpub); printErr != nil {
			t.Errorf("printJointReport: %v", printErr)
		}
	})

	markers := []string{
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

	body := extractBlockBody(t, captured, "OPENSSH PRIVATE KEY")
	der, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		t.Fatalf("decode printed OpenSSH private key body: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: der})
	jointKey, err := sshkey.ParseEncryptedEd25519Key(pemBytes, []byte(passphrase))
	if err != nil {
		t.Fatalf("printed joint key does not open with the source passphrase: %v", err)
	}
	if !bytes.Equal(jointKey.Seed(), sharedSeed) {
		t.Fatal("printed joint key seed mismatch")
	}
	if _, err := sshkey.ParseEncryptedEd25519Key(pemBytes, []byte("wrong")); err == nil {
		t.Fatal("printed joint key opened with a wrong passphrase")
	}

	if strings.Contains(captured, sourceNostr.Npub) {
		t.Error("shared report contains the source identity npub")
	}
	if strings.Contains(captured, "BIP39 PASSPHRASE") {
		t.Error("shared report printed a BIP39 passphrase block")
	}
}

func TestPrintJointReportIsDeterministic(t *testing.T) {
	t.Setenv("NO_COLOR", "1")

	const bobNpub = "npub1kxp3d6alkxx206jgnky6ufssgqwlwrm4ntetvyee5c87326lvh9q0xy0z6"
	sourceSeed := []byte{
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
		0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
		0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
	}
	key := ed25519.NewKeyFromSeed(sourceSeed)
	material := &sshkey.Material{
		Key:             &key,
		SourcePass:      []byte("test-passphrase"),
		SourceKDFRounds: 8,
	}

	render := func() string {
		return captureStdout(func() {
			if err := printJointReport(material, "", bobNpub); err != nil {
				t.Fatalf("printJointReport: %v", err)
			}
		})
	}

	first, second := render(), render()
	if first != second {
		t.Errorf("joint report differs between runs\nfirst:\n%s\nsecond:\n%s", first, second)
	}
}

func TestPrintJointReportRequiresSourcePassphrase(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	material := &sshkey.Material{Key: &key}
	err := printJointReport(material, "", "npub1kxp3d6alkxx206jgnky6ufssgqwlwrm4ntetvyee5c87326lvh9q0xy0z6")
	if err == nil || !strings.Contains(err.Error(), "password-protected") {
		t.Fatalf("printJointReport without passphrase = %v, want password-protected error", err)
	}
}

func extractBlockBody(t *testing.T, output, label string) string {
	t.Helper()
	begin := "-----BEGIN " + label + "-----"
	end := "-----END " + label + "-----"
	lines := strings.Split(output, "\n")
	for i, line := range lines {
		if line != begin {
			continue
		}
		if i+1 < len(lines) && lines[i+1] != end {
			return lines[i+1]
		}
		t.Fatalf("empty %s block in output:\n%s", label, output)
	}
	t.Fatalf("missing %s block in output:\n%s", label, output)
	return ""
}

func TestJointFlagShorthand(t *testing.T) {
	cmd := newRootCommand(strings.NewReader(""), cliutil.VersionInfo{})
	flag := cmd.Flags().ShorthandLookup("j")
	if flag == nil || flag.Name != "joint" {
		t.Fatalf("shorthand -j does not resolve to --joint")
	}
}
