package multisig

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/ZenTenApp/meltify/internal/cliutil"
	"github.com/ZenTenApp/meltify/internal/derive"
)

func TestPrintPolicyBlockMatchesGolden(t *testing.T) {
	opts := &options{scriptType: "native", required: 1}

	out := captureStdout(t, func() {
		if err := printPolicyBlock(derive.GoldenMnemonic24, derive.BitcoinMultisigNativeSegwitP2WSH, "npub1", opts); err != nil {
			t.Errorf("printPolicyBlock: %v", err)
		}
	})

	xpub := derive.GoldenBitcoinMultisigNativeXpub
	fingerprint := derive.GoldenBitcoinMasterFingerprint
	want := "===== BITCOIN =====\n" +
		"Policy Type: Multi Signature HD\n" +
		"Cosigners: 1\n" +
		"M of N: 1 /1\n" +
		"Script Type: Native Segwit (P2WSH)\n" +
		"Descriptor: wsh(sortedmulti(1,[" + fingerprint + "/48'/0'/0'/2']" + xpub + "/0/*))\n" +
		"Type: Software wallet\n" +
		"Label: npub1\n" +
		"Master fingerprint: " + fingerprint + "\n" +
		"Derivation: m/48'/0'/0'/2'\n" +
		"xpub: " + xpub + "\n" +
		"===== BITCOIN =====\n"

	if out != want {
		t.Fatalf("stdout = %q, want %q", out, want)
	}
}

func TestPrintPolicyBlockLegacyAndNestedScriptTypes(t *testing.T) {
	tests := []struct {
		name       string
		scriptType derive.BitcoinMultisigScriptType
		scriptText string
		derivation string
		descriptor string
	}{
		{
			name:       "legacy",
			scriptType: derive.BitcoinMultisigLegacyP2SH,
			scriptText: "Script Type: Legacy (P2SH)",
			derivation: "Derivation: m/48'/0'/0'/0'",
			descriptor: "Descriptor: sh(sortedmulti(1,[" + derive.GoldenBitcoinMasterFingerprint + "/48'/0'/0'/0']" +
				derive.GoldenBitcoinMultisigLegacyXpub + "/0/*))",
		},
		{
			name:       "nested",
			scriptType: derive.BitcoinMultisigNestedSegwitP2SHP2WSH,
			scriptText: "Script Type: Nested Segwit (P2SH-P2WSH)",
			derivation: "Derivation: m/48'/0'/0'/1'",
			descriptor: "Descriptor: sh(wsh(sortedmulti(1,[" + derive.GoldenBitcoinMasterFingerprint + "/48'/0'/0'/1']" +
				derive.GoldenBitcoinMultisigNestedXpub + "/0/*)))",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			opts := &options{scriptType: test.name, required: 1}
			out := captureStdout(t, func() {
				if err := printPolicyBlock(derive.GoldenMnemonic24, test.scriptType, "cold", opts); err != nil {
					t.Errorf("printPolicyBlock: %v", err)
				}
			})
			for _, want := range []string{test.scriptText, test.derivation, test.descriptor} {
				if !strings.Contains(out, want+"\n") {
					t.Fatalf("stdout missing %q:\n%s", want, out)
				}
			}
		})
	}
}

func TestPrintPolicyBlockSlip132(t *testing.T) {
	opts := &options{scriptType: "native", required: 1, slip132: true}
	out := captureStdout(t, func() {
		if err := printPolicyBlock(derive.GoldenMnemonic24, derive.BitcoinMultisigNativeSegwitP2WSH, "cold", opts); err != nil {
			t.Errorf("printPolicyBlock: %v", err)
		}
	})

	if !strings.Contains(out, "\nxpub: "+derive.GoldenBitcoinMultisigNativeZpub+"\n") {
		t.Fatalf("stdout missing the SLIP-0132 zpub:\n%s", out)
	}
	// The descriptor always stays on the standard xpub regardless of --slip132.
	if !strings.Contains(out, derive.GoldenBitcoinMultisigNativeXpub+"/0/*") {
		t.Fatalf("descriptor missing the standard xpub:\n%s", out)
	}
}

func TestPrintPolicyBlockWithCosigners(t *testing.T) {
	opts := &options{
		scriptType: "native",
		required:   2,
		cosigners:  []string{derive.GoldenBitcoinMultisigNestedXpub},
	}
	out := captureStdout(t, func() {
		if err := printPolicyBlock(derive.GoldenMnemonic24, derive.BitcoinMultisigNativeSegwitP2WSH, "cold", opts); err != nil {
			t.Errorf("printPolicyBlock: %v", err)
		}
	})

	for _, want := range []string{"Cosigners: 2", "M of N: 2 /2", "sortedmulti(2,", derive.GoldenBitcoinMultisigNestedXpub + "/0/*)"} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q:\n%s", want, out)
		}
	}
}

func TestPrintPolicyBlockRejectsTooFewCosigners(t *testing.T) {
	opts := &options{scriptType: "native", required: 2}
	err := printPolicyBlock(derive.GoldenMnemonic24, derive.BitcoinMultisigNativeSegwitP2WSH, "cold", opts)
	if err == nil {
		t.Fatal("2-of-1 succeeded")
	}
	if !strings.Contains(err.Error(), "could not build multisig descriptor") {
		t.Fatalf("error = %v", err)
	}
}

func TestPrintPolicyBlockRejectsZeroRequired(t *testing.T) {
	opts := &options{scriptType: "native", required: 0}
	if err := printPolicyBlock(derive.GoldenMnemonic24, derive.BitcoinMultisigNativeSegwitP2WSH, "cold", opts); err == nil {
		t.Fatal("zero required signatures succeeded")
	}
}

func TestPolicyDescriptorRejectsNilKeys(t *testing.T) {
	t.Parallel()
	if _, err := policyDescriptor(derive.BitcoinMultisigNativeSegwitP2WSH, "3e1f3ae0", nil, &options{required: 1}); err == nil {
		t.Fatal("nil keys succeeded")
	}
}

func TestKeystoreLabelDefaultsToNpubFingerprint(t *testing.T) {
	t.Parallel()
	got, err := keystoreLabel("", derive.GoldenMnemonic24, "")
	if err != nil {
		t.Fatalf("keystoreLabel: %v", err)
	}
	if want := "npub7a8d"; got != want {
		t.Fatalf("label = %q, want %q", got, want)
	}
	if !strings.HasPrefix(derive.GoldenPubHex, strings.TrimPrefix(got, "npub")) {
		t.Fatalf("label %q is not the npub fingerprint prefix", got)
	}
	if len(got) > 16 {
		t.Fatalf("label %q exceeds Sparrow's 16-character limit", got)
	}
}

func TestNpubFingerprintLabel(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		pubKeyHex string
		want      string
	}{
		{name: "golden pubkey", pubKeyHex: derive.GoldenPubHex, want: "npub7a8d"},
		{name: "exactly four", pubKeyHex: "7a8d", want: "npub7a8d"},
		{name: "shorter than four", pubKeyHex: "ab", want: "npubab"},
		{name: "empty", pubKeyHex: "", want: "npub"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if got := npubFingerprintLabel(test.pubKeyHex); got != test.want {
				t.Fatalf("npubFingerprintLabel(%q) = %q, want %q", test.pubKeyHex, got, test.want)
			}
		})
	}
}

func TestKeystoreLabelUsesFlag(t *testing.T) {
	t.Parallel()
	got, err := keystoreLabel("  cold-storage  ", derive.GoldenMnemonic24, "")
	if err != nil {
		t.Fatalf("keystoreLabel: %v", err)
	}
	if got != "cold-storage" {
		t.Fatalf("label = %q, want %q", got, "cold-storage")
	}
}

func TestRunWithOptionsRejectsInvalidScriptType(t *testing.T) {
	t.Parallel()
	err := runWithOptions(&options{keyPath: "-", scriptType: "bogus", required: 1}, strings.NewReader(""))
	if err == nil {
		t.Fatal("invalid script type succeeded")
	}
	if !strings.Contains(err.Error(), "unknown script type") {
		t.Fatalf("error = %v", err)
	}
}

func TestExecuteMissingKey(t *testing.T) {
	t.Parallel()
	info := cliutil.VersionInfo{Version: "test", Commit: "none", Date: "unknown"}
	err := Execute([]string{"/no/such/key"}, strings.NewReader(""), info)
	if err == nil {
		t.Fatal("missing key succeeded")
	}
	if !strings.Contains(err.Error(), "could not load SSH key") {
		t.Fatalf("error = %v", err)
	}
}

func TestExecuteScriptTypeFlagIsParsed(t *testing.T) {
	t.Parallel()
	info := cliutil.VersionInfo{Version: "test", Commit: "none", Date: "unknown"}
	// The script type is validated before the key is loaded, so a bogus value
	// fails without touching the filesystem.
	err := Execute([]string{"/no/such/key", "--script-type", "bogus"}, strings.NewReader(""), info)
	if err == nil {
		t.Fatal("bogus script type succeeded")
	}
	if !strings.Contains(err.Error(), "unknown script type") {
		t.Fatalf("error = %v", err)
	}
}

func TestPrintAddressBlocks(t *testing.T) {

	set := &derive.BitcoinMultisigAddressSet{
		Receive: []string{"bc1qreceive0", "bc1qreceive1"},
		Change:  []string{"bc1qchange0"},
	}

	out := captureStdout(t, func() { printAddressBlocks(set) })

	want := "===== RECEIVE ADDRESSES =====\n" +
		"0: bc1qreceive0\n" +
		"1: bc1qreceive1\n" +
		"===== RECEIVE ADDRESSES =====\n" +
		"\n" +
		"===== CHANGE ADDRESSES =====\n" +
		"0: bc1qchange0\n" +
		"===== CHANGE ADDRESSES =====\n"

	if out != want {
		t.Fatalf("stdout = %q, want %q", out, want)
	}
}

func TestPrintAddressBlocksIgnoresNilSet(t *testing.T) {
	if out := captureStdout(t, func() { printAddressBlocks(nil) }); out != "" {
		t.Fatalf("stdout = %q, want empty", out)
	}
}

func TestMultisigAddressesUsesCosigners(t *testing.T) {
	t.Parallel()

	opts := &options{required: 1, scriptType: "native"}
	single, err := multisigAddresses(derive.GoldenMnemonic24, derive.BitcoinMultisigNativeSegwitP2WSH, opts)
	if err != nil {
		t.Fatalf("multisigAddresses: %v", err)
	}
	if len(single.Receive) != addressCount || len(single.Change) != addressCount {
		t.Fatalf("counts = %d/%d, want %d/%d", len(single.Receive), len(single.Change), addressCount, addressCount)
	}

	keys, err := derive.BitcoinMultisigAccount(derive.GoldenMnemonic24, "", derive.BitcoinMultisigNestedSegwitP2SHP2WSH)
	if err != nil {
		t.Fatalf("BitcoinMultisigAccount: %v", err)
	}
	opts.required = 2
	opts.cosigners = []string{keys.StandardPublicKey}
	twoOfTwo, err := multisigAddresses(derive.GoldenMnemonic24, derive.BitcoinMultisigNativeSegwitP2WSH, opts)
	if err != nil {
		t.Fatalf("multisigAddresses with cosigner: %v", err)
	}
	if twoOfTwo.Receive[0] == single.Receive[0] {
		t.Fatalf("2-of-2 receive[0] equals 1-of-1 address %q", twoOfTwo.Receive[0])
	}
}

func TestExecuteRejectsInvalidCosignerBeforeKeyLoad(t *testing.T) {
	t.Parallel()
	info := cliutil.VersionInfo{Version: "test", Commit: "none", Date: "unknown"}
	err := Execute([]string{"/no/such/key", "--cosigner-xpub", "not-an-xpub"}, strings.NewReader(""), info)
	if err == nil {
		t.Fatal("invalid cosigner xpub succeeded")
	}
	if !strings.Contains(err.Error(), "could not parse --cosigner-xpub 1") {
		t.Fatalf("error = %v", err)
	}
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	original := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	fn()
	if closeErr := w.Close(); closeErr != nil {
		t.Fatalf("close pipe writer: %v", closeErr)
	}
	os.Stdout = original

	data, readErr := io.ReadAll(r)
	if readErr != nil {
		t.Fatalf("read pipe: %v", readErr)
	}
	return string(data)
}

// TestBIP39PassphraseMovesFingerprintXpubAndLabelTogether locks the invariant
// that must hold for a passphrase run: the master fingerprint, the account
// xpub, the descriptor, and the default label all describe the same master
// seed. A mismatch would produce a policy block that imports into a wallet as a
// different account than the addresses printed below it.
func TestBIP39PassphraseMovesFingerprintXpubAndLabelTogether(t *testing.T) {
	// captureStdout replaces os.Stdout, so this test must not run in parallel
	// with other tests in the package.
	opts := &options{scriptType: "native", required: 1, bip39Passphrase: derive.GoldenBIP39Passphrase}

	label, err := keystoreLabel("", derive.GoldenMnemonic24, opts.bip39Passphrase)
	if err != nil {
		t.Fatalf("keystoreLabel: %v", err)
	}
	if want := "npub" + derive.GoldenBIP39PubHex[:npubFingerprintLen]; label != want {
		t.Fatalf("label = %q, want %q", label, want)
	}

	out := captureStdout(t, func() {
		if printErr := printPolicyBlock(derive.GoldenMnemonic24, derive.BitcoinMultisigNativeSegwitP2WSH, label, opts); printErr != nil {
			t.Errorf("printPolicyBlock: %v", printErr)
		}
	})

	for _, want := range []string{
		"Master fingerprint: " + derive.GoldenBIP39MFP,
		"xpub: " + derive.GoldenBIP39MultisigXpub,
		"[" + derive.GoldenBIP39MFP + "/48'/0'/0'/2']" + derive.GoldenBIP39MultisigXpub,
		"Label: " + label,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("policy block missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, derive.GoldenBitcoinMasterFingerprint) || strings.Contains(out, derive.GoldenBitcoinMultisigNativeXpub) {
		t.Error("policy block still carries no-passphrase material")
	}

	// The passphrase itself is a secret the block cannot restore without, so it
	// is printed — but outside the ===== BITCOIN ===== markers, which stay a
	// copy-pasteable wallet import.
	const blockEnd = "===== BITCOIN =====\n"
	if idx := strings.LastIndex(out, blockEnd); idx < 0 || !strings.Contains(out[idx:], derive.GoldenBIP39Passphrase) {
		t.Fatalf("passphrase not printed after the policy block:\n%s", out)
	}
	if strings.Contains(out[:strings.LastIndex(out, blockEnd)], derive.GoldenBIP39Passphrase) {
		t.Fatalf("passphrase printed inside the policy block:\n%s", out)
	}
}

// TestBIP39PassphraseRejectsEmptyFlag asserts a passphrase typo cannot silently
// mean "no passphrase".
func TestBIP39PassphraseRejectsEmptyFlag(t *testing.T) {
	t.Parallel()

	cmd := newRootCommand(strings.NewReader(""), cliutil.VersionInfo{})
	if err := cmd.Flags().Set(cliutil.BIP39PassphraseFlag, ""); err != nil {
		t.Fatalf("set flag: %v", err)
	}
	if err := cliutil.ValidateBIP39Passphrase(cmd, ""); err == nil {
		t.Fatal("explicitly empty --bip39-passphrase succeeded")
	}
	fresh := newRootCommand(strings.NewReader(""), cliutil.VersionInfo{})
	if err := cliutil.ValidateBIP39Passphrase(fresh, ""); err != nil {
		t.Fatalf("unset flag rejected: %v", err)
	}
}
