package totp

import (
	"crypto/ed25519"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ZenTenApp/meltify/internal/cliutil"
	"github.com/ZenTenApp/meltify/internal/termout"
	coretotp "github.com/ZenTenApp/meltify/internal/totp"
	"golang.org/x/crypto/ssh"
)

const testPassphrase = "test-passphrase"

func writeEncryptedKey(t *testing.T, dir string) string {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(ed25519.NewKeyFromSeed(seed), "", []byte(testPassphrase))
	if err != nil {
		t.Fatalf("marshal SSH key: %v", err)
	}
	pemBytes := pem.EncodeToMemory(block)
	if pemBytes == nil {
		t.Fatal("PEM encode returned nil")
	}
	path := filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return path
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

func TestExecuteJSONParity(t *testing.T) {
	path := writeEncryptedKey(t, t.TempDir())
	info := cliutil.VersionInfo{Version: "test", Commit: "none", Date: "unknown"}

	var runErr error
	out := captureStdout(t, func() {
		runErr = Execute([]string{
			path,
			"--url", "https://github.com",
			"--account", "alice",
			"--passphrase", testPassphrase,
			"--at", "1700000000",
			"--json",
		}, strings.NewReader(""), info)
	})
	if runErr != nil {
		t.Fatalf("Execute: %v", runErr)
	}
	if !strings.Contains(out, `"code":"332982"`) {
		t.Fatalf("stdout missing parity code: %s", out)
	}
}

func TestExecuteRejectsBothTargetsBeforeKey(t *testing.T) {
	t.Parallel()
	info := cliutil.VersionInfo{Version: "test", Commit: "none", Date: "unknown"}
	err := Execute([]string{"--url", "https://example.com", "--label", "example", "/no/such/key"}, strings.NewReader(""), info)
	if err == nil || !strings.Contains(err.Error(), "exactly one of url or label") {
		t.Fatalf("error = %v", err)
	}
}

func TestRunWithOptionsJSONParity(t *testing.T) {
	path := writeEncryptedKey(t, t.TempDir())

	var runErr error
	out := captureStdout(t, func() {
		runErr = runWithOptions(options{
			keyPath:    path,
			passphrase: testPassphrase,
			rawURL:     "https://github.com",
			account:    "alice",
			algorithm:  coretotp.AlgorithmSHA1,
			digits:     6,
			period:     60,
			at:         1700000000,
			atSet:      true,
			json:       true,
		})
	})
	if runErr != nil {
		t.Fatalf("runWithOptions: %v", runErr)
	}

	want := `{"source":"https://github.com","issuer":"github.com","account":"alice","secretHex":"afdb46d36b59bc9528c8353d2d2cebfb73c6c5b2","secretBase32":"V7NUNU3LLG6JKKGIGU6S2LHL7NZ4NRNS","uri":"otpauth://totp/?secret=V7NUNU3LLG6JKKGIGU6S2LHL7NZ4NRNS&algorithm=SHA1&digits=6&period=60","algorithm":"SHA1","digits":6,"period":60,"code":"332982"}
`
	if out != want {
		t.Fatalf("stdout = %s\nwant = %s", out, want)
	}
}

func TestRenderText(t *testing.T) {
	t.Parallel()
	result := &coretotp.Result{
		Target:       coretotp.Target{Source: "https://github.com", Issuer: "github.com", Account: "alice"},
		SecretBase32: "V7NUNU3LLG6JKKGIGU6S2LHL7NZ4NRNS",
		URI:          "otpauth://totp/?secret=V7NUNU3LLG6JKKGIGU6S2LHL7NZ4NRNS&algorithm=SHA1&digits=6&period=60",
		Algorithm:    "SHA1",
		Digits:       6,
		Period:       60,
		Code:         "332982",
	}

	out := captureStdout(t, func() {
		renderText(termout.New(), result)
	})

	want := "\n" +
		"-----BEGIN TOTP SECRET (BASE32)-----\n" +
		"V7NUNU3LLG6JKKGIGU6S2LHL7NZ4NRNS\n" +
		"-----END TOTP SECRET (BASE32)-----\n" +
		"\n" +
		"-----BEGIN OTPAUTH URI-----\n" +
		"otpauth://totp/?secret=V7NUNU3LLG6JKKGIGU6S2LHL7NZ4NRNS&algorithm=SHA1&digits=6&period=60\n" +
		"-----END OTPAUTH URI-----\n" +
		"\n" +
		"-----BEGIN TOTP DETAILS-----\n" +
		"source:https://github.com\n" +
		"issuer:github.com\n" +
		"account:alice\n" +
		"algorithm:SHA1\n" +
		"digits:6\n" +
		"period:60\n" +
		"code:332982\n" +
		"-----END TOTP DETAILS-----\n" +
		"\n"
	if out != want {
		t.Fatalf("stdout = %q, want %q", out, want)
	}
}

func TestSubaccountChangesDerivedSecret(t *testing.T) {
	path := writeEncryptedKey(t, t.TempDir())

	base, err := loadSeed(path, strings.NewReader(""), testPassphrase, true, "")
	if err != nil {
		t.Fatalf("loadSeed: %v", err)
	}
	sub, err := loadSeed(path, strings.NewReader(""), testPassphrase, true, "work")
	if err != nil {
		t.Fatalf("loadSeed subaccount: %v", err)
	}
	if string(base) == string(sub) {
		t.Fatal("subaccount did not change the seed")
	}

	baseMaterial, err := totpKeyMaterial(base)
	if err != nil {
		t.Fatalf("totpKeyMaterial base: %v", err)
	}
	subMaterial, err := totpKeyMaterial(sub)
	if err != nil {
		t.Fatalf("totpKeyMaterial subaccount: %v", err)
	}
	if string(baseMaterial) == string(subMaterial) {
		t.Fatal("subaccount did not change the key material")
	}
}

func TestResolvePassphraseUsesEnvironment(t *testing.T) {
	t.Setenv("MELTIFY_PASSPHRASE", "from-env")
	got, err := resolvePassphrase("key", "", false)
	if err != nil {
		t.Fatalf("resolvePassphrase: %v", err)
	}
	if string(got) != "from-env" {
		t.Fatalf("passphrase = %q", got)
	}
}

func TestResolvePassphraseRejectsExplicitEmpty(t *testing.T) {
	t.Setenv("MELTIFY_PASSPHRASE", "from-env")
	if _, err := resolvePassphrase("key", "", true); err == nil {
		t.Fatal("explicit empty --passphrase succeeded")
	}
}

func TestResolvePassphraseRejectsEmptyEnvironment(t *testing.T) {
	t.Setenv("MELTIFY_PASSPHRASE", "")
	if _, err := resolvePassphrase("key", "", false); err == nil {
		t.Fatal("empty MELTIFY_PASSPHRASE succeeded")
	}
}

func TestResolveTimeMs(t *testing.T) {
	t.Parallel()
	got, err := resolveTimeMs(1700000000, true)
	if err != nil {
		t.Fatalf("resolveTimeMs: %v", err)
	}
	if got != 1700000000000 {
		t.Fatalf("timeMs = %d", got)
	}
	if _, err := resolveTimeMs(-1, true); err == nil {
		t.Fatal("negative --at succeeded")
	}
}
