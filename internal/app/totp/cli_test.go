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
	if !strings.Contains(out, `"code":"317157"`) {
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
			period:     30,
			at:         1700000000,
			atSet:      true,
			json:       true,
		})
	})
	if runErr != nil {
		t.Fatalf("runWithOptions: %v", runErr)
	}

	want := `{"source":"https://github.com","issuer":"github.com","account":"alice","secretHex":"87a8d843c264a790b61f17c2068a522d8a4fb721","secretBase32":"Q6UNQQ6CMSTZBNQ7C7BANCSSFWFE7NZB","uri":"otpauth://totp/github.com:alice?secret=Q6UNQQ6CMSTZBNQ7C7BANCSSFWFE7NZB&issuer=github.com&algorithm=SHA1&digits=6&period=30","algorithm":"SHA1","digits":6,"period":30,"code":"317157"}
`
	if out != want {
		t.Fatalf("stdout = %s\nwant = %s", out, want)
	}
}

func TestRenderText(t *testing.T) {
	t.Parallel()
	result := &coretotp.Result{
		Target:       coretotp.Target{Source: "https://github.com", Issuer: "github.com", Account: "alice"},
		SecretBase32: "Q6UNQQ6CMSTZBNQ7C7BANCSSFWFE7NZB",
		URI:          "otpauth://totp/github.com:alice?secret=Q6UNQQ6CMSTZBNQ7C7BANCSSFWFE7NZB&issuer=github.com&algorithm=SHA1&digits=6&period=30",
		Algorithm:    "SHA1",
		Digits:       6,
		Period:       30,
		Code:         "317157",
	}

	out := captureStdout(t, func() {
		renderText(termout.New(), result)
	})

	want := "\n" +
		"-----BEGIN TOTP SECRET (BASE32)-----\n" +
		"Q6UNQQ6CMSTZBNQ7C7BANCSSFWFE7NZB\n" +
		"-----END TOTP SECRET (BASE32)-----\n" +
		"\n" +
		"-----BEGIN OTPAUTH URI-----\n" +
		"otpauth://totp/github.com:alice?secret=Q6UNQQ6CMSTZBNQ7C7BANCSSFWFE7NZB&issuer=github.com&algorithm=SHA1&digits=6&period=30\n" +
		"-----END OTPAUTH URI-----\n" +
		"\n" +
		"-----BEGIN TOTP DETAILS-----\n" +
		"source:https://github.com\n" +
		"issuer:github.com\n" +
		"account:alice\n" +
		"algorithm:SHA1\n" +
		"digits:6\n" +
		"period:30\n" +
		"code:317157\n" +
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
