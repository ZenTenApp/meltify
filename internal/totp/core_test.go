package totp

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/ZenTenApp/meltify/internal/derive"
)

func keyMaterialForSeed(t *testing.T, seed []byte) []byte {
	t.Helper()
	keys, err := derive.NostrKeysFromSeed(seed, "")
	if err != nil {
		t.Fatalf("NostrKeysFromSeed: %v", err)
	}
	privKey, err := hex.DecodeString(keys.PrivKeyHex)
	if err != nil {
		t.Fatalf("decode Nostr private key: %v", err)
	}
	material, err := KeyMaterialFromNostrPrivateKey(privKey)
	if err != nil {
		t.Fatalf("KeyMaterialFromNostrPrivateKey: %v", err)
	}
	return material
}

// TestParityVectors pins the seed -> NIP-06 key -> SHA256(priv)[0..20] ladder
// and the RFC 6238 codes. The vectors match test/totp.golden.test.ts in
// meltify-ts.
func TestParityVectors(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		identity   string
		wantPriv   string
		wantHex    string
		wantBase32 string
		wantCodes  map[int64]string
	}{
		{
			name:       "sequential seed",
			identity:   "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
			wantPriv:   "74c6055bb13b0cb84e323c6115b7c6837e6b8c563b8e027264b6ffcb6b5f16ab",
			wantHex:    "afdb46d36b59bc9528c8353d2d2cebfb73c6c5b2",
			wantBase32: "V7NUNU3LLG6JKKGIGU6S2LHL7NZ4NRNS",
			wantCodes: map[int64]string{
				59:         "761707",
				1700000000: "332982",
				1765400039: "066585",
				1765400040: "236294",
			},
		},
		{
			name:       "all-zero seed",
			identity:   strings.Repeat("00", 32),
			wantPriv:   "132f7c29e20fea96e9d11f221b0cf8a126d9f0966ed4963e1e00dae1d73ce855",
			wantHex:    "4392ee76e1b217eb5ee76cec8e0f242ff45d8823",
			wantBase32: "IOJO45XBWIL6WXXHNTWI4DZEF72F3CBD",
			wantCodes: map[int64]string{
				59:         "022454",
				1700000000: "389272",
				1765400039: "541820",
				1765400040: "239842",
			},
		},
		{
			name:       "all-ones seed",
			identity:   strings.Repeat("ff", 32),
			wantPriv:   "863306b76a1b235a69b2d32548027b3ace38d838ba9e642c6fa5b5d718a03b44",
			wantHex:    "3fc5fd45b46fcae7e78cca6d0a65900c5a1f4e51",
			wantBase32: "H7C72RNUN7FOPZ4MZJWQUZMQBRNB6TSR",
			wantCodes: map[int64]string{
				59:         "576519",
				1700000000: "004935",
				1765400039: "533094",
				1765400040: "741203",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			seed, err := hex.DecodeString(tc.identity)
			if err != nil {
				t.Fatalf("decode identity: %v", err)
			}
			keys, err := derive.NostrKeysFromSeed(seed, "")
			if err != nil {
				t.Fatalf("NostrKeysFromSeed: %v", err)
			}
			if keys.PrivKeyHex != tc.wantPriv {
				t.Errorf("nostr private key = %s, want %s", keys.PrivKeyHex, tc.wantPriv)
			}

			material := keyMaterialForSeed(t, seed)
			result, err := Generate(material, Request{
				URL:       "https://github.com",
				Account:   "alice",
				Algorithm: AlgorithmSHA1,
				Digits:    6,
				Period:    60,
				TimeMs:    1700000000 * 1000,
			})
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			if got := hex.EncodeToString(result.Secret); got != tc.wantHex {
				t.Errorf("secret hex = %s, want %s", got, tc.wantHex)
			}
			if result.SecretBase32 != tc.wantBase32 {
				t.Errorf("base32 = %s, want %s", result.SecretBase32, tc.wantBase32)
			}
			wantURI := "otpauth://totp/?secret=" + tc.wantBase32 + "&algorithm=SHA1&digits=6&period=60"
			if result.URI != wantURI {
				t.Errorf("uri = %s, want %s", result.URI, wantURI)
			}
			for at, want := range tc.wantCodes {
				got, codeErr := ComputeCode(result.Secret, AlgorithmSHA1, 6, 60, at*1000)
				if codeErr != nil {
					t.Fatalf("ComputeCode at %d: %v", at, codeErr)
				}
				if got != want {
					t.Errorf("code at %d = %s, want %s", at, got, want)
				}
			}
		})
	}
}

func TestTargetDoesNotChangeSecret(t *testing.T) {
	t.Parallel()
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	if err != nil {
		t.Fatalf("decode identity: %v", err)
	}
	material := keyMaterialForSeed(t, seed)

	request := func(req Request) *Result {
		t.Helper()
		req.Algorithm = AlgorithmSHA1
		req.Digits = 6
		req.Period = 60
		result, genErr := Generate(material, req)
		if genErr != nil {
			t.Fatalf("Generate: %v", genErr)
		}
		return result
	}
	byURL := request(Request{URL: "https://github.com", Account: "alice"})
	byLabel := request(Request{Label: "mail.example", Account: "bob"})

	if hex.EncodeToString(byURL.Secret) != hex.EncodeToString(byLabel.Secret) {
		t.Fatal("target changed the secret")
	}
	if byURL.URI != byLabel.URI {
		t.Fatalf("target changed the uri: %s != %s", byURL.URI, byLabel.URI)
	}
	if strings.Contains(byURL.URI, "issuer") || strings.Contains(byURL.URI, "totp/github.com") {
		t.Fatalf("uri carries a label or issuer: %s", byURL.URI)
	}
}

func TestRFC6238AppendixB(t *testing.T) {
	t.Parallel()

	secrets := map[string][]byte{
		AlgorithmSHA1:   []byte("12345678901234567890"),
		AlgorithmSHA256: []byte("12345678901234567890123456789012"),
		AlgorithmSHA512: []byte("1234567890123456789012345678901234567890123456789012345678901234"),
	}
	cases := []struct {
		timeMs int64
		codes  map[string]string
	}{
		{59 * 1000, map[string]string{AlgorithmSHA1: "94287082", AlgorithmSHA256: "46119246", AlgorithmSHA512: "90693936"}},
		{1111111109 * 1000, map[string]string{AlgorithmSHA1: "07081804", AlgorithmSHA256: "68084774", AlgorithmSHA512: "25091201"}},
		{1111111111 * 1000, map[string]string{AlgorithmSHA1: "14050471", AlgorithmSHA256: "67062674", AlgorithmSHA512: "99943326"}},
		{1234567890 * 1000, map[string]string{AlgorithmSHA1: "89005924", AlgorithmSHA256: "91819424", AlgorithmSHA512: "93441116"}},
		{2000000000 * 1000, map[string]string{AlgorithmSHA1: "69279037", AlgorithmSHA256: "90698825", AlgorithmSHA512: "38618901"}},
		{20000000000 * 1000, map[string]string{AlgorithmSHA1: "65353130", AlgorithmSHA256: "77737706", AlgorithmSHA512: "47863826"}},
	}

	for _, tc := range cases {
		for algorithm, want := range tc.codes {
			got, err := ComputeCode(secrets[algorithm], algorithm, 8, 30, tc.timeMs)
			if err != nil {
				t.Fatalf("%s at %d: %v", algorithm, tc.timeMs, err)
			}
			if got != want {
				t.Errorf("%s at %d = %s, want %s", algorithm, tc.timeMs, got, want)
			}
		}
	}
}

func TestCanonicalizeURL(t *testing.T) {
	t.Parallel()

	cases := []struct {
		input       string
		issuer      string
		account     string
		wantSource  string
		wantDefault string
	}{
		{" https://GitHub.com/login?x=1 ", "", "", "https://github.com", "github.com"},
		{"HTTPS://GitHub.com:443/a", "", "", "https://github.com", "github.com"},
		{"http://example.com:80/", "", "", "http://example.com", "example.com"},
		{"http://example.com:8080/", "", "", "http://example.com:8080", "example.com"},
		{"https://www.example.com/", "", "", "https://www.example.com", "example.com"},
		{"https://münich.example/", "", "", "https://xn--mnich-kva.example", "xn--mnich-kva.example"},
		{"http://[::1]:8080/x", "local", "alice", "http://[::1]:8080", "local"},
	}

	for _, tc := range cases {
		target, err := CanonicalizeTarget(tc.input, "", tc.issuer, tc.account)
		if err != nil {
			t.Fatalf("%q: %v", tc.input, err)
		}
		if target.Source != tc.wantSource {
			t.Errorf("%q source = %q, want %q", tc.input, target.Source, tc.wantSource)
		}
		if target.Issuer != tc.wantDefault {
			t.Errorf("%q issuer = %q, want %q", tc.input, target.Issuer, tc.wantDefault)
		}
	}
}

func TestNormalizeTextOrderAndControls(t *testing.T) {
	t.Parallel()

	// NFKC turns U+00A0 into a space, then trim removes it. Trimming before
	// NFKC would leave a non-empty label.
	got, err := NormalizeText("\u00A0mail.example\u00A0")
	if err != nil {
		t.Fatalf("NormalizeText: %v", err)
	}
	if got != "mail.example" {
		t.Fatalf("normalized = %q", got)
	}

	if _, err := NormalizeText("\uFEFF \t"); err == nil {
		t.Fatal("whitespace-only label succeeded")
	}
	if _, err := NormalizeText("bad\x00label"); err == nil {
		t.Fatal("NUL label succeeded")
	}
}

func TestValidation(t *testing.T) {
	t.Parallel()

	if _, err := DeriveSecret(make([]byte, 31)); err == nil || !strings.Contains(err.Error(), "expected 32 bytes of key material") {
		t.Fatalf("short key material error = %v", err)
	}
	if _, err := KeyMaterialFromNostrPrivateKey(make([]byte, 31)); err == nil || !strings.Contains(err.Error(), "expected a 32-byte nostr private key") {
		t.Fatalf("short nostr key error = %v", err)
	}
	if _, err := CanonicalizeTarget("https://example.com", "example", "", ""); err == nil {
		t.Fatal("both url and label succeeded")
	}
	if _, err := CanonicalizeTarget("", "", "", ""); err == nil {
		t.Fatal("neither url nor label succeeded")
	}
	if _, err := CanonicalizeTarget("ftp://example.com", "", "", ""); err == nil {
		t.Fatal("ftp URL succeeded")
	}
	if _, err := CanonicalizeTarget("https://user:pass@example.com", "", "", ""); err == nil {
		t.Fatal("userinfo URL succeeded")
	}
	if _, err := CanonicalizeTarget("https://example.com", "", "bad:issuer", ""); err == nil {
		t.Fatal("colon issuer succeeded")
	}
	if _, err := ComputeCode([]byte("secret"), "MD5", 6, 30, 0); err == nil {
		t.Fatal("invalid algorithm succeeded")
	}
	if _, err := ComputeCode([]byte("secret"), AlgorithmSHA1, 5, 30, 0); err == nil {
		t.Fatal("invalid digits succeeded")
	}
	if _, err := ComputeCode([]byte("secret"), AlgorithmSHA1, 6, 0, 0); err == nil {
		t.Fatal("zero period succeeded")
	}
	if _, err := ComputeCode(nil, AlgorithmSHA1, 6, 30, 0); err == nil {
		t.Fatal("empty secret succeeded")
	}
	if _, err := ComputeCode([]byte("secret"), AlgorithmSHA1, 10, 30, -1); err == nil {
		t.Fatal("negative time succeeded")
	}

	got, err := ComputeCode([]byte("12345678901234567890"), AlgorithmSHA1, 10, 30, 59*1000)
	if err != nil {
		t.Fatalf("10-digit code: %v", err)
	}
	if got != "1094287082" {
		t.Fatalf("10-digit code = %s, want 1094287082", got)
	}
}
