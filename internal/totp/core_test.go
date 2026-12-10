package totp

import (
	"encoding/hex"
	"strings"
	"testing"
)

func paritySeed() []byte {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	return seed
}

func TestParityVectors(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		url         string
		label       string
		issuer      string
		account     string
		wantSource  string
		wantIssuer  string
		wantAccount string
		wantHex     string
		wantBase32  string
		wantURI     string
		wantCode    string
	}{
		{
			name:        "url github",
			url:         "https://github.com",
			account:     "alice",
			wantSource:  "https://github.com",
			wantIssuer:  "github.com",
			wantAccount: "alice",
			wantHex:     "87a8d843c264a790b61f17c2068a522d8a4fb721",
			wantBase32:  "Q6UNQQ6CMSTZBNQ7C7BANCSSFWFE7NZB",
			wantURI:     "otpauth://totp/github.com:alice?secret=Q6UNQQ6CMSTZBNQ7C7BANCSSFWFE7NZB&issuer=github.com&algorithm=SHA1&digits=6&period=30",
			wantCode:    "317157",
		},
		{
			name:        "label",
			label:       "mail.example",
			wantSource:  "mail.example",
			wantIssuer:  "mail.example",
			wantAccount: "mail.example",
			wantHex:     "0df54a37af5413f1d23354593815e44b8fc61508",
			wantBase32:  "BX2UUN5PKQJ7DURTKRMTQFPEJOH4MFII",
			wantURI:     "otpauth://totp/mail.example:mail.example?secret=BX2UUN5PKQJ7DURTKRMTQFPEJOH4MFII&issuer=mail.example&algorithm=SHA1&digits=6&period=30",
			wantCode:    "446273",
		},
		{
			name:        "url port and unicode",
			url:         "http://www.example.com:8080/x",
			issuer:      "My Bank",
			account:     "Jöhn Döe",
			wantSource:  "http://www.example.com:8080",
			wantIssuer:  "My Bank",
			wantAccount: "Jöhn Döe",
			wantHex:     "f5bd78d15cb5873420c74ac8ef9086f7844be5a6",
			wantBase32:  "6W6XRUK4WWDTIIGHJLEO7EEG66CEXZNG",
			wantURI:     "otpauth://totp/My%20Bank:J%C3%B6hn%20D%C3%B6e?secret=6W6XRUK4WWDTIIGHJLEO7EEG66CEXZNG&issuer=My+Bank&algorithm=SHA1&digits=6&period=30",
			wantCode:    "836990",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			result, err := Generate(paritySeed(), Request{
				URL:       tc.url,
				Label:     tc.label,
				Issuer:    tc.issuer,
				Account:   tc.account,
				Algorithm: AlgorithmSHA1,
				Digits:    6,
				Period:    30,
				TimeMs:    1700000000000,
			})
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			if result.Source != tc.wantSource {
				t.Errorf("source = %q, want %q", result.Source, tc.wantSource)
			}
			if result.Issuer != tc.wantIssuer {
				t.Errorf("issuer = %q, want %q", result.Issuer, tc.wantIssuer)
			}
			if result.Account != tc.wantAccount {
				t.Errorf("account = %q, want %q", result.Account, tc.wantAccount)
			}
			if got := hex.EncodeToString(result.Secret); got != tc.wantHex {
				t.Errorf("secret hex = %s, want %s", got, tc.wantHex)
			}
			if result.SecretBase32 != tc.wantBase32 {
				t.Errorf("base32 = %s, want %s", result.SecretBase32, tc.wantBase32)
			}
			if result.URI != tc.wantURI {
				t.Errorf("uri = %s, want %s", result.URI, tc.wantURI)
			}
			if result.Code != tc.wantCode {
				t.Errorf("code = %s, want %s", result.Code, tc.wantCode)
			}
		})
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

	if _, err := DeriveSecret(make([]byte, 31), "a", "b", "c"); err == nil || !strings.Contains(err.Error(), "expected a 32-byte seed") {
		t.Fatalf("short seed error = %v", err)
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
