// Package totp derives deterministic RFC 6238 TOTP secrets and codes from an
// Ed25519 seed. It performs no I/O.
package totp

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // SHA1 is required by RFC 6238 and TOTP defaults.
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/text/unicode/norm"
)

const (
	// AlgorithmSHA1 is the default TOTP hash algorithm.
	AlgorithmSHA1 = "SHA1"
	// AlgorithmSHA256 is the SHA-256 TOTP hash algorithm.
	AlgorithmSHA256 = "SHA256"
	// AlgorithmSHA512 is the SHA-512 TOTP hash algorithm.
	AlgorithmSHA512 = "SHA512"

	// DefaultDigits is the default number of decimal code digits.
	DefaultDigits = 6
	// DefaultPeriod is the default time step in seconds.
	DefaultPeriod = 30

	// SecretLength is the HKDF output length in bytes. RFC 4226 recommends
	// 160 bits, which is also one Base32 group of 32 characters.
	SecretLength = 20

	seedSize       = 32
	offsetMask     = 0x0f
	truncationMask = 0x7f

	// KindURL marks a target canonicalized from a URL.
	KindURL = "url"
	// KindLabel marks a target canonicalized from a label.
	KindLabel = "label"

	versionLabel = "meltify-totp/v1"
)

// InputError is returned for every invalid TOTP input.
type InputError struct {
	Message string
}

// TotpInputError is an alias for InputError.
//
//nolint:revive // The alias keeps the documented error type name available.
type TotpInputError = InputError

func (e *InputError) Error() string {
	return "totp-input: " + e.Message
}

// Code returns the stable machine-readable error code.
func (e *InputError) Code() string {
	return "totp-input"
}

func inputErrorf(format string, args ...any) error {
	return &InputError{Message: fmt.Sprintf(format, args...)}
}

func wrapInputError(context string, err error) error {
	var inputErr *InputError
	if errors.As(err, &inputErr) {
		return inputErrorf("%s: %s", context, inputErr.Message)
	}
	return inputErrorf("%s: %v", context, err)
}

// Target is the canonical triple a secret is derived from.
type Target struct {
	Source  string
	Issuer  string
	Account string
	Kind    string
}

// Request contains the user-facing target and code options.
type Request struct {
	URL       string
	Label     string
	Issuer    string
	Account   string
	Algorithm string
	Digits    int
	Period    int
	TimeMs    int64
}

// Result contains all derived TOTP material for one request.
type Result struct {
	Target
	Secret       []byte
	SecretBase32 string
	URI          string
	Algorithm    string
	Digits       int
	Period       int
	TimeMs       int64
	Code         string
}

// Generate canonicalizes the target, derives the secret, and computes the code.
func Generate(seed []byte, req Request) (*Result, error) {
	algorithm, digits, period, err := normalizeCodeOptions(req.Algorithm, req.Digits, req.Period)
	if err != nil {
		return nil, err
	}
	if req.TimeMs < 0 {
		return nil, inputErrorf("timeMs must be finite and non-negative")
	}

	target, err := CanonicalizeTarget(req.URL, req.Label, req.Issuer, req.Account)
	if err != nil {
		return nil, err
	}
	secret, err := DeriveSecret(seed, target.Source, target.Issuer, target.Account)
	if err != nil {
		return nil, err
	}
	secretBase32 := EncodeSecret(secret)
	uri, err := BuildURI(target, secretBase32, algorithm, digits, period)
	if err != nil {
		return nil, err
	}
	code, err := ComputeCode(secret, algorithm, digits, period, req.TimeMs)
	if err != nil {
		return nil, err
	}

	return &Result{
		Target:       target,
		Secret:       secret,
		SecretBase32: secretBase32,
		URI:          uri,
		Algorithm:    algorithm,
		Digits:       digits,
		Period:       period,
		TimeMs:       req.TimeMs,
		Code:         code,
	}, nil
}

// DeriveSecret performs HKDF-SHA256 extract-then-expand on the 32-byte seed.
func DeriveSecret(seed []byte, source, issuer, account string) ([]byte, error) {
	if len(seed) != seedSize {
		return nil, inputErrorf("expected a 32-byte seed, got %d", len(seed))
	}

	info := versionLabel + "\x00" + source + "\x00" + issuer + "\x00" + account
	secret, err := hkdf.Key(sha256.New, seed, []byte(versionLabel), info, SecretLength)
	if err != nil {
		return nil, inputErrorf("could not derive secret: %v", err)
	}
	return secret, nil
}

// CanonicalizeTarget validates exactly one of rawURL or label and returns the
// canonical source|issuer|account triple.
func CanonicalizeTarget(rawURL, label, issuer, account string) (Target, error) {
	hasURL := rawURL != ""
	hasLabel := label != ""
	if hasURL == hasLabel {
		return Target{}, inputErrorf("provide exactly one of url or label")
	}

	var source, fallback, kind string
	if hasURL {
		var err error
		source, fallback, err = canonicalURL(rawURL)
		if err != nil {
			return Target{}, err
		}
		kind = KindURL
	} else {
		var err error
		source, err = normalizeText(label)
		if err != nil {
			return Target{}, wrapInputError("invalid label", err)
		}
		fallback = source
		kind = KindLabel
	}

	canonicalIssuer := fallback
	if issuer != "" {
		var err error
		canonicalIssuer, err = normalizeText(issuer)
		if err != nil {
			return Target{}, wrapInputError("invalid issuer", err)
		}
	}
	canonicalAccount := fallback
	if account != "" {
		var err error
		canonicalAccount, err = normalizeText(account)
		if err != nil {
			return Target{}, wrapInputError("invalid account", err)
		}
	}

	if strings.Contains(canonicalIssuer, ":") {
		return Target{}, inputErrorf("issuer must not contain a colon")
	}
	if strings.Contains(canonicalAccount, ":") {
		return Target{}, inputErrorf("account must not contain a colon")
	}

	return Target{
		Source:  source,
		Issuer:  canonicalIssuer,
		Account: canonicalAccount,
		Kind:    kind,
	}, nil
}

// NormalizeText applies NFKC, then the JavaScript trim set, then rejects an
// empty result or a C0/DEL control character.
func NormalizeText(s string) (string, error) {
	return normalizeText(s)
}

func normalizeText(s string) (string, error) {
	s = trimJS(norm.NFKC.String(s))
	if s == "" {
		return "", inputErrorf("must not be empty")
	}
	for _, r := range s {
		if r <= 0x1f || r == 0x7f {
			return "", inputErrorf("must not contain control characters")
		}
	}
	return s, nil
}

func canonicalURL(raw string) (string, string, error) {
	raw = trimJS(raw)
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", inputErrorf("invalid URL: %v", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", inputErrorf("URL scheme must be http or https")
	}
	if !u.IsAbs() || u.Host == "" || u.Opaque != "" {
		return "", "", inputErrorf("URL must be absolute")
	}
	if u.User != nil && (u.User.Username() != "" || hasNonEmptyPassword(u.User)) {
		return "", "", inputErrorf("URL must not contain a username or password")
	}

	hostname := strings.ToLower(u.Hostname())
	if hostname == "" {
		return "", "", inputErrorf("URL must have a hostname")
	}
	if net.ParseIP(hostname) == nil {
		ascii, idnaErr := idna.Lookup.ToASCII(hostname)
		if idnaErr != nil {
			return "", "", inputErrorf("invalid URL hostname: %v", idnaErr)
		}
		hostname = ascii
	}

	hostForURL := hostname
	if strings.Contains(hostname, ":") {
		hostForURL = "[" + hostname + "]"
	}

	port := u.Port()
	if port != "" {
		portNumber, atoiErr := strconv.Atoi(port)
		if atoiErr != nil || portNumber < 0 || portNumber > 65535 {
			return "", "", inputErrorf("invalid URL port")
		}
		if (scheme != "http" || portNumber != 80) && (scheme != "https" || portNumber != 443) {
			hostForURL += ":" + strconv.Itoa(portNumber)
		}
	}

	source := scheme + "://" + hostForURL
	fallback := strings.TrimPrefix(hostname, "www.")
	if strings.Contains(fallback, ":") {
		fallback = "[" + fallback + "]"
	}
	return source, fallback, nil
}

func hasNonEmptyPassword(user *url.Userinfo) bool {
	password, ok := user.Password()
	return ok && password != ""
}

// EncodeSecret encodes secret as uppercase RFC 4648 Base32 without padding.
func EncodeSecret(secret []byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)
}

// BuildURI builds the otpauth URI in the fixed parameter order.
func BuildURI(target Target, secretBase32, algorithm string, digits, period int) (string, error) {
	algorithm, digits, period, err := normalizeCodeOptions(algorithm, digits, period)
	if err != nil {
		return "", err
	}
	if secretBase32 == "" {
		return "", inputErrorf("secret must not be empty")
	}

	labelPath := encodeURIComponent(target.Issuer) + ":" + encodeURIComponent(target.Account)
	query := "secret=" + formEncode(secretBase32) +
		"&issuer=" + formEncode(target.Issuer) +
		"&algorithm=" + formEncode(algorithm) +
		"&digits=" + strconv.Itoa(digits) +
		"&period=" + strconv.Itoa(period)
	return "otpauth://totp/" + labelPath + "?" + query, nil
}

// ComputeCode returns the RFC 6238 code for timeMs.
func ComputeCode(secret []byte, algorithm string, digits, period int, timeMs int64) (string, error) {
	algorithm, digits, period, err := normalizeCodeOptions(algorithm, digits, period)
	if err != nil {
		return "", err
	}
	if len(secret) == 0 {
		return "", inputErrorf("secret must not be empty")
	}
	if timeMs < 0 {
		return "", inputErrorf("timeMs must be finite and non-negative")
	}

	counter := uint64(timeMs / 1000 / int64(period)) //nolint:gosec // timeMs is validated non-negative above.
	var message [8]byte
	binary.BigEndian.PutUint64(message[:], counter)

	mac := hmac.New(hashForAlgorithm(algorithm), secret)
	mac.Write(message[:]) //nolint:errcheck // hash.Hash Write never returns an error.
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & offsetMask
	binaryCode := uint64(sum[offset]&truncationMask)<<24 |
		uint64(sum[offset+1])<<16 |
		uint64(sum[offset+2])<<8 |
		uint64(sum[offset+3])

	modulus := uint64(1)
	for range digits {
		modulus *= 10
	}
	code := binaryCode % modulus

	text := strconv.FormatUint(code, 10)
	if len(text) < digits {
		text = strings.Repeat("0", digits-len(text)) + text
	}
	return text, nil
}

// ValidateCodeOptions checks the algorithm, digit count, and period.
func ValidateCodeOptions(algorithm string, digits, period int) error {
	_, _, _, err := normalizeCodeOptions(algorithm, digits, period)
	return err
}

func normalizeCodeOptions(algorithm string, digits, period int) (string, int, int, error) {
	if algorithm == "" {
		algorithm = AlgorithmSHA1
	}
	switch algorithm {
	case AlgorithmSHA1, AlgorithmSHA256, AlgorithmSHA512:
	default:
		return "", 0, 0, inputErrorf("algorithm must be SHA1, SHA256, or SHA512")
	}
	if digits < 6 || digits > 10 {
		return "", 0, 0, inputErrorf("digits must be an integer from 6 to 10")
	}
	if period < 1 || period > 3600 {
		return "", 0, 0, inputErrorf("period must be an integer from 1 to 3600")
	}
	return algorithm, digits, period, nil
}

func hashForAlgorithm(algorithm string) func() hash.Hash {
	switch algorithm {
	case AlgorithmSHA256:
		return sha256.New
	case AlgorithmSHA512:
		return sha512.New
	default:
		return sha1.New
	}
}

// encodeURIComponent follows the JavaScript encodeURIComponent escape set.
func encodeURIComponent(s string) string {
	return percentEncode(s, func(b byte) bool {
		return isASCIIAlphanumeric(b) || strings.ContainsRune("-_.!~*'()", rune(b))
	})
}

// formEncode follows the URLSearchParams application/x-www-form-urlencoded set.
func formEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == ' ':
			b.WriteByte('+')
		case isASCIIAlphanumeric(c) || c == '*' || c == '-' || c == '.' || c == '_':
			b.WriteByte(c)
		default:
			writePercentByte(&b, c)
		}
	}
	return b.String()
}

func percentEncode(s string, keep func(byte) bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if keep(c) {
			b.WriteByte(c)
		} else {
			writePercentByte(&b, c)
		}
	}
	return b.String()
}

func writePercentByte(b *strings.Builder, c byte) {
	const hexDigits = "0123456789ABCDEF"
	b.WriteByte('%')
	b.WriteByte(hexDigits[c>>4])
	b.WriteByte(hexDigits[c&0x0f])
}

func isASCIIAlphanumeric(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

// trimJS removes the ECMAScript WhiteSpace and LineTerminator sets.
func trimJS(s string) string {
	return strings.TrimFunc(s, func(r rune) bool {
		switch r {
		case '\t', '\n', '\v', '\f', '\r', ' ',
			'\u00A0', '\u1680', '\u2000', '\u2001', '\u2002', '\u2003',
			'\u2004', '\u2005', '\u2006', '\u2007', '\u2008', '\u2009',
			'\u200A', '\u2028', '\u2029', '\u202F', '\u205F', '\u3000', '\uFEFF':
			return true
		default:
			return false
		}
	})
}

// DeriveSubaccountSeed applies SHA256(SHA256(label) || seed).
func DeriveSubaccountSeed(seed []byte, label string) ([]byte, error) {
	if len(seed) != seedSize {
		return nil, inputErrorf("expected a 32-byte seed, got %d", len(seed))
	}
	if label == "" {
		return append([]byte(nil), seed...), nil
	}
	labelHash := sha256.Sum256([]byte(label))
	material := make([]byte, 0, len(labelHash)+len(seed))
	material = append(material, labelHash[:]...)
	material = append(material, seed...)
	derived := sha256.Sum256(material)
	return derived[:], nil
}
