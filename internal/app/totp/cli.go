// Package totp provides the meltify-totp CLI executable logic.
package totp

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"time"

	"github.com/ZenTenApp/meltify/internal/cliutil"
	"github.com/ZenTenApp/meltify/internal/derive"
	"github.com/ZenTenApp/meltify/internal/sshkey"
	"github.com/ZenTenApp/meltify/internal/termout"
	coretotp "github.com/ZenTenApp/meltify/internal/totp"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

const (
	binaryName            = "meltify-totp"
	millisecondsPerSecond = 1000
)

// Execute runs the meltify-totp CLI.
func Execute(args []string, stdin io.Reader, info cliutil.VersionInfo) error {
	cmd := newRootCommand(stdin, info)
	cmd.SetArgs(args)
	return cmd.Execute() //nolint:wrapcheck // Preserve Cobra's command error formatting.
}

func newRootCommand(stdin io.Reader, info cliutil.VersionInfo) *cobra.Command {
	var (
		subaccount string
		passphrase string
		rawURL     string
		label      string
		issuer     string
		account    string
		algorithm  string
		digits     int
		period     int
		at         int64
		jsonOutput bool
	)

	rootCmd := &cobra.Command{
		Use:   binaryName + " [key-path]",
		Short: "Derive a deterministic TOTP secret and code from an Ed25519 OpenSSH key",
		Long: `meltify-totp derives a deterministic RFC 6238 TOTP secret from an Ed25519
OpenSSH private key, prints it as Base32 and an otpauth URI, and computes the
current code.

Pass exactly one target: --url <url> or --label <label>. A URL is reduced to its
WHATWG origin, so https://GitHub.com/login?x=1 becomes https://github.com. A label
is normalized with NFKC. The target, --issuer, and --account are shown in the
report but do not change the secret: one identity has one TOTP secret.

The secret is SHA-256 of the NIP-06 Nostr private key, truncated to 20 bytes.
The default period is 60 seconds, the otpauth URI carries no label or issuer,
and both match the Kinds app.

The OpenSSH private key must be password-protected. The passphrase is read from
--passphrase, then MELTIFY_PASSPHRASE, then an interactive prompt. Use --subaccount
to derive a deterministic subaccount seed first.

The derived secret is bearer material. Do not log it or share the otpauth URI.`,
		Example: `  meltify-totp ~/.ssh/id_ed25519 --url https://github.com --account alice
  meltify-totp ~/.ssh/id_ed25519 --label mail.example
  meltify-totp ~/.ssh/id_ed25519 --url http://www.example.com:8080/x --issuer "My Bank" --account "Jöhn Döe"
  meltify-totp ~/.ssh/id_ed25519 --label mail.example --algorithm SHA256 --digits 8 --period 60
  meltify-totp ~/.ssh/id_ed25519 --label mail.example --at 1700000000 --json`,
		Version:       info.String(),
		Args:          cobra.MaximumNArgs(1),
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 && stdin == os.Stdin {
				if fi, statErr := os.Stdin.Stat(); statErr == nil && (fi.Mode()&os.ModeNamedPipe) == 0 {
					return cmd.Help()
				}
			}

			keyPath := "-"
			if len(args) > 0 {
				keyPath = args[0]
			}
			return runWithOptions(options{
				keyPath:       keyPath,
				subaccount:    subaccount,
				passphrase:    passphrase,
				passphraseSet: cmd.Flags().Changed("passphrase"),
				rawURL:        rawURL,
				label:         label,
				issuer:        issuer,
				account:       account,
				algorithm:     algorithm,
				digits:        digits,
				period:        period,
				at:            at,
				atSet:         cmd.Flags().Changed("at"),
				json:          jsonOutput,
				stdin:         stdin,
			})
		},
	}
	rootCmd.Flags().StringVarP(&subaccount, "subaccount", "s", "", "Derive a deterministic subaccount seed from the source seed and an arbitrary subaccount label")
	rootCmd.Flags().StringVar(&passphrase, "passphrase", "", "SSH key passphrase (default: MELTIFY_PASSPHRASE, then prompt; visible in process arguments)")
	rootCmd.Flags().StringVar(&rawURL, "url", "", "Canonicalize this http(s) URL to its origin as the TOTP target")
	rootCmd.Flags().StringVar(&label, "label", "", "Use this normalized label as the TOTP target")
	rootCmd.Flags().StringVar(&issuer, "issuer", "", "Issuer for the otpauth URI (default: target hostname or label)")
	rootCmd.Flags().StringVar(&account, "account", "", "Account for the otpauth URI (default: target hostname or label)")
	rootCmd.Flags().StringVar(&algorithm, "algorithm", coretotp.AlgorithmSHA1, "TOTP hash algorithm: SHA1, SHA256, or SHA512")
	rootCmd.Flags().IntVar(&digits, "digits", coretotp.DefaultDigits, "Number of decimal code digits (6-10)")
	rootCmd.Flags().IntVar(&period, "period", coretotp.DefaultPeriod, "Time step in seconds (1-3600)")
	rootCmd.Flags().Int64Var(&at, "at", 0, "Use this Unix time in seconds instead of the current time (display and verification only)")
	rootCmd.Flags().BoolVar(&jsonOutput, "json", false, "Print machine-readable JSON instead of text blocks")
	rootCmd.AddCommand(cliutil.NewManCommand(rootCmd))
	rootCmd.AddCommand(cliutil.NewCompletionCommand(rootCmd, binaryName))
	return rootCmd
}

type options struct {
	keyPath       string
	subaccount    string
	passphrase    string
	passphraseSet bool
	rawURL        string
	label         string
	issuer        string
	account       string
	algorithm     string
	digits        int
	period        int
	at            int64
	atSet         bool
	json          bool
	stdin         io.Reader
}

func runWithOptions(opts options) error {
	if err := coretotp.ValidateCodeOptions(opts.algorithm, opts.digits, opts.period); err != nil {
		return err //nolint:wrapcheck // Preserve the totp-input code and message.
	}
	if _, err := coretotp.CanonicalizeTarget(opts.rawURL, opts.label, opts.issuer, opts.account); err != nil {
		return err //nolint:wrapcheck // Preserve the totp-input code and message.
	}
	timeMs, err := resolveTimeMs(opts.at, opts.atSet)
	if err != nil {
		return err
	}

	seed, err := loadSeed(opts.keyPath, opts.stdin, opts.passphrase, opts.passphraseSet || opts.passphrase != "", opts.subaccount)
	if err != nil {
		return err
	}

	keyMaterial, err := totpKeyMaterial(seed)
	if err != nil {
		return err
	}

	result, err := coretotp.Generate(keyMaterial, coretotp.Request{
		URL:       opts.rawURL,
		Label:     opts.label,
		Issuer:    opts.issuer,
		Account:   opts.account,
		Algorithm: opts.algorithm,
		Digits:    opts.digits,
		Period:    opts.period,
		TimeMs:    timeMs,
	})
	if err != nil {
		return err //nolint:wrapcheck // Preserve the totp-input code and message.
	}

	if opts.json {
		return printJSON(os.Stdout, result)
	}
	renderText(termout.New(), result)
	return nil
}

func loadSeed(keyPath string, stdin io.Reader, passphraseFlag string, passphraseSet bool, subaccount string) ([]byte, error) {
	keyBytes, err := sshkey.ReadKey(keyPath, stdin)
	if err != nil {
		return nil, fmt.Errorf("could not load SSH key: %w", err)
	}

	pass, err := resolvePassphrase(keyPath, passphraseFlag, passphraseSet)
	if err != nil {
		return nil, err
	}
	key, err := sshkey.ParseEncryptedEd25519Key(keyBytes, pass)
	if err != nil {
		return nil, fmt.Errorf("could not load SSH key: %w", err)
	}

	seed, err := coretotp.DeriveSubaccountSeed(key.Seed(), subaccount)
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve the totp-input code and message.
	}
	return seed, nil
}

// totpKeyMaterial turns a 32-byte Ed25519 seed into the TOTP key material:
// SHA-256 of the NIP-06 Nostr private key. This matches meltify-ts.
func totpKeyMaterial(seed []byte) ([]byte, error) {
	keys, err := derive.NostrKeysFromSeed(seed, "")
	if err != nil {
		return nil, fmt.Errorf("could not derive Nostr keys: %w", err)
	}
	privKey, err := hex.DecodeString(keys.PrivKeyHex)
	if err != nil {
		return nil, fmt.Errorf("could not decode Nostr private key: %w", err)
	}
	keyMaterial, err := coretotp.KeyMaterialFromNostrPrivateKey(privKey)
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve the totp-input code and message.
	}
	return keyMaterial, nil
}

// readPassword is replaced in tests.
var readPassword = func() ([]byte, error) {
	return term.ReadPassword(int(os.Stdin.Fd()))
}

func resolvePassphrase(keyPath, passphraseFlag string, passphraseSet bool) ([]byte, error) {
	if passphraseSet {
		if passphraseFlag == "" {
			return nil, &coretotp.InputError{Message: "passphrase must not be empty"}
		}
		return []byte(passphraseFlag), nil
	}
	if pass, ok := os.LookupEnv("MELTIFY_PASSPHRASE"); ok {
		if pass == "" {
			return nil, &coretotp.InputError{Message: "passphrase must not be empty"}
		}
		return []byte(pass), nil
	}

	label := keyPath
	if label == "" || label == "-" {
		label = "stdin"
	}
	fmt.Fprintf(os.Stderr, "Enter passphrase for %s: ", label)
	prompted, err := readPassword()
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, fmt.Errorf("could not read passphrase: %w", err)
	}
	if len(prompted) == 0 {
		return nil, &coretotp.InputError{Message: "passphrase must not be empty"}
	}
	return prompted, nil
}

func resolveTimeMs(at int64, atSet bool) (int64, error) {
	if !atSet {
		return time.Now().UnixMilli(), nil
	}
	if at < 0 {
		return 0, &coretotp.InputError{Message: "at must be non-negative Unix seconds"}
	}
	if at > math.MaxInt64/1000 {
		return 0, &coretotp.InputError{Message: "at is too large"}
	}
	return at * millisecondsPerSecond, nil
}

type jsonResult struct {
	Source       string `json:"source"`
	Issuer       string `json:"issuer"`
	Account      string `json:"account"`
	SecretHex    string `json:"secretHex"`
	SecretBase32 string `json:"secretBase32"`
	URI          string `json:"uri"`
	Algorithm    string `json:"algorithm"`
	Digits       int    `json:"digits"`
	Period       int    `json:"period"`
	Code         string `json:"code"`
}

func printJSON(w io.Writer, result *coretotp.Result) error {
	payload := jsonResult{
		Source:       result.Source,
		Issuer:       result.Issuer,
		Account:      result.Account,
		SecretHex:    hex.EncodeToString(result.Secret),
		SecretBase32: result.SecretBase32,
		URI:          result.URI,
		Algorithm:    result.Algorithm,
		Digits:       result.Digits,
		Period:       result.Period,
		Code:         result.Code,
	}
	encoder := json.NewEncoder(w)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(payload); err != nil {
		return fmt.Errorf("could not write TOTP JSON: %w", err)
	}
	return nil
}

func renderText(out *termout.CLIOut, result *coretotp.Result) {
	if result == nil {
		return
	}
	details := strings.Join([]string{
		"source:" + result.Source,
		"issuer:" + result.Issuer,
		"account:" + result.Account,
		"algorithm:" + result.Algorithm,
		fmt.Sprintf("digits:%d", result.Digits),
		fmt.Sprintf("period:%d", result.Period),
		"code:" + result.Code,
	}, "\n")

	out.Blank()
	out.Block("TOTP SECRET (BASE32)", result.SecretBase32, true)
	out.Blank()
	out.Block("OTPAUTH URI", result.URI, true)
	out.Blank()
	out.Block("TOTP DETAILS", details, false)
	out.Blank()
}
