// Package pq provides the meltify-pq CLI executable logic.
package pq

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/ZenTenApp/meltify/internal/cliutil"
	"github.com/ZenTenApp/meltify/internal/sshkey"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

const (
	binaryName             = "meltify-pq"
	privateKeyFileMode     = 0o600
	publicKeyFileMode      = 0o644
	passphraseEnvironment  = "MELTIFY_PASSPHRASE" //nolint:gosec // Environment variable name, not a credential.
	derivedKeyNameSuffix   = "-mldsa44-ed25519"
	publicKeyFileExtension = ".pub"
)

// Execute runs the meltify-pq CLI.
func Execute(args []string, stdin io.Reader, info cliutil.VersionInfo) error {
	cmd := newRootCommand(stdin, info)
	cmd.SetArgs(args)
	return cmd.Execute() //nolint:wrapcheck // Preserve Cobra's command error formatting.
}

type runOptions struct {
	keyPath       string
	passphrase    string
	newPassphrase string
	comment       string
	commentSet    bool
	force         bool
	json          bool
}

func newRootCommand(stdin io.Reader, info cliutil.VersionInfo) *cobra.Command {
	var opts runOptions

	rootCmd := &cobra.Command{
		Use:   binaryName + " [key-path]",
		Short: "Create a composite ML-DSA-44 and Ed25519 OpenSSH key from an Ed25519 key",
		Long: `meltify-pq derives a composite ssh-mldsa44-ed25519 OpenSSH key from a
password-protected Ed25519 OpenSSH private key.

The ML-DSA-44 half is derived from the Ed25519 seed with HKDF-SHA256, so the same
source seed always builds the same composite key. The tool builds and marshals
keys only; it does not sign.

The source key is the first argument, or the value of --key. Its passphrase
comes from --passphrase, the MELTIFY_PASSPHRASE environment variable, or an
interactive prompt. The generated private key uses the same passphrase unless
--new-passphrase is given.

By default the private key is written to <key>-mldsa44-ed25519 (0600) and the
public key to <key>-mldsa44-ed25519.pub (0644). Existing files are not replaced
unless --force is given. The public key line is printed to stdout; the
fingerprint and output paths are printed to stderr. Private key text is never
printed.`,
		Example: `  MELTIFY_PASSPHRASE=... meltify-pq ~/.ssh/id_ed25519
  meltify-pq ~/.ssh/id_ed25519 --new-passphrase "new secret"
  meltify-pq ~/.ssh/id_ed25519 --comment "work key" --force --json`,
		Version:      info.String(),
		Args:         cobra.MaximumNArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if opts.keyPath == "" && len(args) == 1 {
				opts.keyPath = args[0]
			} else if opts.keyPath != "" && len(args) == 1 {
				return errors.New("specify the key path with --key or as an argument, not both")
			}
			if opts.keyPath == "" {
				return errors.New("a key path is required: pass it as the first argument or with --key")
			}
			if cmd.Flags().Changed("passphrase") && opts.passphrase == "" {
				return errors.New("--passphrase cannot be empty")
			}
			if cmd.Flags().Changed("new-passphrase") && opts.newPassphrase == "" {
				return errors.New("--new-passphrase cannot be empty")
			}
			opts.commentSet = cmd.Flags().Changed("comment")
			return run(opts, stdin, cmd.OutOrStdout(), cmd.ErrOrStderr())
		},
	}
	rootCmd.Flags().StringVar(&opts.keyPath, "key", "", "Ed25519 OpenSSH private key path (alternative to the first argument)")
	rootCmd.Flags().StringVar(&opts.passphrase, "passphrase", "", "Source key passphrase (default: "+passphraseEnvironment+" or prompt; visible in process arguments)")
	rootCmd.Flags().StringVar(&opts.newPassphrase, "new-passphrase", "", "Passphrase for the generated key (default: reuse the source passphrase; visible in process arguments)")
	rootCmd.Flags().StringVar(&opts.comment, "comment", "", "Public key comment (default: reuse the source key comment)")
	rootCmd.Flags().BoolVar(&opts.force, "force", false, "Overwrite existing output files")
	rootCmd.Flags().BoolVar(&opts.json, "json", false, "Print a JSON result object instead of the public key line")
	rootCmd.AddCommand(cliutil.NewManCommand(rootCmd))
	rootCmd.AddCommand(cliutil.NewCompletionCommand(rootCmd, binaryName))
	return rootCmd
}

func run(opts runOptions, stdin io.Reader, stdout, stderr io.Writer) error {
	if opts.keyPath == "-" {
		return errors.New("the key path must be a file path so the output paths can be derived")
	}

	keyBytes, err := sshkey.ReadKey(opts.keyPath, stdin)
	if err != nil {
		return fmt.Errorf("could not read SSH key: %w", err)
	}
	sourcePassphrase, err := resolveSourcePassphrase(opts)
	if err != nil {
		return err
	}
	sourceKey, err := sshkey.ParseEncryptedEd25519Key(keyBytes, sourcePassphrase)
	if err != nil {
		return fmt.Errorf("could not load SSH key: %w", err)
	}

	comment, err := sshkey.OpenSSHEd25519Comment(keyBytes, sourcePassphrase)
	if err != nil {
		return fmt.Errorf("could not read source key comment: %w", err)
	}
	if opts.commentSet {
		comment = opts.comment
	}

	outputPassphrase := sourcePassphrase
	if opts.newPassphrase != "" {
		outputPassphrase = []byte(opts.newPassphrase)
	}

	marshaled, err := sshkey.MarshalOpenSSHMldsa44Ed25519Key(sourceKey.Seed(), outputPassphrase, sshkey.Mldsa44Ed25519MarshalOptions{
		Comment: comment,
	})
	if err != nil {
		return fmt.Errorf("could not create composite key: %w", err)
	}

	privateKeyPath := opts.keyPath + derivedKeyNameSuffix
	publicKeyPath := privateKeyPath + publicKeyFileExtension
	if err := checkOutputPaths(privateKeyPath, publicKeyPath, opts.force); err != nil {
		return err
	}
	if err := writeOutputFile(privateKeyPath, marshaled.PEM, privateKeyFileMode, opts.force); err != nil {
		return fmt.Errorf("could not write private key: %w", err)
	}
	if err := writeOutputFile(publicKeyPath, []byte(marshaled.Key.PublicKeyLine+"\n"), publicKeyFileMode, opts.force); err != nil {
		return fmt.Errorf("could not write public key: %w", err)
	}

	fingerprint := sshkey.Fingerprint(marshaled.Key.PublicKeyBlob)
	if opts.json {
		return writeJSONResult(stdout, marshaled.Key.PublicKeyLine, fingerprint, privateKeyPath, publicKeyPath)
	}

	if _, err := fmt.Fprintln(stdout, marshaled.Key.PublicKeyLine); err != nil {
		return fmt.Errorf("could not write public key line: %w", err)
	}
	if _, err := fmt.Fprintf(stderr, "Fingerprint: %s\nPrivate key: %s\nPublic key: %s\n", fingerprint, privateKeyPath, publicKeyPath); err != nil {
		return fmt.Errorf("could not write output paths: %w", err)
	}
	return nil
}

func resolveSourcePassphrase(opts runOptions) ([]byte, error) {
	if opts.passphrase != "" {
		return []byte(opts.passphrase), nil
	}
	if envPassphrase := os.Getenv(passphraseEnvironment); envPassphrase != "" {
		return []byte(envPassphrase), nil
	}

	label := opts.keyPath
	if label == "" || label == "-" {
		label = "stdin"
	}
	fmt.Fprintf(os.Stderr, "Enter passphrase for %s: ", label)
	passphrase, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, fmt.Errorf("could not read passphrase: %w", err)
	}
	return passphrase, nil
}

func checkOutputPaths(privateKeyPath, publicKeyPath string, force bool) error {
	if force {
		return nil
	}
	for _, path := range []string{privateKeyPath, publicKeyPath} {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("%s already exists; use --force to overwrite", path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("could not check %s: %w", path, err)
		}
	}
	return nil
}

func writeOutputFile(path string, data []byte, mode os.FileMode, force bool) error {
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if force {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(path, flags, mode) //nolint:gosec // Path is the user-selected output location.
	if err != nil {
		return err //nolint:wrapcheck // Caller adds the output path.
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("could not write %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("could not close %s: %w", path, err)
	}
	if force {
		if err := os.Chmod(path, mode); err != nil {
			return fmt.Errorf("could not set mode on %s: %w", path, err)
		}
	}
	return nil
}

func writeJSONResult(out io.Writer, publicKey, fingerprint, privateKeyPath, publicKeyPath string) error {
	result := struct {
		Algorithm      string `json:"algorithm"`
		Fingerprint    string `json:"fingerprint"`
		PublicKey      string `json:"publicKey"`
		PrivateKeyPath string `json:"privateKeyPath"`
		PublicKeyPath  string `json:"publicKeyPath"`
	}{
		Algorithm:      sshkey.Mldsa44Ed25519Algorithm,
		Fingerprint:    fingerprint,
		PublicKey:      publicKey,
		PrivateKeyPath: privateKeyPath,
		PublicKeyPath:  publicKeyPath,
	}
	encoder := json.NewEncoder(out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(result); err != nil {
		return fmt.Errorf("could not write JSON result: %w", err)
	}
	return nil
}
