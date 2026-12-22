# meltify

`meltify` extracts the raw 32-byte Ed25519 seed from an OpenSSH private key and prints it as lowercase hex.

This output is secret key material. Do not pipe it to logs or untrusted commands.

## Install

**Homebrew** (macOS/Linux):

```sh
brew install ZenTenApp/tap/meltify
```

**Go install**:

```sh
go install github.com/ZenTenApp/meltify/cmd/meltify@latest

go install github.com/ZenTenApp/meltify/cmd/meltify-brave@latest
go install github.com/ZenTenApp/meltify/cmd/meltify-beldex@latest
go install github.com/ZenTenApp/meltify/cmd/meltify-monero@latest
go install github.com/ZenTenApp/meltify/cmd/meltify-polyseed@latest
go install github.com/ZenTenApp/meltify/cmd/meltify-info@latest
go install github.com/ZenTenApp/meltify/cmd/meltify-totp@latest
go install github.com/ZenTenApp/meltify/cmd/meltify-pgp@latest
go install github.com/ZenTenApp/meltify/cmd/meltify-onion@latest
go install github.com/ZenTenApp/meltify/cmd/meltify-rsa@latest
go install github.com/ZenTenApp/meltify/cmd/meltify-dkim@latest
go install github.com/ZenTenApp/meltify/cmd/meltify-dnssec@latest
go install github.com/ZenTenApp/meltify/cmd/meltify-i2p@latest
go install github.com/ZenTenApp/meltify/cmd/meltify-wireguard@latest
go install github.com/ZenTenApp/meltify/cmd/meltify-bitchat@latest
go install github.com/ZenTenApp/meltify/cmd/meltify-jks@latest
go install github.com/ZenTenApp/meltify/cmd/meltify-multisig@latest
go install github.com/ZenTenApp/meltify/cmd/meltify-pq@latest
```

`meltify-brave`, `meltify-beldex`, `meltify-monero`, and `meltify-polyseed` execute `meltify` internally, so `meltify` must be installed next to them or available in `PATH`. `meltify-info`, `meltify-totp`, `meltify-pgp`, `meltify-onion`, `meltify-rsa`, `meltify-dkim`, `meltify-dnssec`, `meltify-i2p`, `meltify-wireguard`, `meltify-bitchat`, `meltify-jks`, `meltify-multisig`, and `meltify-pq` load the key themselves and do not need `meltify`.

**Docker**:

```sh
docker run --rm -v ~/.ssh:/root/.ssh:ro ghcr.io/zentenapp/meltify /root/.ssh/id_ed25519
```

**Binary releases**: download from the
[Releases](https://github.com/ZenTenApp/meltify/releases) page.

## Usage

```sh
meltify ~/.ssh/id_ed25519
```

Or read the private key from stdin:

```sh
cat ~/.ssh/id_ed25519 | meltify
```

The OpenSSH private key must be password-protected. Meltify prompts for that passphrase.

## Brave Sync

`meltify-brave` runs `meltify` internally, then prints only the MELT seed phrase with Brave Sync's daily 25th word appended.

```sh
meltify-brave ~/.ssh/id_ed25519
```

## Subaccount

```sh
meltify ~/.ssh/id_ed25519 --subaccount subaccount-label
meltify ~/.ssh/id_ed25519 -s subaccount-label
```

Subaccounts derive a different deterministic Ed25519 key from the source key and an arbitrary subaccount label string. The emitted OpenSSH private key keeps the same passphrase and the source key's bcrypt KDF round count.

## Beldex

`meltify-beldex` runs `meltify` internally, then derives a deterministic Beldex seed, addresses, and BChat chat ID from the same Ed25519 OpenSSH key material:

```sh
meltify-beldex ~/.ssh/id_ed25519
```

The 25-word CryptoNote seed is unprefixed. `meltify-monero` produces the same 25-word seed from the same key when no `--subaccount` is used.

The BChat chat ID is the X25519 public key of the CryptoNote legacy seed — the exact 32 bytes the printed 25-word phrase encodes — prefixed with the DJB type tag `0xBD` (66 hex chars, e.g. `bd27b58b…3952`), matching how BChat derives it when the phrase is restored (`cryptoSignSeedKeypair` → `convertKeyPairEd25519ToCurve25519` → prepend `0xBD`). Deriving it from the raw (unscReduced) seed would disagree with BChat for every seed that does not reduce to itself.

It supports `--subaccount` / `-s` and the same completion/manpage commands as `meltify`.

## Monero

`meltify-monero` runs `meltify` internally, then derives a deterministic Monero legacy seed and addresses from the same Ed25519 OpenSSH key material:

```sh
meltify-monero ~/.ssh/id_ed25519
```

Without `--subaccount`, the 25-word Monero legacy seed is identical to the Beldex 25-word seed from the same key, because both are the unprefixed CryptoNote legacy mnemonic of the raw Ed25519 seed.

The output has two sections separated by a row of asterisks. The first is the default CryptoNote legacy section above. The second is the Unstoppable/Cake section: it starts with the 24-word MELT BIP39 phrase (restore this in Unstoppable), then the 25-word Cake/Feather seed that Unstoppable displays for that phrase, then the corresponding `4…` addresses. The Cake keys come from the BIP39 phrase with no Keccak (`m/44'/128'/0'/0/0`); the 25-word Cake seed is not the CryptoNote legacy seed printed in the first section.

It supports `--subaccount` / `-s`, `--bip39-passphrase` / `-e` (Unstoppable/Cake section only), and the same completion/manpage commands as `meltify`. See [BIP39 passphrase](#bip39-passphrase).

## Polyseed (Monero 16-word)

`meltify-polyseed` runs `meltify` internally, then derives the complete set of deterministic 16-word Monero polyseeds (Polyseed format) from the same Ed25519 OpenSSH key material:

```sh
meltify-polyseed ~/.ssh/id_ed25519
```

By default it emits every unique polyseed from the first possible birthday (the Polyseed era, November 2021) through today — one block per unique birthday period, labeled with the calendar-day range it covers (e.g. `2021-11-01 → 2021-12-01`), exactly like seedify's `--all-polyseeds`. Each polyseed embeds a creation date (the "birthday"). Use `--birthday YYYY-MM` to emit a single polyseed for that month together with its Monero primary address and subaddresses; the same key, subaccount, and birthday always produce the same phrase.

Because the polyseed birthday grid is ~30.44 days and drifts against calendar months, a `--birthday YYYY-MM` phrase (the 1st of the month at 00:00 UTC) can fall in the *previous* period, so it may differ from the all-polyseeds chunk covering most of that month — this matches seedify's own behavior.

The polyseed phrase is self-contained — restoring it in any standard Monero wallet reproduces the same keys — so no `--seed-offset` is offered (the polyseed format has no slot for a seed offset; that is a legacy 25-word concept).

It supports `--subaccount` / `-s`, `--birthday`, and the same completion/manpage commands as `meltify`.

## Info (full identity report)

`meltify-info` prints the original meltify identity export: a compact, colored report derived from a single Ed25519 OpenSSH private key:

- OpenSSH private key body
- raw Ed25519 seed
- 24-word charmbracelet/MELT seed phrase
- Nostr `nsec` / hex secret key
- OpenSSH public key fingerprint
- OpenSSH public key with derived `npub` comment
- Nostr `npub` / hex public key
- wallet addresses as `label:address` (EVM chains reuse the Ethereum `0x`; TON is Wallet V4R2 UQ at `m/44'/607'/0'`; Monero and Beldex use the 25-word CryptoNote legacy primary)
- BChat chat ID, printed after the chain list (not a crypto chain)
- BitChat mesh peer ID as `bitchat:<16 hex>`, on the line directly under `bchat:` (also not a crypto chain)

All forms come from the same master seed, so the SSH key, raw seed, and MELT phrase are the same secret in different encodings; the Nostr keys and BIP39 wallet addresses are deterministically derived from the MELT phrase. `meltify-info` loads the key itself and supports `--subaccount` / `-s`, `--bip39-passphrase` / `-e`, `--joint` / `-j` `<npub>`, and the same completion/manpage commands as `meltify`. See [BIP39 passphrase](#bip39-passphrase).

`--joint` / `-j` `<npub>` prints the shared identity with a counterparty instead of this key's own identity. Each side multiplies its own Nostr secp256k1 secret by the other side's x-only public key, lifted to even `y` as BIP340 specifies. The x-coordinate of the product is the same on both sides, so both sides get the same 32-byte seed. That seed expands through the normal report, so the key material in the output is identical on both sides. The shared `npub` is the NIP-06 key derived from that seed, not the ECDH public key. The OpenSSH private-key block uses the comment `meltify joint identity` and is encrypted with the source key's passphrase and bcrypt KDF round count. Its bcrypt salt is derived from the shared seed and passphrase and its check value is fixed, so the encoded block — and the whole report — is byte-identical on both sides.

The shared report always uses an empty BIP39 passphrase. A source `--bip39-passphrase` still selects the current leaf's Nostr secret, but it is not mixed into the shared seed. `--subaccount` selects the current leaf in the same way.

```sh
meltify-info ~/.ssh/id_ed25519 --joint npub1...
```

## BIP39 passphrase

`--bip39-passphrase` (`-e`) adds the BIP39 passphrase (the wallet "25th word") that BIP39 mixes into the seed with PBKDF2. It is supported by `meltify-info`, `meltify-multisig`, `meltify-monero` (Unstoppable/Cake section only), and `meltify-bitchat` (NIP-06 `nsec` only).

The 24-word MELT phrase is derived from the Ed25519 seed, so the passphrase never changes the phrase; it changes every key derived from it. The passphrase is therefore printed as its own `BIP39 PASSPHRASE (WALLET 25TH WORD)` block next to the phrase, because the phrase alone no longer restores the same wallet. An explicitly empty `--bip39-passphrase ""` is rejected so a typo cannot silently mean "no passphrase"; the value is visible in process arguments, like `--store-password`.

Not affected: everything meltify derives from the raw Ed25519 seed with domain-separated HMAC labels (OpenSSH, PGP, RSA, DKIM, DNSSEC, Tor, I2P, WireGuard, JKS, polyseed, BitChat's noise/signing/device secrets), and the CryptoNote legacy 25-word seeds, which are not BIP39.

```sh
meltify-info ~/.ssh/id_ed25519 -e "correct horse battery staple"
meltify-multisig ~/.ssh/id_ed25519 --bip39-passphrase "correct horse battery staple"
```

The passphrase-path goldens in `internal/derive/golden.go` (`GoldenBIP39*`) are captured from seedify v1.36.0 for the same seed and passphrase.

## PGP

`meltify-pgp` loads an Ed25519 OpenSSH private key and prints a deterministic ASCII-armored OpenPGP secret key (`gpg --import`). The primary RSA key is `[SC]` and the subkey is `[E]`. Creation time is 2020-01-01 UTC so the fingerprint is stable. `--name` and `--email` are required for the UID. `--bits` defaults to 4096 (2048 and 3072 are also accepted). The OpenPGP secret is always passphrase-protected; `--reuse-passphrase` reuses the SSH key passphrase.

By default the secret key is printed to stdout. Pass `--output <path>` to write the secret key to a file (0600) instead. The matching ASCII-armored PGP PUBLIC KEY BLOCK is always printed to stdout, so it can be shared or imported on its own.

```sh
meltify-pgp ~/.ssh/id_ed25519 --name "Alice" --email alice@example.com
meltify-pgp ~/.ssh/id_ed25519 --name "Alice" --email alice@example.com --output secret.asc
```

It supports `--subaccount` / `-s` and the same completion/manpage commands as `meltify`. Like `meltify-info`, it loads the key itself and does not need the `meltify` binary.

## Onion (Tor v3)

`meltify-onion` loads an Ed25519 OpenSSH private key and prints a deterministic Tor v3 `.onion` address. Pass `--output <dir>` to also write a Tor HiddenServiceDir (`hs_ed25519_secret_key`, `hs_ed25519_public_key`, `hostname`) that can be copied into `torrc` as `HiddenServiceDir`.

```sh
meltify-onion ~/.ssh/id_ed25519
meltify-onion ~/.ssh/id_ed25519 --output ./hidden_service
```

It supports `--subaccount` / `-s` and the same completion/manpage commands as `meltify`. Like `meltify-info`, it loads the key itself and does not need the `meltify` binary.

## RSA

`meltify-rsa` loads an Ed25519 OpenSSH private key and prints a deterministic RSA private key. Default encoding is OpenSSH PEM. `--openssl-compatible` writes an encrypted PKCS#8 PEM instead (`openssl pkey -check`). `--bits` defaults to 4096 (2048 and 3072 are also accepted). The derived secret is always passphrase-protected; `--reuse-passphrase` reuses the SSH key passphrase. Pass `--output <path>` to write a `0600` file instead of stdout.

```sh
meltify-rsa ~/.ssh/id_ed25519
meltify-rsa ~/.ssh/id_ed25519 --output ~/.ssh/id_rsa_derived
meltify-rsa ~/.ssh/id_ed25519 --openssl-compatible --output key.pem
```

It supports `--subaccount` / `-s` and the same completion/manpage commands as `meltify`. Like `meltify-info`, it loads the key itself and does not need the `meltify` binary.

## PQ (ML-DSA-44 + Ed25519)

`meltify-pq` loads a password-protected Ed25519 OpenSSH private key and writes a composite `ssh-mldsa44-ed25519` key. The ML-DSA-44 half is derived from the Ed25519 seed with HKDF-SHA256, so one seed rebuilds the whole key deterministically. The tool builds and marshals keys only; it does not sign.

Pass the source key as the first argument, or use `--key`. The generated private key defaults to `<key>-mldsa44-ed25519` (0600) and the public key to `<key>-mldsa44-ed25519.pub` (0644). Existing files are not replaced unless `--force` is given. The source passphrase comes from `--passphrase`, `MELTIFY_PASSPHRASE`, or a prompt; the generated key reuses it unless `--new-passphrase` is supplied. `--comment` overrides the source key comment. The public key line is printed to stdout, and the fingerprint and paths to stderr. `--json` prints an object with `algorithm`, `fingerprint`, `publicKey`, `privateKeyPath`, and `publicKeyPath`. Private key text is never printed.

```sh
MELTIFY_PASSPHRASE=... meltify-pq ~/.ssh/id_ed25519
meltify-pq ~/.ssh/id_ed25519 --new-passphrase "new secret"
meltify-pq ~/.ssh/id_ed25519 --comment "work key" --force --json
```

The composite key reuses the Ed25519 half, which the composite-signature draft discourages. Treat the generated key as a separate identity and do not reuse the source key where the draft's key-reuse warning applies.

It supports the same completion/manpage commands as `meltify`. Like `meltify-info`, it loads the key itself and does not need the `meltify` binary.

## DKIM

`meltify-dkim` loads an Ed25519 OpenSSH private key and derives a deterministic DKIM RSA keypair. The private key is unencrypted PKCS#8 PEM (`BEGIN PRIVATE KEY`), not passphrase-protected. `--selector` defaults to `mail`. `--bits` defaults to 4096 (2048 and 3072 are also accepted). Pass `--domain` to write `config/dkim/<domain>/<selector>.private` (0600) and `.public` (the DNS TXT value). Pass `--output <path>` to write only the private key.

```sh
meltify-dkim ~/.ssh/id_ed25519 --domain example.com
meltify-dkim ~/.ssh/id_ed25519 --domain example.com --selector mail2026
meltify-dkim ~/.ssh/id_ed25519 --output /etc/opendkim/keys/mail.private
```

It supports `--subaccount` / `-s` and the same completion/manpage commands as `meltify`. Like `meltify-info`, it loads the key itself and does not need the `meltify` binary.

## DNSSEC

`meltify-dnssec` loads an Ed25519 OpenSSH private key and derives a deterministic DNSSEC keypair for a zone. `--domain` is required. `--algorithm` selects the DNSSEC algorithm and defaults to `ED25519` (15); `RSASHA256` (8) is also supported. `--ksk` (default) uses DNSKEY flags 257; `--zsk` uses 256. `--bits` (default 4096) applies only to RSASHA256 and is ignored for ED25519. The zone name, algorithm, role, and bit size are mixed into the derivation, so each zone, algorithm, and role gets a distinct key.

By default it prints the public DNSKEY and DS records to stdout. Pass `--output <dir>` to write BIND-compatible files instead: `K<zone>.+<alg>+<keytag>.key` (0644), `.private` (0600, `Private-key-format: v1.3`), and `.ds` (0644, SHA-256).

```sh
meltify-dnssec ~/.ssh/id_ed25519 --domain example.com
meltify-dnssec ~/.ssh/id_ed25519 --domain example.com --algorithm RSASHA256 --bits 4096
meltify-dnssec ~/.ssh/id_ed25519 --domain example.com --ksk --output ./dnssec-keys
meltify-dnssec ~/.ssh/id_ed25519 --domain example.com --zsk --output ./dnssec-keys
```

Output is deterministic: the same key and parameters always produce the same DNSKEY, DS, and BIND files, stamped with the fixed derivation epoch (2020-01-01 UTC). Not every resolver or registrar accepts algorithm 15; use `--algorithm RSASHA256` for maximum compatibility.

It supports `--subaccount` / `-s` and the same completion/manpage commands as `meltify`. Like `meltify-info`, it loads the key itself and does not need the `meltify` binary.

## I2P

`meltify-i2p` loads an Ed25519 OpenSSH private key and derives a deterministic I2P Destination (Ed25519 signing key plus X25519 encryption key). By default it prints the `.b32.i2p` address, the X25519 private scalar, and the Ed25519 seed. Pass `--output <dir>` to write the i2pd `keys.dat` file (`0600`) instead, suitable for a tunnel with `keys = keys.dat`.

```sh
meltify-i2p ~/.ssh/id_ed25519
meltify-i2p ~/.ssh/id_ed25519 --output ./i2p-keys
```

It supports `--subaccount` / `-s` and the same completion/manpage commands as `meltify`. Like `meltify-info`, it loads the key itself and does not need the `meltify` binary.

## WireGuard

`meltify-wireguard` loads an Ed25519 OpenSSH private key and derives a deterministic WireGuard static keypair. It prints the private and public keys as standard base64, the same format produced by `wg genkey` / `wg pubkey`, ready to paste into a WireGuard `[Interface]` or `[Peer]` section.

```sh
meltify-wireguard ~/.ssh/id_ed25519
```

The private key is secret key material: it is printed to stdout, so do not pipe it to logs or untrusted commands.

It supports `--subaccount` / `-s` and the same completion/manpage commands as `meltify`. Like `meltify-info`, it loads the key itself and does not need the `meltify` binary.

## TOTP

`meltify-totp` loads an Ed25519 OpenSSH private key and derives a deterministic RFC 6238 TOTP secret and code. Pass exactly one target: `--url` reduces an http(s) URL to its canonical origin, or `--label` uses an NFKC-normalized label. The target, `--issuer`, and `--account` are shown in the report but do not change the secret.

```sh
meltify-totp ~/.ssh/id_ed25519 --url https://github.com --account alice
meltify-totp ~/.ssh/id_ed25519 --label mail.example
meltify-totp ~/.ssh/id_ed25519 --url http://www.example.com:8080/x --issuer "My Bank" --account "Jöhn Döe"
meltify-totp ~/.ssh/id_ed25519 --label mail.example --algorithm SHA256 --digits 8 --period 60
meltify-totp ~/.ssh/id_ed25519 --label mail.example --at 1700000000 --json
```

The secret is `SHA256(nostr private key)[0..20]`, where the Nostr private key is the NIP-06 secp256k1 scalar derived from the key's seed, or from the subaccount seed when `--subaccount` is set. This matches meltify-ts and the Kinds app: one identity has one TOTP secret. The default algorithm is SHA1, the default digit count is 6, and the default period is 60 seconds. The `otpauth://` URI carries no label and no issuer. `--at` takes Unix seconds and affects only the displayed code, not the secret. `--json` prints `source`, `issuer`, `account`, `secretHex`, `secretBase32`, `uri`, `algorithm`, `digits`, `period`, and `code` in that order.

The passphrase is read from `--passphrase`, then `MELTIFY_PASSPHRASE`, then an interactive prompt. It supports `--subaccount` / `-s` and the same completion/manpage commands as `meltify`. Like `meltify-info`, it loads the key itself and does not need the `meltify` binary. The secret and the `otpauth://` URI are bearer material: do not pipe them to logs or share them.

## BitChat

`meltify-bitchat` loads an Ed25519 OpenSSH private key and derives a deterministic BitChat identity: the X25519 Noise static key, the Ed25519 signing key, the device seed behind per-geohash/bridge Nostr identities, the Nostr `nsec` / `npub`, and the mesh peer ID.

```sh
meltify-bitchat ~/.ssh/id_ed25519
meltify-bitchat ~/.ssh/id_ed25519 --subaccount subaccount-label
```

The output is secret key material and is printed to stdout.

BitChat (iOS/Android) generates these four secrets independently at random and has no import path, so the `bitchat:*` domain-separation labels are meltify's own and this printout cannot be pasted into a native client. The Nostr slice is NIP-06 of the same 24-word MELT phrase `meltify-info` uses, so one meltify identity carries one `nsec` across both tools. The nickname BitChat also stores is chosen by the user and is not derived. See [docs/meltify-bitchat.md](docs/meltify-bitchat.md).

It supports `--subaccount` / `-s` and `--bip39-passphrase` / `-e` (NIP-06 `nsec` only), and the same completion/manpage commands as `meltify`. Like `meltify-info`, it loads the key itself and does not need the `meltify` binary.

## Java KeyStore

`meltify-jks` loads an Ed25519 OpenSSH private key and derives a deterministic RSA private key plus self-signed X.509 certificate, then writes a password-protected keystore to `--output` (`0600`). `--alias` and `--output` are required; `--dn` defaults to `CN=<alias>` and `--validity` to 10000 days. It also prints the Android signing secrets (keystore base64, alias, store password, key password) for CI/CD.

The keystore format follows the `--output` extension: `.p12`, `.pfx`, and `.pkcs12` write a PKCS#12 keystore, every other path writes a Java KeyStore (`.jks`). Both formats are accepted by Android Gradle Plugin signing configs, and the alias is preserved in both (`keytool` reads it from the PKCS#12 friendly name).

```sh
meltify-jks ~/.ssh/id_ed25519 --alias zenten --output zenten-release.jks
meltify-jks ~/.ssh/id_ed25519 --alias zenten --output zenten-release.p12
meltify-jks ~/.ssh/id_ed25519 --alias zenten --output zenten-release.jks --dn "CN=Zenten, OU=Mobile, O=ZenTen"
```

The keystore is always password-protected: enter a new passphrase, pass `--reuse-passphrase` to reuse the SSH key passphrase, or supply `--store-password` (mutually exclusive with `--reuse-passphrase`). These flags do not replace the SSH key passphrase prompt.

A Java KeyStore keeps a separate key-entry password: the key entry defaults to the store password, and `--key-password` sets a different one. PKCS#12 has a single password for the keystore and its key entry, so `--key-password` is rejected for `.p12` output. All passwords must be non-empty.

```bash
meltify-jks ~/.ssh/id_ed25519 --alias zenten --output zenten-release.jks --store-password "$STORE_PASSWORD" --key-password "$KEY_PASSWORD"
```

Both formats are deterministic: the same key, alias, and bits always produce the same keystore bytes. PKCS#12 files use PBES2 with PBKDF2-HMAC-SHA-256 and AES-256-CBC (readable by OpenSSL 1.1.1+ and Java 12+).

Password flags can expose secrets in shell history and process listings; prefer the interactive prompt when possible.

It supports `--subaccount` / `-s` and the same completion/manpage commands as `meltify`. Like `meltify-info`, it loads the key itself and does not need the `meltify` binary.

```sh
meltify completion bash
meltify completion zsh
meltify completion fish
meltify completion powershell
meltify-brave completion bash
meltify-beldex completion bash
meltify-monero completion bash
meltify-polyseed completion bash
meltify-info completion bash
meltify-totp completion bash
meltify-pgp completion bash
meltify-onion completion bash
meltify-rsa completion bash
meltify-dkim completion bash
meltify-dnssec completion bash
meltify-i2p completion bash
meltify-wireguard completion bash
meltify-bitchat completion bash
meltify-jks completion bash
meltify-multisig completion bash
meltify-pq completion bash
```

Generate a roff man page:

```sh
meltify man
meltify-brave man
meltify-beldex man
meltify-monero man
meltify-polyseed man
meltify-info man
meltify-totp man
meltify-pgp man
meltify-onion man
meltify-rsa man
meltify-dkim man
meltify-dnssec man
meltify-i2p man
meltify-wireguard man
meltify-bitchat man
meltify-jks man
meltify-multisig man
meltify-pq man
```

## Multisig (BIP48 keystore policy)

`meltify-multisig` loads an Ed25519 OpenSSH private key and derives its BIP48 Bitcoin multisig account, printing the keystore policy block wallets such as Sparrow accept:

```
===== BITCOIN =====
Policy Type: Multi Signature HD
Cosigners: 1
M of N: 1 /1
Script Type: Native Segwit (P2WSH)
Descriptor: wsh(sortedmulti(1,[3e1f3ae0/48'/0'/0'/2']xpub6FJWDKvyCX6JxLGwUxroV6L4vLxvyY5xff8348jD6VeEDtfQBjWagTFmnwFD9XcduRgMxniPaHXofxwa2M98iKJP5sVsWFcxpHPwjGbdMGB/0/*))
Type: Software wallet
Label: npub7a8d
Master fingerprint: 3e1f3ae0
Derivation: m/48'/0'/0'/2'
xpub: xpub6FJWDKvyCX6JxLGwUxroV6L4vLxvyY5xff8348jD6VeEDtfQBjWagTFmnwFD9XcduRgMxniPaHXofxwa2M98iKJP5sVsWFcxpHPwjGbdMGB
===== BITCOIN =====
```

```sh
meltify-multisig ~/.ssh/id_ed25519
meltify-multisig ~/.ssh/id_ed25519 --script-type nested --label cold
```

`--bip39-passphrase` (`-e`) sets the BIP39 passphrase (wallet 25th word) of the master seed; it moves the master fingerprint, the account xpub, the descriptor, and the default label together, and is printed as its own block after the policy block, outside the `===== BITCOIN =====` markers so the block stays a valid wallet import. See [BIP39 passphrase](#bip39-passphrase).

`--script-type` (`-t`) selects the BIP48 script type: `native` (2', P2WSH — the default), `nested` (1', P2SH-P2WSH), or `legacy` (0', P2SH). `--label` sets the block's `Label` line and defaults to `npub` plus the first 4 hex characters of this key's Nostr public key, because wallets such as Sparrow cap keystore labels at 16 characters. `--slip132` prints the account key as `Zpub`/`Ypub` instead of `xpub`; the descriptor always keeps the standard xpub.

Only this key's account xpub can be derived here. For a policy with other cosigners, repeat `--cosigner-xpub` once per additional key and set `--required` (`-m`, default 1) to the m of the m-of-n policy:

```sh
meltify-multisig ~/.ssh/id_ed25519 -m 2 \
  --cosigner-xpub xpub6... \
  --cosigner-xpub xpub6...
```

Cosigner keys are rendered in the order supplied; `sortedmulti` sorts derived public keys at derivation time, so descriptor order does not affect the resulting addresses. Each `--cosigner-xpub` may be an `xpub` or a SLIP-0132 `Ypub`/`Zpub`, which is normalized back to the standard key.

After the policy block, the first 10 receive (external chain, `/0/i`) and 10 change (internal chain, `/1/i`) addresses are printed for the complete policy:

```
===== RECEIVE ADDRESSES =====
0: bc1q...
...
9: bc1q...
===== RECEIVE ADDRESSES =====

===== CHANGE ADDRESSES =====
0: bc1q...
...
9: bc1q...
===== CHANGE ADDRESSES =====
```

Each address's cosigner public keys are sorted lexicographically before the redeem script is built, matching the `sortedmulti(...)` descriptor, so the addresses do not depend on `--cosigner-xpub` order and match what a wallet derives from the descriptor. Because the addresses cover the whole m-of-n policy, every cosigner xpub and `--required` must be supplied; a missing cosigner would silently produce different (single-key-style) addresses, which is why the address block only reflects the exact policy above it. Only the first 10 of each chain are printed (a gap limit of 10).

It supports `--subaccount` / `-s` and the same completion/manpage commands as `meltify`. Like `meltify-info`, it loads the key itself and does not need the `meltify` binary.

## Notes

- Only Ed25519 OpenSSH private keys are supported.
- No QR output.
- Colors are enabled when stdout is a TTY and `NO_COLOR` is not set.
