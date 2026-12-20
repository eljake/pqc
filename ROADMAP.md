# Roadmap

Ideas for future versions of pqc. Not commitments, just a list.

## Features

- [x] Signatures: sign and verify files (ML-DSA-65)
- [x] Multiple recipients: encrypt one file to several public keys
- [ ] Key management
  - [x] Change a key's passphrase
  - [x] Print a key fingerprint
  - [x] Export the public key from a secret key
  - [ ] Key metadata: creation date, expiry and comment in the public key
  - [ ] Key rotation: `rotate` command linking an old key to a new one
  - [ ] Simple keyring directory, `pqc keys list`, lookup by fingerprint
- [x] Stdin/stdout streaming: make piping work cleanly
- [ ] Detached signatures: `sign --detached` writes a `.sig` file
- [ ] Sign and encrypt in one step: `encrypt --sign-with` for authenticated senders
- [ ] Hybrid signatures (Ed25519 + ML-DSA-65)
- [ ] ASCII-armored ciphertext (`--armor`) for pasting into email or chat
- [ ] Passphrase-only mode: symmetric encryption with no keypair
- [ ] Directory support: encrypt a directory (tar streaming)
- [ ] Recipients: load from a file, optionally hide recipient identity
- [ ] Seekable decryption: random access over the chunked format
- [ ] Optional `--shred` after encrypting (unreliable on SSDs, document the caveat)

## Security

- [ ] Passphrase hardening
  - [ ] `--kdf-cost` option for Argon2id parameters
  - [ ] Keyfile as a second factor
  - [ ] Read the passphrase from a file descriptor or stdin, not only `PQC_PASSPHRASE`
- [ ] Memory hygiene: `mlock` and disable core dumps while secrets are loaded
- [ ] Windows: set proper ACLs on secret keys instead of only warning
- [ ] Fuzz the decrypt path and key parsers (`cargo-fuzz`)
- [ ] Known-answer tests: official ML-KEM and ML-DSA vectors, plus a published format test vector
- [ ] `cargo audit` and `cargo deny` in CI
- [ ] `SECURITY.md` and a threat-model document

## Quality

- [x] Round-trip tests
- [x] Tamper and truncation tests
- [x] CI with GitHub Actions
- [ ] Property-based tests (`proptest`)
- [ ] Benchmarks
- [ ] `--quiet` and `--json` output for scripting
- [ ] Shell completions and a man page

## Distribution

- [x] Prebuilt binaries per platform
- [ ] Publish to crates.io
- [ ] Reproducible builds and signed release binaries
- [ ] Homebrew tap, `cargo-binstall` metadata, AUR and Nix packages
- [ ] Split a `pqc-core` library crate from the CLI

## Format

- [ ] Document a version byte in the ciphertext format so it can evolve
  (do this first: detached signatures, sign-and-encrypt and armor may all change the format)
