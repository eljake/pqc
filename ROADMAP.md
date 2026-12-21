# Roadmap

Ideas for future versions of pqc. Not commitments, just a list.

## Features

- [x] Signatures: sign and verify files (ML-DSA-65)
- [x] Multiple recipients: encrypt one file to several public keys
- [ ] Key management
  - [x] Change a key's passphrase
  - [x] Print a key fingerprint
  - [x] Export the public key from a secret key
  - [x] Key metadata: creation date, expiry and comment in the public key
  - [ ] Key rotation: `rotate` command linking an old key to a new one
  - [ ] Simple keyring directory, `pqc keys list`, lookup by fingerprint
- [x] Stdin/stdout streaming: make piping work cleanly
- [x] Detached signatures: `sign` writes a separate `.sig` file, `verify` checks it
- [x] Sign and encrypt in one step: `encrypt --sign-with` for authenticated senders
- [ ] Hybrid signatures (Ed25519 + ML-DSA-65)
- [x] ASCII-armored ciphertext (`--armor`) for pasting into email or chat
- [x] Passphrase-only mode: symmetric encryption with no keypair
- [x] Folder support: encrypt and decrypt a directory (tar streaming)
- [ ] Recipients: load from a file, optionally hide recipient identity
- [ ] Seekable decryption: random access over the chunked format
- [x] Optional `--shred` after encrypting (unreliable on SSDs, document the caveat)

## Security

- [ ] Passphrase hardening
  - [ ] `--kdf-cost` option for Argon2id parameters
  - [ ] Keyfile as a second factor
  - [ ] Read the passphrase from a file descriptor or stdin, not only `PQC_PASSPHRASE`
- [x] Memory hygiene: `mlock` and disable core dumps while secrets are loaded (Unix; Windows not yet)
- [ ] Windows: set proper ACLs on secret keys instead of only warning
- [x] Fuzz the decrypt path and key parsers (`cargo-fuzz`)
- [x] Known-answer tests: official ML-KEM and ML-DSA vectors, plus a published format test vector
- [ ] `cargo audit` and `cargo deny` in CI
- [x] `SECURITY.md` and a threat-model document

## Quality

- [x] Round-trip tests
- [x] Tamper and truncation tests
- [x] CI with GitHub Actions
- [ ] Property-based tests (`proptest`)
- [x] Benchmarks
- [x] `--quiet` and `--json` output for scripting
- [ ] Shell completions and a man page

## Graphical interface

Thanks to Alex for suggesting this.

- [x] Split the library from the CLI (shared by the CLI and GUI): the library is `pqc`, the command is `pqc-cli` in `cli/`
  - [x] Pass passphrases in as parameters, not read from the terminal or `PQC_PASSPHRASE`
  - [x] Warnings, progress and cancelling as data (`Notify`, `ProgressFn`), not printed
  - [ ] A typed error enum instead of `Box<dyn Error>`, so a GUI can react to each failure
  - [ ] Rename the library `pqc-core` if a third crate wants the name `pqc`
- [ ] Desktop GUI as a separate binary (`egui`/`eframe` preferred): prototype in `gui/`
  - [x] Encrypt and decrypt with file pickers, drag and drop and a passphrase dialog
  - [x] A help page in the window
  - [x] Sign a file and check a signature
  - [x] Sign while encrypting, and require a signature when decrypting
  - [x] Key generation and a key list (with fingerprints, expiry and passphrase status)
  - [x] Add a public key someone sent you to the key folder
  - [x] Add, change or remove a key's passphrase
  - [x] Remember the key folder between runs
  - [x] Delete a key (own keys need a confirmation and a tick)
  - [x] Show the fingerprint prominently when adding a key (public keys when encrypting)
  - [x] Run crypto on a background thread with progress for large files, and cancel
  - [x] A password widget that does not leave copies of the passphrase: its own fixed, locked, self-wiping buffer; the system's copies before egui sees a key press cannot be reached (see the threat model)
  - [x] Every control, field and dialog has an accessible name (checked by a test)
  - [ ] Try it with real screen readers (VoiceOver, NVDA, Orca)
- [ ] Release builds for the GUI on Windows, macOS and Linux
  - [x] Built and published with each release (Linux links glibc, built on an older runner)
  - [ ] Sign and notarize on macOS and sign on Windows (needs paid developer accounts)
  - [x] An app icon (`gui/assets/`, made from `icon.svg` by `make-icons.sh`)
  - [x] A `.deb` and an `install.sh` for Linux, and a Windows installer (Inno Setup)
  - [ ] An AppImage (needs downloading a third-party tool in the release pipeline)

## Distribution

- [x] Prebuilt binaries per platform
- [ ] Publish to crates.io
- [ ] Reproducible builds and signed release binaries
- [ ] Homebrew tap, `cargo-binstall` metadata, AUR and Nix packages

## Format

- [x] Document a version byte in the ciphertext format so it can evolve
