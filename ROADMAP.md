# Roadmap

Ideas for future versions of pqc. Not commitments, just a list.

## Features

- [ ] Signatures: sign and verify files (e.g. ML-DSA)
- [ ] Multiple recipients: encrypt one file to several public keys
- [ ] Key management
  - [ ] Change a key's passphrase
  - [ ] Print a key fingerprint
  - [ ] Export the public key from a secret key
- [ ] Stdin/stdout streaming: make piping work cleanly

## Quality

- [x] Round-trip tests
- [ ] Tamper and truncation tests
- [ ] CI with GitHub Actions

## Distribution

- [ ] Prebuilt binaries per platform
- [ ] Publish to crates.io

## Format

- [ ] Document a version byte in the ciphertext format so it can evolve
