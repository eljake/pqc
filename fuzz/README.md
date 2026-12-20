# Fuzzing

Coverage-guided fuzzing of everything `pqc` parses from untrusted bytes, with
[`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) (libFuzzer). It needs a
nightly toolchain:

```sh
rustup toolchain install nightly
cargo install cargo-fuzz

mkdir -p fuzz/corpus/decrypt
cargo +nightly fuzz run decrypt fuzz/corpus/decrypt fuzz/seeds/decrypt
```

The first directory is where the fuzzer keeps what it finds (ignored by git);
`fuzz/seeds/<target>` holds the committed starting inputs. Add
`-- -max_total_time=300` to stop after five minutes.

## Targets

| Target | Feeds arbitrary bytes to | Checks |
| --- | --- | --- |
| `decrypt` | `decrypt`: armor detection, the header of every mode (one key, hybrid, several recipients, passphrase), then the chunks | no panic, hang or runaway allocation |
| `payload` | a valid ciphertext whose *plaintext* is the input, so the part only a sender controls is reached: the signature trailer, the folder flag | a signature made of fuzz bytes never verifies; a demanded signer is never skipped |
| `armor` | the armor reader, plus the writer and reader round trip | no panic; `read(write(x)) == x` |
| `public_key` | a `.pub` file: key line and `created` / `expires` / `comment` | no panic; a parsed key written out again parses to the same key and metadata |
| `secret_key` | a `.sec` file (it can never be unlocked: there is no passphrase) | no panic; a parsed key has the right length |
| `signature` | a signature file checked against a fixed key | nothing ever verifies |
| `dates` | dates, expiry spans, comments, metadata lines, hex | no panic; a parsed date prints back unchanged |
| `tar` | the archive inside a folder file, unpacked into a scratch folder | only plain files and folders appear, and nothing outside the destination |

Plain random bytes fail the first authentication tag, so `decrypt` mostly
exercises the header. The part after authentication is why `payload` and `tar`
exist.

The keys are fixed (see `src/lib.rs`, module `fuzzing`), so a crash reproduces
from the input file alone:

```sh
cargo +nightly fuzz run decrypt fuzz/artifacts/decrypt/crash-...
```

## Without nightly

`cargo test` runs every target on a few thousand mutated and random inputs
(`fuzz_targets_survive_mutated_and_random_input`). That is a regression guard,
not a replacement for a long fuzzing run.

## Regenerating the seeds

```sh
PQC_FUZZ_SEEDS=$PWD/fuzz/seeds cargo test --lib write_fuzz_seeds -- --ignored
```
