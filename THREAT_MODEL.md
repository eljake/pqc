# Threat model

This document says what `pqc` is meant to protect, from whom, and where that
stops. It describes version 0.8.x. Reading it next to the
[README](README.md) (usage and file format) and [SECURITY.md](SECURITY.md)
(reporting problems) is the intended way.

`pqc` is an unaudited hobby project. Everything below is what the design aims
for, not a guarantee, and the code has not been independently reviewed.

## What is being protected

| Asset | Goal |
| --- | --- |
| File contents (plaintext) | Confidentiality and integrity against anyone who does not hold a recipient's secret key or the passphrase |
| Secret keys (`.sec`) | Useless to a thief without the passphrase |
| Passphrases | Not written to disk, swap or core dumps by `pqc` |
| Who wrote a file | A signature that only the holder of the signing key can make (only when `--sign-with` is used) |
| The files and folders on the recipient's disk | A hostile ciphertext cannot overwrite or escape into them |

## Who it is meant to stop

**1. Someone who records the ciphertext** (a network observer, a cloud
provider, a stolen disk or backup), now or years later. This includes an
attacker who will have a quantum computer in the future ("harvest now, decrypt
later"). Encryption to a public key uses X25519 and ML-KEM-768 together and
derives the key from both, so the data stays secret unless **both** are broken.
Data is encrypted with ChaCha20-Poly1305 using a 256-bit key.

**2. Someone who can change the ciphertext in transit or at rest.** Every 64 KiB
chunk is authenticated. The header (version, mode, flags, every key-encapsulation
entry) is bound to every chunk, and each chunk's nonce carries its position and a
"last chunk" flag. Changed, swapped, repeated, removed or appended chunks and a
file cut short are all detected. The mode flags (folder, signed) are in the
header, so they cannot be switched without detection.

**3. Someone who steals a secret key file.** The key is stored as a seed,
encrypted with a key from Argon2id (256 MiB, 3 passes) and ChaCha20-Poly1305.
The attacker has to guess the passphrase offline. The strength of that is the
strength of the passphrase, which `pqc` can only enforce a floor on (12
characters) when a key is made. An unencrypted key (`--no-passphrase`) has no
protection beyond file permissions (`0600` on Unix).

**4. A hostile sender or ciphertext, when you decrypt.** Folder files come from
whoever holds your public key, so unpacking is strict: only regular files and
folders, no absolute paths or `..`, no links, nothing outside the destination. The
folder is built under a temporary name and renamed into place only after the
whole file has authenticated, and files are written the same way, so a bad file
leaves nothing behind. Counts and lengths read from a file are bounded (at most
1000 recipients, fixed Argon2 parameters, bounded armor lines).

**5. Someone who forges a sender** (only with `--sign-with`). The sender's
ML-DSA-65 signature is carried inside the encrypted data and covers a hash of the
whole header plus the data. It cannot be moved to another encryption of the same
message. With `decrypt --verify-with SIGNER.pub` the file must come from exactly
that key.

## What is not provided

- **Sender authentication without a signature.** Anyone can encrypt to a public
  key, so a file encrypted without `--sign-with` says nothing about who made it.
  With several recipients, each of them holds the file key and could produce a
  file the others would accept as from the same sender, unless it is signed.
- **Key authenticity.** `pqc` cannot tell whether a `.pub` file really belongs to
  the person you think. You must compare its fingerprint (`pqc fingerprint`, or
  `pqc info`) through another channel. If you skip that, an attacker who
  swaps the file reads everything you send. The fingerprint covers the key bytes
  only.
- **Authenticated key metadata.** `created`, `expires` and `comment` in a `.pub`
  file are the owner's notes. Whoever can edit the file can edit them, and the
  fingerprint ignores them. An expired key is refused for encryption as a
  courtesy, not as a security boundary. Signatures carry no date, so key expiry
  does not limit them.
- **Hiding metadata.** A ciphertext shows: that it is a `pqc` file and which
  version; its mode (one key, several recipients, or passphrase); the number of
  recipients and each one's key type; whether it holds a folder; whether it is
  signed (but not by whom); and its size to within one chunk's overhead, so
  roughly its exact length. There is no padding. Names and structure inside a
  folder are encrypted, but the total size is not. Armor (`--armor`) makes it
  obvious that the text is a `pqc` file.
- **Replay and freshness.** There are no timestamps or counters. A valid file
  can be sent again, and a valid signed file stays valid forever.
- **Deniability, forward secrecy for stored files, or anonymity.** If a
  recipient's secret key is later stolen, every file ever encrypted to it can be
  read. Rotate keys and delete old ones if that matters.
- **Protection of plaintext after decryption.** Output files are created
  owner-only on Unix, and that is all. Backups, indexing and cloud sync of the
  output are outside what `pqc` can control.

## Things to know about the passphrase mode

`encrypt --passphrase` has no keypair, so the passphrase is the only secret. The
file key comes from Argon2id (256 MiB, 3 passes, 16-byte random salt). Anyone with
the ciphertext can try passphrases offline at the cost of one Argon2id run each,
so use a random passphrase of five or six words. Because the key is symmetric
and 256 bits wide, a quantum computer gives no worthwhile speed-up beyond
what the passphrase's own entropy allows.

## Weaker points in the design

- **Signatures use ML-DSA-65 alone.** Encryption is hybrid, but signing is not
  yet (Ed25519 + ML-DSA-65 is on the roadmap). A break of ML-DSA would break
  signatures.
- **The AEAD is not key-committing.** ChaCha20-Poly1305 does not guarantee that
  a ciphertext opens under only one key. A malicious *sender* who controls the
  file and several recipients' keys, or an attacker who can pick the passphrase,
  can in principle craft one file that opens under different keys to different texts. This
  matters mainly for passphrase files obtained from an untrusted party, and for
  multi-recipient files from an untrusted sender. Signatures cover the data a
  verifier sees, which limits it for signed files.
- **Streaming output is released before the end is checked.** A file or folder
  written with `-o` appears only after everything, including the final chunk and
  any signature, has been verified. On stdout, chunks that have authenticated are
  already out when a later one fails; a truncated file is only noticed at its end.
  `decrypt --verify-with` therefore requires `-o`.
- **Young libraries.** `ml-kem`, `ml-dsa`, `x25519-dalek`, `chacha20poly1305`,
  `argon2`, `hkdf` and `sha2` come from the RustCrypto project and `dalek-cryptography`.
  The ML-KEM and ML-DSA crates are recent and have not had long scrutiny. `pqc`
  does not add its own primitives and does not claim constant-time behaviour
  beyond what those crates provide. The ML-KEM-768 and ML-DSA-65 implementations are
  checked against the official NIST test vectors in `cargo test`, which shows they
  agree with the standard on those inputs, not that they are free of side
  channels. The decrypt path, the armor reader, the
  key and signature parsers and the folder unpacker are fuzzed
  (see [`fuzz/README.md`](fuzz/README.md)), but only briefly so far, and fuzzing
  finds crashes and broken invariants, not weaknesses in the cryptography.
- **Randomness** comes from the operating system through `getrandom`. If that is
  weak, everything is.

## Secrets in memory

On Unix, `pqc` disables core dumps, marks itself non-dumpable on Linux, `mlock`s
passphrases, key text, decrypted key bytes and derived keys (when the limit
allows), and zeroes those buffers when done. What is not covered, in particular
the Argon2 working memory, library-internal copies of keys, the environment
variable `PQC_PASSPHRASE` and Windows, is listed in the
[README](README.md#memory-hygiene). Prefer the passphrase prompt to the
environment variable.

A program that uses the library (`pqc::api`) instead of the command line is
responsible for the passphrase before and after the library sees it. The library
asks for it through a callback and returns it as `Zeroizing<String>`, but a text
field in a graphical toolkit keeps its own copies while the person types, and
those are neither locked nor zeroed. The same goes for the `PQC_PASSPHRASE`-style
shortcuts, which are a feature of the command line only. A GUI should use a
dedicated password widget and call `pqc::mem::harden()` at start-up; until it
does, treat its passphrase handling as weaker than the command line's.
The prototype `pqc-gui` is such a program, and it does not use egui's text box for
passphrases, because that box keeps an undo history with a copy of the text after
every edit, for as long as the program runs, and never wipes it. Its own field
(`gui/src/secret.rs`) keeps what is typed in one fixed 1 KiB buffer that never
grows or moves (so no old copies are left behind), locked out of swap where the
system allows, wipes every byte it deletes at once and the whole buffer when the
dialog closes, offers no copy, cut, undo or selection, and wipes the copies of the
typed text in egui's input events as soon as it has read them. It calls
`harden()` and hands the passphrase to the library as a `Zeroizing<String>`.

What this does not cover: the copies the operating system and windowing library
make of keystrokes before egui sees them, which no application can reach; a
passphrase pasted from the clipboard stays on the clipboard until something else
replaces it (paste from a password manager that clears it); characters from an
input method (for example Chinese or Japanese) appear only once the composition
is committed; and it limits a passphrase to 1024 bytes. The field is announced to
screen readers as a password input, but that has not been tested with one. For
the most sensitive work the command line remains the more careful choice.

`--shred` overwrites the input once and deletes it, after the ciphertext is
written and synced. On SSDs, copy-on-write and journaling file systems, and
wherever backups or snapshots exist, old copies can remain. It is a convenience,
not a guarantee; full-disk encryption is the real defence.

## Out of scope

`pqc` does not defend against:

- Malware, a malicious administrator, or a keylogger on the machine where you
  type a passphrase or decrypt. A same-user debugger is only blocked on Linux.
- A tampered `pqc` binary. Check downloads against `SHA256SUMS.txt`, or build
  from source.
- Someone who forces or tricks you into giving up the passphrase.
- Physical access to a running or hibernated machine.
- Traffic analysis: who sends files to whom, and when.
- Denial of service by a legitimate recipient's own input, such as a huge folder
  archive filling the disk, or by a high Argon2id cost on a small machine.
- Vulnerabilities in the operating system, the terminal, or other software.

## Trust boundaries in short

| Input | Trusted? | What `pqc` does with it |
| --- | --- | --- |
| Your own `.sec` file | After the passphrase | Decrypts it, locks the result in memory |
| A `.pub` file from someone else | No, until the fingerprint matches | Parses it strictly; metadata is advice only |
| A ciphertext (file, stdin, armor) | No | Checks the header, bounds every length, authenticates every chunk before using it |
| The archive inside a folder file | No (the sender is whoever has your public key) | Allows only regular files and folders inside the destination, in a temporary folder |
| The signer key stored in a signed file | No | Used to name the signer; trust comes only from `--verify-with` or your own check of the fingerprint |
| Environment variables | The same user | `PQC_PASSPHRASE` and `PQC_NEW_PASSPHRASE` are read as given |

## Reviewing this document

If you find a case this document gets wrong, or a protection it promises that
the code does not deliver, please report it as described in
[SECURITY.md](SECURITY.md).
