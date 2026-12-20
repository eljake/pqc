# Format test vectors

Files made by `pqc` 0.8.7 that every later version must still decrypt, and that
an independent implementation can use to check itself against the format
described in the main [README](../../README.md#ciphertext-format). The tests are
in `src/kat.rs`; each file's SHA-256 is in `SHA256SUMS`.

**The keys here are public test keys. Never use them for anything real.**

| File | What it is | Open it with |
| --- | --- | --- |
| `message.txt` | The plaintext of every file below except the folder (85 bytes) | |
| `alice.pub`, `alice.sec` | Hybrid X25519 + ML-KEM-768 key pair, no passphrase, with `created`, `expires` and `comment` lines | |
| `legacy.pub`, `legacy.sec` | ML-KEM-768-only key pair, no passphrase | |
| `signer.pub`, `signer.sec` | ML-DSA-65 signing key pair, no passphrase | |
| `hybrid.enc` | Mode 2: `message.txt` to `alice.pub` | `alice.sec` |
| `pq.enc` | Mode 1: to `legacy.pub` | `legacy.sec` |
| `multi.enc` | Mode 3: to `alice.pub` and `legacy.pub` | either secret key |
| `passphrase.enc` | Mode 4: passphrase `correct horse battery staple` | the passphrase |
| `signed.enc` | Mode 2 with flag `0x40`, signed by `signer.sec`, to `alice.pub` | `alice.sec` (signer: `signer.pub`) |
| `armored.asc` | The same as `hybrid.enc` in base64 armor, made with a different encapsulation | `alice.sec` |
| `message.txt.sig` | Detached ML-DSA-65 signature of `message.txt` | `signer.pub` |
| `folder.enc` | Mode 2 with flag `0x80`: a folder as a tar stream, to `alice.pub` | `alice.sec` |
| `folder.expected` | The tree `folder.enc` unpacks to: `d PATH` for folders, `f PATH SHA-256` for files | |

Encryption uses fresh randomness, so these files cannot be reproduced
byte for byte; they are the frozen output of one run. What is checked is that
they **decrypt** to the exact plaintext, that the header and length of each
match the documented layout, and that signatures verify.

For a new implementation, a reasonable order is: parse the key files, open
`hybrid.enc` (mode 2, one chunk), then `pq.enc` and `multi.enc`, `passphrase.enc`
(Argon2id 256 MiB, 3 passes, 1 lane), `signed.enc` (the last 5261 bytes of the
decrypted stream are the signer's key and signature, not data), `armored.asc`, and
last `folder.enc`.

The official NIST vectors for ML-KEM-768 and ML-DSA-65 are in
[`../kat/`](../kat/), with the script that extracts them from NIST's
ACVP-Server repository.
