# Security policy

`pqc` is an **unaudited hobby project**. It has not been reviewed by an
independent cryptographer, and the post-quantum libraries it builds on are young.
Do not use it to protect data you cannot afford to lose or leak. What it tries to
protect, against whom, and what it does not attempt are written down in the
[threat model](THREAT_MODEL.md).

## Supported versions

Only the latest release gets fixes. Before 1.0 the command line and the file
format may still change. Files from earlier versions stay readable (see
[Ciphertext format](README.md#ciphertext-format)), but an older program cannot
always read files made by a newer one.

## Reporting a vulnerability

Please report security problems **privately**, not in a public issue or pull
request:

1. Open the repository's **Security** tab on GitHub
   (<https://github.com/eljake/pqc/security>) and choose **Report a
   vulnerability**.
2. Say which version you tested (`pqc --version`), what you did, what you
   expected and what happened. A short command sequence or a small test file
   that shows the problem is the most useful thing you can send.

This is a spare-time project, so there is no service level, but reports are read
and taken seriously. Please allow some time for an answer and a fix before you
publish details, and say if you plan to publish. You will be credited in the
release notes unless you prefer not to be.

## What counts as a vulnerability

Reports of this kind are wanted:

- Plaintext, a secret key or a passphrase is exposed in a way the
  [threat model](THREAT_MODEL.md) says it should not be.
- A ciphertext, key file or signature that was changed, cut short, reordered or
  forged is accepted as genuine.
- A decryption writes files outside the folder it was told to use, or leaves
  partial output behind after a failure.
- A crafted file makes `pqc` crash, hang, or use far more memory or disk than
  the file's size justifies (other than the fixed cost of Argon2id).
- A mistake in how the algorithms are combined: key derivation, nonces, domain
  separation, the signature message.
- A flaw in a dependency that affects `pqc` (please also report it upstream).

These are known limits, described in the threat model, and are not
vulnerabilities by themselves:

- A weak passphrase being guessed offline.
- A substituted public key when the fingerprint was not compared.
- Output of `decrypt` to stdout appearing before the end of the file is checked.
- Old copies of a file surviving `--shred` on SSDs and journaling file systems.
- Anything that needs control of the machine while `pqc` runs: malware,
  keyloggers, or physical access.
- The metadata that is visible in a ciphertext (size, mode, number of
  recipients), listed in the threat model.

## Checking what you run

Release binaries are published on the
[Releases](https://github.com/eljake/pqc/releases) page with a `SHA256SUMS.txt`.
The binaries are not code-signed and the builds are not yet reproducible, so a
checksum only shows that the download is intact. If that is not enough, build from
source with `cargo build --release`. Dependencies are pinned by `Cargo.lock`.
Automatic dependency auditing (`cargo audit`, `cargo deny`) is still on the
[roadmap](ROADMAP.md).
