# pqc

Post-quantum hybrid file and text encryption in Rust.

`pqc` encrypts data to a recipient's public key using a **hybrid** of
**X25519** and **ML-KEM-768** (FIPS 203). A fresh shared secret is established
with each algorithm for every message and both are combined with
**HKDF-SHA256**, so the message stays confidential unless *both* X25519 and
ML-KEM are broken. The data is encrypted with **ChaCha20-Poly1305** in
authenticated 64 KiB chunks. It can also sign files with **ML-DSA-65** (FIPS 204).

> **Warning:** this is an unaudited hobby project. 
> It hasn't had an independent security audit yet, so use it for learning and everyday privacy.
>
> See the [threat model](THREAT_MODEL.md) for what it does and does not protect,
> and [SECURITY.md](SECURITY.md) to report a vulnerability.

## Install

On Windows, the graphical app is in the
[Microsoft Store](https://apps.microsoft.com/detail/9PCB3MF9FNKR).

The command line program, with [Homebrew](https://brew.sh) on macOS (Apple Silicon
or Intel) or Linux (x86_64):

```sh
brew install eljake/tap/pqc
```

Or download an archive from the [Releases](https://github.com/eljake/pqc/releases)
page and check it against `SHA256SUMS.txt`. The graphical app is a separate download
(see [Graphical interface](#graphical-interface)).

## Build

```sh
cargo build --release
# binary: ./target/release/pqc
```

Run the tests with `cargo test`.

The repository is a Cargo workspace of two crates:

| Crate | Path | What it is |
| --- | --- | --- |
| `pqc` | `.` | The library: all the cryptography and file handling, and a front-end-neutral API in `pqc::api` |
| `pqc-cli` | `cli/` | The `pqc` command: argument parsing, passphrase prompts, `--quiet`/`--json` |
| `pqc-gui` | `gui/` | A graphical interface: see [Graphical interface](#graphical-interface) |

The library has no terminal code and no command-line parser, which is what lets a
graphical interface share it. See [Using the library](#using-the-library).

Everything `pqc` parses from untrusted bytes (ciphertexts, armor, key files,
signatures, the archive inside a folder file) is fuzzed with `cargo-fuzz`; see
[`fuzz/README.md`](fuzz/README.md). `cargo test` also runs a short version of it.

Prebuilt binaries for Windows, Linux and macOS (Apple Silicon and Intel) are on the
[Releases](https://github.com/eljake/pqc/releases) page. Check your download
against `SHA256SUMS.txt`. macOS may block the unsigned binary the first time;
run `xattr -d com.apple.quarantine pqc` to allow it.

## Usage

### Generate a keypair

```sh
pqc keygen alice
# wrote alice.pub (share this)
# wrote alice.sec (keep secret!)
# fingerprint: b35e8e16-362c9e5d-1d42f209-eac13caa-fdfeeaff-f4fffb45-a7c9c144-c90c65d8
```

`keygen` prompts for a passphrase (twice) and stores the secret key encrypted
with Argon2id + ChaCha20-Poly1305. Pass `--no-passphrase` to store it
unencrypted, or set `PQC_PASSPHRASE` for non-interactive use. Pass `--pq-only`
to generate a legacy ML-KEM-only key instead of the hybrid default.

New passphrases must be at least 12 characters (this also applies to
`PQC_PASSPHRASE` when creating a key). The minimum is only a floor: the
passphrase is the weakest link protecting a stolen `.sec` file, so prefer a
random passphrase of 5-6 words. Unlocking an existing key does not enforce the
minimum, so keys created with shorter passphrases keep working.

`keygen` never overwrites existing files. The `.sec` file is created with mode
`0600` on Unix. On Windows it inherits the folder's permissions and `keygen`
prints a warning: keep it in a folder only you can read, such as your user
profile. **Never commit or share the `.sec` file.**

### Sign and verify

Signing uses a separate key pair, made with `--sign`:

```sh
pqc keygen --sign alice-sign           # alice-sign.pub and alice-sign.sec
pqc sign -k alice-sign.sec -o report.pdf.sig report.pdf
pqc verify -k alice-sign.pub -s report.pdf.sig report.pdf
# signature valid
```

`sign` writes a detached signature (text, about 6.6 KB) to stdout or `-o`. Send
it with the file and the signer's `.pub`. `verify` exits with status 0 and
prints `signature valid`, or exits with status 1 and an error if the file, the
signature or the key do not match. Both read stdin when no file is given, and
files of any size are streamed.

- The algorithm is ML-DSA-65 (NIST category 3). Unlike encryption there is no
  X25519 half: signatures only need to resist forgery *at the time they are
  checked*, so there is nothing to harvest now and break later.
- The file is hashed with SHA-512 and the digest is signed with the context
  string `pqc-tool v1 file signature`, so these signatures cannot be mistaken for
  any other use of the key. Signing is randomised, so signing twice gives two
  different, equally valid signatures. The output has been checked against
  OpenSSL's ML-DSA in both directions.
- Signing keys use the same `.pub` and `.sec` files and the same passphrase
  protection, and `fingerprint`, `pubkey` and `passwd` work on them. A signing key
  cannot encrypt or decrypt, and an encryption key cannot sign.
- A valid signature shows the file was signed by the holder of the secret key. It
  says nothing about who that is: check the signer's fingerprint out of band
  first.

### Key metadata: dates and a comment

```sh
pqc keygen --comment "Alice <alice@example.com>" --expires 2y alice
pqc info alice.pub
# type:        encryption key (X25519 + ML-KEM-768 hybrid)
# fingerprint: b35e8e16-362c9e5d-1d42f209-eac13caa-fdfeeaff-f4fffb45-a7c9c144-c90c65d8
# created:     2026-12-20
# expires:     2028-12-20 (in 730 days)
# comment:     Alice <alice@example.com>
```

A `.pub` file is the key line followed by optional `name: value` lines:

```
pqc-x25519-mlkem768-public:...
created: 2026-12-20
expires: 2028-12-20
comment: Alice <alice@example.com>
```

- `created` is written by `keygen` (today, UTC).
- `--expires` takes a date (`2028-12-31`) or a span from now: `90d`, `12w`,
  `6m`, `2y`. The key is valid through that day.
- `--comment` is one line of at most 200 characters, with no control characters.
- `encrypt` refuses a key that has expired, and says so when a key expires within
  30 days. `--allow-expired` encrypts anyway. `verify` and `decrypt --verify-with`
  only warn, because a signature carries no date: it may well have been made
  before the key expired.
- Everything is optional. Files without these lines (made by earlier versions)
  work as before, and unknown lines are ignored.

The metadata is a label, not part of the key. The fingerprint covers only the key
bytes, so adding or changing metadata never changes it. Nothing authenticates it
either: whoever can edit a `.pub` file can edit its expiry, so treat it as the
owner's advice, and verify the fingerprint as usual.

### Recover a public key

```sh
pqc pubkey alice.sec -o alice.pub    # or omit -o to print it
```

If you lose a `.pub` file, `pubkey` re-creates it from the secret key (asking
for the passphrase if the key is encrypted). The key line is identical to the
one `keygen` wrote, so the fingerprint is unchanged. `-o` replaces an existing file.
The secret key does not store metadata, so give it again if you want it:
`pubkey alice.sec --comment "Alice" --expires 2y --created 2026-12-20`. This is
also how to extend an expiring key's date: write a new `.pub` and hand it out.

### Change a key's passphrase

```sh
pqc passwd alice.sec                  # asks for the current, then the new passphrase
pqc passwd --no-passphrase alice.sec  # remove the passphrase (not recommended)
```

`passwd` rewrites the `.sec` file in place. It checks that the new file decrypts
back to the same key before replacing the old one, so a failure leaves the key
untouched. The public key and fingerprint do not change, and files already
encrypted to the key stay readable. Keys stored with an older passphrase format
are upgraded to the current one. On an unencrypted key it adds a passphrase.
For non-interactive use, set `PQC_PASSPHRASE` (current) and
`PQC_NEW_PASSPHRASE` (new). The same minimum length applies to the new passphrase.

### Verify a key

```sh
pqc fingerprint alice.pub
# b35e8e16-362c9e5d-1d42f209-eac13caa-fdfeeaff-f4fffb45-a7c9c144-c90c65d8
```

A fingerprint is the SHA-256 of the key type and raw public key bytes. Before
you encrypt to a `.pub` file you received, compare its fingerprint with the one
the owner tells you over a different channel (a call, a message app): a
substituted key would have a different fingerprint. It works on public keys
only.

### Encrypt

```sh
pqc encrypt --key alice.pub -o notes.txt.enc notes.txt   # file to file
pqc encrypt --key alice.pub notes.txt > notes.txt.enc    # file to stdout
echo "hello" | pqc encrypt --key alice.pub -o msg.enc    # stdin
pqc encrypt --key alice.pub --text "hello" -o msg.enc    # literal text
pqc encrypt --key alice.pub -o photos.enc photos/        # a whole folder

# several recipients: any one of them can decrypt
pqc encrypt -k alice.pub -k bob.pub -o notes.txt.enc notes.txt

# also sign, so the recipient knows it came from you
pqc encrypt -k bob.pub --sign-with alice-sign.sec -o notes.txt.enc notes.txt

# as text, to paste into an email or chat
pqc encrypt -k alice.pub --armor -o notes.txt.asc notes.txt

# no keypair: encrypt with a passphrase only
pqc encrypt --passphrase -o notes.txt.enc notes.txt
```

| Option | Description |
| --- | --- |
| `-k, --key <PUB>` | Recipient public key (required unless `-p`; repeat for several recipients, up to 1000) |
| `-p, --passphrase` | Encrypt with a passphrase instead of a public key (not combinable with `-k`) |
| `-o, --output <FILE>` | Output file (default: stdout; `-` means stdout) |
| `-t, --text <TEXT>` | Encrypt this text instead of a file or stdin |
| `--allow-expired` | Encrypt even to a key whose `expires` date has passed |
| `--sign-with <SEC>` | Also sign with a signing key (from `keygen --sign`); see [Sign and encrypt](#sign-and-encrypt) |
| `-a, --armor` | Write the ciphertext as text (see [ASCII armor](#ascii-armor)) |
| `--shred` | After a successful encryption, overwrite and delete the input (see [Shredding the input](#shredding-the-input)); needs an input and `-o FILE` |
| `[INPUT]` | Input file or folder (default: stdin; `-` means stdin) |

With several `-k` options each recipient decrypts with their own secret key, and
hybrid and ML-KEM-only keys can be mixed. Every recipient adds about 1.2 KB to
the file. Recipients are not hidden: anyone can count them and see their key type.
Files carry a format version byte. Files written by this version need this
version or newer to decrypt; files from earlier versions are still readable.

Ciphertext is binary. `pqc` refuses to write it to a terminal, so use `-o` or a
redirect.

### Passphrase-only mode

`encrypt --passphrase` needs no keypair: the file is encrypted under a key
stretched from a passphrase (Argon2id, 256 MiB, 3 passes, random salt). Decrypt
it with plain `decrypt`, leaving out `--key`; `pqc` sees from the header that a
passphrase is needed. It works for folders too.

```sh
pqc encrypt -p -o notes.txt.enc notes.txt
pqc decrypt -o notes.txt notes.txt.enc
```

The passphrase is prompted for (twice when encrypting) or read from
`PQC_PASSPHRASE`, and must be at least 12 characters when encrypting. The file
is only as strong as that passphrase, so prefer a random 5-6 word one. Unlike
a key file, anyone who can see the ciphertext can guess passphrases offline;
Argon2id only slows that down. It is not post-quantum in the same way as the
key modes: Argon2id and ChaCha20-Poly1305 with a 256-bit key are generally
believed to stay safe against quantum attack, but there is no KEM here, only
the passphrase's own entropy.

### Sign and encrypt

Encryption to a public key proves nothing about the sender: anyone can encrypt
to Bob. `--sign-with` adds the sender's signature, made with a signing key
(`keygen --sign`), so Bob can check who wrote the file.

```sh
pqc encrypt -k bob.pub --sign-with alice-sign.sec -o notes.txt.enc notes.txt
pqc decrypt -k bob.sec --verify-with alice-sign.pub -o notes.txt notes.txt.enc
```

- The signature travels inside the encrypted data, so outsiders cannot see who
  signed. The file grows by about 5.3 KB (the signer's public key and the
  signature).
- `--verify-with` requires the file to be signed by exactly that key. Without it,
  `decrypt` still checks the signature, but only against the key stored in the
  file, so all it can tell you is the signer's fingerprint. It prints that fingerprint with a note;
  compare it with the one Alice gave you over another channel (`pqc fingerprint`).
- The signature covers the whole file header as well as the data, so it belongs
  to this one encryption. Bob cannot take Alice's signature and re-encrypt the
  message to Carol as if Alice had sent it to her.
- `--verify-with` needs `-o`. The signature is checked after the last byte, so
  decrypted data must not appear on stdout before it passes. With `-o`, a file or
  folder is put in place only once the signature is valid; a failure leaves
  nothing behind. Without `--verify-with` on stdout, the data is written before
  the signature is checked, as with any decryption to stdout.
- It works with keys, `--passphrase`, folders, `--armor` and `--shred`. With
  `--passphrase` and an encrypted signing key, both ask for the same
  `PQC_PASSPHRASE` variable, so give the passphrases at the prompt.
- It signs the contents, not the file name, and says nothing about when the file
  was written. Bob can show a third party who sent a message only by revealing
  the decrypted file and the signature in it.
- Files made this way need this version or newer to decrypt.

### ASCII armor

`encrypt --armor` writes the ciphertext as text instead of binary, so it can be
pasted into an email or chat message, or printed to the terminal:

```
-----BEGIN PQC ENCRYPTED FILE-----
UFFDBAIo5BvfTOfQs0/fasvyyUVY8XGdM4gF0DUQeoVFnOOML0eog1IJYrtEgkRj
...
-----END PQC ENCRYPTED FILE-----
```

`decrypt` recognises armored input by itself, from a file or stdin, so there is
no matching option. It works with keys, with `--passphrase` and with folders.
The body is the normal binary file in base64 (64 characters a line), which makes
it a third bigger. Line breaks and blank lines do not matter, so text that a mail
program re-wrapped still decodes. A missing `END` line is an error, and damage
is caught by the same authentication as in the binary form. Only one armored
block per input is accepted.

### Shredding the input

`encrypt --shred` removes the plaintext once the ciphertext is safely written:

```sh
pqc encrypt -k alice.pub --shred -o notes.txt.enc notes.txt
```

The ciphertext is written and forced to disk first; only then is the input
overwritten with random bytes, synced and deleted. For a folder every file is
overwritten and the folders are removed. If the encryption fails nothing is
touched. It refuses stdin, `--text`, output to stdout, a symlink as input, and an
output that is the input. Symlinks and special files inside a folder are not
encrypted, so they are not deleted either; the folder is then kept, with a warning.

**This is best effort, not a guarantee.** Overwriting a file in place does not
reliably destroy the old data on SSDs (wear levelling), on journaling or
copy-on-write file systems (APFS, btrfs, ZFS, and others), or when the file has
been copied by snapshots, backups, cloud sync or the editor's temp files. Only
full-disk encryption, or destroying the disk, gives real assurance. `--shred`
does not verify that the ciphertext decrypts: check it first if the plaintext is
irreplaceable.

### Encrypt a folder

Give `encrypt` a folder instead of a file and it encrypts the whole tree into a
single file. The folder is archived (tar) and encrypted as a stream, so nothing
is written to disk unencrypted and large folders are fine. Decrypt it with `-o`
naming a new folder:

```sh
pqc encrypt -k alice.pub -o photos.enc photos/
pqc decrypt -k alice.sec -o photos-restored photos.enc
```

- Only regular files and folders are stored. Symlinks and special files are
  skipped with a warning. File names, sizes and the folder structure are inside
  the encryption, but the total size is visible.
- Owners, permissions and timestamps are not stored: files come back owned by you,
  with default permissions and the time of decryption. The new folder itself is
  created owner-only (mode `0700`) on Unix.
- The folder is unpacked under a temporary name next to the destination and
  renamed into place only once the whole file has authenticated, so a wrong key
  or damaged file leaves nothing behind. `-o` is required, and the destination
  must not exist: `pqc` never merges into or overwrites a folder.
- The archive comes from whoever holds your public key, so unpacking is strict:
  anything other than regular files and folders, and any path that would leave
  the destination (`..`, absolute paths), makes decryption fail.
- Writing the output file inside the folder being encrypted is refused.
- A folder file cannot be decrypted to stdout or a single file, and a normal file
  cannot be unpacked as a folder. Folder files need this version or newer.

### Decrypt

```sh
pqc decrypt --key alice.sec -o notes.txt notes.txt.enc
pqc decrypt --key alice.sec msg.enc            # prints to stdout
pqc decrypt --key alice.sec -o photos photos.enc   # an encrypted folder
pqc decrypt -o notes.txt notes.txt.enc           # passphrase-encrypted: no --key
```

Decryption fails if the key is wrong or if the data was corrupted, truncated,
reordered or tampered with. When writing to a file with `-o`, output goes to a
temporary file that replaces the destination only on success, so a failed
decryption leaves any existing file untouched. When writing to stdout, chunks
already verified have been written before a later failure is detected.

Prefer `-o` over shell redirection (`> notes.txt`). The shell creates or
truncates the redirect target before `pqc` starts, so a failed decryption (for
example a wrong passphrase) leaves an empty file, or wipes an existing one.

A hybrid secret key decrypts hybrid files, and an ML-KEM-only key decrypts
ML-KEM-only files; mixing them is rejected.

## Scripting: `--quiet` and `--json`

Two options for every command, accepted before or after the command name.

**`-q, --quiet`** prints only what you asked for. The status lines (`wrote ...`,
`fingerprint: ...`, `updated ...`, `shredded ...`, `signature valid`, notes about
a signer or an expiring key) are gone. Results stay (`fingerprint`, `info` and
decrypted data on stdout), and so do warnings and errors, because those are not
something to hide. The exit status says whether it worked:
`pqc verify -q -k alice.pub -s file.sig file && echo ok`.

**`--json`** prints the result as one line of JSON on stdout, and nothing else on
stdout or stderr. Warnings are collected in a `warnings` array. Because stdout
belongs to the JSON, commands that would send data there (`encrypt`, `decrypt`,
`sign`, `pubkey`) need `-o FILE` and fail without it.

```sh
$ pqc keygen --json --no-passphrase alice
{"ok":true,"command":"keygen","type":"hybrid","public_key":"alice.pub","secret_key":"alice.sec","fingerprint":"d114c20c-...","encrypted":false,"created":"2026-12-20","expires":null,"comment":null,"warnings":["secret key is stored UNENCRYPTED"]}

$ pqc verify --json -k alice-sign.pub -s report.sig report.pdf; echo $?
{"ok":false,"command":"verify","error":"signature is INVALID: wrong key, or the file or signature was altered","code":"invalid_signature"}
1
```

Every object has `ok` and `command`. A failure has `"ok": false` and an `error`
message, and the exit status is 1 as always (the object is printed on stdout, so a
script reads one place). `code` is `"invalid_signature"` for a signature that does
not verify (from `verify` or `decrypt --verify-with`), which tells it apart from
a missing file or a wrong key. Mistakes in the command line itself are reported
by the argument parser as text, with status 2, before `--json` takes effect.

| Command | Fields besides `ok`, `command` and `warnings` |
| --- | --- |
| `keygen` | `type` (`hybrid`, `ml-kem-768`, `signing`), `public_key`, `secret_key`, `fingerprint`, `encrypted`, `created`, `expires`, `comment` |
| `encrypt` | `output`, `recipients`, `passphrase`, `signed`, `folder`, `armor`, `shredded` |
| `decrypt` | `output`, `folder`, `signed`, `signer` (fingerprint or `null`), `signer_verified` (true only with `--verify-with`) |
| `sign` | `signature` (the file written) |
| `verify` | `valid` (always true; failure is an error), `signer` (fingerprint) |
| `passwd` | `key`, `encrypted` |
| `pubkey` | `output`, `fingerprint` |
| `info` | `type`, `fingerprint`, `created`, `expires`, `expired`, `days_left`, `comment` |
| `fingerprint` | `fingerprint` |

Dates are `YYYY-MM-DD`; absent values are `null`; the field set of a command may
grow in later versions, so read the fields you need and ignore the others.
Passphrase prompts still go to the terminal (use `PQC_PASSPHRASE` and
`PQC_NEW_PASSPHRASE` to avoid them).

## Graphical interface

![The pqc window, Encrypt tab](docs/pqc-gui.png)

Prebuilt apps are on the [Releases](https://github.com/eljake/pqc/releases) page,
named `pqc-gui-…`, next to the command line archives. Check your download against
`SHA256SUMS.txt`. To build it yourself:

```sh
cargo run --release -p pqc-gui
```

The apps are **not signed or notarized**, so the system warns the first time:

- **macOS:** unzip, move `pqc.app` to Applications, then Control-click it and choose
  Open (on macOS 15 and later: open it once, then Privacy & Security in System
  Settings, Open Anyway). Or run `xattr -dr com.apple.quarantine pqc.app`.
- **Windows:** run `pqc-gui-…-setup.exe` (installs for you alone, no administrator
  needed, adds a Start menu entry and can add a desktop shortcut; remove it under
  Installed apps), or unzip `pqc-gui.exe` and run it where it is. SmartScreen
  shows "Windows protected your PC": choose More info, then Run anyway.
- **Linux (Debian, Ubuntu and relatives):** `sudo apt install ./pqc-gui_…_amd64.deb`
  puts it in the application menu. On other distributions, `tar xzf` the archive and
  run `./install.sh` (for you alone, in `~/.local`; `./install.sh --remove` takes it
  out again), or just run `./pqc-gui`. It needs a desktop with the usual file
  chooser portal (GNOME, KDE and most others have one) for the file dialogs.

A window with five tabs, built with [egui](https://github.com/emilk/egui):

- **Encrypt** a file or a folder (choose it, or drop it on the window) to one or
  more public keys, or to a passphrase. Each chosen key shows its fingerprint,
  comment and expiry, so you can check it with its owner before you use it.
  Expired keys and signing keys are refused. An option writes the result as text,
  and another also signs it with one of your signing keys.
- **Decrypt** with your secret key or a passphrase. An option accepts the file
  only if a particular signer's key signed it (shown with its fingerprint to
  compare); a file from anyone else is refused and nothing is written.
- **Sign** writes a detached signature (a small `.sig` file) of a file with one of
  your signing keys, and **checks** a signature against the signer's public key. A
  good signature, a bad one and a real error (an unreadable file, a wrong kind of
  key) look different, and a bad signature is shown in red. Choosing a signer's key
  shows its fingerprint to compare with its owner. Dropping a file on the Check
  mode also finds the `.sig` next to it. Large files show progress and can be
  cancelled.
- **Keys** lists the keys in your key folder and makes new ones. Your own keys
  (those with a `.sec` file) show their fingerprint, comment, expiry and whether
  the secret key is protected by a passphrase, with a button to encrypt to a key or
  to use it for decrypting. Public keys that other people sent you can live in the
  same folder and are listed separately (*Add a public key…* copies one there,
  after checking that it really is a public key, and never overwrites anything).
  The fingerprint has a Copy button, for checking it with the key's owner. A key
  card can also add, change or remove the passphrase of its secret key (*Change
  passphrase…*, *Remove passphrase…*); removing it asks for confirmation first.
  *Delete…* removes a key from the folder. For one of your own keys it spells out
  that files encrypted to it can never be opened again and makes you tick that you
  have a backup or no longer need it; a public key someone sent you is simply
  removed, and can be added again.
  *Create a new key* takes a name, a type (encryption or signing), an optional
  comment and expiry, and a passphrase (on by default; a warning shows if you turn
  it off). The folder is `~/Library/Application Support/pqc/keys` on macOS,
  `%APPDATA%\pqc\keys` on Windows and `~/.local/share/pqc/keys` on Linux (the
  Microsoft Store version uses `Documents\pqc\keys`, because Windows deletes a Store
  app's app-data folder when it is uninstalled), and you can point the tab at any
  other folder. Existing keys are never overwritten.
- **Help** is a short guide inside the window: getting started, encrypting and
  decrypting, keys and fingerprints, passphrases, what the error messages mean and
  what the app cannot do yet.
- A **passphrase dialog** appears when one is needed (and never for an unencrypted
  key). A new passphrase is asked for twice and must meet the length rule.
- The work runs on a **background thread** with a progress bar and a **Cancel**
  button; a cancelled or failed run writes nothing. You are asked before an
  existing file is replaced.

It cannot yet securely erase the original after encrypting
(`--shred` on the command line does). Every button, box and field has an accessible
name, which a test checks, but it has not been tried with a real screen reader. The key folder you choose is remembered between runs, in `gui-settings.txt` next to the
`keys` folder (one line, safe to edit or delete); if that folder is gone at the
next start, the default one is shown instead, with a note. Passphrases are typed
into a field of its own (not egui's text box, which keeps an unwiped undo history):
it holds the text in one fixed, memory-locked buffer, wipes every deleted byte
at once, and wipes egui's copies of the key presses after reading them. It cannot
reach copies the system makes before egui sees a key press, and it has no
copy/cut, undo or selection (see the
[threat model](THREAT_MODEL.md#secrets-in-memory)); for the most sensitive use,
the command line is still the more careful choice.

## Using the library

`pqc::api` is the interface for programs that are not the command line (the
planned GUI uses it). Every operation takes a request struct and returns a report
struct. Nothing in it prompts, prints, reads environment variables or keeps global
state:

- **Passphrases** come from a callback (`Ask`), which is called only when one is
  needed, so an unencrypted key never asks. A front end shows its own dialog; to
  decline, the callback returns an error and the operation stops.
- **Warnings and notes** (an expired key, an unencrypted key, an item left out of a
  folder) go to a `Notify` sink; `Vec<Notice>` collects them.
- **Progress and cancelling**: pass a `ProgressFn` and it is called after each
  64 KiB block with the bytes done and the total, when known. Returning
  `ControlFlow::Break(())` stops the operation, and `api::is_cancelled(&err)`
  recognises the resulting error. A cancelled or failed operation leaves no output
  file behind, because files are written to a temporary name and renamed only on
  success.
- **Errors** are `Err(Box<dyn Error>)` with a message fit to show. A signature that
  does not verify is the type `pqc::BadSignature`, so it can be told from other
  failures with `downcast_ref`.

```rust
use pqc::api::{self, Input, KeyKind, Recipients};

let keys = [std::path::PathBuf::from("alice.pub")];
let report = api::encrypt(
    api::EncryptRequest {
        to: Recipients::Keys(&keys),
        input: Input::Path("report.pdf".into()),
        output: Some("report.pdf.enc".into()),
        armor: false,
        sign_with: None,
        allow_expired: false,
        shred: false,
        progress: None,
    },
    &mut Vec::new(), // notices
)?;
```

The operations are `keygen`, `key_info`, `fingerprint_file`, `export_public`,
`change_passphrase`, `sign`, `verify`, `encrypt` and `decrypt`. They block until
done, so a GUI runs them on a worker thread. Call `pqc::mem::harden()` once at
start-up, and `pqc::mem::lock_string` on a passphrase you hold, for the memory
protection described under [Memory hygiene](#memory-hygiene).

The API is not frozen yet: it may change before 1.0, as the GUI shows what it needs.

## Memory hygiene

On Linux, macOS and other Unix systems `pqc` protects secrets in memory, as far
as an ordinary program can:

- **No core dumps.** At startup it sets the core-file size limit to zero (hard
  limit too, so it cannot be raised again), so a crash never writes a file
  containing a passphrase or key. On Linux it also marks the process
  non-dumpable, which stops other processes of the same user from attaching
  with `ptrace` or reading `/proc/PID/mem`.
- **No swap for the main secrets.** Passphrases, decrypted key bytes, the key
  file text and the keys derived from passphrases are `mlock`ed, so the system
  does not write those pages to swap. This is best effort: if the memory-lock
  limit (`ulimit -l`) is too low, `pqc` carries on without locking. Locked pages
  stay locked until the program exits.
- All of these buffers are also wiped when they are no longer needed (`zeroize`).

What it does not cover:

- The 256 MiB Argon2id working memory is far above typical lock limits, so it can
  be swapped. It holds values derived from the passphrase, not the passphrase.
- Library internals: the expanded ML-KEM, ML-DSA and X25519 keys inside the
  crypto crates are not under our control and are wiped by those crates, not locked.
- `PQC_PASSPHRASE` sits in the process environment, where `/proc/PID/environ`
  (same user) and `ps eww` on some systems can show it. Prefer the prompt.
- The terminal or `rpassword` may hold a copy briefly, and the decrypted
  plaintext itself is not locked.
- Hibernation writes all memory to disk regardless; use full-disk encryption.
- Windows has no equivalent yet.

## Benchmarks

```sh
cargo bench --features bench                 # everything, 8 MiB of data
cargo bench --features bench -- encrypt      # only the cases with "encrypt" in the name
cargo bench --features bench -- --quick      # short runs on 1 MiB, for a smoke test
cargo bench --features bench -- --size 64    # 64 MiB of data
```

It times key generation, unlocking a passphrase-protected key, encrypting and
decrypting with each kind of key, signing and verifying, armor and folders. There
is no benchmark framework: each case runs for a time budget and the median and
fastest run are printed. Results depend on the machine, so compare runs on the
same one. For scale, on an Apple M5 (macOS, release build, 8 MiB of data):

| Operation | Median | Throughput |
| --- | ---: | ---: |
| keygen hybrid (X25519 + ML-KEM-768) | 36.96 us | 27057.0 /s |
| keygen ML-KEM-768 only | 28.58 us | 34985.8 /s |
| keygen ML-DSA-65 signing | 118.38 us | 8447.7 /s |
| unlock encrypted key (Argon2id 256 MiB) | 250.96 ms | 4.0 /s |
| encrypt, hybrid key | 7.26 ms | 1102 MiB/s |
| encrypt, ML-KEM-only key | 7.24 ms | 1104 MiB/s |
| encrypt, several recipients | 8.12 ms | 985 MiB/s |
| encrypt, hybrid key + signature | 11.47 ms | 697 MiB/s |
| encrypt, passphrase (Argon2id + data) | 259.09 ms | 3.9 /s |
| decrypt, hybrid key | 7.28 ms | 1099 MiB/s |
| decrypt, ML-KEM-only key | 7.23 ms | 1106 MiB/s |
| decrypt, hybrid key + verify signer | 11.42 ms | 700 MiB/s |
| open header, key not among 5-10 recipients | 316.62 us | 3158.3 /s |
| sign (ML-DSA-65, detached) | 4.50 ms | 1777 MiB/s |
| verify (ML-DSA-65, detached) | 4.29 ms | 1865 MiB/s |
| armor, encode | 14.70 ms | 544 MiB/s |
| armor, decode | 139.64 ms | 57 MiB/s |
| encrypt folder (200 files of 4 KiB) | 2.50 ms | 312 MiB/s |

What this says:

- Encryption and decryption run at about 1.1 GiB/s with ChaCha20-Poly1305, and
  the hybrid key costs no more than the ML-KEM-only one: the key exchange is
  microseconds, so file size decides the time. Each extra recipient adds about
  0.1 ms.
- Adding a signature makes large files take about 60 percent longer, because
  the data is hashed with SHA-512 as well.
- Anything involving a passphrase takes about a quarter of a second, all of it
  Argon2id (256 MiB, 3 passes). That is deliberate: it is the cost an attacker
  pays per guess.
- Armor decoding is much slower than encoding. It is not a bottleneck for the
  small texts it is meant for.

## Test vectors

`cargo test` checks the implementation against known answers, not only against
itself:

- the official NIST ACVP vectors for **ML-KEM-768** (key generation,
  encapsulation, decapsulation with implicit rejection, public key validation) and
  **ML-DSA-65** (key generation, deterministic signing, signature verification
  including altered signatures), in [`tests/kat/`](tests/kat/);
- the RFC vectors for ChaCha20-Poly1305 (8439), HKDF-SHA256 (5869), X25519 (7748)
  and Argon2id (9106), and the SHA-2 examples from FIPS 180-4;
- **published format test vectors**: public test keys and one ciphertext of every
  kind (one key, legacy ML-KEM-only, several recipients, passphrase, signed,
  armored, folder) plus a detached signature, in [`tests/vectors/`](tests/vectors/).
  Later versions of `pqc` must keep decrypting them, and another implementation
  can use them to check that it reads the format correctly.

## Windows

`pqc` builds and runs on Windows, and files and keys work on any platform.

- **Use `-o FILE` and file paths, not pipes or `>`, in Windows PowerShell 5.1.**
  It re-encodes the output of native programs as text, which corrupts
  ciphertext. cmd.exe and PowerShell 7.4+ pass the bytes through unchanged.
- Decrypting binary data without `-o` fails, because the Windows console only
  accepts valid UTF-8 text.
- When typing input on stdin, end it with Ctrl+Z then Enter (not Ctrl+D).

## Key file format

Keys are text files with the key on the first line (hex after the prefix):

| File | Contents |
| --- | --- |
| `*.pub` (hybrid) | `pqc-x25519-mlkem768-public:` + X25519 public key (32 B) \| ML-KEM encapsulation key |
| `*.sec` (hybrid) | `pqc-x25519-mlkem768-secret:` + ML-KEM seed (64 B) \| X25519 secret (32 B) |
| `*.sec` (hybrid, encrypted, default) | `pqc-x25519-mlkem768-secret-argon2id-v2:` + salt (16 B) \| nonce (12 B) \| AEAD(secret) |
| `*.pub` (ML-KEM only) | `pqc-mlkem768-public:` + encapsulation key |
| `*.sec` (ML-KEM only) | `pqc-mlkem768-secret:` (or `-secret-argon2id-v2:` when encrypted) + 64-byte seed |
| `*.pub` (signing) | `pqc-mldsa65-public:` + ML-DSA-65 verifying key (1952 B) |
| `*.sec` (signing) | `pqc-mldsa65-secret:` (or `-secret-argon2id-v2:` when encrypted) + 32-byte seed |
| signature | `pqc-mldsa65-signature:` + ML-DSA-65 signature (3309 B) |

Public key files may be followed by `created:`, `expires:` and `comment:` lines
(see [Key metadata](#key-metadata-dates-and-a-comment)).

Passphrase encryption uses Argon2id (256 MiB, 3 passes, 1 lane); the key-file
prefix is bound as AAD. Keys created by earlier releases use the `-v1:` prefix
(64 MiB) and can still be read; new keys are always written as `-v2:`.

## Ciphertext format

```
"PQC" | version (0x04) | mode | body

mode 2 (hybrid):     ephemeral X25519 public key (32 B) | ML-KEM-768 ciphertext (1088 B) | chunk*
mode 1 (ML-KEM):     ML-KEM-768 ciphertext (1088 B) | chunk*
mode 4 (passphrase): salt (16 B) | chunk*
mode 3 (recipients): recipient count (u16, big-endian) | entry* | chunk*

mode | 0x80: the plaintext is a tar archive of a folder, not a single file
mode | 0x40: the plaintext ends with signer public key (1952 B) | ML-DSA-65 signature (3309 B)

entry = kind (1 = ML-KEM only, 2 = hybrid) | [ephemeral X25519 public key (32 B), hybrid only]
        | ML-KEM-768 ciphertext (1088 B) | wrapped file key (32 B + 16 B tag)
```

- The version byte is currently `4`. A reader rejects versions it does not
  know, so the format can change without old programs misreading new files. The
  header, including version and mode, is bound to every chunk as AAD.
- Legacy: version 0.7 and earlier wrote a 4-byte ASCII magic instead, `PQC1`, `PQC2`
  or `PQC3` (the same as modes 1, 2 and 3, with no version or mode byte). These
  files are still read, but never written.
- Mode 3: a random 32-byte file key encrypts the chunks. For each recipient the key
  is derived exactly as for modes 1 and 2 (a fresh encapsulation per recipient) and
  used once to wrap the file key (ChaCha20-Poly1305, fixed nonce, AAD
  `"pqc-tool v3 file key"`). A recipient tries the entries that match their key type.
  The whole header, including every entry, is bound to each chunk as AAD, so
  changing, adding or removing a recipient entry is detected. Files with one
  recipient use mode 1 or 2.

- Mode 4: no recipients. The key is
  `HKDF-SHA256(salt = file salt, ikm = Argon2id(passphrase, salt; 256 MiB, 3 passes, 1 lane), info = "pqc-tool v4 passphrase file key")`.
  A wrong passphrase shows up as a failed authentication of the first chunk.
  Older versions reject mode 4 files as unreadable.

- Each chunk is the AEAD encryption of up to 64 KiB of plaintext (plus a 16-byte tag).
- Mode 2 key: `HKDF-SHA256(salt = "PQC2", ikm = ss_mlkem | ss_x25519 | ephemeral_pk | recipient_x25519_pk | mlkem_ct, info = "pqc-tool v2 x25519+mlkem768 chacha20poly1305 key")`.
  Low-order X25519 points (all-zero shared secret) are rejected.
- Mode 1 key: `HKDF-SHA256(salt = "PQC1", ikm = shared secret, info = "pqc-tool v1 chacha20poly1305 key")`.
- Nonce: 8-byte big-endian chunk counter, 3 zero bytes, then a 1-byte
  final-chunk flag.
- The whole header (magic, version, mode and KEM data) is bound to every chunk as AAD.
- The last chunk is always shorter than a full chunk (possibly empty), so
  dropping trailing chunks is detected, even at a chunk boundary.

- Signed files (flag 0x40): the signature is made over
  `SHA-512(header) | SHA-512(data)` with ML-DSA-65 and the context
  `"pqc-tool v1 signed encryption"`, and appended to the plaintext before
  chunking, so it is encrypted and authenticated like the data. The header
  carries the flag as AAD, so clearing it is detected.
- Armor is a transport wrapper, not part of the format: the base64 body is exactly
  the binary file described above, so the version and mode bytes are unchanged.

## Dependencies

`ml-kem`, `ml-dsa`, `x25519-dalek`, `chacha20poly1305`, `hkdf`, `sha2`, `argon2`,
`zeroize`, `getrandom`, `rpassword`, `clap`, and `libc` on Unix.

## License

GNU General Public License v3.0
