# pqc

Post-quantum hybrid file and text encryption in Rust.

`pqc` encrypts data to a recipient's **ML-KEM-768** (FIPS 203) public key. A fresh
shared secret is encapsulated for every message, a 256-bit key is derived with
**HKDF-SHA256**, and the data is encrypted with **ChaCha20-Poly1305** in
authenticated 64 KiB chunks.

> **Warning:** this is an unaudited hobby project. Do not rely on it to protect
> data you cannot afford to lose or leak.

## Build

```sh
cargo build --release
# binary: ./target/release/pqc
```

Run the tests with `cargo test`.

Prebuilt binaries for Windows, Linux and macOS (Apple Silicon) are on the
[Releases](https://github.com/eljake/pqc/releases) page. Check your download
against `SHA256SUMS.txt`. macOS may block the unsigned binary the first time;
run `xattr -d com.apple.quarantine pqc` to allow it.

### Making a release

1. Set `version` in `Cargo.toml` (for example `0.2.0`) and commit it.
2. Tag the commit and push the tag:

   ```sh
   git tag v0.2.0
   git push origin v0.2.0
   ```

The release workflow checks that the tag matches `Cargo.toml`, runs the tests
and builds on each platform, then publishes a GitHub Release with the archives
and checksums.

## Usage

### Generate a keypair

```sh
pqc keygen alice
# wrote alice.pub (share this)
# wrote alice.sec (keep secret!)
```

`keygen` never overwrites existing files. The `.sec` file is created with mode
`0600` on Unix. On Windows it inherits the folder's permissions and `keygen`
prints a warning: keep it in a folder only you can read, such as your user
profile. **Never commit or share the `.sec` file.**

### Encrypt

```sh
pqc encrypt --key alice.pub -o notes.txt.enc notes.txt   # file to file
pqc encrypt --key alice.pub notes.txt > notes.txt.enc    # file to stdout
echo "hello" | pqc encrypt --key alice.pub -o msg.enc    # stdin
pqc encrypt --key alice.pub --text "hello" -o msg.enc    # literal text
```

| Option | Description |
| --- | --- |
| `-k, --key <PUB>` | Recipient public key (required) |
| `-o, --output <FILE>` | Output file (default: stdout; `-` means stdout) |
| `-t, --text <TEXT>` | Encrypt this text instead of a file or stdin |
| `[INPUT]` | Input file (default: stdin; `-` means stdin) |

Ciphertext is binary. `pqc` refuses to write it to a terminal, so use `-o` or a
redirect.

### Decrypt

```sh
pqc decrypt --key alice.sec -o notes.txt notes.txt.enc
pqc decrypt --key alice.sec msg.enc            # prints to stdout
```

Decryption fails if the key is wrong or if the data was corrupted, truncated,
reordered or tampered with. In that case no further plaintext is written after
the failing chunk.

## Windows

`pqc` builds and runs on Windows, and files and keys work on any platform.

- **Use `-o FILE` and file paths, not pipes or `>`, in Windows PowerShell 5.1.**
  It re-encodes the output of native programs as text, which corrupts
  ciphertext. cmd.exe and PowerShell 7.4+ pass the bytes through unchanged.
- Decrypting binary data without `-o` fails, because the Windows console only
  accepts valid UTF-8 text.
- When typing input on stdin, end it with Ctrl+Z then Enter (not Ctrl+D).

## Key file format

Keys are single-line text files:

| File | Contents |
| --- | --- |
| `*.pub` | `pqc-mlkem768-public:` + hex of the encapsulation key |
| `*.sec` | `pqc-mlkem768-secret:` + hex of the 64-byte ML-KEM seed |

## Ciphertext format

```
"PQC1" | ML-KEM-768 ciphertext (1088 bytes) | chunk*
```

- Each chunk is the AEAD encryption of up to 64 KiB of plaintext (plus a 16-byte tag).
- Key: `HKDF-SHA256(salt = "PQC1", ikm = shared secret, info = "pqc-tool v1 chacha20poly1305 key")`.
- Nonce: 8-byte big-endian chunk counter, 3 zero bytes, then a 1-byte
  final-chunk flag.
- The header (magic + KEM ciphertext) is bound to every chunk as AAD.
- The last chunk is always shorter than a full chunk (possibly empty), so
  dropping trailing chunks is detected, even at a chunk boundary.

## Dependencies

`ml-kem`, `chacha20poly1305`, `hkdf`, `sha2`, `clap`.
