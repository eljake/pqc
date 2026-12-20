//! pqc — hybrid post-quantum file/text encryption.
//!
//! Default ("PQC2"): X25519 + ML-KEM-768 (FIPS 203) hybrid. Both shared
//! secrets, plus the X25519 public keys and the ML-KEM ciphertext, are fed to
//! HKDF-SHA256, so the message stays confidential unless BOTH X25519 and
//! ML-KEM are broken. The 256-bit key encrypts the data with ChaCha20-Poly1305
//! in authenticated 64 KiB chunks (truncation/reordering is detected).
//!
//! File format (current, version 4): "PQC" | version (1 B) | mode (1 B) | body
//!   mode 2: ephemeral X25519 pk (32 B) | ML-KEM-768 ct (1088 B) | chunk*
//!   mode 1: ML-KEM-768 ct (1088 B) | chunk*          (ML-KEM only key)
//!   mode 3: count (u16 BE) | entry* | chunk*         (several recipients)
//!     entry = kind (1 = ML-KEM, 2 = hybrid) | [ephemeral X25519 pk] |
//!             ML-KEM-768 ct | file key wrapped for that recipient (48 B)
//! A single recipient uses mode 1/2; several use mode 3, where a random file
//! key encrypts the chunks and is wrapped separately to every recipient.
//! Bit 0x80 of the mode byte means the plaintext is a tar archive of a folder
//! (written by `encrypt` when given a directory) rather than a single file.
//! The version byte lets the format evolve: a reader rejects any version it
//! does not know. Earlier releases wrote a 4-byte ASCII magic instead
//! ("PQC1" = mode 1, "PQC2" = mode 2, "PQC3" = mode 3); those files are still
//! read but never written.
//! Each chunk is AEAD(plaintext <= 64 KiB). Nonce = 8-byte big-endian chunk
//! counter | 3 zero bytes | final-chunk flag. The header is bound as AAD.
//! The last chunk is always shorter than a full chunk (possibly empty).
//!
//! Signatures: ML-DSA-65 (FIPS 204) over the SHA-512 digest of the file, with
//! the context string `SIGN_CTX`; detached, text-encoded, randomised.
//!
//! Signed encryption (mode flag 0x40): the encrypted plaintext ends with the
//! signer's verifying key and an ML-DSA-65 signature (context `SIGN_ENC_CTX`)
//! over SHA-512(header) | SHA-512(data), so a signature belongs to one
//! encryption and cannot be lifted into another file.
//!
//! Secret keys are stored as seeds (ML-KEM 64 B [+ X25519 32 B]), by default
//! encrypted with a passphrase (Argon2id -> ChaCha20-Poly1305). Output files
//! are written to a temporary file and renamed only after success, so a failed
//! or tampered decryption never leaves partial plaintext or clobbers a file.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;

use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, KeyInit, Nonce};
use clap::{Parser, Subcommand};
use hkdf::Hkdf;
use ml_dsa::{Generate, Keypair, MlDsa65, Signature, SigningKey, VerifyingKey};
use ml_kem::kem::{Decapsulate, Encapsulate, Kem, KeyExport};
use ml_kem::{Ciphertext, DecapsulationKey, EncapsulationKey, MlKem768, Seed};
use sha2::{Digest, Sha256, Sha512};
use x25519_dalek::{PublicKey as XPublic, StaticSecret as XSecret};

const MAGIC: &[u8; 4] = b"PQC1"; // legacy: ML-KEM only
const MAGIC2: &[u8; 4] = b"PQC2"; // legacy: X25519 + ML-KEM hybrid
const MAGIC3: &[u8; 4] = b"PQC3"; // legacy: several recipients
const MAGIC_PREFIX: &[u8; 3] = b"PQC";
const FORMAT_VERSION: u8 = 4; // 1-3 were the ASCII digits of the legacy magics
const MODE_PQ: u8 = 1;
const MODE_HYBRID: u8 = 2;
const MODE_MULTI: u8 = 3;
const MODE_PASS: u8 = 4; // passphrase only, no keypair
const PASS_INFO: &[u8] = b"pqc-tool v4 passphrase file key";
const PASS_MEM_KIB: u32 = 256 * 1024;
const FLAG_ARCHIVE: u8 = 0x80; // mode bit: the plaintext is a tar archive of a folder
const FLAG_SIGNED: u8 = 0x40; // mode bit: the plaintext ends in the sender's key and signature
const SIGN_ENC_CTX: &[u8] = b"pqc-tool v1 signed encryption";
const SIGN_PK_LEN: usize = 1952; // ML-DSA-65 verifying key
const SIG_LEN: usize = 3309; // ML-DSA-65 signature
const TRAILER_LEN: usize = SIGN_PK_LEN + SIG_LEN;
const KIND_PQ: u8 = 1;
const KIND_HYBRID: u8 = 2;
const MAX_RECIPIENTS: usize = 1000;
const FILE_KEY_LEN: usize = 32;
const WRAPPED_KEY_LEN: usize = FILE_KEY_LEN + 16;
const WRAP_AAD: &[u8] = b"pqc-tool v3 file key";
const WRAP_NONCE: [u8; 12] = [0xff; 12]; // each wrapping key is single-use
const SIGN_PUB_PREFIX: &str = "pqc-mldsa65-public:";
const SIGN_SEC_PREFIX: &str = "pqc-mldsa65-secret:";
const SIGN_SEC_ENC_PREFIX: &str = "pqc-mldsa65-secret-argon2id-v2:";
const SIGN_SIG_PREFIX: &str = "pqc-mldsa65-signature:";
const SIGN_SEED_LEN: usize = 32;
/// ML-DSA context string: separates these signatures from any other use of a key.
const SIGN_CTX: &[u8] = b"pqc-tool v1 file signature";
const X_LEN: usize = 32;
const KEM_CT_LEN: usize = 1088; // ML-KEM-768 ciphertext
const CHUNK: usize = 64 * 1024;
const TAG: usize = 16;
const PUB_PREFIX: &str = "pqc-mlkem768-public:";
const SEC_PREFIX: &str = "pqc-mlkem768-secret:";
// Encrypted secret-key prefixes. The version fixes the Argon2id memory cost
// (the parameters are not stored in the file): v1 = 64 MiB, v2 = 256 MiB.
// New keys use v2; v1 is read-only for keys created by earlier releases.
const SEC_ENC_PREFIX_V1: &str = "pqc-mlkem768-secret-argon2id-v1:";
const SEC_ENC_PREFIX: &str = "pqc-mlkem768-secret-argon2id-v2:";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const SEED_LEN: usize = 64;
const HYB_PUB_PREFIX: &str = "pqc-x25519-mlkem768-public:";
const HYB_SEC_PREFIX: &str = "pqc-x25519-mlkem768-secret:";
const HYB_SEC_ENC_PREFIX_V1: &str = "pqc-x25519-mlkem768-secret-argon2id-v1:";
const HYB_SEC_ENC_PREFIX: &str = "pqc-x25519-mlkem768-secret-argon2id-v2:";
const HYBRID_INFO: &[u8] = b"pqc-tool v2 x25519+mlkem768 chacha20poly1305 key";
const HKDF_INFO: &[u8] = b"pqc-tool v1 chacha20poly1305 key";

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Parser)]
#[command(version, about = "Post-quantum (ML-KEM-768) file and text encryption")]
struct Cli {
    /// Print only what was asked for: no progress or status messages (errors
    /// and warnings still appear, and the exit status tells success)
    #[arg(short, long, global = true)]
    quiet: bool,
    /// Print the result as one line of JSON on stdout, for scripts. Needs -o
    /// wherever the output would otherwise go to stdout; errors are JSON too
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

/// Optional facts recorded in a public key file.
#[derive(clap::Args)]
struct MetaArgs {
    /// Note stored in the public key, such as a name or e-mail address
    #[arg(long)]
    comment: Option<String>,
    /// When the key stops being valid: a date (2027-12-31) or a time from now
    /// (90d, 12w, 6m, 2y). `encrypt` refuses expired keys
    #[arg(long)]
    expires: Option<String>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate a keypair: <NAME>.pub and <NAME>.sec
    Keygen {
        name: PathBuf,
        /// Store the secret key unencrypted (not recommended)
        #[arg(long)]
        no_passphrase: bool,
        /// Generate a legacy ML-KEM-only key (no X25519 hybrid)
        #[arg(long)]
        pq_only: bool,
        /// Generate an ML-DSA-65 signing key (for `sign` / `verify`) instead
        /// of an encryption key
        #[arg(long, conflicts_with = "pq_only")]
        sign: bool,
        #[command(flatten)]
        meta: MetaArgs,
    },
    /// Sign a file (or stdin) with a signing key; prints a detached signature
    Sign {
        /// Your signing key (.sec, made with `keygen --sign`)
        #[arg(short, long)]
        key: PathBuf,
        /// Input file (default: stdin)
        input: Option<PathBuf>,
        /// Output file for the signature (default: stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Verify a detached signature of a file (or stdin)
    Verify {
        /// The signer's public key (.pub)
        #[arg(short, long)]
        key: PathBuf,
        /// Signature file produced by `sign`
        #[arg(short, long)]
        signature: PathBuf,
        /// Input file (default: stdin)
        input: Option<PathBuf>,
    },
    /// Change (or remove) the passphrase of a secret key
    Passwd {
        /// Secret key (.sec), rewritten in place
        key: PathBuf,
        /// Store the key unencrypted instead of under a new passphrase (not recommended)
        #[arg(long)]
        no_passphrase: bool,
    },
    /// Print the public key belonging to a secret key
    Pubkey {
        /// Secret key (.sec)
        key: PathBuf,
        #[command(flatten)]
        meta: MetaArgs,
        /// Record this creation date (YYYY-MM-DD); the secret key does not
        /// know it, so it is only written when you give it
        #[arg(long)]
        created: Option<String>,
        /// Output file (default: stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Show a public key's type, fingerprint, dates and comment
    Info {
        /// Public key (.pub)
        key: PathBuf,
    },
    /// Print the fingerprint of a public key, to verify it out of band
    Fingerprint {
        /// Public key (.pub)
        key: PathBuf,
    },
    /// Encrypt a file, a folder (or stdin) to a public key
    Encrypt {
        /// Recipient public key (.pub); repeat for several recipients
        #[arg(short, long, required_unless_present = "passphrase")]
        key: Vec<PathBuf>,
        /// Encrypt with a passphrase instead of a public key (symmetric; no
        /// keypair needed). Decrypt with `decrypt` and no --key
        #[arg(short, long, conflicts_with = "key")]
        passphrase: bool,
        /// Input file or folder (default: stdin)
        input: Option<PathBuf>,
        /// Output file (default: stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Encrypt this text instead of a file/stdin
        #[arg(short, long, conflicts_with = "input")]
        text: Option<String>,
        /// Encrypt even to a public key whose expiry date has passed
        #[arg(long)]
        allow_expired: bool,
        /// After a successful encryption, overwrite and delete the input file
        /// or folder. Needs an input and -o FILE. Unreliable on SSDs, journaling
        /// and copy-on-write file systems; see the README
        #[arg(long, requires = "input", requires = "output", conflicts_with = "text")]
        shred: bool,
        /// Also sign with this signing key (.sec, from `keygen --sign`), so
        /// recipients can tell who sent the file. See `decrypt --verify-with`
        #[arg(long)]
        sign_with: Option<PathBuf>,
        /// Write the ciphertext as text (base64 between BEGIN/END lines) for
        /// pasting into email or chat. `decrypt` reads either form
        #[arg(short, long)]
        armor: bool,
    },
    /// Decrypt a file or an encrypted folder (or stdin) with a secret key,
    /// or with a passphrase when no key is given
    Decrypt {
        /// Your secret key (.sec); omit for a passphrase-encrypted file
        #[arg(short, long)]
        key: Option<PathBuf>,
        /// Require the file to be signed by this signer's public key (.pub)
        #[arg(long)]
        verify_with: Option<PathBuf>,
        /// Input file (default: stdin)
        input: Option<PathBuf>,
        /// Output file (default: stdout); for an encrypted folder, the new
        /// folder to unpack it into (required, must not exist)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

/// What the program says besides its result: `--quiet` hides status messages,
/// `--json` replaces everything with one JSON object on stdout.
mod ui {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    static QUIET: AtomicBool = AtomicBool::new(false);
    static JSON: AtomicBool = AtomicBool::new(false);
    static COMMAND: Mutex<&'static str> = Mutex::new("");
    static WARNINGS: Mutex<Vec<String>> = Mutex::new(Vec::new());

    pub fn start(quiet: bool, json: bool, command: &'static str) {
        QUIET.store(quiet || json, Ordering::Relaxed);
        JSON.store(json, Ordering::Relaxed);
        *COMMAND.lock().unwrap() = command;
    }

    pub fn json() -> bool {
        JSON.load(Ordering::Relaxed)
    }

    /// Status messages and plain-text results are wanted.
    pub fn chatty() -> bool {
        !QUIET.load(Ordering::Relaxed)
    }

    pub fn command() -> &'static str {
        *COMMAND.lock().unwrap()
    }

    /// A warning: shown on stderr, or (with `--json`) kept for the result.
    pub fn warn(msg: String) {
        if json() {
            WARNINGS.lock().unwrap().push(msg);
        } else {
            eprintln!("warning: {msg}");
        }
    }

    pub fn warnings() -> Vec<String> {
        std::mem::take(&mut *WARNINGS.lock().unwrap())
    }
}

/// A status message on stderr, unless `--quiet` or `--json`.
macro_rules! info {
    ($($arg:tt)*) => {
        if ui::chatty() {
            eprintln!($($arg)*);
        }
    };
}

/// A plain-text result on stdout, unless `--quiet` or `--json`.
macro_rules! out {
    ($($arg:tt)*) => {
        if ui::chatty() {
            println!($($arg)*);
        }
    };
}

/// A warning: always shown, but collected into the result with `--json`.
macro_rules! warn {
    ($($arg:tt)*) => {
        ui::warn(format!($($arg)*))
    };
}

/// A signature that does not verify, so that scripts can tell it from an
/// ordinary failure (`"code": "invalid_signature"` with `--json`).
#[derive(Debug)]
struct BadSignature(&'static str);

impl std::fmt::Display for BadSignature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for BadSignature {}

fn json_quote(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// The result of a command as one JSON object, built field by field. It is
/// only printed with `--json`.
struct Json(String);

impl Json {
    fn new(command: &str) -> Json {
        Json(format!("{{\"ok\":true,\"command\":{}", json_quote(command)))
    }

    fn field(mut self, key: &str, value: String) -> Json {
        self.0.push_str(&format!(",{}:{value}", json_quote(key)));
        self
    }

    fn str(self, key: &str, value: &str) -> Json {
        self.field(key, json_quote(value))
    }

    fn opt(self, key: &str, value: Option<&str>) -> Json {
        self.field(key, value.map_or("null".into(), json_quote))
    }

    fn path(self, key: &str, value: &Path) -> Json {
        self.str(key, &value.display().to_string())
    }

    fn opt_path(self, key: &str, value: Option<&Path>) -> Json {
        let shown = value.map(|p| p.display().to_string());
        self.opt(key, shown.as_deref())
    }

    fn bool(self, key: &str, value: bool) -> Json {
        self.field(key, value.to_string())
    }

    fn num(self, key: &str, value: i64) -> Json {
        self.field(key, value.to_string())
    }

    /// Print the object (with any warnings) if `--json` was given.
    fn emit(self) {
        if ui::json() {
            println!("{}", self.finish());
        }
    }

    fn finish(mut self) -> String {
        let warnings = ui::warnings();
        if !warnings.is_empty() {
            let list: Vec<String> = warnings.iter().map(|w| json_quote(w)).collect();
            self = self.field("warnings", format!("[{}]", list.join(",")));
        }
        self.0.push('}');
        self.0
    }
}

/// The failure object printed with `--json`.
fn json_error(e: &(dyn std::error::Error + 'static)) -> String {
    let mut j = Json(format!(
        "{{\"ok\":false,\"command\":{},\"error\":{}",
        json_quote(ui::command()),
        json_quote(&e.to_string())
    ));
    if e.downcast_ref::<BadSignature>().is_some() {
        j = j.str("code", "invalid_signature");
    }
    j.finish()
}

impl Cmd {
    fn name(&self) -> &'static str {
        match self {
            Cmd::Keygen { .. } => "keygen",
            Cmd::Sign { .. } => "sign",
            Cmd::Verify { .. } => "verify",
            Cmd::Passwd { .. } => "passwd",
            Cmd::Pubkey { .. } => "pubkey",
            Cmd::Info { .. } => "info",
            Cmd::Fingerprint { .. } => "fingerprint",
            Cmd::Encrypt { .. } => "encrypt",
            Cmd::Decrypt { .. } => "decrypt",
        }
    }
}

/// With `--json`, stdout carries only the result, so data may not go there too.
fn json_needs_output(output: Option<&Path>) -> Result<()> {
    if ui::json() && output.is_none_or(|p| p == Path::new("-")) {
        return Err("--json needs -o FILE: stdout is used for the JSON result".into());
    }
    Ok(())
}

/// The command-line program; `src/main.rs` only calls this.
pub fn main() {
    mem::harden();
    if let Err(e) = run() {
        // The reader closed the pipe (e.g. `pqc decrypt ... | head`): not worth reporting.
        let closed = e
            .downcast_ref::<io::Error>()
            .is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe);
        if !closed {
            if ui::json() {
                println!("{}", json_error(&*e));
            } else {
                eprintln!("error: {e}");
            }
        }
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    ui::start(cli.quiet, cli.json, cli.cmd.name());
    dispatch(cli.cmd)?.emit();
    Ok(())
}

fn dispatch(cmd: Cmd) -> Result<Json> {
    match cmd {
        Cmd::Keygen {
            name,
            no_passphrase,
            pq_only,
            sign,
            meta,
        } => {
            let meta = build_meta(&meta, Some(today()))?;
            keygen(&name, no_passphrase, pq_only, sign, &meta)
        }
        Cmd::Sign { key, input, output } => {
            json_needs_output(output.as_deref())?;
            let sk = read_secret(&key)?;
            let mut r = open_in(input.as_deref())?;
            let mut w = open_out(output.as_deref(), false, false)?;
            sign(&sk, &mut r, &mut w)?;
            w.finish()?;
            Ok(Json::new("sign").opt_path("signature", output.as_deref()))
        }
        Cmd::Verify {
            key,
            signature,
            input,
        } => {
            let pk = read_checked(&key, true)?;
            let sig = read_key_file(&signature)?;
            let mut r = open_in(input.as_deref())?;
            verify(&pk, &sig, &mut r)?;
            out!("signature valid");
            Ok(Json::new("verify")
                .bool("valid", true)
                .str("signer", &fingerprint(&pk)))
        }
        Cmd::Encrypt {
            key,
            passphrase: use_pass,
            input,
            output,
            text,
            shred,
            sign_with,
            allow_expired,
            armor,
        } => {
            json_needs_output(output.as_deref())?;
            let signer = match &sign_with {
                Some(path) => match read_secret(path)? {
                    SecKey::Sign(sk) => Some(sk),
                    _ => {
                        return Err(
                            "--sign-with needs a signing key (made by `keygen --sign`)".into()
                        );
                    }
                },
                None => None,
            };
            let opts = Opts {
                archive: false,
                signer: signer.as_ref(),
            };
            if shred {
                check_shred_target(
                    input.as_deref().expect("required by clap"),
                    output.as_deref().expect("required by clap"),
                )?;
            }
            let pks = key
                .iter()
                .map(|k| read_checked(k, allow_expired))
                .collect::<Result<Vec<_>>>()?;
            let pass = if use_pass {
                Some(passphrase(true)?)
            } else {
                None
            };
            let rcpt = match &pass {
                Some(p) => Recip::Pass(p),
                None => Recip::Keys(&pks),
            };
            let mut shredded = false;
            let folder = text.is_none() && input.as_deref().is_some_and(|p| p.is_dir());
            if folder {
                let dir = input.as_deref().expect("checked above");
                check_output_outside(dir, output.as_deref())?;
                let mut w = open_out(output.as_deref(), !armor, false)?;
                if armor {
                    let mut aw = ArmorWriter::new(&mut w);
                    encrypt_dir(rcpt, dir, opts.signer, &mut aw)?;
                    aw.finish()?;
                } else {
                    encrypt_dir(rcpt, dir, opts.signer, &mut w)?;
                }
                if shred {
                    w.finish_durable()?;
                    shredded = shred_tree(dir)?;
                } else {
                    w.finish()?;
                }
            } else {
                let mut r: Box<dyn Read> = match (text, &input) {
                    (Some(t), _) => Box::new(io::Cursor::new(t.into_bytes())),
                    (None, i) => open_in(i.as_deref())?,
                };
                let mut w = open_out(output.as_deref(), !armor, false)?;
                if armor {
                    let mut aw = ArmorWriter::new(&mut w);
                    encrypt_to(rcpt, opts, &mut r, &mut aw)?;
                    aw.finish()?;
                } else {
                    encrypt_to(rcpt, opts, &mut r, &mut w)?;
                }
                if shred {
                    drop(r); // release the input before overwriting it
                    w.finish_durable()?;
                    let input = input.as_deref().expect("required by clap");
                    shred_file(input)?;
                    info!("shredded {}", input.display());
                    shredded = true;
                } else {
                    w.finish()?;
                }
            }
            Ok(Json::new("encrypt")
                .opt_path("output", output.as_deref())
                .num("recipients", pks.len() as i64)
                .bool("passphrase", use_pass)
                .bool("signed", sign_with.is_some())
                .bool("folder", folder)
                .bool("armor", armor)
                .bool("shredded", shredded))
        }
        Cmd::Passwd { key, no_passphrase } => {
            let ask_new = || {
                read_passphrase(
                    "PQC_NEW_PASSPHRASE",
                    "New passphrase: ",
                    Some("Repeat new passphrase: "),
                )
            };
            change_passphrase(
                &key,
                || passphrase(false),
                (!no_passphrase).then_some(&ask_new as &dyn Fn() -> Result<Zeroizing<String>>),
            )?;
            Ok(Json::new("passwd")
                .path("key", &key)
                .bool("encrypted", !no_passphrase))
        }
        Cmd::Pubkey {
            key,
            meta,
            created,
            output,
        } => {
            json_needs_output(output.as_deref())?;
            let created = created.as_deref().map(parse_date).transpose()?;
            let meta = build_meta(&meta, created)?;
            let pk = public_of(&read_secret(&key)?);
            let text = public_key_file(&pk, &meta);
            let mut w = open_out(output.as_deref(), false, false)?;
            w.write_all(text.as_bytes())?;
            w.finish()?;
            Ok(Json::new("pubkey")
                .opt_path("output", output.as_deref())
                .str("fingerprint", &fingerprint(&pk)))
        }
        Cmd::Info { key } => {
            let (pk, meta) = read_public_full(&key)?;
            if !ui::json() {
                print_info(&pk, &meta);
            }
            Ok(info_json(&pk, &meta))
        }
        Cmd::Fingerprint { key } => {
            let fp = fingerprint(&read_public(&key)?);
            if !ui::json() {
                println!("{fp}"); // the result itself, so --quiet keeps it
            }
            Ok(Json::new("fingerprint").str("fingerprint", &fp))
        }
        Cmd::Decrypt {
            key,
            verify_with,
            input,
            output,
        } => {
            json_needs_output(output.as_deref())?;
            if verify_with.is_some() && output.as_deref().is_none_or(|p| p == Path::new("-")) {
                return Err(
                    "--verify-with needs -o: the signature is checked after the data, \
                            so nothing is released before it passes"
                        .into(),
                );
            }
            let expect = verify_with
                .as_deref()
                .map(|p| read_checked(p, true))
                .transpose()?;
            let sk = key.as_deref().map(read_secret).transpose()?;
            let ask = || passphrase(false);
            let unlock = match &sk {
                Some(sk) => Unlock::Key(sk),
                None => Unlock::Pass(&ask),
            };
            let mut r = dearmor(open_in(input.as_deref())?)?;
            let (cipher, header, archive) = read_header(unlock, &mut r)?;
            let signer = if archive {
                let dest = output.as_deref().filter(|p| *p != Path::new("-")).ok_or(
                    "this file holds an encrypted folder; use -o DIR to say where to unpack it",
                )?;
                extract_archive(&cipher, &header, &mut r, dest, expect.as_ref())?
            } else {
                let mut w = open_out(output.as_deref(), false, true)?;
                let signer = decrypt_signed(&cipher, &header, &mut r, &mut w, expect.as_ref())?;
                w.finish()?;
                signer
            };
            report_signature(signer.as_deref(), expect.is_some());
            Ok(Json::new("decrypt")
                .opt_path("output", output.as_deref())
                .bool("folder", archive)
                .bool("signed", header_signed(&header))
                .opt("signer", signer.as_deref())
                .bool("signer_verified", signer.is_some() && expect.is_some()))
        }
    }
}

// ---------- crypto ----------

/// A recipient's public key.
enum PubKey {
    Pq(EncapsulationKey<MlKem768>),
    Hybrid(EncapsulationKey<MlKem768>, [u8; X_LEN]),
    /// ML-DSA-65 verifying key: can check signatures but not encrypt.
    Sign(VerifyingKey<MlDsa65>),
}

/// A recipient's secret key.
enum SecKey {
    Pq(DecapsulationKey<MlKem768>),
    Hybrid(DecapsulationKey<MlKem768>, Zeroizing<[u8; X_LEN]>),
    /// ML-DSA-65 signing key: can sign but not decrypt.
    Sign(SigningKey<MlDsa65>),
}

/// What a secret key file holds.
#[derive(Clone, Copy, PartialEq, Debug)]
enum SecKind {
    Pq,
    Hybrid,
    Sign,
}

impl SecKind {
    fn secret_len(self) -> usize {
        match self {
            SecKind::Pq => SEED_LEN,
            SecKind::Hybrid => SEED_LEN + X_LEN,
            SecKind::Sign => SIGN_SEED_LEN,
        }
    }
    fn plain_prefix(self) -> &'static str {
        match self {
            SecKind::Pq => SEC_PREFIX,
            SecKind::Hybrid => HYB_SEC_PREFIX,
            SecKind::Sign => SIGN_SEC_PREFIX,
        }
    }
    fn enc_prefix(self) -> &'static str {
        match self {
            SecKind::Pq => SEC_ENC_PREFIX,
            SecKind::Hybrid => HYB_SEC_ENC_PREFIX,
            SecKind::Sign => SIGN_SEC_ENC_PREFIX,
        }
    }
}

/// The contents of a `.pub` file.
fn public_key_text(pk: &PubKey) -> String {
    match pk {
        PubKey::Pq(ek) => format!("{PUB_PREFIX}{}\n", hex(ek.to_bytes().as_slice())),
        PubKey::Hybrid(ek, xpk) => {
            let mut bytes = xpk.to_vec();
            bytes.extend_from_slice(ek.to_bytes().as_slice());
            format!("{HYB_PUB_PREFIX}{}\n", hex(&bytes))
        }
        PubKey::Sign(vk) => format!("{SIGN_PUB_PREFIX}{}\n", hex(vk.to_bytes().as_slice())),
    }
}

/// The public key belonging to a secret key.
fn public_of(sk: &SecKey) -> PubKey {
    match sk {
        SecKey::Pq(dk) => PubKey::Pq(dk.encapsulation_key().clone()),
        SecKey::Hybrid(dk, xsk) => PubKey::Hybrid(
            dk.encapsulation_key().clone(),
            XPublic::from(&XSecret::from(**xsk)).to_bytes(),
        ),
        SecKey::Sign(sk) => PubKey::Sign(sk.verifying_key()),
    }
}

/// SHA-256 over the key kind and raw public key bytes, as 8 groups of 8 hex
/// digits. Two people can compare it to check they hold the same public key.
fn fingerprint(pk: &PubKey) -> String {
    let mut h = Sha256::new();
    match pk {
        PubKey::Pq(ek) => {
            h.update(PUB_PREFIX);
            h.update(ek.to_bytes().as_slice());
        }
        PubKey::Hybrid(ek, xpk) => {
            h.update(HYB_PUB_PREFIX);
            h.update(xpk);
            h.update(ek.to_bytes().as_slice());
        }
        PubKey::Sign(vk) => {
            h.update(SIGN_PUB_PREFIX);
            h.update(vk.to_bytes().as_slice());
        }
    }
    hex(&h.finalize())
        .as_bytes()
        .chunks(8)
        .map(|c| std::str::from_utf8(c).expect("hex is ASCII"))
        .collect::<Vec<_>>()
        .join("-")
}

fn cipher_from(key: &[u8; 32]) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(&Key::from(*key))
}

fn derive_cipher(shared: &[u8]) -> ChaCha20Poly1305 {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(MAGIC), shared)
        .expand(HKDF_INFO, &mut *key)
        .expect("32 bytes is a valid HKDF output length");
    cipher_from(&key)
}

/// Combine both shared secrets and bind every public value into the key.
fn derive_hybrid_cipher(
    ss_kem: &[u8],
    ss_x: &[u8],
    eph_pk: &[u8; X_LEN],
    recip_pk: &[u8; X_LEN],
    kem_ct: &[u8],
) -> ChaCha20Poly1305 {
    let mut ikm = Zeroizing::new(Vec::with_capacity(
        ss_kem.len() + ss_x.len() + 2 * X_LEN + kem_ct.len(),
    ));
    ikm.extend_from_slice(ss_kem);
    ikm.extend_from_slice(ss_x);
    ikm.extend_from_slice(eph_pk);
    ikm.extend_from_slice(recip_pk);
    ikm.extend_from_slice(kem_ct);
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(MAGIC2), &ikm)
        .expand(HYBRID_INFO, &mut *key)
        .expect("32 bytes is a valid HKDF output length");
    cipher_from(&key)
}

fn nonce(counter: u64, last: bool) -> Nonce {
    let mut n = [0u8; 12];
    n[..8].copy_from_slice(&counter.to_be_bytes());
    n[11] = last as u8;
    Nonce::from(n)
}

/// Read until `buf` is full or EOF; returns bytes read.
fn read_full(r: &mut dyn Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

/// Encapsulate to one recipient. Returns the key kind, the KEM part of the
/// header (`[ephemeral X25519 pk] | ML-KEM ct`) and the cipher derived from it.
fn encapsulate(pk: &PubKey) -> Result<(u8, Vec<u8>, ChaCha20Poly1305)> {
    match pk {
        PubKey::Pq(ek) => {
            let (ct, ss) = ek.encapsulate();
            Ok((KIND_PQ, ct.to_vec(), derive_cipher(ss.as_slice())))
        }
        PubKey::Sign(_) => Err("this is a signing key; it cannot encrypt".into()),
        PubKey::Hybrid(ek, xpk) => {
            let (ct, ss_kem) = ek.encapsulate();
            let mut seed = Zeroizing::new([0u8; 32]);
            getrandom::fill(&mut *seed).map_err(|e| e.to_string())?;
            let eph = XSecret::from(*seed);
            let eph_pk = XPublic::from(&eph).to_bytes();
            let ss_x = eph.diffie_hellman(&XPublic::from(*xpk));
            if !ss_x.was_contributory() {
                return Err("invalid X25519 public key (low-order point)".into());
            }
            let mut part = eph_pk.to_vec();
            part.extend_from_slice(ct.as_slice());
            let cipher = derive_hybrid_cipher(
                ss_kem.as_slice(),
                ss_x.as_bytes(),
                &eph_pk,
                xpk,
                ct.as_slice(),
            );
            Ok((KIND_HYBRID, part, cipher))
        }
    }
}

/// Inverse of `encapsulate` for one secret key.
fn decapsulate(sk: &SecKey, kind: u8, part: &[u8]) -> Result<ChaCha20Poly1305> {
    match (sk, kind) {
        (SecKey::Pq(dk), KIND_PQ) => {
            let ct = Ciphertext::<MlKem768>::try_from(part).map_err(|_| "bad KEM ciphertext")?;
            Ok(derive_cipher(dk.decapsulate(&ct).as_slice()))
        }
        (SecKey::Hybrid(dk, xsk), KIND_HYBRID) => {
            let eph_pk: [u8; X_LEN] = part[..X_LEN].try_into().expect("slice length");
            let ct = Ciphertext::<MlKem768>::try_from(&part[X_LEN..])
                .map_err(|_| "bad KEM ciphertext")?;
            let xsk = XSecret::from(**xsk);
            let ss_x = xsk.diffie_hellman(&XPublic::from(eph_pk));
            if !ss_x.was_contributory() {
                return Err("invalid ephemeral X25519 key in file".into());
            }
            let my_pk = XPublic::from(&xsk).to_bytes();
            let ss_kem = dk.decapsulate(&ct);
            Ok(derive_hybrid_cipher(
                ss_kem.as_slice(),
                ss_x.as_bytes(),
                &eph_pk,
                &my_pk,
                ct.as_slice(),
            ))
        }
        _ => Err("key type does not match".into()),
    }
}

/// Length of the KEM part of a header entry of the given kind.
fn kem_part_len(kind: u8) -> Option<usize> {
    match kind {
        KIND_PQ => Some(KEM_CT_LEN),
        KIND_HYBRID => Some(X_LEN + KEM_CT_LEN),
        _ => None,
    }
}

/// Encrypt to one or more recipients. A single recipient gets mode 1/2; several
/// get mode 3, where a random file key is wrapped separately for each recipient.
#[cfg(test)]
fn encrypt(pks: &[PubKey], r: &mut dyn Read, w: &mut dyn Write) -> Result<()> {
    encrypt_with(pks, false, r, w)
}

/// Like `encrypt`; `archive` marks the plaintext as a tar archive of a folder.
#[cfg(test)]
fn encrypt_with(pks: &[PubKey], archive: bool, r: &mut dyn Read, w: &mut dyn Write) -> Result<()> {
    let opts = Opts {
        archive,
        signer: None,
    };
    encrypt_to(Recip::Keys(pks), opts, r, w)
}

/// How a file is written, besides who it is for.
#[derive(Clone, Copy, Default)]
struct Opts<'a> {
    /// The plaintext is a tar archive of a folder.
    archive: bool,
    /// Sign the plaintext with this key; the signature travels inside the
    /// encrypted stream.
    signer: Option<&'a SigningKey<MlDsa65>>,
}

/// Who a file is encrypted to.
#[derive(Clone, Copy)]
enum Recip<'a> {
    Keys(&'a [PubKey]),
    Pass(&'a str),
}

/// What opens a file: a secret key, or a way to ask for a passphrase (only
/// called once the header turns out to be a passphrase file).
enum Unlock<'a> {
    Key(&'a SecKey),
    Pass(&'a dyn Fn() -> Result<Zeroizing<String>>),
}

/// Stretch a passphrase into the file key of a mode-4 file.
fn pass_cipher(pass: &str, salt: &[u8]) -> Result<ChaCha20Poly1305> {
    let params = Params::new(PASS_MEM_KIB, 3, 1, Some(32)).map_err(|e| e.to_string())?;
    let mut stretched = Zeroizing::new([0u8; 32]);
    mem::lock(&*stretched);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(pass.as_bytes(), salt, &mut *stretched)
        .map_err(|e| e.to_string())?;
    let mut key = Zeroizing::new([0u8; 32]);
    mem::lock(&*key);
    Hkdf::<Sha256>::new(Some(salt), &*stretched)
        .expand(PASS_INFO, &mut *key)
        .expect("32 bytes is a valid HKDF output length");
    Ok(cipher_from(&key))
}

fn encrypt_to(rcpt: Recip, opts: Opts, r: &mut dyn Read, w: &mut dyn Write) -> Result<()> {
    let flag = if opts.archive { FLAG_ARCHIVE } else { 0 }
        | if opts.signer.is_some() {
            FLAG_SIGNED
        } else {
            0
        };
    let pks = match rcpt {
        Recip::Keys(pks) => pks,
        Recip::Pass(pass) => {
            let mut salt = [0u8; SALT_LEN];
            getrandom::fill(&mut salt).map_err(|e| e.to_string())?;
            let mut header = file_header(flag | MODE_PASS);
            header.extend_from_slice(&salt);
            let cipher = pass_cipher(pass, &salt)?;
            w.write_all(&header)?;
            return encrypt_stream(&cipher, &header, opts.signer, r, w);
        }
    };
    if pks.is_empty() {
        return Err("no recipient given".into());
    }
    if pks.len() > MAX_RECIPIENTS {
        return Err(format!("too many recipients (maximum {MAX_RECIPIENTS})").into());
    }
    let (header, cipher) = if let [pk] = pks {
        let (kind, part, cipher) = encapsulate(pk)?;
        let mut header = file_header(
            flag | if kind == KIND_PQ {
                MODE_PQ
            } else {
                MODE_HYBRID
            },
        );
        header.extend_from_slice(&part);
        (header, cipher)
    } else {
        let mut fk = Zeroizing::new([0u8; FILE_KEY_LEN]);
        mem::lock(&*fk);
        getrandom::fill(&mut *fk).map_err(|e| e.to_string())?;
        let mut header = file_header(flag | MODE_MULTI);
        header.extend_from_slice(&(pks.len() as u16).to_be_bytes());
        for pk in pks {
            let (kind, part, wrap) = encapsulate(pk)?;
            let wrapped = wrap
                .encrypt(
                    &Nonce::from(WRAP_NONCE),
                    Payload {
                        msg: &*fk,
                        aad: WRAP_AAD,
                    },
                )
                .map_err(|_| "encryption failed")?;
            header.push(kind);
            header.extend_from_slice(&part);
            header.extend_from_slice(&wrapped);
        }
        (header, cipher_from(&fk))
    };
    w.write_all(&header)?;
    encrypt_stream(&cipher, &header, opts.signer, r, w)
}

/// The fixed start of every file: magic, format version, mode.
fn file_header(mode: u8) -> Vec<u8> {
    let mut h = MAGIC_PREFIX.to_vec();
    h.push(FORMAT_VERSION);
    h.push(mode);
    h
}

fn encrypt_stream(
    cipher: &ChaCha20Poly1305,
    header: &[u8],
    signer: Option<&SigningKey<MlDsa65>>,
    r: &mut dyn Read,
    w: &mut dyn Write,
) -> Result<()> {
    let mut signed;
    let r: &mut dyn Read = match signer {
        Some(sk) => {
            signed = SignedReader::new(r, sk, header);
            &mut signed
        }
        None => r,
    };
    let mut buf = vec![0u8; CHUNK];
    let mut counter = 0u64;
    loop {
        let n = read_full(r, &mut buf)?;
        let last = n < CHUNK;
        let ct = cipher
            .encrypt(
                &nonce(counter, last),
                Payload {
                    msg: &buf[..n],
                    aad: header,
                },
            )
            .map_err(|_| "encryption failed")?;
        w.write_all(&ct)?;
        if last {
            return Ok(());
        }
        counter += 1;
    }
}

/// Decrypt a single-file ciphertext.
#[cfg(test)]
fn decrypt(sk: &SecKey, r: &mut dyn Read, w: &mut dyn Write) -> Result<()> {
    let (cipher, header, archive) = read_header(Unlock::Key(sk), r)?;
    if archive {
        return Err("this file holds an encrypted folder; unpack it with `decrypt -o DIR`".into());
    }
    decrypt_signed(&cipher, &header, r, w, None).map(|_| ())
}

/// Read and open the header. Returns the payload cipher, the raw header (the
/// AAD of every chunk) and whether the plaintext is a folder archive.
fn read_header(unlock: Unlock, r: &mut dyn Read) -> Result<(ChaCha20Poly1305, Vec<u8>, bool)> {
    const BAD_HEADER: &str = "not a pqc file (bad or truncated header)";
    if let Unlock::Key(SecKey::Sign(_)) = unlock {
        return Err("this is a signing key; it cannot decrypt".into());
    }
    let mut magic = [0u8; 4];
    if read_full(r, &mut magic)? != magic.len() {
        return Err(BAD_HEADER.into());
    }
    let mut header = magic.to_vec();
    let mut archive = false;
    let mode = if &magic == MAGIC {
        MODE_PQ
    } else if &magic == MAGIC2 {
        MODE_HYBRID
    } else if &magic == MAGIC3 {
        MODE_MULTI
    } else if magic[..3] == *MAGIC_PREFIX && magic[3] == FORMAT_VERSION {
        let mut mode = [0u8; 1];
        if read_full(r, &mut mode)? != 1 {
            return Err(BAD_HEADER.into());
        }
        header.push(mode[0]);
        archive = mode[0] & FLAG_ARCHIVE != 0;
        mode[0] & !(FLAG_ARCHIVE | FLAG_SIGNED)
    } else if magic[..3] == *MAGIC_PREFIX {
        return Err(format!(
            "unsupported file format version {}: it was probably made by a newer pqc",
            magic[3].escape_ascii()
        )
        .into());
    } else {
        return Err(BAD_HEADER.into());
    };
    let sk = match (&unlock, mode) {
        (Unlock::Key(_), MODE_PASS) => {
            return Err("this file is encrypted with a passphrase, not a key; \
                        decrypt it without --key"
                .into());
        }
        (Unlock::Key(sk), _) => Some(*sk),
        (Unlock::Pass(_), MODE_PASS) => None,
        (Unlock::Pass(_), _) => {
            return Err(
                "this file is encrypted to a public key; use --key with your secret key".into(),
            );
        }
    };
    let cipher = if mode == MODE_PASS {
        let Unlock::Pass(ask) = unlock else {
            unreachable!("checked above")
        };
        let start = header.len();
        header.resize(start + SALT_LEN, 0);
        if read_full(r, &mut header[start..])? != SALT_LEN {
            return Err(BAD_HEADER.into());
        }
        let pass = ask()?;
        pass_cipher(&pass, &header[start..])?
    } else if mode == MODE_MULTI {
        let sk = sk.expect("key mode");
        let mut count = [0u8; 2];
        if read_full(r, &mut count)? != count.len() {
            return Err(BAD_HEADER.into());
        }
        header.extend_from_slice(&count);
        let count = u16::from_be_bytes(count) as usize;
        if count == 0 || count > MAX_RECIPIENTS {
            return Err(BAD_HEADER.into());
        }
        // Read every entry (the whole header is authenticated); open the first
        // one that is addressed to this key.
        let mut found = None;
        for _ in 0..count {
            let mut kind = [0u8; 1];
            if read_full(r, &mut kind)? != 1 {
                return Err(BAD_HEADER.into());
            }
            let kind = kind[0];
            let part_len = kem_part_len(kind).ok_or(BAD_HEADER)?;
            let start = header.len() + 1;
            header.push(kind);
            header.resize(start + part_len + WRAPPED_KEY_LEN, 0);
            if read_full(r, &mut header[start..])? != part_len + WRAPPED_KEY_LEN {
                return Err(BAD_HEADER.into());
            }
            if found.is_some() {
                continue;
            }
            let Ok(wrap) = decapsulate(sk, kind, &header[start..start + part_len]) else {
                continue;
            };
            let wrapped = &header[start + part_len..];
            if let Ok(fk) = wrap.decrypt(
                &Nonce::from(WRAP_NONCE),
                Payload {
                    msg: wrapped,
                    aad: WRAP_AAD,
                },
            ) {
                let fk = Zeroizing::new(fk);
                let fk: &[u8; FILE_KEY_LEN] =
                    (&fk[..]).try_into().map_err(|_| "bad file key length")?;
                found = Some(cipher_from(fk));
            }
        }
        found.ok_or("this secret key is not one of the recipients of this file")?
    } else if mode == MODE_PQ || mode == MODE_HYBRID {
        let sk = sk.expect("key mode");
        let kind = if mode == MODE_PQ {
            KIND_PQ
        } else {
            KIND_HYBRID
        };
        match (sk, kind) {
            (SecKey::Pq(_), KIND_HYBRID) => {
                return Err(
                    "file is encrypted to a hybrid key; this secret key is ML-KEM only".into(),
                );
            }
            (SecKey::Hybrid(..), KIND_PQ) => {
                return Err(
                    "file is a legacy ML-KEM-only file; use the matching ML-KEM-only key".into(),
                );
            }
            _ => {}
        }
        let part_len = kem_part_len(kind).expect("known kind");
        let start = header.len();
        header.resize(start + part_len, 0);
        if read_full(r, &mut header[start..])? != part_len {
            return Err(BAD_HEADER.into());
        }
        decapsulate(sk, kind, &header[start..])?
    } else {
        return Err(BAD_HEADER.into());
    };
    Ok((cipher, header, archive))
}

fn decrypt_stream(
    cipher: &ChaCha20Poly1305,
    header: &[u8],
    r: &mut dyn Read,
    w: &mut dyn Write,
) -> Result<()> {
    let mut buf = vec![0u8; CHUNK + TAG];
    let mut counter = 0u64;
    loop {
        let n = read_full(r, &mut buf)?;
        let last = n < CHUNK + TAG;
        let pt = cipher
            .decrypt(
                &nonce(counter, last),
                Payload {
                    msg: &buf[..n],
                    aad: header,
                },
            )
            .map_err(|_| "decryption failed: wrong key, or data corrupted/truncated/tampered")?;
        w.write_all(&pt)?;
        if last {
            return Ok(());
        }
        counter += 1;
    }
}

// ---------- folders ----------

/// Messages from the thread that produces a stream to the one that consumes it.
/// An explicit `Done` tells a clean end from a producer that died.
enum Msg {
    Data(Vec<u8>),
    Done,
    Failed(String),
}

struct ChanWriter(mpsc::SyncSender<Msg>);

impl Write for ChanWriter {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0
            .send(Msg::Data(b.to_vec()))
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct ChanReader {
    rx: mpsc::Receiver<Msg>,
    cur: Vec<u8>,
    pos: usize,
    done: bool,
}

impl ChanReader {
    fn new(rx: mpsc::Receiver<Msg>) -> Self {
        ChanReader {
            rx,
            cur: Vec::new(),
            pos: 0,
            done: false,
        }
    }
}

impl Read for ChanReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.pos < self.cur.len() {
                let n = buf.len().min(self.cur.len() - self.pos);
                buf[..n].copy_from_slice(&self.cur[self.pos..self.pos + n]);
                self.pos += n;
                return Ok(n);
            }
            if self.done {
                return Ok(0);
            }
            match self.rx.recv() {
                Ok(Msg::Data(v)) => {
                    self.cur = v;
                    self.pos = 0;
                }
                Ok(Msg::Done) => self.done = true,
                Ok(Msg::Failed(m)) => return Err(io::Error::other(m)),
                Err(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "stream ended unexpectedly",
                    ));
                }
            }
        }
    }
}

/// Refuse an output file inside the folder being encrypted (it would end up
/// in its own archive).
fn check_output_outside(dir: &Path, output: Option<&Path>) -> Result<()> {
    let Some(out) = output.filter(|p| *p != Path::new("-")) else {
        return Ok(());
    };
    let parent = match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if let (Ok(dir), Ok(parent)) = (fs::canonicalize(dir), fs::canonicalize(parent))
        && parent.starts_with(&dir)
    {
        return Err(
            "the output file is inside the folder being encrypted; put it elsewhere".into(),
        );
    }
    Ok(())
}

// ---------- sign and encrypt ----------

/// What a sender signs: the whole header (so the signature belongs to this one
/// encryption, not to the plaintext in general) and the SHA-512 of the data.
fn signed_message(header: &[u8], data_digest: &[u8]) -> Vec<u8> {
    let mut m = Sha512::digest(header).to_vec();
    m.extend_from_slice(data_digest);
    m
}

/// Passes the plaintext through and, at its end, appends the signer's public
/// key and a signature over header and data. The encryption layer then
/// encrypts all of it, so the signature is never visible outside.
struct SignedReader<'a> {
    inner: &'a mut dyn Read,
    sk: &'a SigningKey<MlDsa65>,
    header: &'a [u8],
    hasher: Sha512,
    trailer: Option<Vec<u8>>,
    pos: usize,
}

impl<'a> SignedReader<'a> {
    fn new(inner: &'a mut dyn Read, sk: &'a SigningKey<MlDsa65>, header: &'a [u8]) -> Self {
        SignedReader {
            inner,
            sk,
            header,
            hasher: Sha512::new(),
            trailer: None,
            pos: 0,
        }
    }
}

impl Read for SignedReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.trailer.is_none() {
            let n = self.inner.read(buf)?;
            if n > 0 || buf.is_empty() {
                self.hasher.update(&buf[..n]);
                return Ok(n);
            }
            let digest = self.hasher.clone().finalize();
            let sig = self
                .sk
                .expanded_key()
                .sign_randomized(
                    &signed_message(self.header, &digest),
                    SIGN_ENC_CTX,
                    &mut getrandom::SysRng,
                )
                .map_err(|_| io::Error::other("signing failed"))?;
            let mut t = self.sk.verifying_key().to_bytes().to_vec();
            t.extend_from_slice(sig.encode().as_slice());
            debug_assert_eq!(t.len(), TRAILER_LEN);
            self.trailer = Some(t);
        }
        let t = self.trailer.as_ref().expect("set above");
        let n = buf.len().min(t.len() - self.pos);
        buf[..n].copy_from_slice(&t[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Whether a header says the plaintext carries a sender signature.
fn header_signed(header: &[u8]) -> bool {
    header.len() > 4
        && header[..3] == *MAGIC_PREFIX
        && header[3] == FORMAT_VERSION
        && header[4] & FLAG_SIGNED != 0
}

/// Forwards everything except the last `TRAILER_LEN` bytes, which it keeps back
/// (and hashes nothing of), so the signature can be checked at the end.
struct TrailerWriter<'a> {
    inner: &'a mut dyn Write,
    hold: Vec<u8>,
    hasher: Sha512,
}

impl Write for TrailerWriter<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.hold.extend_from_slice(b);
        if self.hold.len() > TRAILER_LEN {
            let n = self.hold.len() - TRAILER_LEN;
            self.hasher.update(&self.hold[..n]);
            self.inner.write_all(&self.hold[..n])?;
            self.hold.drain(..n);
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Decrypt the chunks to `w`. For a signed file the signature is checked once
/// everything has been read, and the signer's fingerprint is returned. With
/// `expect` the file must be signed by exactly that key.
///
/// The check comes after the data: when `w` is stdout the data has already been
/// written by then. Files and folders are only put in place after it passes.
fn decrypt_signed(
    cipher: &ChaCha20Poly1305,
    header: &[u8],
    r: &mut dyn Read,
    w: &mut dyn Write,
    expect: Option<&PubKey>,
) -> Result<Option<String>> {
    let signed = header_signed(header);
    let expected = match expect {
        Some(PubKey::Sign(vk)) => Some(vk),
        Some(_) => {
            return Err("--verify-with needs the signer's signing public key (.pub)".into());
        }
        None => None,
    };
    if !signed {
        if expect.is_some() {
            return Err("this file is not signed, but --verify-with was given".into());
        }
        decrypt_stream(cipher, header, r, w)?;
        return Ok(None);
    }
    let mut tw = TrailerWriter {
        inner: w,
        hold: Vec::new(),
        hasher: Sha512::new(),
    };
    decrypt_stream(cipher, header, r, &mut tw)?;
    if tw.hold.len() != TRAILER_LEN {
        return Err("signed file is malformed (no signature)".into());
    }
    let (pk_bytes, sig_bytes) = tw.hold.split_at(SIGN_PK_LEN);
    let enc = pk_bytes.try_into().expect("length checked");
    let vk = VerifyingKey::<MlDsa65>::decode(&enc);
    let fp = fingerprint(&PubKey::Sign(vk.clone()));
    if let Some(want) = expected
        && want.to_bytes() != vk.to_bytes()
    {
        return Err(format!(
            "signed by a different key than --verify-with (the file's signer is {fp})"
        )
        .into());
    }
    let sig = Signature::<MlDsa65>::try_from(sig_bytes).map_err(|_| "signature is malformed")?;
    let m = signed_message(header, &tw.hasher.finalize());
    if !vk.verify_with_context(&m, SIGN_ENC_CTX, &sig) {
        return Err(BadSignature(
            "signature is INVALID: the file was altered, or the signature is forged",
        )
        .into());
    }
    Ok(Some(fp))
}

fn report_signature(signer: Option<&str>, checked: bool) {
    match (signer, checked) {
        (Some(fp), true) => info!("signature valid, signed by {fp}"),
        (Some(fp), false) => info!(
            "note: signed by {fp}. The signature is valid, but nobody has checked who that is: \
             compare it with the sender's fingerprint, or use --verify-with"
        ),
        _ => {}
    }
}

// ---------- memory hygiene ----------

/// Keeping secrets out of core dumps and swap. Best effort, Unix only: on other
/// systems these functions do nothing.
mod mem {
    /// Called first thing: forbid core dumps for this process (and so any file
    /// holding passphrases or keys), and on Linux stop other processes of the
    /// same user from reading our memory with `ptrace` or `/proc/PID/mem`.
    pub fn harden() {
        #[cfg(unix)]
        // SAFETY: plain system calls with valid, fully initialised arguments.
        unsafe {
            let none = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0, // also lowers the hard limit, so it cannot be raised again
            };
            libc::setrlimit(libc::RLIMIT_CORE, &none);
            #[cfg(any(target_os = "linux", target_os = "android"))]
            libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        }
    }

    /// Ask the system never to write the pages holding `buf` to swap. Returns
    /// whether it worked: it can fail when the memory-lock limit
    /// (`ulimit -l`) is small, which is not an error. The pages stay locked
    /// until the process ends, which is short; unlocking could release pages
    /// that other buffers in the same page still need locked.
    pub fn lock(buf: &[u8]) -> bool {
        lock_range(buf.as_ptr(), buf.len())
    }

    /// Like `lock` for a string's whole allocation, which may be longer than
    /// the text (a passphrase typed, then edited, leaves old bytes behind).
    pub fn lock_string(s: &String) -> bool {
        lock_range(s.as_ptr(), s.capacity())
    }

    #[cfg(unix)]
    fn lock_range(ptr: *const u8, len: usize) -> bool {
        if len == 0 {
            return true;
        }
        // SAFETY: sysconf and mlock only look at the address range; mlock does
        // not read or write it, and a bad range just returns an error.
        unsafe {
            let page = libc::sysconf(libc::_SC_PAGESIZE).max(4096) as usize;
            let start = ptr as usize & !(page - 1);
            let end = (ptr as usize + len).div_ceil(page) * page;
            libc::mlock(start as *const libc::c_void, end - start) == 0
        }
    }

    #[cfg(not(unix))]
    fn lock_range(_: *const u8, _: usize) -> bool {
        false
    }
}

// ---------- ASCII armor ----------

const ARMOR_BEGIN: &str = "-----BEGIN PQC ENCRYPTED FILE-----";
const ARMOR_END: &str = "-----END PQC ENCRYPTED FILE-----";
const ARMOR_LINE: usize = 64; // base64 characters per line
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Writes its input as base64 text between BEGIN and END lines. `finish` must
/// be called to write the last partial group and the END line.
struct ArmorWriter<W: Write> {
    inner: W,
    pending: [u8; 3],
    n: usize,
    col: usize,
    started: bool,
}

impl<W: Write> ArmorWriter<W> {
    fn new(inner: W) -> Self {
        ArmorWriter {
            inner,
            pending: [0; 3],
            n: 0,
            col: 0,
            started: false,
        }
    }

    fn put(&mut self, chars: &[u8]) -> io::Result<()> {
        if !self.started {
            writeln!(self.inner, "{ARMOR_BEGIN}")?;
            self.started = true;
        }
        for &c in chars {
            if self.col == ARMOR_LINE {
                self.inner.write_all(b"\n")?;
                self.col = 0;
            }
            self.inner.write_all(&[c])?;
            self.col += 1;
        }
        Ok(())
    }

    fn group(&mut self, g: [u8; 3], len: usize) -> io::Result<()> {
        let v = u32::from(g[0]) << 16 | u32::from(g[1]) << 8 | u32::from(g[2]);
        let mut out = [b'='; 4];
        for (i, o) in out.iter_mut().enumerate().take(len + 1) {
            *o = B64[(v >> (18 - 6 * i) & 63) as usize];
        }
        self.put(&out)
    }

    fn finish(mut self) -> io::Result<()> {
        if self.n > 0 {
            let mut g = [0u8; 3];
            g[..self.n].copy_from_slice(&self.pending[..self.n]);
            self.group(g, self.n)?;
        }
        self.put(&[])?; // the BEGIN line, even for empty input
        if self.col > 0 {
            self.inner.write_all(b"\n")?;
        }
        writeln!(self.inner, "{ARMOR_END}")
    }
}

impl<W: Write> Write for ArmorWriter<W> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        for &byte in b {
            self.pending[self.n] = byte;
            self.n += 1;
            if self.n == 3 {
                self.group(self.pending, 3)?;
                self.n = 0;
            }
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn bad_armor(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("bad armor: {msg}"))
}

/// Reads armored text back into bytes. Line lengths and line endings do not
/// matter (mail programs re-wrap), but the BEGIN and END lines must be there:
/// a missing END line means the text was cut short.
struct ArmorReader<R: BufRead> {
    inner: R,
    out: Vec<u8>,
    pos: usize,
    quad: Vec<u8>, // 6-bit values of an incomplete group
    begun: bool,
    padded: bool, // `=` seen: no more data may follow
    ended: bool,
}

impl<R: BufRead> ArmorReader<R> {
    fn new(inner: R) -> Self {
        ArmorReader {
            inner,
            out: Vec::new(),
            pos: 0,
            quad: Vec::new(),
            begun: false,
            padded: false,
            ended: false,
        }
    }

    /// Decode one more line into `out`. Returns false at end of input.
    fn next_line(&mut self) -> io::Result<bool> {
        let mut raw = Vec::new();
        // lines are short; bound them so a hostile file cannot fill memory
        if (&mut self.inner)
            .take(1 << 20)
            .read_until(b'\n', &mut raw)?
            == 0
        {
            return if self.ended {
                Ok(false)
            } else {
                Err(bad_armor("the END line is missing (text cut short?)"))
            };
        }
        let line = std::str::from_utf8(&raw)
            .map_err(|_| bad_armor("not text"))?
            .trim();
        if self.ended {
            return if line.is_empty() {
                Ok(true)
            } else {
                Err(bad_armor("unexpected text after the END line"))
            };
        }
        if !self.begun {
            if line.is_empty() {
                return Ok(true);
            }
            if line != ARMOR_BEGIN {
                return Err(bad_armor("missing BEGIN line"));
            }
            self.begun = true;
            return Ok(true);
        }
        if line == ARMOR_END {
            if !self.quad.is_empty() {
                return Err(bad_armor("data ends in the middle of a group"));
            }
            self.ended = true;
            return Ok(true);
        }
        self.out.clear();
        self.pos = 0;
        for c in line.bytes().filter(|c| !c.is_ascii_whitespace()) {
            if c == b'=' {
                self.padded = true;
                if self.quad.len() >= 4 {
                    return Err(bad_armor("bad padding"));
                }
                self.quad.push(64); // marks padding
                continue;
            }
            if self.padded {
                return Err(bad_armor("data after padding"));
            }
            let v = B64
                .iter()
                .position(|&b| b == c)
                .ok_or_else(|| bad_armor("invalid character"))? as u8;
            self.quad.push(v);
            if self.quad.len() == 4 {
                self.flush_quad()?;
            }
        }
        Ok(true)
    }

    fn flush_quad(&mut self) -> io::Result<()> {
        let q = std::mem::take(&mut self.quad);
        let data: Vec<u8> = q.iter().copied().filter(|&v| v < 64).collect();
        let pads = q.len() - data.len();
        let ok = match (data.len(), pads) {
            (4, 0) | (3, 1) | (2, 2) => q.len() == 4,
            _ => false,
        };
        if !ok {
            return Err(bad_armor("bad padding"));
        }
        let mut v = 0u32;
        for (i, d) in data.iter().enumerate() {
            v |= u32::from(*d) << (18 - 6 * i);
        }
        let bytes = [(v >> 16) as u8, (v >> 8) as u8, v as u8];
        let n = data.len() - 1;
        if bytes[n..].iter().any(|&b| b != 0) {
            return Err(bad_armor("non-canonical padding bits"));
        }
        self.out.extend_from_slice(&bytes[..n]);
        Ok(())
    }
}

impl<R: BufRead> Read for ArmorReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.pos < self.out.len() {
                let n = buf.len().min(self.out.len() - self.pos);
                buf[..n].copy_from_slice(&self.out[self.pos..self.pos + n]);
                self.pos += n;
                return Ok(n);
            }
            if buf.is_empty() || !self.next_line()? {
                return Ok(0);
            }
            // a padded group completes only once the line holding it is read
            if self.padded && self.quad.len() == 4 {
                self.flush_quad()?;
            }
        }
    }
}

/// If the input is armored text (after optional blank space it starts with
/// `-----`), decode it; otherwise hand the bytes through untouched.
fn dearmor(mut r: Box<dyn Read>) -> Result<Box<dyn Read>> {
    let mut seen = Vec::new();
    let mut b = [0u8; 1];
    loop {
        if read_full(&mut *r, &mut b)? == 0 {
            break;
        }
        seen.push(b[0]);
        if !b[0].is_ascii_whitespace() {
            break;
        }
    }
    let chained = io::Cursor::new(seen.clone()).chain(r);
    Ok(if seen.last() == Some(&b'-') {
        Box::new(ArmorReader::new(BufReader::new(chained)))
    } else {
        Box::new(chained)
    })
}

// ---------- shred ----------

/// Refuse a `--shred` that could destroy the only copy: the input must be a
/// real file or folder (not a symlink) and the output must be somewhere else.
fn check_shred_target(input: &Path, output: &Path) -> Result<()> {
    if output == Path::new("-") {
        return Err(
            "--shred needs -o FILE: it will not delete the input after writing to stdout".into(),
        );
    }
    if input == Path::new("-") {
        return Err("--shred needs an input file or folder, not stdin".into());
    }
    let meta = fs::symlink_metadata(input).map_err(|e| format!("{}: {e}", input.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("{}: refusing to shred a symlink", input.display()).into());
    }
    let parent = match output.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if let (Ok(i), Ok(parent)) = (fs::canonicalize(input), fs::canonicalize(parent))
        && let Some(name) = output.file_name()
        && parent.join(name) == i
    {
        return Err("the output file is the input file; --shred would destroy the result".into());
    }
    Ok(())
}

/// Overwrite a file with random bytes, force it to disk, then delete it. This
/// is best effort: SSDs, journaling and copy-on-write file systems and backups
/// can keep old copies of the data.
fn shred_file(path: &Path) -> Result<()> {
    let err = |e: io::Error| format!("{}: {e}", path.display());
    let len = fs::metadata(path).map_err(err)?.len();
    let mut f = OpenOptions::new().write(true).open(path).map_err(err)?;
    let mut buf = vec![0u8; CHUNK];
    let mut left = len;
    while left > 0 {
        let n = left.min(CHUNK as u64) as usize;
        getrandom::fill(&mut buf[..n]).map_err(|e| e.to_string())?;
        f.write_all(&buf[..n]).map_err(err)?;
        left -= n as u64;
    }
    f.sync_all().map_err(err)?;
    drop(f);
    fs::remove_file(path).map_err(err)?;
    Ok(())
}

/// Shred every regular file under `dir` and remove the folders. Anything that
/// was not encrypted (symlinks, special files) is left alone, with a warning.
fn shred_tree(dir: &Path) -> Result<bool> {
    let mut kept = false;
    shred_walk(dir, &mut kept)?;
    if kept {
        warn!(
            "{} was not removed because it holds items that were not encrypted",
            dir.display()
        );
    } else {
        info!("shredded {}", dir.display());
    }
    Ok(!kept)
}

/// Returns after removing `dir` if nothing in it was kept; sets `kept` otherwise.
fn shred_walk(dir: &Path, kept: &mut bool) -> Result<()> {
    let mut local_kept = false;
    for e in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let e = e?;
        let path = e.path();
        let ft = e.file_type()?;
        if ft.is_dir() {
            shred_walk(&path, &mut local_kept)?;
        } else if ft.is_file() {
            shred_file(&path)?;
        } else {
            local_kept = true;
        }
    }
    if local_kept {
        *kept = true;
    } else {
        fs::remove_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    Ok(())
}

fn add_dir<W: Write>(b: &mut tar::Builder<W>, path: &Path, rel: &Path) -> Result<()> {
    let mut entries = fs::read_dir(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .collect::<io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let (full, name) = (e.path(), rel.join(e.file_name()));
        let ft = e.file_type()?;
        if ft.is_dir() {
            b.append_dir(&name, &full)
                .map_err(|e| format!("{}: {e}", full.display()))?;
            add_dir(b, &full, &name)?;
        } else if ft.is_file() {
            b.append_path_with_name(&full, &name)
                .map_err(|e| format!("{}: {e}", full.display()))?;
        } else {
            warn!("skipping {} (not a regular file or folder)", full.display());
        }
    }
    Ok(())
}

/// Write a tar archive of the contents of `dir` (regular files and folders
/// only; owners, times and permissions are not recorded).
fn tar_dir<W: Write>(dir: &Path, w: W) -> Result<()> {
    let mut b = tar::Builder::new(w);
    b.mode(tar::HeaderMode::Deterministic);
    b.follow_symlinks(false);
    add_dir(&mut b, dir, Path::new(""))?;
    b.finish()?;
    Ok(())
}

/// Encrypt a folder: it is archived on a second thread and the archive is
/// encrypted as it is produced. If archiving fails, the ciphertext is left
/// without a valid final chunk, so it cannot be mistaken for a complete one.
fn encrypt_dir(
    rcpt: Recip,
    dir: &Path,
    signer: Option<&SigningKey<MlDsa65>>,
    w: &mut dyn Write,
) -> Result<()> {
    let (tx, rx) = mpsc::sync_channel(4);
    let done_tx = tx.clone();
    thread::scope(|s| {
        let producer = s.spawn(move || {
            let res = (|| -> Result<()> {
                let mut bw = BufWriter::with_capacity(CHUNK, ChanWriter(tx));
                tar_dir(dir, &mut bw)?;
                bw.flush()?;
                Ok(())
            })()
            .map_err(|e| e.to_string()); // `String` can cross threads, `Box<dyn Error>` cannot
            let _ = done_tx.send(match &res {
                Ok(()) => Msg::Done,
                Err(e) => Msg::Failed(e.clone()),
            });
            res
        });
        let mut reader = ChanReader::new(rx);
        let opts = Opts {
            archive: true,
            signer,
        };
        let enc = encrypt_to(rcpt, opts, &mut reader, w);
        drop(reader); // unblock the producer if encryption stopped early
        let archived = producer.join().map_err(|_| "archiving thread panicked")?;
        enc?;
        Ok(archived?)
    })
}

/// Unpack a tar stream into `dest` (which must exist). Only regular files and
/// folders are accepted and nothing may land outside `dest`: the archive comes
/// from whoever holds the public key, so it is treated as untrusted.
fn unpack_tar(mut r: ChanReader, dest: &Path) -> Result<()> {
    {
        let mut ar = tar::Archive::new(&mut r);
        ar.set_preserve_mtime(false);
        for entry in ar.entries()? {
            let mut entry = entry?;
            let kind = entry.header().entry_type();
            if !(kind.is_file() || kind.is_dir()) {
                return Err(
                    format!("unsupported entry in archive: {}", entry.path()?.display()).into(),
                );
            }
            if !entry.unpack_in(dest)? {
                return Err(format!("unsafe path in archive: {}", entry.path()?.display()).into());
            }
        }
    }
    // Read to the end of the stream: only then is it known to be complete.
    io::copy(&mut r, &mut io::sink())?;
    Ok(())
}

/// Removes a half-unpacked folder unless disarmed.
struct TempDir(Option<PathBuf>);

impl Drop for TempDir {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = fs::remove_dir_all(p);
        }
    }
}

/// Decrypt a folder archive into the new folder `dest`. It is unpacked next to
/// `dest` under a temporary name and renamed only if the whole stream
/// authenticates, so a failure leaves nothing behind.
fn extract_archive(
    cipher: &ChaCha20Poly1305,
    header: &[u8],
    r: &mut dyn Read,
    dest: &Path,
    expect: Option<&PubKey>,
) -> Result<Option<String>> {
    if fs::symlink_metadata(dest).is_ok() {
        return Err(format!("{}: already exists", dest.display()).into());
    }
    let mut name = dest.file_name().ok_or("invalid output folder")?.to_owned();
    let mut rnd = [0u8; 6];
    getrandom::fill(&mut rnd).map_err(|e| e.to_string())?;
    name.push(format!(".{}.tmp", hex(&rnd)));
    let tmp = dest.with_file_name(name);
    let mut b = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700); // decrypted plaintext: owner-only
    }
    b.create(&tmp)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    let mut guard = TempDir(Some(tmp.clone()));

    let (tx, rx) = mpsc::sync_channel(4);
    let done_tx = tx.clone();
    let signer = thread::scope(|s| {
        let tmp = &tmp;
        let consumer =
            s.spawn(move || unpack_tar(ChanReader::new(rx), tmp).map_err(|e| e.to_string()));
        let dec = decrypt_signed(cipher, header, r, &mut ChanWriter(tx), expect);
        let _ = done_tx.send(match &dec {
            Ok(_) => Msg::Done,
            Err(e) => Msg::Failed(e.to_string()),
        });
        let unpacked = consumer.join().map_err(|_| "unpacking thread panicked")?;
        // Report the unpacker's error first: if it gave up early, the
        // decryptor's error is only a broken pipe.
        unpacked?;
        dec
    })?;
    fs::rename(&tmp, dest).map_err(|e| format!("{}: {e}", dest.display()))?;
    guard.0 = None;
    Ok(signer)
}

// ---------- key metadata ----------

const EXPIRY_WARN_DAYS: i64 = 30;
const MAX_COMMENT_CHARS: usize = 200;

/// Facts stored after the key line in a public key file. They are advice from
/// whoever made the file, not part of the key: the fingerprint ignores them
/// and anyone who can change the file can change them.
#[derive(Clone, Default, Debug, PartialEq)]
struct Meta {
    created: Option<i64>, // days since 1970-01-01 (UTC)
    expires: Option<i64>, // the last day the key may be used
    comment: Option<String>,
}

/// Days since 1970-01-01 for a civil date (proleptic Gregorian).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn today() -> i64 {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    (secs / 86400) as i64
}

fn fmt_date(days: i64) -> String {
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Strictly `YYYY-MM-DD`, and a date that exists.
fn parse_date(s: &str) -> Result<i64> {
    let bad = || format!("invalid date {s:?}: use YYYY-MM-DD");
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return Err(bad().into());
    }
    let num = |r: std::ops::Range<usize>| -> Result<i64> {
        let t = &s[r];
        if !t.bytes().all(|c| c.is_ascii_digit()) {
            return Err(bad().into());
        }
        Ok(t.parse().expect("digits"))
    };
    let (y, m, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let days = days_from_civil(y, m, d);
    if y < 1970 || civil_from_days(days) != (y, m, d) {
        return Err(bad().into());
    }
    Ok(days)
}

fn add_months(days: i64, n: i64) -> i64 {
    let (y, m, d) = civil_from_days(days);
    let total = y * 12 + (m - 1) + n;
    let (ny, nm) = (total.div_euclid(12), total.rem_euclid(12) + 1);
    let first_of_next = days_from_civil(ny + i64::from(nm == 12), nm % 12 + 1, 1);
    let dim = first_of_next - days_from_civil(ny, nm, 1);
    days_from_civil(ny, nm, d.min(dim))
}

/// A date, or a span from `today`: `90d`, `12w`, `6m`, `2y`.
fn parse_expiry(s: &str, today: i64) -> Result<i64> {
    let s = s.trim();
    let days = if s.contains('-') {
        parse_date(s)?
    } else {
        let bad = || format!("invalid expiry {s:?}: use a date (2027-12-31) or 90d, 12w, 6m, 2y");
        let unit = s.chars().last().ok_or_else(bad)?;
        let n: i64 = s[..s.len() - unit.len_utf8()].parse().map_err(|_| bad())?;
        if !(1..=10_000).contains(&n) {
            return Err(bad().into());
        }
        match unit {
            'd' => today + n,
            'w' => today + 7 * n,
            'm' => add_months(today, n),
            'y' => add_months(today, 12 * n),
            _ => return Err(bad().into()),
        }
    };
    if days < today {
        return Err(format!("expiry {} is in the past", fmt_date(days)).into());
    }
    if civil_from_days(days).0 > 9999 {
        return Err("expiry is too far away".into());
    }
    Ok(days)
}

fn check_comment(c: &str) -> Result<String> {
    let c = c.trim();
    if c.is_empty() {
        return Err("empty comment".into());
    }
    if c.chars().any(char::is_control) {
        return Err("a comment must be one line without control characters".into());
    }
    if c.chars().count() > MAX_COMMENT_CHARS {
        return Err(format!("comment too long (maximum {MAX_COMMENT_CHARS} characters)").into());
    }
    Ok(c.to_string())
}

fn build_meta(args: &MetaArgs, created: Option<i64>) -> Result<Meta> {
    Ok(Meta {
        created,
        expires: args
            .expires
            .as_deref()
            .map(|e| parse_expiry(e, today()))
            .transpose()?,
        comment: args.comment.as_deref().map(check_comment).transpose()?,
    })
}

/// A public key file: the key line, then one `name: value` line per fact.
fn public_key_file(pk: &PubKey, meta: &Meta) -> String {
    let mut t = public_key_text(pk);
    if let Some(d) = meta.created {
        t.push_str(&format!("created: {}\n", fmt_date(d)));
    }
    if let Some(d) = meta.expires {
        t.push_str(&format!("expires: {}\n", fmt_date(d)));
    }
    if let Some(c) = &meta.comment {
        t.push_str(&format!("comment: {c}\n"));
    }
    t
}

/// Read the lines after the key line. Unknown names are ignored so that later
/// versions can add more; known ones must be well formed, since the comment is
/// shown on a terminal.
fn parse_meta<'a>(lines: impl Iterator<Item = &'a str>) -> Result<Meta> {
    let mut m = Meta::default();
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| format!("unexpected line in key file: {line:?}"))?;
        let value = value.trim();
        let dup = |name: &str| format!("{name} given twice");
        match name.trim() {
            "created" if m.created.is_some() => return Err(dup("created").into()),
            "created" => m.created = Some(parse_date(value)?),
            "expires" if m.expires.is_some() => return Err(dup("expires").into()),
            "expires" => m.expires = Some(parse_date(value)?),
            "comment" if m.comment.is_some() => return Err(dup("comment").into()),
            "comment" => m.comment = Some(check_comment(value)?),
            _ => {}
        }
    }
    Ok(m)
}

fn info_json(pk: &PubKey, meta: &Meta) -> Json {
    let now = today();
    Json::new("info")
        .str(
            "type",
            match pk {
                PubKey::Hybrid(..) => "hybrid",
                PubKey::Pq(_) => "ml-kem-768",
                PubKey::Sign(_) => "signing",
            },
        )
        .str("fingerprint", &fingerprint(pk))
        .opt("created", meta.created.map(fmt_date).as_deref())
        .opt("expires", meta.expires.map(fmt_date).as_deref())
        .bool("expired", meta.expires.is_some_and(|d| d < now))
        .field(
            "days_left",
            meta.expires
                .map_or("null".into(), |d| (d - now).to_string()),
        )
        .opt("comment", meta.comment.as_deref())
}

fn print_info(pk: &PubKey, meta: &Meta) {
    let kind = match pk {
        PubKey::Hybrid(..) => "encryption key (X25519 + ML-KEM-768 hybrid)",
        PubKey::Pq(_) => "encryption key (ML-KEM-768 only, legacy)",
        PubKey::Sign(_) => "signing key (ML-DSA-65)",
    };
    println!("type:        {kind}");
    println!("fingerprint: {}", fingerprint(pk));
    let now = today();
    match meta.created {
        Some(d) => println!("created:     {}", fmt_date(d)),
        None => println!("created:     (not recorded)"),
    }
    match meta.expires {
        Some(d) if d < now => println!(
            "expires:     {} (EXPIRED {} days ago)",
            fmt_date(d),
            now - d
        ),
        Some(d) => println!("expires:     {} (in {} days)", fmt_date(d), d - now),
        None => println!("expires:     never"),
    }
    if let Some(c) = &meta.comment {
        println!("comment:     {c}");
    }
}

// ---------- keys ----------

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid hex".into());
    }
    Ok((0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("validated hex digits"))
        .collect())
}

/// Minimum passphrase length (in characters) enforced when creating a key.
const MIN_PASSPHRASE_CHARS: usize = 12;

fn check_new_passphrase(p: &str) -> Result<()> {
    if p.is_empty() {
        return Err("empty passphrase (use --no-passphrase to store the key unencrypted)".into());
    }
    if p.chars().count() < MIN_PASSPHRASE_CHARS {
        return Err(format!(
            "passphrase too short: use at least {MIN_PASSPHRASE_CHARS} characters \
             (a random 5-6 word passphrase is recommended)"
        )
        .into());
    }
    Ok(())
}

/// `confirm` is true when creating a new key: the passphrase is then confirmed
/// and checked against the minimum length. Unlocking an existing key skips the
/// length check so older keys with shorter passphrases still work.
/// Prompt on the terminal; without one (e.g. in a script) point at the
/// environment variable that supplies the passphrase instead.
fn prompt(msg: &str, env: &str) -> Result<String> {
    rpassword::prompt_password(msg).map_err(|e| {
        format!("cannot prompt for a passphrase ({e}); set {env} when there is no terminal").into()
    })
}

fn passphrase(confirm: bool) -> Result<Zeroizing<String>> {
    read_passphrase(
        "PQC_PASSPHRASE",
        "Passphrase: ",
        confirm.then_some("Repeat passphrase: "),
    )
}

/// Read a passphrase from the environment variable `env`, or prompt for it.
/// With `repeat` set it is a new passphrase: it is asked for twice and must
/// meet the minimum length.
fn read_passphrase(env: &str, ask: &str, repeat: Option<&str>) -> Result<Zeroizing<String>> {
    if let Ok(p) = std::env::var(env) {
        let p = Zeroizing::new(p);
        mem::lock_string(&p);
        if repeat.is_some() {
            check_new_passphrase(&p)?;
        }
        return Ok(p);
    }
    let p = Zeroizing::new(prompt(ask, env)?);
    mem::lock_string(&p);
    if let Some(again_msg) = repeat {
        let again = Zeroizing::new(prompt(again_msg, env)?);
        mem::lock_string(&again);
        if *p != *again {
            return Err("passphrases do not match".into());
        }
        check_new_passphrase(&p)?;
    } else if p.is_empty() {
        return Err("empty passphrase".into());
    }
    Ok(p)
}

/// Argon2id memory cost in KiB for an encrypted-key prefix.
fn argon_mem_kib(prefix: &str) -> Result<u32> {
    if prefix.ends_with("-v2:") {
        Ok(256 * 1024)
    } else if prefix.ends_with("-v1:") {
        Ok(64 * 1024)
    } else {
        Err("unknown key encryption version".into())
    }
}

fn wrapping_cipher(prefix: &str, pass: &str, salt: &[u8]) -> Result<ChaCha20Poly1305> {
    let params = Params::new(argon_mem_kib(prefix)?, 3, 1, Some(32)).map_err(|e| e.to_string())?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(pass.as_bytes(), salt, &mut *key)
        .map_err(|e| e.to_string())?;
    mem::lock(&*key);
    Ok(ChaCha20Poly1305::new(&Key::from(*key)))
}

fn wrap_secret(prefix: &str, secret: &[u8], pass: &str) -> Result<String> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut salt).map_err(|e| e.to_string())?;
    getrandom::fill(&mut nonce).map_err(|e| e.to_string())?;
    let ct = wrapping_cipher(prefix, pass, &salt)?
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: secret,
                aad: prefix.as_bytes(),
            },
        )
        .map_err(|_| "key encryption failed")?;
    let mut blob = salt.to_vec();
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ct);
    Ok(format!("{prefix}{}\n", hex(&blob)))
}

fn unwrap_secret(
    prefix: &str,
    blob: &[u8],
    pass: &str,
    secret_len: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    if blob.len() != SALT_LEN + NONCE_LEN + secret_len + TAG {
        return Err("encrypted secret key has wrong length".into());
    }
    let (salt, rest) = blob.split_at(SALT_LEN);
    let (nonce, ct) = rest.split_at(NONCE_LEN);
    let nonce = Nonce::try_from(nonce).map_err(|_| "bad nonce")?;
    let pt = wrapping_cipher(prefix, pass, salt)?
        .decrypt(
            &nonce,
            Payload {
                msg: ct,
                aad: prefix.as_bytes(),
            },
        )
        .map_err(|_| "wrong passphrase, or secret key file is corrupted")?;
    mem::lock(&pt);
    Ok(Zeroizing::new(pt))
}

/// SHA-512 of everything `r` yields. Files are signed via this digest so that
/// arbitrarily large inputs can be streamed.
fn file_digest(r: &mut dyn Read) -> Result<[u8; 64]> {
    let mut h = Sha512::new();
    let mut buf = vec![0u8; CHUNK];
    loop {
        let n = read_full(r, &mut buf)?;
        h.update(&buf[..n]);
        if n < CHUNK {
            return Ok(h.finalize().into());
        }
    }
}

/// Write a detached ML-DSA-65 signature of `r` to `w`.
fn sign(sk: &SecKey, r: &mut dyn Read, w: &mut dyn Write) -> Result<()> {
    let SecKey::Sign(sk) = sk else {
        return Err("this is an encryption key; sign with a key made by `keygen --sign`".into());
    };
    let digest = file_digest(r)?;
    let sig = sk
        .expanded_key()
        .sign_randomized(&digest, SIGN_CTX, &mut getrandom::SysRng)
        .map_err(|_| "signing failed")?;
    writeln!(w, "{SIGN_SIG_PREFIX}{}", hex(sig.encode().as_slice()))?;
    Ok(())
}

/// Check the detached signature text `sig` against the data in `r`.
fn verify(pk: &PubKey, sig: &str, r: &mut dyn Read) -> Result<()> {
    let PubKey::Sign(vk) = pk else {
        return Err(
            "this is an encryption key; verify with the signer's signing public key".into(),
        );
    };
    let body = sig
        .trim()
        .strip_prefix(SIGN_SIG_PREFIX)
        .ok_or("not a pqc signature file")?;
    let sig = Signature::<MlDsa65>::try_from(unhex(body)?.as_slice())
        .map_err(|_| "signature is malformed")?;
    let digest = file_digest(r)?;
    if vk.verify_with_context(&digest, SIGN_CTX, &sig) {
        Ok(())
    } else {
        Err(
            BadSignature("signature is INVALID: wrong key, or the file or signature was altered")
                .into(),
        )
    }
}

fn keygen(
    name: &Path,
    no_passphrase: bool,
    pq_only: bool,
    sign: bool,
    meta: &Meta,
) -> Result<Json> {
    // Ask for the passphrase before creating anything.
    let pass = if no_passphrase {
        None
    } else {
        Some(passphrase(true)?)
    };

    // Append (don't replace) the extension: "alice.v1" -> "alice.v1.pub".
    let with = |ext: &str| {
        let mut o = name.as_os_str().to_owned();
        o.push(ext);
        PathBuf::from(o)
    };
    let (pub_path, sec_path) = (with(".pub"), with(".sec"));

    let (pub_text, sec_text) = if sign {
        let sk = SigningKey::<MlDsa65>::generate();
        let seed = Zeroizing::new(sk.to_seed());
        let sec = match &pass {
            Some(p) => wrap_secret(SIGN_SEC_ENC_PREFIX, seed.as_slice(), p)?,
            None => format!("{SIGN_SEC_PREFIX}{}\n", hex(seed.as_slice())),
        };
        (
            public_key_file(&PubKey::Sign(sk.verifying_key()), meta),
            sec,
        )
    } else if pq_only {
        let (dk, ek) = MlKem768::generate_keypair();
        let seed = dk.to_seed().ok_or("could not export key seed")?;
        let sec = match &pass {
            Some(p) => wrap_secret(SEC_ENC_PREFIX, seed.as_slice(), p)?,
            None => format!("{SEC_PREFIX}{}\n", hex(seed.as_slice())),
        };
        (public_key_file(&PubKey::Pq(ek), meta), sec)
    } else {
        let (dk, ek) = MlKem768::generate_keypair();
        let seed = dk.to_seed().ok_or("could not export key seed")?;
        let mut xs = Zeroizing::new([0u8; X_LEN]);
        getrandom::fill(&mut *xs).map_err(|e| e.to_string())?;
        let xpk = XPublic::from(&XSecret::from(*xs)).to_bytes();
        let mut secret = Zeroizing::new(seed.as_slice().to_vec());
        secret.extend_from_slice(&*xs);
        let sec = match &pass {
            Some(p) => wrap_secret(HYB_SEC_ENC_PREFIX, &secret, p)?,
            None => format!("{HYB_SEC_PREFIX}{}\n", hex(&secret)),
        };
        (public_key_file(&PubKey::Hybrid(ek, xpk), meta), sec)
    };
    let sec_text = Zeroizing::new(sec_text);

    write_new(&sec_path, &sec_text, true)?;
    if let Err(e) = write_new(&pub_path, &pub_text, false) {
        let _ = fs::remove_file(&sec_path); // don't leave a half-created keypair
        return Err(e);
    }
    info!(
        "wrote {} (share this)\nwrote {} (keep secret!)",
        pub_path.display(),
        sec_path.display()
    );
    let (pk, _) = read_public_full(&pub_path)?;
    let fp = fingerprint(&pk);
    info!("fingerprint: {fp}");
    if pass.is_none() {
        warn!("secret key is stored UNENCRYPTED");
    }
    Ok(Json::new("keygen")
        .str(
            "type",
            if sign {
                "signing"
            } else if pq_only {
                "ml-kem-768"
            } else {
                "hybrid"
            },
        )
        .path("public_key", &pub_path)
        .path("secret_key", &sec_path)
        .str("fingerprint", &fp)
        .bool("encrypted", pass.is_some())
        .opt("created", meta.created.map(fmt_date).as_deref())
        .opt("expires", meta.expires.map(fmt_date).as_deref())
        .opt("comment", meta.comment.as_deref()))
}

fn write_new(path: &Path, contents: &str, secret: bool) -> Result<()> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true); // never overwrite an existing key
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .write_all(contents.as_bytes())?;
    #[cfg(not(unix))]
    if secret {
        warn!(
            "{} was created with the folder's default permissions; \
             make sure only you can read it",
            path.display()
        );
    }
    #[cfg(unix)]
    let _ = secret;
    Ok(())
}

fn read_key_file(path: &Path) -> Result<Zeroizing<String>> {
    Ok(Zeroizing::new(
        fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?,
    ))
}

fn parse_ek(bytes: &[u8]) -> Result<EncapsulationKey<MlKem768>> {
    let key = ml_kem::Key::<EncapsulationKey<MlKem768>>::try_from(bytes)
        .map_err(|_| "public key has wrong length")?;
    Ok(EncapsulationKey::<MlKem768>::new(&key).map_err(|_| "invalid public key")?)
}

fn parse_seed(bytes: &[u8]) -> Result<DecapsulationKey<MlKem768>> {
    let seed = Seed::try_from(bytes).map_err(|_| "secret key has wrong length")?;
    Ok(DecapsulationKey::<MlKem768>::from_seed(seed))
}

fn read_public(path: &Path) -> Result<PubKey> {
    Ok(read_public_full(path)?.0)
}

/// Read a public key together with the metadata lines that follow it.
fn read_public_full(path: &Path) -> Result<(PubKey, Meta)> {
    parse_public_file(&read_key_file(path)?, path)
}

/// Parse the text of a public key file; `path` is only used in messages.
fn parse_public_file(text: &str, path: &Path) -> Result<(PubKey, Meta)> {
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let key_line = lines.next().unwrap_or("");
    let meta = parse_meta(lines).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok((parse_public(key_line, path)?, meta))
}

/// Read a public key to use it. An expired key is refused (`allow_expired`
/// false) or only reported; one that is about to expire is always reported.
fn read_checked(path: &Path, allow_expired: bool) -> Result<PubKey> {
    let (pk, meta) = read_public_full(path)?;
    if let Some(exp) = meta.expires {
        let left = exp - today();
        if left < 0 {
            let msg = format!("{}: this key expired on {}", path.display(), fmt_date(exp));
            if !allow_expired {
                return Err(format!("{msg}; ask for a new one, or pass --allow-expired").into());
            }
            warn!("{msg}");
        } else if left <= EXPIRY_WARN_DAYS {
            info!(
                "note: {} expires on {} (in {left} days)",
                path.display(),
                fmt_date(exp)
            );
        }
    }
    Ok(pk)
}

fn parse_public(s: &str, path: &Path) -> Result<PubKey> {
    if let Some(body) = s.strip_prefix(HYB_PUB_PREFIX) {
        let bytes = unhex(body)?;
        if bytes.len() < X_LEN {
            return Err("public key has wrong length".into());
        }
        let xpk: [u8; X_LEN] = bytes[..X_LEN].try_into().expect("slice length");
        Ok(PubKey::Hybrid(parse_ek(&bytes[X_LEN..])?, xpk))
    } else if let Some(body) = s.strip_prefix(PUB_PREFIX) {
        Ok(PubKey::Pq(parse_ek(&unhex(body)?)?))
    } else if let Some(body) = s.strip_prefix(SIGN_PUB_PREFIX) {
        let enc = unhex(body)?
            .as_slice()
            .try_into()
            .map_err(|_| "public key has wrong length")?;
        Ok(PubKey::Sign(VerifyingKey::<MlDsa65>::decode(&enc)))
    } else {
        Err(format!("{}: not a valid public key file", path.display()).into())
    }
}

fn read_secret(path: &Path) -> Result<SecKey> {
    let (kind, bytes) = read_secret_bytes(path, || passphrase(false))?;
    match kind {
        SecKind::Hybrid => {
            let xs: [u8; X_LEN] = bytes[SEED_LEN..].try_into().expect("slice length");
            Ok(SecKey::Hybrid(
                parse_seed(&bytes[..SEED_LEN])?,
                Zeroizing::new(xs),
            ))
        }
        SecKind::Pq => Ok(SecKey::Pq(parse_seed(&bytes)?)),
        SecKind::Sign => {
            let seed =
                ml_dsa::Seed::try_from(&bytes[..]).map_err(|_| "secret key has wrong length")?;
            Ok(SecKey::Sign(SigningKey::<MlDsa65>::from_seed(&seed)))
        }
    }
}

/// Read a secret key file and return what kind of key it is plus its raw
/// secret bytes. `ask` supplies the passphrase if the file is encrypted.
fn read_secret_bytes(
    path: &Path,
    ask: impl FnOnce() -> Result<Zeroizing<String>>,
) -> Result<(SecKind, Zeroizing<Vec<u8>>)> {
    let file = read_key_file(path)?;
    mem::lock_string(&file);
    parse_secret_file(&file, path, ask)
}

/// Parse the text of a secret key file; `path` is only used in messages.
fn parse_secret_file(
    file: &str,
    path: &Path,
    ask: impl FnOnce() -> Result<Zeroizing<String>>,
) -> Result<(SecKind, Zeroizing<Vec<u8>>)> {
    let s = file.trim();
    // (kind, current encrypted prefix, older encrypted prefix, if any)
    let encrypted = [
        (
            SecKind::Hybrid,
            HYB_SEC_ENC_PREFIX,
            Some(HYB_SEC_ENC_PREFIX_V1),
        ),
        (SecKind::Pq, SEC_ENC_PREFIX, Some(SEC_ENC_PREFIX_V1)),
        (SecKind::Sign, SIGN_SEC_ENC_PREFIX, None),
    ];
    for (kind, current, older) in encrypted {
        if let Some(prefix) = [Some(current), older]
            .into_iter()
            .flatten()
            .find(|p| s.starts_with(p))
        {
            let blob = unhex(&s[prefix.len()..])?;
            let secret = unwrap_secret(prefix, &blob, &ask()?, kind.secret_len())?;
            return Ok((kind, secret));
        }
    }
    for kind in [SecKind::Hybrid, SecKind::Pq, SecKind::Sign] {
        if let Some(body) = s.strip_prefix(kind.plain_prefix()) {
            let bytes = Zeroizing::new(unhex(body)?);
            mem::lock(&bytes);
            if bytes.len() != kind.secret_len() {
                return Err("secret key has wrong length".into());
            }
            return Ok((kind, bytes));
        }
    }
    Err(format!("{}: not a valid secret key file", path.display()).into())
}

/// Re-encrypt a secret key file under a new passphrase (`ask_new` is `Some`),
/// or store it unencrypted (`None`). The old file stays intact until the new
/// one has been written and checked to decrypt back to the same key.
fn change_passphrase(
    path: &Path,
    ask_old: impl FnOnce() -> Result<Zeroizing<String>>,
    ask_new: Option<&dyn Fn() -> Result<Zeroizing<String>>>,
) -> Result<()> {
    let (kind, bytes) = read_secret_bytes(path, ask_old)?;
    let text = match ask_new {
        Some(ask_new) => {
            let pass = ask_new()?;
            check_new_passphrase(&pass)?;
            let prefix = kind.enc_prefix();
            let text = Zeroizing::new(wrap_secret(prefix, &bytes, &pass)?);
            let blob = unhex(text.trim().strip_prefix(prefix).ok_or("internal error")?)?;
            let back = unwrap_secret(prefix, &blob, &pass, bytes.len())?;
            if *back != *bytes {
                return Err("internal error: re-encrypted key does not match".into());
            }
            text
        }
        None => Zeroizing::new(format!("{}{}\n", kind.plain_prefix(), hex(&bytes))),
    };
    let mut w = open_out(Some(path), false, true)?;
    w.write_all(text.as_bytes())?;
    w.finish()?;
    if ask_new.is_none() {
        warn!("secret key is now stored UNENCRYPTED");
    }
    info!("updated {}", path.display());
    Ok(())
}

// ---------- io ----------

fn open_in(p: Option<&Path>) -> Result<Box<dyn Read>> {
    Ok(match p {
        Some(p) if p != Path::new("-") => Box::new(BufReader::new(
            File::open(p).map_err(|e| format!("{}: {e}", p.display()))?,
        )),
        _ => Box::new(io::stdin().lock()),
    })
}

/// Output sink. For file output, data goes to a temporary file in the same
/// directory that is renamed over the destination only by `finish()`. If the
/// operation fails (or panics) the temp file is removed and the destination is
/// left untouched. Stdout output is streamed (it cannot be rolled back).
struct Sink {
    w: Box<dyn Write>,
    pending: Option<(PathBuf, PathBuf)>, // (temp, final)
}

impl Write for Sink {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.w.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.w.flush()
    }
}

impl Sink {
    /// Like `finish`, but also forces the file to disk, so that the input can
    /// safely be destroyed afterwards.
    fn finish_durable(self) -> Result<()> {
        let dest = self.pending.as_ref().map(|(_, d)| d.clone());
        self.finish()?;
        if let Some(dest) = dest {
            OpenOptions::new()
                .write(true)
                .open(&dest)
                .and_then(|f| f.sync_all())
                .map_err(|e| format!("{}: {e}", dest.display()))?;
        }
        Ok(())
    }

    fn finish(mut self) -> Result<()> {
        self.w.flush()?;
        self.w = Box::new(io::sink()); // close the file before renaming
        if let Some((tmp, dest)) = self.pending.take()
            && let Err(e) = fs::rename(&tmp, &dest)
        {
            let _ = fs::remove_file(&tmp);
            return Err(format!("{}: {e}", dest.display()).into());
        }
        Ok(())
    }
}

impl Drop for Sink {
    fn drop(&mut self) {
        if let Some((tmp, _)) = self.pending.take() {
            self.w = Box::new(io::sink());
            let _ = fs::remove_file(tmp);
        }
    }
}

fn open_out(p: Option<&Path>, binary: bool, private: bool) -> Result<Sink> {
    match p {
        Some(p) if p != Path::new("-") => {
            let mut name = p.file_name().ok_or("invalid output path")?.to_owned();
            let mut rnd = [0u8; 6];
            getrandom::fill(&mut rnd).map_err(|e| e.to_string())?;
            name.push(format!(".{}.tmp", hex(&rnd)));
            let tmp = p.with_file_name(name);

            let mut o = OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            if private {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600); // decrypted plaintext: owner-only
            }
            #[cfg(not(unix))]
            let _ = private;
            let f = o
                .open(&tmp)
                .map_err(|e| format!("{}: {e}", tmp.display()))?;
            Ok(Sink {
                w: Box::new(BufWriter::new(f)),
                pending: Some((tmp, p.to_path_buf())),
            })
        }
        _ => {
            if binary && io::stdout().is_terminal() {
                return Err(
                    "refusing to write binary ciphertext to a terminal; use -o FILE or redirect"
                        .into(),
                );
            }
            Ok(Sink {
                w: Box::new(BufWriter::new(io::stdout().lock())),
                pending: None,
            })
        }
    }
}

// ---------- benchmark support ----------

/// What `benches/bench.rs` measures, kept here because the program's internals
/// are private. Built only with `--features bench`; not part of the program.
#[cfg(feature = "bench")]
#[doc(hidden)]
pub mod bench {
    use super::*;

    /// Fixed keys and prepared inputs, so each measurement times one operation.
    pub struct Setup {
        hybrid: SecKey,
        pq: SecKey,
        sign: SecKey,
        many: Vec<PubKey>,
        hybrid_ct: Vec<u8>,
        pq_ct: Vec<u8>,
        multi_ct: Vec<u8>,
        signed_ct: Vec<u8>,
        sig: String,
        sign_pk: PubKey,
        wrapped: String,
        data: Vec<u8>,
        pub armored: Vec<u8>,
        dir: PathBuf,
    }

    pub const PASSPHRASE: &str = "benchmark passphrase 123";

    fn fixed_seed(b: u8) -> [u8; SEED_LEN] {
        [b; SEED_LEN]
    }

    impl Setup {
        /// `size` bytes of data, `recipients` public keys for the multi-recipient case.
        pub fn new(size: usize, recipients: usize) -> Self {
            let hybrid = SecKey::Hybrid(
                parse_seed(&fixed_seed(1)).unwrap(),
                Zeroizing::new([2u8; X_LEN]),
            );
            let pq = SecKey::Pq(parse_seed(&fixed_seed(3)).unwrap());
            let sign = SecKey::Sign(SigningKey::<MlDsa65>::from_seed(
                &ml_dsa::Seed::try_from(&[4u8; SIGN_SEED_LEN][..]).unwrap(),
            ));
            // different keys for each recipient
            let many = (0..recipients)
                .map(|i| {
                    let mut seed = [0u8; SEED_LEN];
                    seed[..8].copy_from_slice(&(i as u64 + 100).to_be_bytes());
                    public_of(&SecKey::Hybrid(
                        parse_seed(&seed).unwrap(),
                        Zeroizing::new([i as u8 + 1; X_LEN]),
                    ))
                })
                .collect::<Vec<_>>();
            // pseudo-random bytes: they must not compress or repeat
            let mut state = 0x1234_5678_9abc_def0u64;
            let data: Vec<u8> = (0..size)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    (state >> 24) as u8
                })
                .collect();
            let mut setup = Setup {
                sign_pk: public_of(&sign),
                hybrid,
                pq,
                sign,
                many,
                hybrid_ct: Vec::new(),
                pq_ct: Vec::new(),
                multi_ct: Vec::new(),
                signed_ct: Vec::new(),
                sig: String::new(),
                wrapped: String::new(),
                data,
                armored: Vec::new(),
                dir: PathBuf::new(),
            };
            setup.hybrid_ct = setup.encrypt_hybrid();
            setup.pq_ct = setup.encrypt_pq();
            setup.multi_ct = setup.encrypt_multi();
            setup.signed_ct = setup.encrypt_signed();
            setup.sig = setup.sign();
            setup.armored = setup.armor();
            let seed = [5u8; SEED_LEN + X_LEN];
            setup.wrapped = wrap_secret(HYB_SEC_ENC_PREFIX, &seed, PASSPHRASE).unwrap();

            // a small folder for the tar path: 200 files of 4 KiB
            let dir = std::env::temp_dir().join(format!("pqc-bench-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            for d in 0..10 {
                fs::create_dir_all(dir.join(format!("d{d}"))).unwrap();
                for f in 0..20 {
                    let at = (d * 20 + f) * 4096 % setup.data.len().max(4096 * 2);
                    let end = (at + 4096).min(setup.data.len());
                    fs::write(dir.join(format!("d{d}/f{f}")), &setup.data[at..end]).unwrap();
                }
            }
            setup.dir = dir;
            setup
        }

        pub fn len(&self) -> usize {
            self.data.len()
        }

        pub fn is_empty(&self) -> bool {
            self.data.is_empty()
        }

        pub fn ciphertext_len(&self) -> usize {
            self.hybrid_ct.len()
        }

        fn seal(&self, rcpt: &[PubKey], signer: Option<&SigningKey<MlDsa65>>) -> Vec<u8> {
            let mut out = Vec::with_capacity(self.data.len() + 8192);
            let opts = Opts {
                archive: false,
                signer,
            };
            encrypt_to(Recip::Keys(rcpt), opts, &mut &self.data[..], &mut out).unwrap();
            out
        }

        fn open(&self, sk: &SecKey, ct: &[u8], expect: Option<&PubKey>) -> usize {
            let mut r = ct;
            let (cipher, header, _) = read_header(Unlock::Key(sk), &mut r).unwrap();
            let mut out = Vec::with_capacity(ct.len());
            decrypt_signed(&cipher, &header, &mut r, &mut out, expect).unwrap();
            out.len()
        }

        // key generation
        pub fn keygen_hybrid() -> usize {
            let (dk, ek) = MlKem768::generate_keypair();
            let mut xs = [0u8; X_LEN];
            getrandom::fill(&mut xs).unwrap();
            let xpk = XPublic::from(&XSecret::from(xs)).to_bytes();
            public_key_text(&PubKey::Hybrid(ek, xpk)).len() + dk.to_seed().unwrap().len()
        }

        pub fn keygen_pq() -> usize {
            let (dk, ek) = MlKem768::generate_keypair();
            public_key_text(&PubKey::Pq(ek)).len() + dk.to_seed().unwrap().len()
        }

        pub fn keygen_sign() -> usize {
            let sk = SigningKey::<MlDsa65>::generate();
            public_key_text(&PubKey::Sign(sk.verifying_key())).len()
        }

        // encryption and decryption of the prepared data
        pub fn encrypt_hybrid(&self) -> Vec<u8> {
            self.seal(&[public_of(&self.hybrid)], None)
        }

        pub fn encrypt_pq(&self) -> Vec<u8> {
            self.seal(&[public_of(&self.pq)], None)
        }

        pub fn encrypt_multi(&self) -> Vec<u8> {
            self.seal(&self.many, None)
        }

        pub fn encrypt_signed(&self) -> Vec<u8> {
            let SecKey::Sign(sk) = &self.sign else {
                unreachable!()
            };
            self.seal(&[public_of(&self.hybrid)], Some(sk))
        }

        pub fn decrypt_hybrid(&self) -> usize {
            self.open(&self.hybrid, &self.hybrid_ct, None)
        }

        pub fn decrypt_pq(&self) -> usize {
            self.open(&self.pq, &self.pq_ct, None)
        }

        pub fn decrypt_signed(&self) -> usize {
            self.open(&self.hybrid, &self.signed_ct, Some(&self.sign_pk))
        }

        /// Read the header of a several-recipient file with a key that is not
        /// among them: every entry is read and tried, the slowest case.
        pub fn scan_recipients(&self) -> usize {
            let mut r = &self.multi_ct[..];
            let res = read_header(Unlock::Key(&self.hybrid), &mut r);
            res.is_err() as usize
        }

        // signatures
        pub fn sign(&self) -> String {
            let mut out = Vec::new();
            sign(&self.sign, &mut &self.data[..], &mut out).unwrap();
            String::from_utf8(out).unwrap()
        }

        pub fn verify(&self) -> bool {
            verify(&self.sign_pk, &self.sig, &mut &self.data[..]).is_ok()
        }

        // passphrase handling
        /// Unlock an encrypted key file's secret: one Argon2id run.
        pub fn unlock_key(&self) -> usize {
            let blob = unhex(self.wrapped[HYB_SEC_ENC_PREFIX.len()..].trim()).unwrap();
            unwrap_secret(HYB_SEC_ENC_PREFIX, &blob, PASSPHRASE, SEED_LEN + X_LEN)
                .unwrap()
                .len()
        }

        /// Encrypt with a passphrase (one Argon2id run, then the data).
        pub fn encrypt_passphrase(&self) -> usize {
            let mut out = Vec::with_capacity(self.data.len() + 64);
            encrypt_to(
                Recip::Pass(PASSPHRASE),
                Opts::default(),
                &mut &self.data[..],
                &mut out,
            )
            .unwrap();
            out.len()
        }

        // armor
        pub fn armor(&self) -> Vec<u8> {
            let mut out = Vec::new();
            let mut aw = ArmorWriter::new(&mut out);
            aw.write_all(&self.hybrid_ct).unwrap();
            aw.finish().unwrap();
            out
        }

        pub fn dearmor(&self) -> usize {
            let mut out = Vec::new();
            ArmorReader::new(&self.armored[..])
                .read_to_end(&mut out)
                .unwrap();
            out.len()
        }

        // folders: tar, encrypt, decrypt, unpack
        pub fn encrypt_folder(&self) -> Vec<u8> {
            let mut out = Vec::new();
            encrypt_dir(
                Recip::Keys(&[public_of(&self.hybrid)]),
                &self.dir,
                None,
                &mut out,
            )
            .unwrap();
            out
        }

        pub fn folder_bytes(&self) -> usize {
            200 * 4096
        }
    }

    impl Drop for Setup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

// ---------- fuzzing entry points ----------

/// Functions that feed arbitrary bytes to the parsers and the decrypt path.
/// Used by the `cargo-fuzz` targets in `fuzz/` and by a quick smoke test; not
/// part of the program. Each one must never panic, hang or write outside its
/// scratch folder, and the ones that check a property panic when it fails.
#[cfg(any(fuzzing, test))]
#[doc(hidden)]
pub mod fuzzing {
    use super::*;
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Keys {
        hybrid: SecKey,
        pq: SecKey,
        hybrid_pk: PubKey,
        pq_pk: PubKey,
        sign_pk: PubKey,
    }

    /// Fixed keys, so a crash can be reproduced from the input alone.
    fn keys() -> &'static Keys {
        static KEYS: OnceLock<Keys> = OnceLock::new();
        KEYS.get_or_init(|| {
            let hybrid = SecKey::Hybrid(
                parse_seed(&[0x11; SEED_LEN]).unwrap(),
                Zeroizing::new([0x22; X_LEN]),
            );
            let pq = SecKey::Pq(parse_seed(&[0x33; SEED_LEN]).unwrap());
            let sign = SecKey::Sign(sign_key());
            Keys {
                hybrid_pk: public_of(&hybrid),
                pq_pk: public_of(&pq),
                sign_pk: public_of(&sign),
                hybrid,
                pq,
            }
        })
    }

    fn sign_key() -> SigningKey<MlDsa65> {
        let seed = ml_dsa::Seed::try_from(&[0x44u8; SIGN_SEED_LEN][..]).unwrap();
        SigningKey::<MlDsa65>::from_seed(&seed)
    }

    fn no_passphrase() -> Result<Zeroizing<String>> {
        Err("fuzzing: no passphrase".into())
    }

    fn text(data: &[u8]) -> String {
        String::from_utf8_lossy(data).into_owned()
    }

    fn armor_text(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut aw = ArmorWriter::new(&mut out);
        aw.write_all(data).unwrap();
        aw.finish().unwrap();
        out
    }

    /// Anything a user could hand to `decrypt`: header parsing for every mode
    /// with each kind of key, and the passphrase header, then the chunks.
    pub fn decrypt(data: &[u8]) {
        let k = keys();
        let ask = no_passphrase;
        for unlock in [
            Unlock::Key(&k.hybrid),
            Unlock::Key(&k.pq),
            Unlock::Pass(&ask),
        ] {
            let mut r = data;
            if let Ok((cipher, header, _)) = read_header(unlock, &mut r) {
                let _ = decrypt_signed(&cipher, &header, &mut r, &mut io::sink(), None);
            }
        }
        // the same bytes through armor detection
        if let Ok(r) = dearmor(Box::new(io::Cursor::new(data.to_vec()))) {
            let mut buf = Vec::new();
            let _ = r.take(1 << 20).read_to_end(&mut buf);
        }
    }

    /// Valid ciphertexts around arbitrary plaintext, so that what only the
    /// sender controls (the signature trailer) is reached. First byte: bit 0
    /// signed, bit 1 folder flag, bit 2 demand a signer.
    pub fn payload(data: &[u8]) {
        let Some((&flags, body)) = data.split_first() else {
            return;
        };
        let (signed, archive, demand) = (flags & 1 != 0, flags & 2 != 0, flags & 4 != 0);
        let k = keys();
        let (kind, part, cipher) = encapsulate(&k.pq_pk).unwrap();
        assert_eq!(kind, KIND_PQ);
        let mut header = file_header(
            MODE_PQ | if signed { FLAG_SIGNED } else { 0 } | if archive { FLAG_ARCHIVE } else { 0 },
        );
        header.extend_from_slice(&part);
        let mut ct = header.clone();
        encrypt_stream(&cipher, &header, None, &mut &body[..], &mut ct).unwrap();

        let mut r = &ct[..];
        let (cipher, header, got_archive) = read_header(Unlock::Key(&k.pq), &mut r).unwrap();
        assert_eq!(got_archive, archive);
        let expect = demand.then_some(&k.sign_pk);
        let mut out = Vec::new();
        let res = decrypt_signed(&cipher, &header, &mut r, &mut out, expect);
        // Nobody here holds the signing key: a "signature" made of fuzz bytes
        // must never verify, and a demanded signer must never be skipped.
        if signed || demand {
            assert!(res.is_err(), "accepted an unverifiable signature");
        } else {
            assert!(res.is_ok());
            assert_eq!(out, body);
        }
    }

    /// The armor reader on arbitrary text, and the writer/reader round trip.
    pub fn armor(data: &[u8]) {
        let mut out = Vec::new();
        let _ = ArmorReader::new(data).take(1 << 20).read_to_end(&mut out);
        let mut back = Vec::new();
        ArmorReader::new(&armor_text(data)[..])
            .read_to_end(&mut back)
            .unwrap();
        assert_eq!(back, data);
    }

    /// A `.pub` file: key line and metadata.
    pub fn public_key(data: &[u8]) {
        let t = text(data);
        let Ok((pk, meta)) = parse_public_file(&t, Path::new("fuzz.pub")) else {
            return;
        };
        let again = public_key_file(&pk, &meta);
        let (pk2, meta2) = parse_public_file(&again, Path::new("fuzz.pub")).unwrap();
        assert_eq!(meta, meta2);
        assert_eq!(fingerprint(&pk), fingerprint(&pk2));
    }

    /// A `.sec` file (never unlocks: there is no passphrase to give).
    pub fn secret_key(data: &[u8]) {
        let t = text(data);
        if let Ok((kind, bytes)) = parse_secret_file(&t, Path::new("fuzz.sec"), no_passphrase) {
            assert_eq!(bytes.len(), kind.secret_len());
        }
    }

    /// A signature file, checked against a fixed key: nothing may verify.
    pub fn signature(data: &[u8]) {
        let t = text(data);
        let res = verify(&keys().sign_pk, &t, &mut &b"fuzz data"[..]);
        assert!(res.is_err(), "accepted a forged signature");
    }

    /// Dates, expiries, comments, metadata lines and hex.
    pub fn dates(data: &[u8]) {
        let t = text(data);
        if let Ok(d) = parse_date(&t) {
            assert_eq!(fmt_date(d), t);
        }
        let _ = parse_expiry(&t, 20807);
        let _ = check_comment(&t);
        let _ = parse_meta(t.lines());
        let _ = unhex(&t);
    }

    /// The archive inside a folder file. Whatever it holds, only plain files
    /// and folders may appear, and only inside the destination.
    pub fn tar(data: &[u8]) {
        static N: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "pqc-fuzz-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let dest = root.join("a").join("dest");
        fs::create_dir_all(&dest).unwrap();

        let (tx, rx) = mpsc::sync_channel(data.len() / CHUNK + 3);
        for c in data.chunks(CHUNK) {
            tx.send(Msg::Data(c.to_vec())).unwrap();
        }
        tx.send(Msg::Done).unwrap();
        let _ = unpack_tar(ChanReader::new(rx), &dest);

        let names = |d: &Path| {
            let mut v: Vec<_> = fs::read_dir(d)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            v.sort();
            v
        };
        assert_eq!(names(&root), ["a"], "something escaped the destination");
        assert_eq!(names(&root.join("a")), ["dest"], "something escaped");
        let mut stack = vec![dest];
        while let Some(d) = stack.pop() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&d, fs::Permissions::from_mode(0o700));
            }
            for e in fs::read_dir(&d).unwrap() {
                let e = e.unwrap();
                let ft = e.file_type().unwrap();
                assert!(ft.is_file() || ft.is_dir(), "unexpected entry type");
                if ft.is_dir() {
                    stack.push(e.path());
                }
            }
        }
        let _ = fs::remove_dir_all(&root);
    }

    /// Well-formed inputs for each target, as a starting point for the fuzzer.
    /// Returns (target, file name, bytes).
    pub fn seeds() -> Vec<(&'static str, String, Vec<u8>)> {
        let k = keys();
        let mut v: Vec<(&'static str, String, Vec<u8>)> = Vec::new();
        let ct =
            |to: &[&SecKey], archive: bool, signer: Option<&SigningKey<MlDsa65>>, body: &[u8]| {
                let pks: Vec<PubKey> = to.iter().map(|sk| public_of(sk)).collect();
                let mut out = Vec::new();
                let opts = Opts { archive, signer };
                encrypt_to(Recip::Keys(&pks), opts, &mut &body[..], &mut out).unwrap();
                out
            };
        let signer = sign_key();
        let body = b"hello fuzzing, this is a short test message";
        let big = vec![0xa5u8; CHUNK + 100]; // two chunks
        let files = [
            ("hybrid", ct(&[&k.hybrid], false, None, body)),
            ("pq", ct(&[&k.pq], false, None, body)),
            (
                "multi",
                ct(&[&k.hybrid, &k.pq, &k.hybrid], false, None, body),
            ),
            ("signed", ct(&[&k.hybrid], false, Some(&signer), body)),
            ("two-chunks", ct(&[&k.hybrid], false, None, &big)),
            ("folder", ct(&[&k.hybrid], true, None, &[0u8; 1024])),
        ];
        for (name, bytes) in files {
            v.push(("decrypt", name.to_string(), bytes.clone()));
            if bytes.len() < 4096 {
                v.push(("armor", name.to_string(), armor_text(&bytes)));
            }
        }
        // a passphrase file header (the Argon2 step is never reached)
        let mut pass = file_header(MODE_PASS);
        pass.extend_from_slice(&[7u8; SALT_LEN]);
        pass.extend_from_slice(&[9u8; 40]);
        v.push(("decrypt", "passphrase".into(), pass));

        for flags in [0u8, 1, 2, 4, 5] {
            let mut d = vec![flags];
            d.extend_from_slice(body);
            v.push(("payload", format!("flags-{flags}"), d));
        }

        let meta = Meta {
            created: Some(20807),
            expires: Some(21172),
            comment: Some("Alice <alice@example.com>".into()),
        };
        for (name, pk) in [
            ("hybrid", &k.hybrid_pk),
            ("pq", &k.pq_pk),
            ("sign", &k.sign_pk),
        ] {
            v.push((
                "public_key",
                name.into(),
                public_key_file(pk, &meta).into_bytes(),
            ));
            v.push((
                "public_key",
                format!("{name}-plain"),
                public_key_text(pk).into_bytes(),
            ));
        }
        let hex_of = |n: usize| hex(&vec![0x5au8; n]);
        for (name, prefix, n) in [
            ("hybrid", HYB_SEC_PREFIX, SEED_LEN + X_LEN),
            ("pq", SEC_PREFIX, SEED_LEN),
            ("sign", SIGN_SEC_PREFIX, SIGN_SEED_LEN),
            (
                "hybrid-enc",
                HYB_SEC_ENC_PREFIX,
                SALT_LEN + NONCE_LEN + SEED_LEN + X_LEN + TAG,
            ),
            (
                "pq-enc-v1",
                SEC_ENC_PREFIX_V1,
                SALT_LEN + NONCE_LEN + SEED_LEN + TAG,
            ),
            (
                "sign-enc",
                SIGN_SEC_ENC_PREFIX,
                SALT_LEN + NONCE_LEN + SIGN_SEED_LEN + TAG,
            ),
        ] {
            v.push((
                "secret_key",
                name.into(),
                format!("{prefix}{}\n", hex_of(n)).into_bytes(),
            ));
        }

        let sig = {
            let mut out = Vec::new();
            sign(
                &SecKey::Sign(sign_key()),
                &mut &b"some other data"[..],
                &mut out,
            )
            .unwrap();
            out
        };
        v.push(("signature", "valid-for-other-data".into(), sig));

        for t in [
            "2026-12-20",
            "2027-02-30",
            "90d",
            "12w",
            "6m",
            "2y",
            "2027-12-31",
            "5é",
        ] {
            v.push(("dates", t.into(), t.as_bytes().to_vec()));
        }
        v.push((
            "dates",
            "meta".into(),
            b"created: 2026-12-20\nexpires: 2027-12-20\ncomment: hi\n".to_vec(),
        ));

        let root = std::env::temp_dir().join(format!("pqc-fuzz-seed-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("sub/deeper")).unwrap();
        fs::write(root.join("a.txt"), b"hello").unwrap();
        fs::write(root.join("sub/deeper/b.bin"), [1u8, 2, 3]).unwrap();
        let mut tarball = Vec::new();
        tar_dir(&root, &mut tarball).unwrap();
        let _ = fs::remove_dir_all(&root);
        v.push(("tar", "folder".into(), tarball));
        v
    }

    /// Run one target by name (for the smoke test and for replaying a file).
    pub fn run(target: &str, data: &[u8]) {
        match target {
            "decrypt" => decrypt(data),
            "payload" => payload(data),
            "armor" => armor(data),
            "public_key" => public_key(data),
            "secret_key" => secret_key(data),
            "signature" => signature(data),
            "dates" => dates(data),
            "tar" => tar(data),
            other => panic!("unknown fuzz target {other}"),
        }
    }
}

#[cfg(test)]
mod kat;

#[cfg(test)]
mod tests {
    use super::*;

    fn pq_pair() -> (SecKey, PubKey) {
        let (dk, ek) = MlKem768::generate_keypair();
        (SecKey::Pq(dk), PubKey::Pq(ek))
    }

    fn hybrid_pair() -> (SecKey, PubKey) {
        let (dk, ek) = MlKem768::generate_keypair();
        let mut xs = [0u8; X_LEN];
        getrandom::fill(&mut xs).unwrap();
        let xpk = XPublic::from(&XSecret::from(xs)).to_bytes();
        (
            SecKey::Hybrid(dk, Zeroizing::new(xs)),
            PubKey::Hybrid(ek, xpk),
        )
    }

    fn enc(pk: &PubKey, data: &[u8]) -> Vec<u8> {
        let mut ct = Vec::new();
        encrypt(std::slice::from_ref(pk), &mut &data[..], &mut ct).unwrap();
        ct
    }

    fn dec(sk: &SecKey, c: &[u8]) -> Result<Vec<u8>> {
        let mut pt = Vec::new();
        decrypt(sk, &mut &c[..], &mut pt).map(|_| pt)
    }

    const SIZES: [usize; 7] = [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK, 3 * CHUNK + 17];

    #[test]
    fn roundtrips() {
        for (sk, pk) in [pq_pair(), hybrid_pair()] {
            for n in SIZES {
                let data = vec![0xab; n];
                assert_eq!(dec(&sk, &enc(&pk, &data)).unwrap(), data);
            }
        }
    }

    #[test]
    fn detects_tamper_truncation_wrong_key() {
        for (pair, other, hdr) in [
            (pq_pair(), pq_pair(), 5 + KEM_CT_LEN),
            (hybrid_pair(), hybrid_pair(), 5 + X_LEN + KEM_CT_LEN),
        ] {
            let ((sk, pk), (sk2, _)) = (pair, other);
            let data = vec![7u8; 2 * CHUNK + 5];
            let ct = enc(&pk, &data);
            assert!(dec(&sk, &ct).is_ok());
            assert!(dec(&sk2, &ct).is_err());

            // flip a bit in every region: magic, header (x25519 / kem), body, tag
            for pos in [0, 3, 4, 6, hdr - 1, hdr + 10, ct.len() - 1] {
                let mut t = ct.clone();
                t[pos] ^= 1;
                assert!(dec(&sk, &t).is_err(), "tamper at {pos} undetected");
            }
            // drop the final chunk exactly at a chunk boundary
            assert!(dec(&sk, &ct[..hdr + 2 * (CHUNK + TAG)]).is_err());
            assert!(dec(&sk, &ct[..ct.len() - 1]).is_err());
        }
    }

    #[test]
    fn both_halves_are_required() {
        // Same ML-KEM key, different X25519 key: must not decrypt.
        let (dk, ek) = MlKem768::generate_keypair();
        let seed = dk.to_seed().unwrap();
        let mk = |x: u8| {
            let xs = [x; X_LEN];
            (
                SecKey::Hybrid(
                    DecapsulationKey::<MlKem768>::from_seed(seed),
                    Zeroizing::new(xs),
                ),
                PubKey::Hybrid(ek.clone(), XPublic::from(&XSecret::from(xs)).to_bytes()),
            )
        };
        let ((sk1, pk1), (sk2, _)) = (mk(1), mk(2));
        let ct = enc(&pk1, b"secret");
        assert_eq!(dec(&sk1, &ct).unwrap(), b"secret");
        assert!(dec(&sk2, &ct).is_err());
        // Same X25519 key, different ML-KEM key.
        let (sk3, _) = hybrid_pair();
        let SecKey::Hybrid(dk3, _) = sk3 else {
            unreachable!()
        };
        assert!(dec(&SecKey::Hybrid(dk3, Zeroizing::new([1u8; X_LEN])), &ct).is_err());
    }

    #[test]
    fn rejects_key_format_mismatch() {
        let (sk_pq, pk_pq) = pq_pair();
        let (sk_h, pk_h) = hybrid_pair();
        assert!(dec(&sk_h, &enc(&pk_pq, b"x")).is_err());
        assert!(dec(&sk_pq, &enc(&pk_h, b"x")).is_err());
    }

    #[test]
    fn rejects_low_order_x25519_keys() {
        let (_, ek) = MlKem768::generate_keypair();
        let mut out = Vec::new();
        assert!(
            encrypt(
                &[PubKey::Hybrid(ek, [0u8; X_LEN])],
                &mut &b"x"[..],
                &mut out
            )
            .is_err()
        );

        let (sk, pk) = hybrid_pair();
        let mut ct = enc(&pk, b"x");
        ct[4..4 + X_LEN].fill(0); // all-zero ephemeral public key
        assert!(dec(&sk, &ct).is_err());
    }

    #[test]
    fn key_wrapping() {
        let secret = [9u8; SEED_LEN + X_LEN];
        for prefix in [
            SEC_ENC_PREFIX,
            HYB_SEC_ENC_PREFIX,
            SEC_ENC_PREFIX_V1,
            HYB_SEC_ENC_PREFIX_V1,
        ] {
            let enc = wrap_secret(prefix, &secret, "hunter2").unwrap();
            let blob = unhex(enc.trim().strip_prefix(prefix).unwrap()).unwrap();
            let n = secret.len();
            assert_eq!(
                &unwrap_secret(prefix, &blob, "hunter2", n).unwrap()[..],
                &secret[..]
            );
            assert!(unwrap_secret(prefix, &blob, "wrong", n).is_err());
            let mut bad = blob.clone();
            bad[SALT_LEN + NONCE_LEN] ^= 1;
            assert!(unwrap_secret(prefix, &bad, "hunter2", n).is_err());
            // a key wrapped under one prefix must not unwrap under the other
            let other = if prefix.contains("x25519") {
                SEC_ENC_PREFIX
            } else {
                HYB_SEC_ENC_PREFIX
            };
            assert!(unwrap_secret(other, &blob, "hunter2", n).is_err());
            // ...nor under a different version (different Argon2 cost and AAD)
            let ver = if prefix.ends_with("-v2:") {
                prefix.replace("-v2:", "-v1:")
            } else {
                prefix.replace("-v1:", "-v2:")
            };
            assert!(unwrap_secret(&ver, &blob, "hunter2", n).is_err());
        }
    }

    fn pass_enc(pass: &str, data: &[u8]) -> Vec<u8> {
        let mut ct = Vec::new();
        encrypt_to(Recip::Pass(pass), Opts::default(), &mut &data[..], &mut ct).unwrap();
        ct
    }

    fn pass_dec(pass: &str, ct: &[u8]) -> Result<Vec<u8>> {
        let ask = || Ok(Zeroizing::new(pass.to_string()));
        let mut r = ct;
        let (cipher, header, _) = read_header(Unlock::Pass(&ask), &mut r)?;
        let mut out = Vec::new();
        decrypt_stream(&cipher, &header, &mut r, &mut out)?;
        Ok(out)
    }

    #[test]
    fn passphrase_files_roundtrip_and_reject_wrong_passphrase() {
        let data = vec![7u8; CHUNK * 2 + 5];
        let ct = pass_enc("correct horse battery", &data);
        assert_eq!(&ct[..5], b"PQC\x04\x04");
        assert_eq!(pass_dec("correct horse battery", &ct).unwrap(), data);
        assert!(pass_dec("wrong passphrase!!", &ct).is_err());
        assert_eq!(
            pass_dec(
                "correct horse battery",
                &pass_enc("correct horse battery", b"")
            )
            .unwrap(),
            b""
        );
    }

    #[test]
    fn passphrase_files_detect_tampering_and_never_mix_with_keys() {
        let ct = pass_enc("correct horse battery", b"secret data");
        for i in [3, 4, 5, 20, ct.len() - 1] {
            let mut t = ct.clone();
            t[i] ^= 1;
            assert!(pass_dec("correct horse battery", &t).is_err(), "byte {i}");
        }
        assert!(pass_dec("correct horse battery", &ct[..ct.len() - 1]).is_err());
        assert!(pass_dec("correct horse battery", &ct[..10]).is_err());
        // a key cannot open a passphrase file, nor a passphrase a key file
        let (sk, pk) = hybrid_pair();
        assert!(dec(&sk, &ct).is_err());
        assert!(pass_dec("correct horse battery", &enc(&pk, b"x")).is_err());
    }

    #[test]
    fn unhex_rejects_garbage() {
        assert!(unhex("+1").is_err());
        assert!(unhex("é").is_err());
        assert!(unhex("é1").is_err()); // even byte length, non-ASCII: must not panic
        assert!(unhex("abc").is_err());
        assert_eq!(unhex("00ff").unwrap(), vec![0, 255]);
    }

    #[test]
    fn failed_output_leaves_destination_untouched() {
        let dir = std::env::temp_dir().join(format!("pqc-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("out.txt");
        fs::write(&dest, b"precious").unwrap();

        let mut s = open_out(Some(&dest), false, true).unwrap();
        s.write_all(b"partial").unwrap();
        drop(s); // simulated failure
        assert_eq!(fs::read(&dest).unwrap(), b"precious");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1); // temp removed

        let mut s = open_out(Some(&dest), false, true).unwrap();
        s.write_all(b"new").unwrap();
        s.finish().unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"new");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn new_passphrase_length_is_enforced() {
        assert!(check_new_passphrase("").is_err());
        assert!(check_new_passphrase("short").is_err());
        let eleven = "a".repeat(MIN_PASSPHRASE_CHARS - 1);
        assert!(check_new_passphrase(&eleven).is_err());
        let twelve = "a".repeat(MIN_PASSPHRASE_CHARS);
        assert!(check_new_passphrase(&twelve).is_ok());
        assert!(check_new_passphrase("correct horse battery staple").is_ok());
    }

    #[test]
    fn passphrase_length_counts_chars_not_bytes() {
        // 6 chars but 12 bytes: must be rejected.
        assert!(check_new_passphrase("åååååå").is_err());
        // 12 multi-byte chars: accepted.
        assert!(check_new_passphrase(&"å".repeat(MIN_PASSPHRASE_CHARS)).is_ok());
    }

    #[test]
    fn roundtrips_varied_data() {
        // Constant bytes can't reveal reordered or swapped chunks; use a
        // pattern that differs from chunk to chunk (251 is prime, so it
        // doesn't divide CHUNK).
        for (sk, pk) in [pq_pair(), hybrid_pair()] {
            for n in SIZES {
                let data: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
                assert_eq!(dec(&sk, &enc(&pk, &data)).unwrap(), data);
            }
        }
    }

    #[test]
    fn rejects_swapped_chunks() {
        for (sk, pk) in [pq_pair(), hybrid_pair()] {
            let data: Vec<u8> = (0..3 * CHUNK).map(|i| (i % 251) as u8).collect();
            let ct = enc(&pk, &data);
            let hdr = ct.len() - 3 * (CHUNK + TAG) - TAG; // last chunk is an empty chunk's tag
            let (a, b) = (hdr, hdr + CHUNK + TAG);
            let mut t = ct.clone();
            let first = ct[a..a + CHUNK + TAG].to_vec();
            t[a..a + CHUNK + TAG].copy_from_slice(&ct[b..b + CHUNK + TAG]);
            t[b..b + CHUNK + TAG].copy_from_slice(&first);
            assert!(dec(&sk, &t).is_err());
        }
    }

    #[test]
    fn roundtrips_through_key_files() {
        let dir = std::env::temp_dir().join(format!("pqc-keyfiles-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        for pq_only in [false, true] {
            let name = dir.join(if pq_only { "pq" } else { "hybrid" });
            keygen(&name, true, pq_only, false, &Meta::default()).unwrap();
            let (pub_path, sec_path) = (
                dir.join(format!("{}.pub", name.display())),
                dir.join(format!("{}.sec", name.display())),
            );

            let pk = read_public(&pub_path).unwrap();
            let sk = read_secret(&sec_path).unwrap();
            let data: Vec<u8> = (0..CHUNK + 123).map(|i| (i % 251) as u8).collect();
            assert_eq!(dec(&sk, &enc(&pk, &data)).unwrap(), data);

            // the public key can be re-derived from the secret key, byte for byte
            assert_eq!(
                public_key_text(&public_of(&sk)),
                fs::read_to_string(&pub_path).unwrap()
            );

            // keygen must never overwrite an existing key
            assert!(keygen(&name, true, pq_only, false, &Meta::default()).is_err());
            // a public key file is not a secret key file, and vice versa
            assert!(read_secret(&pub_path).is_err());
            assert!(read_public(&sec_path).is_err());
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    fn enc_many(pks: &[PubKey], data: &[u8]) -> Vec<u8> {
        let mut ct = Vec::new();
        encrypt(pks, &mut &data[..], &mut ct).unwrap();
        ct
    }

    #[test]
    fn files_start_with_magic_version_and_mode() {
        let (_, pk) = pq_pair();
        assert_eq!(&enc(&pk, b"x")[..5], b"PQC\x04\x01");
        let (_, pk) = hybrid_pair();
        assert_eq!(&enc(&pk, b"x")[..5], b"PQC\x04\x02");
        let ct = enc_many(&[pk, pq_pair().1], b"x");
        assert_eq!(&ct[..5], b"PQC\x04\x03");
    }

    #[test]
    fn unknown_versions_and_modes_are_rejected() {
        let (sk, pk) = hybrid_pair();
        let ct = enc(&pk, b"hello");
        let mut t = ct.clone();
        t[3] = 5;
        let err = dec(&sk, &t).unwrap_err().to_string();
        assert!(err.contains("unsupported file format version"), "{err}");
        for mode in [0u8, 4, 255] {
            let mut t = ct.clone();
            t[4] = mode;
            assert!(dec(&sk, &t).is_err());
        }
        assert!(dec(&sk, &ct[..4]).is_err());
        assert!(dec(&sk, b"PQC").is_err());
        assert!(dec(&sk, b"nope, not pqc").is_err());
    }

    #[test]
    fn legacy_files_still_decrypt() {
        // Rebuild the pre-version-byte layout: 4-byte ASCII magic, same body.
        for (sk, pk) in [pq_pair(), hybrid_pair()] {
            let magic = if matches!(pk, PubKey::Pq(_)) {
                MAGIC
            } else {
                MAGIC2
            };
            let (_, part, cipher) = encapsulate(&pk).unwrap();
            let mut ct = magic.to_vec();
            ct.extend_from_slice(&part);
            let header = ct.clone();
            let data = vec![9u8; CHUNK + 7];
            encrypt_stream(&cipher, &header, None, &mut &data[..], &mut ct).unwrap();
            assert_eq!(dec(&sk, &ct).unwrap(), data);
        }
    }

    #[test]
    fn multiple_recipients_can_each_decrypt() {
        let pairs = [pq_pair(), hybrid_pair(), hybrid_pair(), pq_pair()];
        let pks: Vec<PubKey> = pairs
            .iter()
            .map(|(_, pk)| match pk {
                PubKey::Pq(ek) => PubKey::Pq(ek.clone()),
                PubKey::Hybrid(ek, x) => PubKey::Hybrid(ek.clone(), *x),
                PubKey::Sign(_) => unreachable!(),
            })
            .collect();
        for n in [0, 1, CHUNK, 2 * CHUNK + 9] {
            let data: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
            let ct = enc_many(&pks, &data);
            assert_eq!(&ct[..5], b"PQC\x04\x03");
            for (sk, _) in &pairs {
                assert_eq!(dec(sk, &ct).unwrap(), data);
            }
        }
    }

    #[test]
    fn non_recipients_cannot_decrypt_multi_recipient_files() {
        let (_, pk1) = hybrid_pair();
        let (_, pk2) = pq_pair();
        let ct = enc_many(&[pk1, pk2], b"secret");
        for (outsider, _) in [hybrid_pair(), pq_pair()] {
            let err = dec(&outsider, &ct).unwrap_err().to_string();
            assert!(err.contains("not one of the recipients"), "{err}");
        }
    }

    #[test]
    fn multi_recipient_tamper_and_truncation_are_detected() {
        let (sk1, pk1) = hybrid_pair();
        let (sk2, pk2) = pq_pair();
        let ct = enc_many(&[pk1, pk2], &vec![5u8; CHUNK + 3]);
        // header: magic + version + mode (5), count (2), hybrid entry, pq entry
        let entry1 = 1 + X_LEN + KEM_CT_LEN + WRAPPED_KEY_LEN;
        let entry2 = 1 + KEM_CT_LEN + WRAPPED_KEY_LEN;
        let hdr = 7 + entry1 + entry2;
        assert!(dec(&sk1, &ct).is_ok() && dec(&sk2, &ct).is_ok());
        // Any header byte (even recipient 2's entry, seen by recipient 1) and
        // any body byte must be authenticated for both recipients.
        for pos in [
            0,
            3,
            4,
            5,
            7,
            7 + 10,
            7 + entry1 - 1,
            7 + entry1 + 1,
            hdr - 1,
            hdr + 10,
            ct.len() - 1,
        ] {
            let mut t = ct.clone();
            t[pos] ^= 1;
            assert!(
                dec(&sk1, &t).is_err(),
                "recipient 1: tamper at {pos} undetected"
            );
            assert!(
                dec(&sk2, &t).is_err(),
                "recipient 2: tamper at {pos} undetected"
            );
        }
        assert!(dec(&sk1, &ct[..ct.len() - 1]).is_err());
        assert!(dec(&sk2, &ct[..hdr + CHUNK + 16]).is_err()); // final chunk dropped
        assert!(dec(&sk1, &ct[..hdr - 1]).is_err());
    }

    #[test]
    fn rejects_bad_recipient_counts() {
        let (sk, pk) = pq_pair();
        let mut out = Vec::new();
        assert!(encrypt(&[], &mut &b"x"[..], &mut out).is_err());
        let mut ct = enc_many(&[pk, pq_pair().1], b"x");
        for count in [0u16, MAX_RECIPIENTS as u16 + 1, u16::MAX] {
            ct[5..7].copy_from_slice(&count.to_be_bytes());
            assert!(dec(&sk, &ct).is_err());
        }
    }

    #[test]
    fn fingerprints_are_stable_and_distinct() {
        // Known answers: a change here means existing fingerprints changed.
        let ek = DecapsulationKey::<MlKem768>::from_seed(Seed::from([0u8; SEED_LEN]))
            .encapsulation_key()
            .clone();
        assert_eq!(
            fingerprint(&PubKey::Pq(ek.clone())),
            "c61402e0-667821c7-7d271c91-56e8fb88-af437296-8b113419-28044b6d-a02fc4d9"
        );
        assert_eq!(
            fingerprint(&PubKey::Hybrid(ek, [1u8; X_LEN])),
            "8eb0c700-21c3850b-7cdcd9b6-35cc3388-dee28f8a-bedf26a8-b57881b8-42c35fc5"
        );

        let (_, a) = hybrid_pair();
        let (_, b) = hybrid_pair();
        let f = fingerprint(&a);
        assert_eq!(f, fingerprint(&a));
        assert_ne!(f, fingerprint(&b));
        assert_eq!(f.len(), 8 * 8 + 7);
        assert!(
            f.split('-')
                .all(|g| g.len() == 8 && g.bytes().all(|c| c.is_ascii_hexdigit()))
        );
    }

    #[test]
    fn changing_passphrase_keeps_the_key() {
        let dir = std::env::temp_dir().join(format!("pqc-passwd-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let pw = |p: &'static str| move || Ok(Zeroizing::new(p.to_string()));
        let never = || -> Result<Zeroizing<String>> { panic!("must not ask for a passphrase") };

        for hybrid in [true, false] {
            let secret = vec![
                if hybrid { 7u8 } else { 5u8 };
                if hybrid { SEED_LEN + X_LEN } else { SEED_LEN }
            ];
            let prefix = if hybrid {
                HYB_SEC_ENC_PREFIX
            } else {
                SEC_ENC_PREFIX
            };
            let path = dir.join(if hybrid { "h.sec" } else { "q.sec" });
            fs::write(
                &path,
                wrap_secret(prefix, &secret, "old-passphrase-1").unwrap(),
            )
            .unwrap();
            let before = fs::read(&path).unwrap();
            let kind = if hybrid { SecKind::Hybrid } else { SecKind::Pq };
            let read =
                |p: &'static str| read_secret_bytes(&path, pw(p)).map(|(k, b)| (k, b.to_vec()));

            // wrong current passphrase, or a too-short new one: file untouched
            assert!(change_passphrase(&path, pw("wrong"), Some(&pw("new-passphrase-22"))).is_err());
            assert!(change_passphrase(&path, pw("old-passphrase-1"), Some(&pw("short"))).is_err());
            assert_eq!(fs::read(&path).unwrap(), before);

            change_passphrase(
                &path,
                pw("old-passphrase-1"),
                Some(&pw("new-passphrase-22")),
            )
            .unwrap();
            assert_ne!(fs::read(&path).unwrap(), before);
            assert!(read("old-passphrase-1").is_err());
            assert_eq!(read("new-passphrase-22").unwrap(), (kind, secret.clone()));

            if hybrid {
                // remove the passphrase, then add one again
                change_passphrase(&path, pw("new-passphrase-22"), None).unwrap();
                assert!(
                    fs::read_to_string(&path)
                        .unwrap()
                        .starts_with(HYB_SEC_PREFIX)
                );
                assert_eq!(read_secret_bytes(&path, never).unwrap().1.to_vec(), secret);
                change_passphrase(&path, never, Some(&pw("third-passphrase-3"))).unwrap();
                assert_eq!(
                    read("third-passphrase-3").unwrap(),
                    (SecKind::Hybrid, secret.clone())
                );
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    assert_eq!(
                        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                        0o600
                    );
                }
            }
        }
        // only the two key files remain: no temp files left behind
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        fs::remove_dir_all(&dir).unwrap();
    }

    fn sign_pair() -> (SecKey, PubKey) {
        let sk = SigningKey::<MlDsa65>::generate();
        let pk = PubKey::Sign(sk.verifying_key());
        (SecKey::Sign(sk), pk)
    }

    fn sig_of(sk: &SecKey, data: &[u8]) -> String {
        let mut out = Vec::new();
        sign(sk, &mut &data[..], &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    fn check(pk: &PubKey, sig: &str, data: &[u8]) -> Result<()> {
        verify(pk, sig, &mut &data[..])
    }

    #[test]
    fn signatures_verify() {
        let (sk, pk) = sign_pair();
        for n in SIZES {
            let data: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
            let sig = sig_of(&sk, &data);
            assert!(sig.starts_with(SIGN_SIG_PREFIX) && sig.ends_with('\n'));
            check(&pk, &sig, &data).unwrap();
        }
    }

    #[test]
    fn signatures_reject_changes() {
        let (sk, pk) = sign_pair();
        let (_, other_pk) = sign_pair();
        let data: Vec<u8> = (0..2 * CHUNK + 5).map(|i| (i % 251) as u8).collect();
        let sig = sig_of(&sk, &data);
        check(&pk, &sig, &data).unwrap();

        // wrong key
        assert!(check(&other_pk, &sig, &data).is_err());
        // any change to the data: flipped bit, truncation, extension, swapped chunks
        let mut t = data.clone();
        t[CHUNK + 7] ^= 1;
        assert!(check(&pk, &sig, &t).is_err());
        assert!(check(&pk, &sig, &data[..data.len() - 1]).is_err());
        assert!(check(&pk, &sig, &[&data[..], b"x"].concat()).is_err());
        let swapped = [&data[CHUNK..2 * CHUNK], &data[..CHUNK], &data[2 * CHUNK..]].concat();
        assert!(check(&pk, &sig, &swapped).is_err());
        assert!(check(&pk, &sig, b"").is_err());
        // any change to the signature itself
        let (prefix_len, body_len) = (
            SIGN_SIG_PREFIX.len(),
            sig.trim().len() - SIGN_SIG_PREFIX.len(),
        );
        for pos in [prefix_len, prefix_len + 100, prefix_len + body_len - 1] {
            let mut bad = sig.clone().into_bytes();
            bad[pos] = if bad[pos] == b'0' { b'1' } else { b'0' };
            assert!(check(&pk, std::str::from_utf8(&bad).unwrap(), &data).is_err());
        }
        assert!(check(&pk, &sig.trim()[..sig.trim().len() - 2], &data).is_err());
        assert!(check(&pk, "", &data).is_err());
        assert!(check(&pk, &sig.replace(SIGN_SIG_PREFIX, "pqc-other:"), &data).is_err());
    }

    #[test]
    fn signing_is_randomised_but_always_verifies() {
        let (sk, pk) = sign_pair();
        let (a, b) = (sig_of(&sk, b"same"), sig_of(&sk, b"same"));
        assert_ne!(a, b);
        check(&pk, &a, b"same").unwrap();
        check(&pk, &b, b"same").unwrap();
    }

    #[test]
    fn signing_and_encryption_keys_do_not_mix() {
        let (sign_sk, sign_pk) = sign_pair();
        let (enc_sk, enc_pk) = hybrid_pair();
        // encryption key cannot sign, nor verify
        let mut out = Vec::new();
        assert!(sign(&enc_sk, &mut &b"x"[..], &mut out).is_err());
        assert!(check(&enc_pk, &sig_of(&sign_sk, b"x"), b"x").is_err());
        // signing key cannot encrypt or decrypt
        assert!(encrypt(std::slice::from_ref(&sign_pk), &mut &b"x"[..], &mut out).is_err());
        assert!(encrypt(&[enc_pk, sign_pk], &mut &b"x"[..], &mut out).is_err());
        let (_, pk2) = hybrid_pair();
        assert!(dec(&sign_sk, &enc(&pk2, b"x")).is_err());
    }

    #[test]
    fn signing_keys_work_through_files() {
        let dir = std::env::temp_dir().join(format!("pqc-signkeys-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let name = dir.join("s");
        keygen(&name, true, false, true, &Meta::default()).unwrap();
        let (pub_path, sec_path) = (dir.join("s.pub"), dir.join("s.sec"));
        let pk = read_public(&pub_path).unwrap();
        let sk = read_secret(&sec_path).unwrap();
        assert!(matches!((&pk, &sk), (PubKey::Sign(_), SecKey::Sign(_))));
        check(&pk, &sig_of(&sk, b"hello"), b"hello").unwrap();
        // the public key can be re-derived from the secret key, byte for byte
        assert_eq!(
            public_key_text(&public_of(&sk)),
            fs::read_to_string(&pub_path).unwrap()
        );
        assert!(fingerprint(&pk).len() == 8 * 8 + 7);
        // never overwrites
        assert!(keygen(&name, true, false, true, &Meta::default()).is_err());
        // a signing key file is not an encryption key
        let mut out = Vec::new();
        assert!(encrypt(&[pk], &mut &b"x"[..], &mut out).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn signing_key_passphrase_roundtrip() {
        let dir = std::env::temp_dir().join(format!("pqc-signpw-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let pw = |p: &'static str| move || Ok(Zeroizing::new(p.to_string()));
        let seed = [3u8; SIGN_SEED_LEN];
        let path = dir.join("s.sec");
        fs::write(
            &path,
            wrap_secret(SIGN_SEC_ENC_PREFIX, &seed, "first-passphrase-1").unwrap(),
        )
        .unwrap();
        change_passphrase(
            &path,
            pw("first-passphrase-1"),
            Some(&pw("second-passphrase-2")),
        )
        .unwrap();
        assert!(read_secret_bytes(&path, pw("first-passphrase-1")).is_err());
        let (kind, bytes) = read_secret_bytes(&path, pw("second-passphrase-2")).unwrap();
        assert_eq!((kind, &bytes[..]), (SecKind::Sign, &seed[..]));
        assert!(matches!(
            read_secret_bytes(&path, pw("second-passphrase-2")),
            Ok((SecKind::Sign, _))
        ));
        fs::remove_dir_all(&dir).unwrap();
    }

    // ---------- folders ----------

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pqc-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// All files and folders under `root` with their contents, sorted.
    fn tree(root: &Path) -> Vec<(String, Option<Vec<u8>>)> {
        fn go(root: &Path, p: &Path, out: &mut Vec<(String, Option<Vec<u8>>)>) {
            for e in fs::read_dir(p).unwrap() {
                let path = e.unwrap().path();
                let rel = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                if path.is_dir() {
                    out.push((rel, None));
                    go(root, &path, out);
                } else {
                    out.push((rel, Some(fs::read(&path).unwrap())));
                }
            }
        }
        let mut out = Vec::new();
        go(root, root, &mut out);
        out.sort();
        out
    }

    fn sample_folder(root: &Path) {
        fs::create_dir_all(root.join("a/b/c")).unwrap();
        fs::create_dir_all(root.join("empty")).unwrap();
        fs::write(root.join("top.txt"), b"hello").unwrap();
        fs::write(root.join("zero"), b"").unwrap();
        fs::write(root.join("a/b/data.bin"), vec![0x5a; 3 * CHUNK + 11]).unwrap();
        fs::write(root.join("a/b/c/ünïcode name.txt"), "tëst").unwrap();
    }

    fn enc_dir(pks: &[PubKey], dir: &Path) -> Result<Vec<u8>> {
        let mut ct = Vec::new();
        encrypt_dir(Recip::Keys(pks), dir, None, &mut ct).map(|_| ct)
    }

    fn dec_dir(sk: &SecKey, ct: &[u8], dest: &Path) -> Result<()> {
        let mut r = ct;
        let (cipher, header, archive) = read_header(Unlock::Key(sk), &mut r)?;
        assert!(archive);
        extract_archive(&cipher, &header, &mut r, dest, None).map(|_| ())
    }

    #[test]
    fn folders_roundtrip() {
        let root = scratch("folder-rt");
        sample_folder(&root.join("src"));
        let pairs = [hybrid_pair(), pq_pair()];
        let pks: Vec<PubKey> = pairs
            .iter()
            .map(|(_, pk)| match pk {
                PubKey::Pq(ek) => PubKey::Pq(ek.clone()),
                PubKey::Hybrid(ek, x) => PubKey::Hybrid(ek.clone(), *x),
                PubKey::Sign(_) => unreachable!(),
            })
            .collect();
        // one recipient, then several
        for (i, keys) in [&pks[..1], &pks[..]].into_iter().enumerate() {
            let ct = enc_dir(keys, &root.join("src")).unwrap();
            assert_eq!(ct[4] & FLAG_ARCHIVE, FLAG_ARCHIVE);
            for (j, (sk, _)) in pairs.iter().enumerate().take(keys.len()) {
                let dest = root.join(format!("out-{i}-{j}"));
                dec_dir(sk, &ct, &dest).unwrap();
                assert_eq!(tree(&dest), tree(&root.join("src")));
            }
        }
        // no temporary folders left behind
        assert!(
            fs::read_dir(&root).unwrap().all(|e| !e
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".tmp"))
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn empty_folder_roundtrips() {
        let root = scratch("folder-empty");
        fs::create_dir(root.join("src")).unwrap();
        let (sk, pk) = hybrid_pair();
        let ct = enc_dir(&[pk], &root.join("src")).unwrap();
        dec_dir(&sk, &ct, &root.join("out")).unwrap();
        assert!(root.join("out").is_dir() && tree(&root.join("out")).is_empty());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn single_file_decrypt_refuses_folders_and_flag_is_authenticated() {
        let root = scratch("folder-flag");
        sample_folder(&root.join("src"));
        let (sk, pk) = hybrid_pair();
        let ct = enc_dir(&[pk], &root.join("src")).unwrap();
        let err = dec(&sk, &ct).unwrap_err().to_string();
        assert!(err.contains("encrypted folder"), "{err}");
        // clearing the flag turns it into a "file", but the header is authenticated
        let mut t = ct.clone();
        t[4] &= !FLAG_ARCHIVE;
        assert!(dec(&sk, &t).is_err());
        // a plain file never opens as a folder
        let (sk2, pk2) = hybrid_pair();
        let plain = enc(&pk2, b"x");
        let mut t = plain.clone();
        t[4] |= FLAG_ARCHIVE;
        let mut r = &t[..];
        assert!(read_header(Unlock::Key(&sk2), &mut r).is_ok()); // flag is read...
        let dest = root.join("out");
        let (cipher, header, _) = read_header(Unlock::Key(&sk2), &mut &t[..]).unwrap();
        assert!(extract_archive(&cipher, &header, &mut &t[header.len()..], &dest, None).is_err()); // ...but AAD mismatch
        assert!(!dest.exists());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn tampered_or_truncated_folders_leave_nothing() {
        let root = scratch("folder-tamper");
        sample_folder(&root.join("src"));
        let (sk, pk) = hybrid_pair();
        let ct = enc_dir(&[pk], &root.join("src")).unwrap();
        let mut flipped = ct.clone();
        let mid = ct.len() / 2;
        flipped[mid] ^= 1;
        for (i, bad) in [
            flipped,
            ct[..ct.len() - 1].to_vec(),
            ct[..ct.len() / 2].to_vec(),
        ]
        .into_iter()
        .enumerate()
        {
            let dest = root.join(format!("out{i}"));
            assert!(dec_dir(&sk, &bad, &dest).is_err(), "case {i}");
            assert!(!dest.exists(), "case {i}: destination created");
        }
        // only the source folder remains: no temporary folders either
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn existing_destination_is_never_overwritten() {
        let root = scratch("folder-exists");
        sample_folder(&root.join("src"));
        let (sk, pk) = hybrid_pair();
        let ct = enc_dir(&[pk], &root.join("src")).unwrap();
        fs::create_dir(root.join("out")).unwrap();
        fs::write(root.join("out/keep"), b"mine").unwrap();
        assert!(dec_dir(&sk, &ct, &root.join("out")).is_err());
        assert_eq!(fs::read(root.join("out/keep")).unwrap(), b"mine");
        fs::remove_dir_all(&root).unwrap();
    }

    /// A tar archive with one hand-made entry, encrypted as a folder.
    fn evil_archive(name: &[u8], kind: tar::EntryType, link: Option<&str>) -> (SecKey, Vec<u8>) {
        let mut h = tar::Header::new_gnu();
        h.as_old_mut().name[..name.len()].copy_from_slice(name); // bypasses the `..` check in set_path
        h.set_entry_type(kind);
        h.set_size(if kind == tar::EntryType::Regular {
            4
        } else {
            0
        });
        h.set_mode(0o644);
        if let Some(l) = link {
            h.set_link_name(l).unwrap();
        }
        h.set_cksum();
        let mut b = tar::Builder::new(Vec::new());
        b.append(
            &h,
            if kind == tar::EntryType::Regular {
                &b"evil"[..]
            } else {
                &b""[..]
            },
        )
        .unwrap();
        let tarball = b.into_inner().unwrap();
        let (sk, pk) = hybrid_pair();
        let mut ct = Vec::new();
        encrypt_with(&[pk], true, &mut &tarball[..], &mut ct).unwrap();
        (sk, ct)
    }

    #[test]
    fn hostile_archives_are_rejected() {
        let root = scratch("folder-evil");
        let cases: [(&[u8], tar::EntryType, Option<&str>); 5] = [
            (b"../escaped", tar::EntryType::Regular, None),
            (b"a/../../escaped", tar::EntryType::Regular, None),
            (b"link", tar::EntryType::Symlink, Some("/etc")),
            (b"hard", tar::EntryType::Link, Some("somewhere")),
            (b"fifo", tar::EntryType::Fifo, None),
        ];
        for (i, (name, kind, link)) in cases.into_iter().enumerate() {
            let (sk, ct) = evil_archive(name, kind, link);
            let dest = root.join("inner").join(format!("out{i}"));
            fs::create_dir_all(root.join("inner")).unwrap();
            assert!(dec_dir(&sk, &ct, &dest).is_err(), "case {i} accepted");
            assert!(!dest.exists());
            assert!(!root.join("escaped").exists() && !root.join("inner/escaped").exists());
        }
        fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_skipped_when_encrypting() {
        let root = scratch("folder-symlink");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/real"), b"data").unwrap();
        fs::write(root.join("secret"), b"outside").unwrap();
        std::os::unix::fs::symlink(root.join("secret"), root.join("src/link")).unwrap();
        let (sk, pk) = hybrid_pair();
        let ct = enc_dir(&[pk], &root.join("src")).unwrap();
        dec_dir(&sk, &ct, &root.join("out")).unwrap();
        assert_eq!(
            tree(&root.join("out")),
            vec![("real".to_string(), Some(b"data".to_vec()))]
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_file_fails_encryption_without_a_valid_ciphertext() {
        use std::os::unix::fs::PermissionsExt;
        let root = scratch("folder-unreadable");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/ok"), b"fine").unwrap();
        fs::write(root.join("src/zz-locked"), b"nope").unwrap();
        fs::set_permissions(
            root.join("src/zz-locked"),
            fs::Permissions::from_mode(0o000),
        )
        .unwrap();
        if fs::read(root.join("src/zz-locked")).is_ok() {
            // running as root: permissions do not apply
            fs::remove_dir_all(&root).unwrap();
            return;
        }
        let (sk, pk) = hybrid_pair();
        let mut ct = Vec::new();
        assert!(encrypt_dir(Recip::Keys(&[pk]), &root.join("src"), None, &mut ct).is_err());
        // whatever was written must not decrypt (no valid final chunk)
        assert!(dec_dir_or_err(&sk, &ct, &root.join("out")));
        assert!(!root.join("out").exists());
        fs::remove_dir_all(&root).unwrap();
    }

    fn dec_dir_or_err(sk: &SecKey, ct: &[u8], dest: &Path) -> bool {
        let mut r = ct;
        match read_header(Unlock::Key(sk), &mut r) {
            Err(_) => true,
            Ok((cipher, header, _)) => {
                extract_archive(&cipher, &header, &mut r, dest, None).is_err()
            }
        }
    }

    #[test]
    fn shred_removes_files_and_folders_but_keeps_unencrypted_items() {
        let root = scratch("shred");
        let f = root.join("a.txt");
        fs::write(&f, vec![1u8; CHUNK + 3]).unwrap();
        shred_file(&f).unwrap();
        assert!(!f.exists());

        let d = root.join("d");
        sample_folder(&d);
        shred_tree(&d).unwrap();
        assert!(!d.exists());

        #[cfg(unix)]
        {
            let d = root.join("e");
            sample_folder(&d);
            std::os::unix::fs::symlink("/nonexistent", d.join("link")).unwrap();
            shred_tree(&d).unwrap();
            assert!(fs::symlink_metadata(d.join("link")).is_ok()); // kept
            assert_eq!(fs::read_dir(&d).unwrap().count(), 1); // everything else gone
        }
    }

    #[test]
    fn shred_refuses_dangerous_targets() {
        let root = scratch("shred-refuse");
        let f = root.join("a.txt");
        fs::write(&f, b"x").unwrap();
        assert!(check_shred_target(&f, Path::new("-")).is_err());
        assert!(check_shred_target(Path::new("-"), &root.join("o")).is_err());
        assert!(check_shred_target(&f, &f).is_err());
        assert!(check_shred_target(&f, &root.join("o.enc")).is_ok());
        #[cfg(unix)]
        {
            let l = root.join("l");
            std::os::unix::fs::symlink(&f, &l).unwrap();
            assert!(check_shred_target(&l, &root.join("o.enc")).is_err());
        }
    }

    fn armored(data: &[u8]) -> String {
        let mut out = Vec::new();
        let mut aw = ArmorWriter::new(&mut out);
        aw.write_all(data).unwrap();
        aw.finish().unwrap();
        String::from_utf8(out).unwrap()
    }

    fn unarmored(text: &str) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        ArmorReader::new(text.as_bytes()).read_to_end(&mut out)?;
        Ok(out)
    }

    #[test]
    fn armor_roundtrips_every_length_and_matches_base64() {
        assert_eq!(
            armored(b"foobar"),
            format!("{ARMOR_BEGIN}\nZm9vYmFy\n{ARMOR_END}\n")
        );
        assert!(armored(b"fo").contains("\nZm8=\n"));
        assert!(armored(b"f").contains("\nZg==\n"));
        for n in (0..200).chain([1000, 4097]) {
            let data: Vec<u8> = (0..n).map(|i| (i * 7 + 3) as u8).collect();
            let text = armored(&data);
            assert!(
                text.lines()
                    .all(|l| l.len() <= ARMOR_LINE.max(ARMOR_BEGIN.len()))
            );
            assert_eq!(unarmored(&text).unwrap(), data, "len {n}");
        }
    }

    #[test]
    fn armor_reader_tolerates_rewrapping_and_crlf_but_not_damage() {
        let data = b"hello armored world, this is long enough to wrap".to_vec();
        let text = armored(&data);
        let crlf = text.replace('\n', "\r\n");
        assert_eq!(unarmored(&crlf).unwrap(), data);
        let body: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
        let rewrapped = format!(
            "\n  {ARMOR_BEGIN}\n{}\n{}\n{ARMOR_END}\n\n\n",
            &body[..7],
            &body[7..]
        );
        assert_eq!(unarmored(&rewrapped).unwrap(), data);

        let cut = text.replace(&format!("{ARMOR_END}\n"), "");
        assert!(unarmored(&cut).is_err()); // END missing
        assert!(unarmored(&text.replacen(ARMOR_BEGIN, "-----BEGIN OTHER-----", 1)).is_err());
        assert!(unarmored(&format!("{text}trailing")).is_err());
        assert!(unarmored(&text.replacen('h', "!", 1).replacen("aGVs", "aG!s", 1)).is_err());
        assert!(unarmored(&format!("{ARMOR_BEGIN}\nZg=\n{ARMOR_END}\n")).is_err()); // short padding
        assert!(unarmored(&format!("{ARMOR_BEGIN}\nZh==\n{ARMOR_END}\n")).is_err()); // stray bits
        assert!(unarmored(&format!("{ARMOR_BEGIN}\nZg==Zg==\n{ARMOR_END}\n")).is_err());
        assert!(unarmored(&format!("{ARMOR_BEGIN}\nZg===\n{ARMOR_END}\n")).is_err());
        assert_eq!(
            unarmored(&format!("{ARMOR_BEGIN}\nZg=\n=\n{ARMOR_END}\n")).unwrap(),
            b"f"
        );
        assert!(unarmored(&format!("{ARMOR_BEGIN}\nZm9\n{ARMOR_END}\n")).is_err()); // partial group
    }

    #[test]
    fn armored_files_decrypt_and_are_detected_automatically() {
        let (sk, pk) = hybrid_pair();
        let mut ct = Vec::new();
        {
            let mut aw = ArmorWriter::new(&mut ct);
            encrypt(&[pk], &mut &b"secret message"[..], &mut aw).unwrap();
            aw.finish().unwrap();
        }
        let text = String::from_utf8(ct.clone()).unwrap();
        assert!(text.starts_with(ARMOR_BEGIN));
        let mut plain = Vec::new();
        let mut r = dearmor(Box::new(io::Cursor::new(ct))).unwrap();
        let mut buf = Vec::new();
        r.read_to_end(&mut buf).unwrap();
        decrypt(&sk, &mut &buf[..], &mut plain).unwrap();
        assert_eq!(plain, b"secret message");

        // a binary file passes through unchanged, so does a leading-space one
        for raw in [&b"PQC\x04\x01rest"[..], b"  \nPQC\x04"] {
            let mut r = dearmor(Box::new(io::Cursor::new(raw.to_vec()))).unwrap();
            let mut buf = Vec::new();
            r.read_to_end(&mut buf).unwrap();
            assert_eq!(buf, raw);
        }
        // damage inside the armor is caught by the AEAD
        let mut bad = text.clone().into_bytes();
        let i = text.find('\n').unwrap() + 30;
        bad[i] = if bad[i] == b'A' { b'B' } else { b'A' };
        let mut r = dearmor(Box::new(io::Cursor::new(bad))).unwrap();
        let mut buf = Vec::new();
        let ok = r.read_to_end(&mut buf).is_ok() && dec(&sk, &buf).is_ok();
        assert!(!ok);
    }

    fn signing_sk() -> (SigningKey<MlDsa65>, PubKey) {
        let (sk, pk) = sign_pair();
        let SecKey::Sign(sk) = sk else { unreachable!() };
        (sk, pk)
    }

    fn enc_signed(pk: &PubKey, sk: &SigningKey<MlDsa65>, data: &[u8]) -> Vec<u8> {
        let mut ct = Vec::new();
        let opts = Opts {
            archive: false,
            signer: Some(sk),
        };
        encrypt_to(
            Recip::Keys(std::slice::from_ref(pk)),
            opts,
            &mut &data[..],
            &mut ct,
        )
        .unwrap();
        ct
    }

    /// Decrypt with a secret key, optionally requiring a signer.
    fn dec_signed(
        sk: &SecKey,
        ct: &[u8],
        expect: Option<&PubKey>,
    ) -> Result<(Vec<u8>, Option<String>)> {
        let mut r = ct;
        let (cipher, header, _) = read_header(Unlock::Key(sk), &mut r)?;
        let mut out = Vec::new();
        let who = decrypt_signed(&cipher, &header, &mut r, &mut out, expect)?;
        Ok((out, who))
    }

    #[test]
    fn signed_encryption_roundtrips_and_names_the_signer() {
        let (esk, epk) = hybrid_pair();
        let (ssk, spk) = signing_sk();
        for n in [0usize, 1, 100, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 7] {
            let data: Vec<u8> = (0..n).map(|i| i as u8).collect();
            let ct = enc_signed(&epk, &ssk, &data);
            assert_eq!(ct[4] & FLAG_SIGNED, FLAG_SIGNED);
            let (out, who) = dec_signed(&esk, &ct, None).unwrap();
            assert_eq!(out, data, "len {n}");
            assert_eq!(who, Some(fingerprint(&spk)));
            let (out, who) = dec_signed(&esk, &ct, Some(&spk)).unwrap();
            assert_eq!(out, data);
            assert!(who.is_some());
        }
    }

    #[test]
    fn signed_encryption_rejects_the_wrong_signer_and_unsigned_files() {
        let (esk, epk) = hybrid_pair();
        let (ssk, _spk) = signing_sk();
        let (_other_sk, other_pk) = signing_sk();
        let ct = enc_signed(&epk, &ssk, b"from alice");
        let err = dec_signed(&esk, &ct, Some(&other_pk))
            .unwrap_err()
            .to_string();
        assert!(err.contains("different key"), "{err}");
        // an encryption key is not a signer
        assert!(dec_signed(&esk, &ct, Some(&epk)).is_err());
        // an unsigned file fails when a signer is demanded
        let plain = enc(&epk, b"anyone");
        assert!(dec_signed(&esk, &plain, Some(&other_pk)).is_err());
        assert_eq!(dec_signed(&esk, &plain, None).unwrap().1, None);
    }

    #[test]
    fn signed_files_detect_tampering_truncation_and_flag_stripping() {
        let (esk, epk) = hybrid_pair();
        let (ssk, spk) = signing_sk();
        let ct = enc_signed(&epk, &ssk, &vec![9u8; CHUNK + 10]);
        for i in [4, 40, 2000, ct.len() / 2, ct.len() - 1] {
            let mut t = ct.clone();
            t[i] ^= 1;
            assert!(dec_signed(&esk, &t, Some(&spk)).is_err(), "byte {i}");
        }
        assert!(dec_signed(&esk, &ct[..ct.len() - 1], Some(&spk)).is_err());
        // clearing the flag changes the AAD, so the file no longer opens
        let mut t = ct.clone();
        t[4] &= !FLAG_SIGNED;
        assert!(dec_signed(&esk, &t, None).is_err());
    }

    #[test]
    fn signatures_are_bound_to_one_encryption() {
        // The recipient re-encrypts what they received, with the trailer that
        // came with it, for someone else: the signature must not carry over.
        let (esk, epk) = hybrid_pair();
        let (ssk, _) = signing_sk();
        let data = b"signed by alice, for bob only";
        let ct = enc_signed(&epk, &ssk, data);

        let mut r = &ct[..];
        let (cipher, header, _) = read_header(Unlock::Key(&esk), &mut r).unwrap();
        let mut raw = Vec::new();
        decrypt_stream(&cipher, &header, &mut r, &mut raw).unwrap(); // data | trailer
        assert_eq!(raw.len(), data.len() + TRAILER_LEN);

        let (esk2, epk2) = pq_pair();
        let mut forged = Vec::new();
        let mut h = file_header(MODE_PQ | FLAG_SIGNED);
        let (_, part, c) = encapsulate(&epk2).unwrap();
        h.extend_from_slice(&part);
        forged.extend_from_slice(&h);
        encrypt_stream(&c, &h, None, &mut &raw[..], &mut forged).unwrap();
        let err = dec_signed(&esk2, &forged, None).unwrap_err().to_string();
        assert!(err.contains("INVALID"), "{err}");
    }

    #[test]
    fn signed_passphrase_files_and_folders_work() {
        let (ssk, spk) = signing_sk();
        let ask = || Ok(Zeroizing::new("correct horse battery".to_string()));

        let mut ct = Vec::new();
        let opts = Opts {
            archive: false,
            signer: Some(&ssk),
        };
        encrypt_to(
            Recip::Pass("correct horse battery"),
            opts,
            &mut &b"hi"[..],
            &mut ct,
        )
        .unwrap();
        let mut r = &ct[..];
        let (cipher, header, _) = read_header(Unlock::Pass(&ask), &mut r).unwrap();
        let mut out = Vec::new();
        let who = decrypt_signed(&cipher, &header, &mut r, &mut out, Some(&spk)).unwrap();
        assert_eq!(out, b"hi");
        assert!(who.is_some());

        let (esk, epk) = hybrid_pair();
        let root = scratch("signed-folder");
        let src = root.join("src");
        sample_folder(&src);
        let mut ct = Vec::new();
        encrypt_dir(
            Recip::Keys(std::slice::from_ref(&epk)),
            &src,
            Some(&ssk),
            &mut ct,
        )
        .unwrap();
        let mut r = &ct[..];
        let (cipher, header, archive) = read_header(Unlock::Key(&esk), &mut r).unwrap();
        assert!(archive);
        let dest = root.join("out");
        let who = extract_archive(&cipher, &header, &mut r, &dest, Some(&spk)).unwrap();
        assert!(who.is_some());
        assert_eq!(tree(&src), tree(&dest));

        // wrong signer: nothing is put in place
        let (_, other) = signing_sk();
        let dest2 = root.join("out2");
        let mut r = &ct[..];
        let (cipher, header, _) = read_header(Unlock::Key(&esk), &mut r).unwrap();
        assert!(extract_archive(&cipher, &header, &mut r, &dest2, Some(&other)).is_err());
        assert!(!dest2.exists());
        assert_eq!(fs::read_dir(&root).unwrap().count(), 2); // src and out only
    }

    #[test]
    fn dates_convert_both_ways() {
        for (d, days) in [
            ("1970-01-01", 0),
            ("2000-02-29", 11016),
            ("2024-02-29", 19782),
            ("2026-12-20", 20807),
            ("2100-03-01", 47541),
        ] {
            assert_eq!(parse_date(d).unwrap(), days, "{d}");
            assert_eq!(fmt_date(days), d);
        }
        for bad in [
            "2026-02-30",
            "2026-13-01",
            "2026-00-10",
            "2023-02-29",
            "2026-1-1",
            "20261220",
            "2026-12-20 ",
            "-026-12-20",
            "1969-12-31",
            "+026-12-20",
            "",
        ] {
            assert!(parse_date(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn expiry_spans_and_dates() {
        let t = parse_date("2026-01-31").unwrap();
        assert_eq!(parse_expiry("90d", t).unwrap(), t + 90);
        assert_eq!(parse_expiry("2w", t).unwrap(), t + 14);
        assert_eq!(fmt_date(parse_expiry("1m", t).unwrap()), "2026-02-28"); // clamped
        assert_eq!(fmt_date(parse_expiry("13m", t).unwrap()), "2027-02-28");
        assert_eq!(fmt_date(parse_expiry("2y", t).unwrap()), "2028-01-31");
        let leap = parse_date("2024-02-29").unwrap();
        assert_eq!(fmt_date(parse_expiry("1y", leap).unwrap()), "2025-02-28");
        assert_eq!(
            fmt_date(parse_expiry("1m", parse_date("2026-12-15").unwrap()).unwrap()),
            "2027-01-15"
        );
        assert_eq!(
            parse_expiry("2027-06-01", t).unwrap(),
            parse_date("2027-06-01").unwrap()
        );
        assert_eq!(parse_expiry("2026-01-31", t).unwrap(), t); // today is allowed
        for bad in [
            "2025-12-31",
            "0d",
            "-3d",
            "3x",
            "d",
            "",
            "1.5y",
            "99999y",
            "9999-12-31x",
        ] {
            assert!(parse_expiry(bad, t).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn metadata_roundtrips_and_leaves_the_fingerprint_alone() {
        let (_, pk) = hybrid_pair();
        let meta = Meta {
            created: Some(parse_date("2026-12-20").unwrap()),
            expires: Some(parse_date("2027-12-20").unwrap()),
            comment: Some("Alice <alice@example.com> — work key".into()),
        };
        let text = public_key_file(&pk, &meta);
        assert!(text.starts_with(&public_key_text(&pk)));
        let dir = scratch("meta");
        let path = dir.join("a.pub");
        fs::write(&path, &text).unwrap();
        let (back, m) = read_public_full(&path).unwrap();
        assert_eq!(m, meta);
        assert_eq!(fingerprint(&back), fingerprint(&pk));
        // a file with no metadata is still a key, with empty metadata
        fs::write(&path, public_key_text(&pk)).unwrap();
        assert_eq!(read_public_full(&path).unwrap().1, Meta::default());
        // old readers' view: the first line alone is the whole key
        assert_eq!(text.lines().next().unwrap(), public_key_text(&pk).trim());
    }

    #[test]
    fn malformed_metadata_is_rejected_and_unknown_is_ignored() {
        let (_, pk) = pq_pair();
        let key = public_key_text(&pk);
        let dir = scratch("meta-bad");
        let path = dir.join("a.pub");
        let read = |extra: &str| {
            fs::write(&path, format!("{key}{extra}")).unwrap();
            read_public_full(&path)
        };
        assert!(read("expires: 2027-02-30\n").is_err());
        assert!(read("created: yesterday\n").is_err());
        assert!(read("comment: a\u{1b}[31mred\n").is_err()); // terminal escapes
        assert!(read("comment: \n").is_err());
        assert!(read(&format!("comment: {}\n", "x".repeat(201))).is_err());
        assert!(read("expires: 2027-01-01\nexpires: 2028-01-01\n").is_err());
        assert!(read("garbage without colon\n").is_err());
        assert!(read("future-field: whatever\n\n").is_ok());
        assert_eq!(read("Comment: x\n").unwrap().1, Meta::default()); // names are exact
    }

    #[test]
    fn expired_keys_are_refused_unless_allowed() {
        let (_, pk) = hybrid_pair();
        let dir = scratch("meta-exp");
        let path = dir.join("a.pub");
        let write = |days: i64| {
            let meta = Meta {
                expires: Some(today() + days),
                ..Meta::default()
            };
            fs::write(&path, public_key_file(&pk, &meta)).unwrap();
        };
        write(-1);
        let err = read_checked(&path, false).err().unwrap().to_string();
        assert!(
            err.contains("expired") && err.contains("--allow-expired"),
            "{err}"
        );
        assert!(read_checked(&path, true).is_ok());
        write(0); // valid through its last day
        assert!(read_checked(&path, false).is_ok());
        write(400);
        assert!(read_checked(&path, false).is_ok());
    }

    #[test]
    fn keygen_writes_metadata_and_pubkey_keeps_the_key_line() {
        let dir = scratch("meta-keygen");
        let name = dir.join("k");
        let meta = Meta {
            created: Some(today()),
            expires: Some(today() + 365),
            comment: Some("test key".into()),
        };
        keygen(&name, true, false, false, &meta).unwrap();
        let (pk, m) = read_public_full(&dir.join("k.pub")).unwrap();
        assert_eq!(m, meta);
        let sk = read_secret(&dir.join("k.sec")).unwrap();
        assert_eq!(fingerprint(&public_of(&sk)), fingerprint(&pk));
        assert_eq!(
            fs::read_to_string(dir.join("k.pub"))
                .unwrap()
                .lines()
                .next()
                .unwrap(),
            public_key_text(&public_of(&sk)).trim()
        );
    }

    #[cfg(unix)]
    #[test]
    fn hardening_disables_core_dumps_and_locks_memory() {
        mem::harden();
        let mut lim = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut lim) }, 0);
        assert_eq!((lim.rlim_cur, lim.rlim_max), (0, 0));
        // raising it again must fail now that the hard limit is 0
        let up = libc::rlimit {
            rlim_cur: 1 << 20,
            rlim_max: 1 << 20,
        };
        assert_ne!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &up) }, 0);
        #[cfg(target_os = "linux")]
        assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE) }, 0);

        // locking can legitimately be refused by a low `ulimit -l`; when it is
        // allowed the kernel must show it, and an empty buffer is always fine
        assert!(mem::lock(&[]));
        let buf = vec![7u8; 3 * 4096];
        let locked = mem::lock(&buf);
        #[cfg(target_os = "linux")]
        if locked {
            let status = fs::read_to_string("/proc/self/status").unwrap();
            let kb: u64 = status
                .lines()
                .find_map(|l| l.strip_prefix("VmLck:"))
                .and_then(|v| v.trim().trim_end_matches(" kB").trim().parse().ok())
                .unwrap();
            assert!(kb >= 12, "VmLck {kb} kB");
        }
        let _ = locked;
        let s = String::with_capacity(100);
        let _ = mem::lock_string(&s); // never panics, whatever the limit
    }

    /// A tiny deterministic generator, so a failure here reproduces.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n.max(1) as u64) as usize
        }
    }

    fn mutate(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
        let mut d = seed.to_vec();
        for _ in 0..1 + rng.below(4) {
            match rng.below(6) {
                0 if !d.is_empty() => {
                    let i = rng.below(d.len());
                    d[i] ^= 1 << rng.below(8);
                }
                1 if !d.is_empty() => {
                    let i = rng.below(d.len());
                    d[i] = rng.next() as u8;
                }
                2 => {
                    let i = rng.below(d.len() + 1);
                    d.insert(i, rng.next() as u8);
                }
                3 if !d.is_empty() => {
                    d.remove(rng.below(d.len()));
                }
                4 => d.truncate(rng.below(d.len() + 1)),
                _ if d.len() > 1 => {
                    let (a, b) = (rng.below(d.len()), rng.below(d.len()));
                    let end = (a + 1 + rng.below(32)).min(d.len());
                    let piece = d[a..end].to_vec();
                    d.splice(b..b, piece);
                }
                _ => {}
            }
        }
        d
    }

    /// Not a fuzzer, but a quick regression guard: every fuzz target on mutated
    /// valid inputs and on random bytes. The real fuzzing is in `fuzz/`.
    #[test]
    fn fuzz_targets_survive_mutated_and_random_input() {
        let seeds = fuzzing::seeds();
        assert!(seeds.len() > 30);
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for (target, name, seed) in &seeds {
            fuzzing::run(target, seed); // the seed itself must be fine
            let rounds = if *target == "tar" { 40 } else { 150 };
            for _ in 0..rounds {
                let input = mutate(&mut rng, seed);
                let r = std::panic::catch_unwind(|| fuzzing::run(target, &input));
                assert!(r.is_ok(), "{target}/{name} panicked on {input:02x?}");
            }
        }
        for target in [
            "decrypt",
            "payload",
            "armor",
            "public_key",
            "secret_key",
            "signature",
            "dates",
            "tar",
        ] {
            for _ in 0..60 {
                let n = rng.below(300);
                let input: Vec<u8> = (0..n).map(|_| rng.next() as u8).collect();
                fuzzing::run(target, &input);
            }
            fuzzing::run(target, b"");
        }
    }

    #[test]
    fn non_ascii_expiry_is_an_error_not_a_panic() {
        let t = parse_date("2026-01-01").unwrap();
        for s in ["5é", "é", "1y\u{301}", "９d", "3💥"] {
            assert!(parse_expiry(s, t).is_err(), "{s:?}");
        }
    }

    /// Writes the starting inputs for the fuzzers: `PQC_FUZZ_SEEDS=$PWD/fuzz/seeds
    /// cargo test --lib write_fuzz_seeds -- --ignored`.
    #[test]
    #[ignore]
    fn write_fuzz_seeds() {
        let dir = PathBuf::from(std::env::var("PQC_FUZZ_SEEDS").expect("set PQC_FUZZ_SEEDS"));
        for (target, name, bytes) in fuzzing::seeds() {
            let d = dir.join(target);
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join(name), bytes).unwrap();
        }
    }

    #[test]
    fn json_text_is_escaped_and_objects_are_well_formed() {
        assert_eq!(json_quote("plain"), r#""plain""#);
        assert_eq!(json_quote("a\"b\\c"), r#""a\"b\\c""#);
        assert_eq!(json_quote("line\nbreak\ttab\r"), r#""line\nbreak\ttab\r""#);
        assert_eq!(json_quote("\u{1}\u{1b}[31m"), r#""\u0001\u001b[31m""#);
        assert_eq!(json_quote("ünï💥"), "\"ünï💥\"");
        let j = Json::new("x")
            .str("a", "b\"c")
            .opt("n", None)
            .opt("s", Some("v"))
            .bool("t", true)
            .num("i", -3)
            .opt_path("p", Some(Path::new("dir/f")));
        assert_eq!(
            j.finish(),
            r#"{"ok":true,"command":"x","a":"b\"c","n":null,"s":"v","t":true,"i":-3,"p":"dir/f"}"#
        );
    }

    #[test]
    fn errors_carry_a_code_only_for_bad_signatures() {
        let plain: Box<dyn std::error::Error> = "disk full".into();
        assert!(json_error(&*plain).contains(r#""ok":false"#));
        assert!(!json_error(&*plain).contains("code"));
        let bad: Box<dyn std::error::Error> = BadSignature("nope").into();
        assert!(json_error(&*bad).contains(r#""code":"invalid_signature""#));
    }

    #[test]
    fn output_inside_the_folder_is_refused() {
        let root = scratch("folder-outside");
        fs::create_dir_all(root.join("src/sub")).unwrap();
        assert!(check_output_outside(&root.join("src"), Some(&root.join("src/x.enc"))).is_err());
        assert!(
            check_output_outside(&root.join("src"), Some(&root.join("src/sub/x.enc"))).is_err()
        );
        assert!(check_output_outside(&root.join("src"), Some(&root.join("x.enc"))).is_ok());
        assert!(check_output_outside(&root.join("src"), Some(&root.join("src2.enc"))).is_ok());
        assert!(check_output_outside(&root.join("src"), None).is_ok());
        fs::remove_dir_all(&root).unwrap();
    }
}
