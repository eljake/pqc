//! pqc — hybrid post-quantum file/text encryption.
//!
//! ML-KEM-768 (FIPS 203) encapsulates a fresh shared secret per message,
//! HKDF-SHA256 derives a 256-bit key, and ChaCha20-Poly1305 encrypts the
//! data in authenticated 64 KiB chunks (truncation/reordering is detected).
//!
//! File format:
//!   "PQC1" | ML-KEM-768 ciphertext (1088 B) | chunk* 
//! Each chunk is AEAD(plaintext <= 64 KiB). Nonce = 8-byte big-endian chunk
//! counter | 3 zero bytes | final-chunk flag. The header is bound as AAD.
//! The last chunk is always shorter than a full chunk (possibly empty).

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, KeyInit, Nonce};
use clap::{Parser, Subcommand};
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, Encapsulate, Kem, KeyExport};
use ml_kem::{Ciphertext, DecapsulationKey, EncapsulationKey, MlKem768, Seed};
use sha2::Sha256;

const MAGIC: &[u8; 4] = b"PQC1";
const KEM_CT_LEN: usize = 1088; // ML-KEM-768 ciphertext
const CHUNK: usize = 64 * 1024;
const TAG: usize = 16;
const PUB_PREFIX: &str = "pqc-mlkem768-public:";
const SEC_PREFIX: &str = "pqc-mlkem768-secret:";
const HKDF_INFO: &[u8] = b"pqc-tool v1 chacha20poly1305 key";

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Parser)]
#[command(version, about = "Post-quantum (ML-KEM-768) file and text encryption")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate a keypair: <NAME>.pub and <NAME>.sec
    Keygen {
        name: PathBuf,
    },
    /// Encrypt a file (or stdin) to a public key
    Encrypt {
        /// Recipient public key (.pub)
        #[arg(short, long)]
        key: PathBuf,
        /// Input file (default: stdin)
        input: Option<PathBuf>,
        /// Output file (default: stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Encrypt this text instead of a file/stdin
        #[arg(short, long, conflicts_with = "input")]
        text: Option<String>,
    },
    /// Decrypt a file (or stdin) with a secret key
    Decrypt {
        /// Your secret key (.sec)
        #[arg(short, long)]
        key: PathBuf,
        /// Input file (default: stdin)
        input: Option<PathBuf>,
        /// Output file (default: stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Keygen { name } => keygen(&name),
        Cmd::Encrypt { key, input, output, text } => {
            let ek = read_public(&key)?;
            let mut r: Box<dyn Read> = match (text, input) {
                (Some(t), _) => Box::new(io::Cursor::new(t.into_bytes())),
                (None, i) => open_in(i.as_deref())?,
            };
            let mut w = open_out(output.as_deref(), true)?;
            encrypt(&ek, &mut r, &mut w)?;
            w.flush()?;
            Ok(())
        }
        Cmd::Decrypt { key, input, output } => {
            let dk = read_secret(&key)?;
            let mut r = open_in(input.as_deref())?;
            let mut w = open_out(output.as_deref(), false)?;
            decrypt(&dk, &mut r, &mut w)?;
            w.flush()?;
            Ok(())
        }
    }
}

// ---------- crypto ----------

fn derive_cipher(shared: &[u8]) -> ChaCha20Poly1305 {
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(Some(MAGIC), shared)
        .expand(HKDF_INFO, &mut key)
        .expect("32 bytes is a valid HKDF output length");
    ChaCha20Poly1305::new(&Key::from(key))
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

fn encrypt(ek: &EncapsulationKey<MlKem768>, r: &mut dyn Read, w: &mut dyn Write) -> Result<()> {
    let (kem_ct, shared) = ek.encapsulate();
    let cipher = derive_cipher(shared.as_slice());

    let mut header = MAGIC.to_vec();
    header.extend_from_slice(kem_ct.as_slice());
    w.write_all(&header)?;

    let mut buf = vec![0u8; CHUNK];
    let mut counter = 0u64;
    loop {
        let n = read_full(r, &mut buf)?;
        let last = n < CHUNK;
        let ct = cipher
            .encrypt(&nonce(counter, last), Payload { msg: &buf[..n], aad: &header })
            .map_err(|_| "encryption failed")?;
        w.write_all(&ct)?;
        if last {
            return Ok(());
        }
        counter += 1;
    }
}

fn decrypt(dk: &DecapsulationKey<MlKem768>, r: &mut dyn Read, w: &mut dyn Write) -> Result<()> {
    let ct_len = KEM_CT_LEN;
    let mut header = vec![0u8; MAGIC.len() + ct_len];
    if read_full(r, &mut header)? != header.len() || &header[..4] != MAGIC {
        return Err("not a pqc file (bad or truncated header)".into());
    }
    let kem_ct = Ciphertext::<MlKem768>::try_from(&header[4..]).map_err(|_| "bad KEM ciphertext")?;
    let shared = dk.decapsulate(&kem_ct);
    let cipher = derive_cipher(shared.as_slice());

    let mut buf = vec![0u8; CHUNK + TAG];
    let mut counter = 0u64;
    loop {
        let n = read_full(r, &mut buf)?;
        let last = n < CHUNK + TAG;
        let pt = cipher
            .decrypt(&nonce(counter, last), Payload { msg: &buf[..n], aad: &header })
            .map_err(|_| "decryption failed: wrong key, or data corrupted/truncated/tampered")?;
        w.write_all(&pt)?;
        if last {
            return Ok(());
        }
        counter += 1;
    }
}

// ---------- keys ----------

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Result<Vec<u8>> {
    if s.len() % 2 != 0 {
        return Err("invalid hex length".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.into()))
        .collect()
}

fn keygen(name: &Path) -> Result<()> {
    let (dk, ek) = MlKem768::generate_keypair();
    let seed = dk.to_seed().ok_or("could not export key seed")?;

    let pub_path = name.with_extension("pub");
    let sec_path = name.with_extension("sec");

    write_new(&pub_path, &format!("{PUB_PREFIX}{}\n", hex(ek.to_bytes().as_slice())), false)?;
    write_new(&sec_path, &format!("{SEC_PREFIX}{}\n", hex(seed.as_slice())), true)?;
    eprintln!("wrote {} (share this)\nwrote {} (keep secret!)", pub_path.display(), sec_path.display());
    Ok(())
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
        eprintln!(
            "warning: {} was created with the folder's default permissions; \
             make sure only you can read it",
            path.display()
        );
    }
    #[cfg(unix)]
    let _ = secret;
    Ok(())
}

fn read_key_file(path: &Path, prefix: &str) -> Result<Vec<u8>> {
    let s = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let body = s
        .trim()
        .strip_prefix(prefix)
        .ok_or_else(|| format!("{}: not a valid key file (expected `{prefix}` prefix)", path.display()))?;
    unhex(body)
}

fn read_public(path: &Path) -> Result<EncapsulationKey<MlKem768>> {
    let bytes = read_key_file(path, PUB_PREFIX)?;
    let key = ml_kem::Key::<EncapsulationKey<MlKem768>>::try_from(bytes.as_slice())
        .map_err(|_| "public key has wrong length")?;
    Ok(EncapsulationKey::<MlKem768>::new(&key).map_err(|_| "invalid public key")?)
}

fn read_secret(path: &Path) -> Result<DecapsulationKey<MlKem768>> {
    let bytes = read_key_file(path, SEC_PREFIX)?;
    let seed = Seed::try_from(bytes.as_slice()).map_err(|_| "secret key has wrong length")?;
    Ok(DecapsulationKey::<MlKem768>::from_seed(seed))
}

// ---------- io ----------

fn open_in(p: Option<&Path>) -> Result<Box<dyn Read>> {
    Ok(match p {
        Some(p) if p != Path::new("-") => {
            Box::new(BufReader::new(File::open(p).map_err(|e| format!("{}: {e}", p.display()))?))
        }
        _ => Box::new(io::stdin().lock()),
    })
}

fn open_out(p: Option<&Path>, binary: bool) -> Result<Box<dyn Write>> {
    Ok(match p {
        Some(p) if p != Path::new("-") => {
            Box::new(BufWriter::new(File::create(p).map_err(|e| format!("{}: {e}", p.display()))?))
        }
        _ => {
            if binary && io::stdout().is_terminal() {
                return Err("refusing to write binary ciphertext to a terminal; use -o FILE or redirect".into());
            }
            Box::new(BufWriter::new(io::stdout().lock()))
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(data: &[u8]) {
        let (dk, ek) = MlKem768::generate_keypair();
        let mut ct = Vec::new();
        encrypt(&ek, &mut &data[..], &mut ct).unwrap();
        let mut pt = Vec::new();
        decrypt(&dk, &mut &ct[..], &mut pt).unwrap();
        assert_eq!(pt, data);
    }

    #[test]
    fn roundtrips() {
        for n in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK, 3 * CHUNK + 17] {
            roundtrip(&vec![0xab; n]);
        }
    }

    #[test]
    fn detects_tamper_truncation_wrong_key() {
        let (dk, ek) = MlKem768::generate_keypair();
        let (dk2, _) = MlKem768::generate_keypair();
        let data = vec![7u8; 2 * CHUNK + 5];
        let mut ct = Vec::new();
        encrypt(&ek, &mut &data[..], &mut ct).unwrap();
        let dec = |dk: &DecapsulationKey<MlKem768>, c: &[u8]| decrypt(dk, &mut &c[..], &mut Vec::new());

        assert!(dec(&dk, &ct).is_ok());
        assert!(dec(&dk2, &ct).is_err());

        let mut t = ct.clone();
        *t.last_mut().unwrap() ^= 1;
        assert!(dec(&dk, &t).is_err());

        // drop the final chunk exactly at a chunk boundary
        let cut = MAGIC.len() + 1088 + 2 * (CHUNK + TAG);
        assert!(dec(&dk, &ct[..cut]).is_err());
        assert!(dec(&dk, &ct[..ct.len() - 1]).is_err());
    }
}
