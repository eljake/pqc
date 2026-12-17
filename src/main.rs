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
//!
//! Secret keys are stored as the 64-byte FIPS 203 seed, by default encrypted
//! with a passphrase (Argon2id -> ChaCha20-Poly1305). Output files are written
//! to a temporary file and renamed only after success, so a failed or
//! tampered decryption never leaves partial plaintext or clobbers a file.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};

use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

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
const SEC_ENC_PREFIX: &str = "pqc-mlkem768-secret-argon2id-v1:";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const SEED_LEN: usize = 64;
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
        /// Store the secret key unencrypted (not recommended)
        #[arg(long)]
        no_passphrase: bool,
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
        Cmd::Keygen { name, no_passphrase } => keygen(&name, no_passphrase),
        Cmd::Encrypt { key, input, output, text } => {
            let ek = read_public(&key)?;
            let mut r: Box<dyn Read> = match (text, input) {
                (Some(t), _) => Box::new(io::Cursor::new(t.into_bytes())),
                (None, i) => open_in(i.as_deref())?,
            };
            let mut w = open_out(output.as_deref(), true, false)?;
            encrypt(&ek, &mut r, &mut w)?;
            w.finish()
        }
        Cmd::Decrypt { key, input, output } => {
            let dk = read_secret(&key)?;
            let mut r = open_in(input.as_deref())?;
            let mut w = open_out(output.as_deref(), false, true)?;
            decrypt(&dk, &mut r, &mut w)?;
            w.finish()
        }
    }
}

// ---------- crypto ----------

fn derive_cipher(shared: &[u8]) -> ChaCha20Poly1305 {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(MAGIC), shared)
        .expand(HKDF_INFO, &mut *key)
        .expect("32 bytes is a valid HKDF output length");
    ChaCha20Poly1305::new(&Key::from(*key))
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
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid hex".into());
    }
    Ok((0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("validated hex digits"))
        .collect())
}

fn passphrase(confirm: bool) -> Result<Zeroizing<String>> {
    if let Ok(p) = std::env::var("PQC_PASSPHRASE") {
        return Ok(Zeroizing::new(p));
    }
    let p = Zeroizing::new(rpassword::prompt_password("Passphrase: ")?);
    if confirm {
        let again = Zeroizing::new(rpassword::prompt_password("Repeat passphrase: ")?);
        if *p != *again {
            return Err("passphrases do not match".into());
        }
    }
    if p.is_empty() {
        return Err("empty passphrase (use --no-passphrase to store the key unencrypted)".into());
    }
    Ok(p)
}

fn wrapping_cipher(pass: &str, salt: &[u8]) -> Result<ChaCha20Poly1305> {
    let params = Params::new(64 * 1024, 3, 1, Some(32)).map_err(|e| e.to_string())?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(pass.as_bytes(), salt, &mut *key)
        .map_err(|e| e.to_string())?;
    Ok(ChaCha20Poly1305::new(&Key::from(*key)))
}

fn wrap_seed(seed: &[u8], pass: &str) -> Result<String> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut salt).map_err(|e| e.to_string())?;
    getrandom::fill(&mut nonce).map_err(|e| e.to_string())?;
    let ct = wrapping_cipher(pass, &salt)?
        .encrypt(&Nonce::from(nonce), Payload { msg: seed, aad: SEC_ENC_PREFIX.as_bytes() })
        .map_err(|_| "key encryption failed")?;
    let mut blob = salt.to_vec();
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ct);
    Ok(format!("{SEC_ENC_PREFIX}{}\n", hex(&blob)))
}

fn unwrap_seed(blob: &[u8], pass: &str) -> Result<Zeroizing<Vec<u8>>> {
    if blob.len() != SALT_LEN + NONCE_LEN + SEED_LEN + TAG {
        return Err("encrypted secret key has wrong length".into());
    }
    let (salt, rest) = blob.split_at(SALT_LEN);
    let (nonce, ct) = rest.split_at(NONCE_LEN);
    let nonce = Nonce::try_from(nonce).map_err(|_| "bad nonce")?;
    let pt = wrapping_cipher(pass, salt)?
        .decrypt(&nonce, Payload { msg: ct, aad: SEC_ENC_PREFIX.as_bytes() })
        .map_err(|_| "wrong passphrase, or secret key file is corrupted")?;
    Ok(Zeroizing::new(pt))
}

fn keygen(name: &Path, no_passphrase: bool) -> Result<()> {
    // Ask for the passphrase before creating anything.
    let pass = if no_passphrase { None } else { Some(passphrase(true)?) };

    let (dk, ek) = MlKem768::generate_keypair();
    let seed = dk.to_seed().ok_or("could not export key seed")?;

    // Append (don't replace) the extension: "alice.v1" -> "alice.v1.pub".
    let with = |ext: &str| {
        let mut o = name.as_os_str().to_owned();
        o.push(ext);
        PathBuf::from(o)
    };
    let (pub_path, sec_path) = (with(".pub"), with(".sec"));

    let sec = match &pass {
        Some(p) => Zeroizing::new(wrap_seed(seed.as_slice(), p)?),
        None => Zeroizing::new(format!("{SEC_PREFIX}{}\n", hex(seed.as_slice()))),
    };
    write_new(&sec_path, &sec, true)?;
    if let Err(e) = write_new(&pub_path, &format!("{PUB_PREFIX}{}\n", hex(ek.to_bytes().as_slice())), false) {
        let _ = fs::remove_file(&sec_path); // don't leave a half-created keypair
        return Err(e);
    }
    eprintln!("wrote {} (share this)\nwrote {} (keep secret!)", pub_path.display(), sec_path.display());
    if pass.is_none() {
        eprintln!("warning: secret key is stored UNENCRYPTED");
    }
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

fn read_key_file(path: &Path) -> Result<Zeroizing<String>> {
    Ok(Zeroizing::new(fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?))
}

fn read_public(path: &Path) -> Result<EncapsulationKey<MlKem768>> {
    let s = read_key_file(path)?;
    let body = s
        .trim()
        .strip_prefix(PUB_PREFIX)
        .ok_or_else(|| format!("{}: not a valid public key file", path.display()))?;
    let bytes = unhex(body)?;
    let key = ml_kem::Key::<EncapsulationKey<MlKem768>>::try_from(bytes.as_slice())
        .map_err(|_| "public key has wrong length")?;
    Ok(EncapsulationKey::<MlKem768>::new(&key).map_err(|_| "invalid public key")?)
}

fn read_secret(path: &Path) -> Result<DecapsulationKey<MlKem768>> {
    let s = read_key_file(path)?;
    let s = s.trim();
    let seed_bytes: Zeroizing<Vec<u8>> = if let Some(body) = s.strip_prefix(SEC_ENC_PREFIX) {
        let blob = unhex(body)?;
        unwrap_seed(&blob, &passphrase(false)?)?
    } else if let Some(body) = s.strip_prefix(SEC_PREFIX) {
        Zeroizing::new(unhex(body)?)
    } else {
        return Err(format!("{}: not a valid secret key file", path.display()).into());
    };
    let seed = Seed::try_from(seed_bytes.as_slice()).map_err(|_| "secret key has wrong length")?;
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
            let f = o.open(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
            Ok(Sink { w: Box::new(BufWriter::new(f)), pending: Some((tmp, p.to_path_buf())) })
        }
        _ => {
            if binary && io::stdout().is_terminal() {
                return Err("refusing to write binary ciphertext to a terminal; use -o FILE or redirect".into());
            }
            Ok(Sink { w: Box::new(BufWriter::new(io::stdout().lock())), pending: None })
        }
    }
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

    #[test]
    fn key_wrapping() {
        let seed = [9u8; SEED_LEN];
        let enc = wrap_seed(&seed, "hunter2").unwrap();
        let blob = unhex(enc.trim().strip_prefix(SEC_ENC_PREFIX).unwrap()).unwrap();
        assert_eq!(&unwrap_seed(&blob, "hunter2").unwrap()[..], &seed[..]);
        assert!(unwrap_seed(&blob, "wrong").is_err());
        let mut bad = blob.clone();
        bad[SALT_LEN + NONCE_LEN] ^= 1;
        assert!(unwrap_seed(&bad, "hunter2").is_err());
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
}
