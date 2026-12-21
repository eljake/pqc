//! The interface for programs built on this library: the command line, a GUI.
//!
//! Every operation takes a plain request and returns a plain report. Nothing
//! here prompts, prints, reads environment variables or keeps global state:
//!
//! * Passphrases come from a callback (`Ask`), called only when one is needed,
//!   so a GUI can show its own dialog and the command line can use the terminal.
//! * Warnings and notes go to a `Notify` sink instead of being printed.
//! * Long operations can report progress and be cancelled (`ProgressFn`).
//! * Failures are `Err`; an invalid signature is the distinct type
//!   `BadSignature`, and `is_cancelled` recognises a cancelled operation.
//!
//! Files are always written to a temporary file first and renamed over the
//! destination only on success, so a failed or cancelled operation leaves
//! nothing behind.
//!
//! The operations block until they are done, so a GUI runs them on a worker
//! thread. Call `mem::harden()` once at start-up, and `mem::lock_string` on a
//! passphrase you hold, if you want the memory protection described in
//! `THREAT_MODEL.md`.

use std::ops::ControlFlow;

use super::*;

/// How an operation asks for a passphrase. It is called at most once per
/// passphrase needed, and only if one is needed (an unencrypted key never
/// calls it). Return an error to abort, for example when the user cancels.
pub type Ask<'a> = &'a dyn Fn() -> Result<Zeroizing<String>>;

// ---------- messages ----------

/// Something the person should hear about that is not a failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Notice {
    /// Something to act on: an expired key was used, a key is unencrypted.
    Warning(String),
    /// Information: a key expires soon.
    Note(String),
}

impl Notice {
    pub fn text(&self) -> &str {
        match self {
            Notice::Warning(t) | Notice::Note(t) => t,
        }
    }
}

/// Where notices go. `Vec<Notice>` collects them; the command line prints them.
pub trait Notify {
    fn notice(&mut self, notice: Notice);

    fn warning(&mut self, text: String) {
        self.notice(Notice::Warning(text));
    }

    fn note(&mut self, text: String) {
        self.notice(Notice::Note(text));
    }
}

impl Notify for Vec<Notice> {
    fn notice(&mut self, notice: Notice) {
        self.push(notice);
    }
}

// ---------- progress and cancelling ----------

/// How far an operation has come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    /// Bytes processed so far. Of the input for a file or text, of the
    /// ciphertext for a folder being encrypted.
    pub done: u64,
    /// The total, when it is known (not for a folder, stdin or a pipe).
    pub total: Option<u64>,
}

/// Called after each block of data (64 KiB). Return `ControlFlow::Break(())`
/// to cancel: the operation stops and fails with an error for which
/// `is_cancelled` is true.
pub type ProgressFn = Box<dyn FnMut(Progress) -> ControlFlow<()>>;

const CANCELLED: &str = "cancelled";

/// Whether an error means the operation was stopped from a `ProgressFn`.
pub fn is_cancelled(e: &(dyn std::error::Error + 'static)) -> bool {
    e.downcast_ref::<io::Error>()
        .is_some_and(|e| e.to_string() == CANCELLED)
}

/// A reader or writer that reports how much went through it.
struct Counted<T> {
    inner: T,
    done: u64,
    total: Option<u64>,
    on_progress: ProgressFn,
}

impl<T> Counted<T> {
    fn new(inner: T, total: Option<u64>, on_progress: ProgressFn) -> Self {
        Counted {
            inner,
            done: 0,
            total,
            on_progress,
        }
    }

    fn tick(&mut self, n: usize) -> io::Result<()> {
        self.done += n as u64;
        match (self.on_progress)(Progress {
            done: self.done,
            total: self.total,
        }) {
            ControlFlow::Continue(()) => Ok(()),
            ControlFlow::Break(()) => Err(io::Error::other(CANCELLED)),
        }
    }
}

impl<R: Read> Read for Counted<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.tick(n)?;
        }
        Ok(n)
    }
}

impl<W: Write> Write for Counted<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        if n > 0 {
            self.tick(n)?;
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn file_len(p: &Path) -> Option<u64> {
    fs::metadata(p)
        .ok()
        .filter(|m| m.is_file())
        .map(|m| m.len())
}

// ---------- keys ----------

/// The kinds of key. A signing key cannot encrypt, and an encryption key
/// cannot sign.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    /// X25519 + ML-KEM-768: the default encryption key.
    Hybrid,
    /// ML-KEM-768 only (keys from early releases).
    MlKemOnly,
    /// ML-DSA-65, for signatures.
    Signing,
}

impl KeyKind {
    /// A stable name: `hybrid`, `ml-kem-768` or `signing`.
    pub fn name(self) -> &'static str {
        match self {
            KeyKind::Hybrid => "hybrid",
            KeyKind::MlKemOnly => "ml-kem-768",
            KeyKind::Signing => "signing",
        }
    }
}

fn kind_of(pk: &PubKey) -> KeyKind {
    match pk {
        PubKey::Hybrid(..) => KeyKind::Hybrid,
        PubKey::Pq(_) => KeyKind::MlKemOnly,
        PubKey::Sign(_) => KeyKind::Signing,
    }
}

/// Optional facts to record in a public key, as the person typed them.
#[derive(Clone, Debug, Default)]
pub struct MetaInput {
    /// A note, such as a name or e-mail address (one line).
    pub comment: Option<String>,
    /// A date (`2027-12-31`) or a time from now (`90d`, `12w`, `6m`, `2y`).
    pub expires: Option<String>,
}

pub struct KeygenRequest<'a> {
    /// The files are `<name>.pub` and `<name>.sec` (the extension is appended).
    pub name: &'a Path,
    pub kind: KeyKind,
    /// Encrypt the secret key with this passphrase (at least
    /// `MIN_PASSPHRASE_CHARS` characters), or store it in the clear.
    pub passphrase: Option<&'a str>,
    pub meta: MetaInput,
}

#[derive(Clone, Debug)]
pub struct KeygenReport {
    pub public_key: PathBuf,
    pub secret_key: PathBuf,
    pub fingerprint: String,
    pub kind: KeyKind,
    /// The secret key is protected by a passphrase.
    pub encrypted: bool,
    pub created: Option<String>,
    pub expires: Option<String>,
    pub comment: Option<String>,
}

/// Create a keypair. Existing files are never overwritten.
pub fn keygen(req: &KeygenRequest, notify: &mut dyn Notify) -> Result<KeygenReport> {
    let meta = build_meta(&req.meta, Some(today()))?;
    let (public_key, secret_key) =
        super::keygen(req.name, req.passphrase, req.kind, &meta, notify)?;
    let (pk, _) = read_public_full(&public_key)?;
    if req.passphrase.is_none() {
        notify.warning("secret key is stored UNENCRYPTED".into());
    }
    Ok(KeygenReport {
        public_key,
        secret_key,
        fingerprint: fingerprint(&pk),
        kind: req.kind,
        encrypted: req.passphrase.is_some(),
        created: meta.created.map(fmt_date),
        expires: meta.expires.map(fmt_date),
        comment: meta.comment,
    })
}

/// What a public key file says about itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyInfo {
    pub kind: KeyKind,
    pub fingerprint: String,
    /// `YYYY-MM-DD`
    pub created: Option<String>,
    /// `YYYY-MM-DD`, the last day the key may be used
    pub expires: Option<String>,
    pub expired: bool,
    /// Negative once expired.
    pub days_left: Option<i64>,
    pub comment: Option<String>,
}

/// Read a public key file. The dates and the comment are not authenticated:
/// anyone who can change the file can change them (the fingerprint covers
/// only the key itself).
pub fn key_info(path: &Path) -> Result<KeyInfo> {
    let (pk, meta) = read_public_full(path)?;
    let now = today();
    Ok(KeyInfo {
        kind: kind_of(&pk),
        fingerprint: fingerprint(&pk),
        created: meta.created.map(fmt_date),
        expires: meta.expires.map(fmt_date),
        expired: meta.expires.is_some_and(|d| d < now),
        days_left: meta.expires.map(|d| d - now),
        comment: meta.comment,
    })
}

/// What a secret key file is, without unlocking it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecretKeyInfo {
    pub kind: KeyKind,
    /// Protected by a passphrase.
    pub encrypted: bool,
}

/// Look at a secret key file. Only the first few bytes are read (they say what
/// kind of key it is and whether it is encrypted), so no passphrase is needed
/// and the secret itself is never loaded.
pub fn secret_key_info(path: &Path) -> Result<SecretKeyInfo> {
    let mut head = Vec::new();
    File::open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .take(64)
        .read_to_end(&mut head)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    classify_secret(&String::from_utf8_lossy(&head))
        .map(|(kind, encrypted)| SecretKeyInfo { kind, encrypted })
        .ok_or_else(|| format!("{}: not a valid secret key file", path.display()).into())
}

/// The fingerprint of a public key file, to compare out of band.
pub fn fingerprint_file(path: &Path) -> Result<String> {
    Ok(fingerprint(&read_public(path)?))
}

pub struct ExportRequest<'a> {
    /// The secret key (`.sec`).
    pub key: &'a Path,
    pub ask: Ask<'a>,
    pub meta: MetaInput,
    /// `YYYY-MM-DD`: a secret key does not know when it was made, so this is
    /// recorded only if given.
    pub created: Option<String>,
    /// `None` or `-` is stdout.
    pub output: Option<PathBuf>,
}

#[derive(Clone, Debug)]
pub struct ExportReport {
    pub output: Option<PathBuf>,
    pub fingerprint: String,
}

/// Write the public key that belongs to a secret key.
pub fn export_public(req: &ExportRequest) -> Result<ExportReport> {
    let created = req.created.as_deref().map(parse_date).transpose()?;
    let meta = build_meta(&req.meta, created)?;
    let pk = public_of(&read_secret(req.key, || (req.ask)())?);
    let text = public_key_file(&pk, &meta);
    let mut w = open_out(req.output.as_deref(), false)?;
    w.write_all(text.as_bytes())?;
    w.finish()?;
    Ok(ExportReport {
        output: req.output.clone(),
        fingerprint: fingerprint(&pk),
    })
}

/// What to do with the passphrase of a secret key.
pub enum NewPassphrase<'a> {
    /// Store the key unencrypted (not recommended).
    Remove,
    /// Ask for the new passphrase (it must meet `check_new_passphrase`).
    Ask(Ask<'a>),
}

pub struct ChangePassphraseRequest<'a> {
    pub key: &'a Path,
    /// The current passphrase, asked for only if the key is encrypted.
    pub ask_old: Ask<'a>,
    pub new: NewPassphrase<'a>,
}

#[derive(Clone, Debug)]
pub struct ChangePassphraseReport {
    pub key: PathBuf,
    pub encrypted: bool,
}

/// Re-encrypt a secret key under a new passphrase, or store it unencrypted.
/// The old file stays intact until the new one has been written and checked
/// to decrypt back to the same key.
pub fn change_passphrase(
    req: &ChangePassphraseRequest,
    notify: &mut dyn Notify,
) -> Result<ChangePassphraseReport> {
    let ask_new = match &req.new {
        NewPassphrase::Ask(ask) => Some(*ask),
        NewPassphrase::Remove => None,
    };
    super::change_passphrase(req.key, || (req.ask_old)(), ask_new)?;
    if ask_new.is_none() {
        notify.warning("secret key is now stored UNENCRYPTED".into());
    }
    Ok(ChangePassphraseReport {
        key: req.key.to_path_buf(),
        encrypted: ask_new.is_some(),
    })
}

// ---------- signatures ----------

pub struct SignRequest<'a> {
    /// A signing key (`.sec` made with `KeyKind::Signing`).
    pub key: &'a Path,
    pub ask: Ask<'a>,
    /// `None` or `-` is stdin.
    pub input: Option<PathBuf>,
    /// Where the signature goes; `None` or `-` is stdout.
    pub output: Option<PathBuf>,
    /// Told how much of the file has been read; can cancel.
    pub progress: Option<ProgressFn>,
}

#[derive(Clone, Debug)]
pub struct SignReport {
    pub output: Option<PathBuf>,
}

/// Write a detached signature of a file.
pub fn sign(req: SignRequest) -> Result<SignReport> {
    let sk = read_secret(req.key, || (req.ask)())?;
    let from = req.input.as_deref().filter(|p| *p != Path::new("-"));
    let raw = open_in(from)?;
    let mut r: Box<dyn Read> = match req.progress {
        Some(cb) => Box::new(Counted::new(raw, from.and_then(file_len), cb)),
        None => raw,
    };
    let mut w = open_out(req.output.as_deref(), false)?;
    super::sign(&sk, &mut r, &mut w)?;
    w.finish()?;
    Ok(SignReport {
        output: req.output.clone(),
    })
}

pub struct VerifyRequest<'a> {
    /// The signer's public key.
    pub key: &'a Path,
    /// The signature file made by `sign`.
    pub signature: &'a Path,
    /// `None` or `-` is stdin.
    pub input: Option<PathBuf>,
    /// Told how much of the file has been read; can cancel.
    pub progress: Option<ProgressFn>,
}

#[derive(Clone, Debug)]
pub struct VerifyReport {
    /// The signer's fingerprint.
    pub signer: String,
}

/// Check a detached signature. A bad one is an `Err` holding `BadSignature`.
/// The key's expiry date is not enforced: an old signature stays valid.
pub fn verify(req: VerifyRequest, notify: &mut dyn Notify) -> Result<VerifyReport> {
    let pk = read_checked(req.key, true, notify)?;
    let sig = read_key_file(req.signature)?;
    let from = req.input.as_deref().filter(|p| *p != Path::new("-"));
    let raw = open_in(from)?;
    let mut r: Box<dyn Read> = match req.progress {
        Some(cb) => Box::new(Counted::new(raw, from.and_then(file_len), cb)),
        None => raw,
    };
    super::verify(&pk, &sig, &mut r)?;
    Ok(VerifyReport {
        signer: fingerprint(&pk),
    })
}

// ---------- encrypting ----------

/// Who a file is encrypted to.
pub enum Recipients<'a> {
    /// Public key files (`.pub`); any one of them can decrypt.
    Keys(&'a [PathBuf]),
    /// A passphrase instead of keys, asked for after the keys and the signing
    /// key have been read. The caller applies `check_new_passphrase` and asks
    /// twice if it wants confirmation (the library does neither).
    Passphrase(Ask<'a>),
}

/// What to encrypt.
pub enum Input {
    Stdin,
    /// A file, or a folder (which is archived and encrypted as a whole).
    Path(PathBuf),
    Text(String),
}

pub struct EncryptRequest<'a> {
    pub to: Recipients<'a>,
    pub input: Input,
    /// `None` or `-` is stdout.
    pub output: Option<PathBuf>,
    /// Write the ciphertext as text between BEGIN/END lines.
    pub armor: bool,
    /// Also sign with this signing key (its passphrase from the `Ask`).
    pub sign_with: Option<(&'a Path, Ask<'a>)>,
    /// Encrypt even to a key whose expiry date has passed.
    pub allow_expired: bool,
    /// After success, overwrite and delete the input (needs `Input::Path` and
    /// an output file). Unreliable on SSDs and copy-on-write file systems.
    pub shred: bool,
    pub progress: Option<ProgressFn>,
}

#[derive(Clone, Debug)]
pub struct EncryptReport {
    pub output: Option<PathBuf>,
    pub recipients: usize,
    pub passphrase: bool,
    pub signed: bool,
    pub folder: bool,
    pub armor: bool,
    /// The input was overwritten and removed.
    pub shredded: bool,
}

fn is_stdout(p: Option<&Path>) -> bool {
    p.is_none_or(|p| p == Path::new("-"))
}

/// Encrypt a file, text, stdin or a folder.
pub fn encrypt(req: EncryptRequest, notify: &mut dyn Notify) -> Result<EncryptReport> {
    let EncryptRequest {
        to,
        input,
        output,
        armor,
        sign_with,
        allow_expired,
        shred,
        mut progress,
    } = req;
    let out = output.as_deref();

    let signer = match &sign_with {
        Some((path, ask)) => match read_secret(path, ask)? {
            SecKey::Sign(sk) => Some(sk),
            _ => return Err("signing needs a signing key (made with a signing keygen)".into()),
        },
        None => None,
    };
    if shred {
        match (&input, out) {
            (Input::Path(i), Some(o)) if !is_stdout(Some(o)) => check_shred_target(i, o)?,
            _ => return Err("shredding needs an input file or folder and an output file".into()),
        }
    }
    let pks = match &to {
        Recipients::Keys(paths) => paths
            .iter()
            .map(|k| read_checked(k, allow_expired, notify))
            .collect::<Result<Vec<_>>>()?,
        Recipients::Passphrase(_) => Vec::new(),
    };
    let pass = match &to {
        Recipients::Passphrase(ask) => Some(ask()?),
        Recipients::Keys(_) => None,
    };
    let rcpt = match &pass {
        Some(p) => Recip::Pass(p),
        None => Recip::Keys(&pks),
    };
    let opts = Opts {
        archive: false,
        signer: signer.as_ref(),
    };

    let mut shredded = false;
    let folder = matches!(&input, Input::Path(p) if p.is_dir());
    if folder {
        let Input::Path(dir) = &input else {
            unreachable!("checked above")
        };
        check_output_outside(dir, out)?;
        let mut w = open_out(out, false)?;
        let skipped = {
            let mut counted;
            let dst: &mut dyn Write = match progress.take() {
                Some(cb) => {
                    counted = Counted::new(&mut w, None, cb);
                    &mut counted
                }
                None => &mut w,
            };
            if armor {
                let mut aw = ArmorWriter::new(&mut *dst);
                let skipped = encrypt_dir(rcpt, dir, opts.signer, &mut aw)?;
                aw.finish()?;
                skipped
            } else {
                encrypt_dir(rcpt, dir, opts.signer, dst)?
            }
        };
        for s in skipped {
            notify.warning(s);
        }
        if shred {
            w.finish_durable()?;
            shredded = shred_tree(dir)?;
            if !shredded {
                notify.warning(format!(
                    "{} was not removed because it holds items that were not encrypted",
                    dir.display()
                ));
            }
        } else {
            w.finish()?;
        }
    } else {
        let (r, total): (Box<dyn Read>, Option<u64>) = match &input {
            Input::Text(t) => (
                Box::new(io::Cursor::new(t.clone().into_bytes())),
                Some(t.len() as u64),
            ),
            Input::Stdin => (open_in(None)?, None),
            Input::Path(p) => (open_in(Some(p))?, file_len(p)),
        };
        let mut r: Box<dyn Read> = match progress.take() {
            Some(cb) => Box::new(Counted::new(r, total, cb)),
            None => r,
        };
        let mut w = open_out(out, false)?;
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
            let Input::Path(p) = &input else {
                unreachable!("checked above")
            };
            shred_file(p)?;
            shredded = true;
        } else {
            w.finish()?;
        }
    }
    Ok(EncryptReport {
        output,
        recipients: pks.len(),
        passphrase: pass.is_some(),
        signed: signer.is_some(),
        folder,
        armor,
        shredded,
    })
}

// ---------- decrypting ----------

pub struct DecryptRequest<'a> {
    /// The secret key (`.sec`), or `None` for a passphrase-encrypted file.
    pub key: Option<&'a Path>,
    /// The passphrase for an encrypted key or a passphrase-encrypted file.
    pub ask: Ask<'a>,
    /// Require a valid signature by this signer (public key); the output
    /// must then be on disk, not stdout, since the signature is checked after
    /// the data. A file or folder that fails the check is removed.
    pub verify_with: Option<&'a Path>,
    /// `None` or `-` is stdin. Armored or binary, detected automatically.
    pub input: Option<PathBuf>,
    /// A file, or for an encrypted folder the new folder to unpack into (it
    /// must not exist). `None` or `-` is stdout, for a file only.
    pub output: Option<PathBuf>,
    pub progress: Option<ProgressFn>,
}

#[derive(Clone, Debug)]
pub struct DecryptReport {
    pub output: Option<PathBuf>,
    pub folder: bool,
    /// The file carried a signature (which was valid, or this would be an error).
    pub signed: bool,
    /// The signer's fingerprint. Nobody has checked who that is unless
    /// `signer_verified`.
    pub signer: Option<String>,
    /// The signer is the one given as `verify_with`.
    pub signer_verified: bool,
}

/// Decrypt a file or an encrypted folder. A signed file whose signature is
/// bad fails with `BadSignature`, and for a file nothing is kept.
pub fn decrypt(req: DecryptRequest, notify: &mut dyn Notify) -> Result<DecryptReport> {
    let DecryptRequest {
        key,
        ask,
        verify_with,
        input,
        output,
        progress,
    } = req;
    let to_file = output.as_deref().filter(|p| *p != Path::new("-"));
    if verify_with.is_some() && to_file.is_none() {
        return Err(
            "verifying a signature needs an output file: the signature is \
                    checked after the data, so nothing is released before it passes"
                .into(),
        );
    }
    let expect = verify_with
        .map(|p| read_checked(p, true, notify))
        .transpose()?;
    let sk = key.map(|k| read_secret(k, ask)).transpose()?;
    let unlock = match &sk {
        Some(sk) => Unlock::Key(sk),
        None => Unlock::Pass(ask),
    };
    let from = input.as_deref().filter(|p| *p != Path::new("-"));
    let raw = open_in(from)?;
    let raw: Box<dyn Read> = match progress {
        Some(cb) => Box::new(Counted::new(raw, from.and_then(file_len), cb)),
        None => raw,
    };
    let mut r = dearmor(raw)?;
    let (cipher, header, archive) = read_header(unlock, &mut r)?;
    let signer = if archive {
        let dest = to_file
            .ok_or("this file holds an encrypted folder: give a new folder to unpack it into")?;
        extract_archive(&cipher, &header, &mut r, dest, expect.as_ref())?
    } else {
        let mut w = open_out(output.as_deref(), true)?;
        let signer = decrypt_signed(&cipher, &header, &mut r, &mut w, expect.as_ref())?;
        w.finish()?;
        signer
    };
    Ok(DecryptReport {
        output,
        folder: archive,
        signed: header_signed(&header),
        signer_verified: signer.is_some() && expect.is_some(),
        signer,
    })
}
