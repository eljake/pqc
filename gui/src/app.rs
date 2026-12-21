//! The window: two tabs (encrypt, decrypt), a status area and a passphrase
//! dialog. Everything slow happens in `job`, on a worker thread.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use eframe::egui::{self, Color32, RichText};
use pqc::api::{self, KeyKind, Notice, Progress};
use zeroize::{Zeroize, Zeroizing};

use crate::job::{
    self, AskRequest, DecryptJob, EncryptJob, Event, Handle, KeygenJob, Op, Outcome, PassphraseJob,
    Purpose, SignJob, Summary, Target, VerifyJob,
};
use crate::keys::{self, EXPIRY_CHOICES, Entry};
use crate::settings;

const GREEN: Color32 = Color32::from_rgb(70, 160, 90);
const RED: Color32 = Color32::from_rgb(210, 70, 70);
const AMBER: Color32 = Color32::from_rgb(200, 150, 40);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Encrypt,
    Decrypt,
    Sign,
    Keys,
    Help,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EncryptMode {
    Keys,
    Passphrase,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DecryptMode {
    Key,
    Passphrase,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum SignMode {
    #[default]
    Sign,
    Check,
}

/// What the Sign tab holds: the two halves keep their own choices, so
/// switching between them loses nothing.
#[derive(Default)]
struct SignForm {
    mode: SignMode,
    sign_input: Option<PathBuf>,
    sign_key: Option<PathBuf>,
    sign_output: PathField,
    check_input: Option<PathBuf>,
    check_signature: Option<PathBuf>,
    check_key: Option<PathBuf>,
}

/// A text field for a path, which is also filled in by the file dialog and by
/// suggestions until the person has typed in it themselves.
#[derive(Default)]
struct PathField {
    text: String,
    touched: bool,
}

impl PathField {
    fn suggest(&mut self, path: PathBuf) {
        if !self.touched {
            self.text = path.display().to_string();
        }
    }

    fn path(&self) -> Option<PathBuf> {
        let t = self.text.trim();
        (!t.is_empty()).then(|| PathBuf::from(t))
    }
}

struct EncryptForm {
    input: Option<PathBuf>,
    mode: EncryptMode,
    keys: Vec<PathBuf>,
    armor: bool,
    output: PathField,
}

struct DecryptForm {
    input: Option<PathBuf>,
    mode: DecryptMode,
    key: Option<PathBuf>,
    output: PathField,
}

enum Phase {
    Idle,
    Running {
        handle: Handle,
        progress: Option<Progress>,
        what: &'static str,
    },
    Finished {
        outcome: Outcome,
        what: &'static str,
    },
}

/// The passphrase dialog. The buffers are zeroed when they are dropped, but
/// the toolkit keeps its own copies of what is typed (see THREAT_MODEL.md).
struct AskDialog {
    req: AskRequest,
    first: Zeroizing<String>,
    second: Zeroizing<String>,
    error: Option<String>,
    just_opened: bool,
}

/// The key folder, what is in it, and the form for a new key.
struct KeysState {
    dir: PathBuf,
    entries: Vec<Entry>,
    scan_error: Option<String>,
    /// Look at the folder again on the next frame.
    needs_scan: bool,
    name: String,
    kind: api::KeyKind,
    protect: bool,
    comment: String,
    /// An index into `EXPIRY_CHOICES`.
    expiry: usize,
    /// How the last "Add a public key" went (Ok is shown green, Err red).
    added: Option<Result<String, String>>,
    /// Something to tell about the key folder setting (shown in amber).
    folder_note: Option<String>,
}

impl KeysState {
    fn new() -> Self {
        let saved = settings::settings_path()
            .map(|p| settings::load(&p))
            .and_then(|s| s.key_folder);
        let (dir, folder_note) = settings::startup_folder(saved, keys::default_key_dir());
        KeysState {
            dir,
            folder_note,
            added: None,
            entries: Vec::new(),
            scan_error: None,
            needs_scan: true,
            name: String::new(),
            kind: KeyKind::Hybrid,
            protect: true,
            comment: String::new(),
            expiry: 0,
        }
    }

    /// Use `dir` from now on, and remember it for the next run (the default
    /// folder is remembered by forgetting the setting).
    fn choose_folder(&mut self, dir: PathBuf) {
        self.dir = dir;
        self.needs_scan = true;
        self.added = None;
        self.folder_note = settings::settings_path().and_then(|file| {
            settings::remember_folder(&file, &self.dir, &keys::default_key_dir())
                .err()
                .map(|e| {
                    format!(
                        "This folder is used now, but could not be remembered for next time: {e}"
                    )
                })
        });
    }

    fn rescan(&mut self) {
        self.needs_scan = false;
        match keys::scan(&self.dir) {
            Ok(e) => {
                self.entries = e;
                self.scan_error = None;
            }
            Err(e) => {
                self.entries.clear();
                self.scan_error = Some(e);
            }
        }
    }
}

/// Something chosen on a key card, done after the cards are drawn.
enum KeyAction {
    EncryptTo(PathBuf),
    DecryptWith(PathBuf),
    Copy(String),
    /// Add or change the passphrase of this secret key.
    Passphrase(PathBuf),
    /// Take the passphrase off this secret key (asks first).
    RemovePassphrase(PathBuf),
}

pub struct App {
    tab: Tab,
    enc: EncryptForm,
    dec: DecryptForm,
    sign: SignForm,
    keys: KeysState,
    /// What each chosen public key says about itself.
    keyinfo: HashMap<PathBuf, Result<api::KeyInfo, String>>,
    /// What each chosen secret key is (read from its first bytes, no passphrase).
    secretinfo: HashMap<PathBuf, Result<api::SecretKeyInfo, String>>,
    phase: Phase,
    ask: Option<AskDialog>,
    /// A job waiting for the person to agree to replace an existing file.
    confirm: Option<(Op, PathBuf, &'static str)>,
    /// A key whose passphrase the user is about to remove.
    confirm_remove: Option<PathBuf>,
}

impl Default for App {
    fn default() -> Self {
        App {
            tab: Tab::Encrypt,
            enc: EncryptForm {
                input: None,
                mode: EncryptMode::Keys,
                keys: Vec::new(),
                armor: false,
                output: PathField::default(),
            },
            dec: DecryptForm {
                input: None,
                mode: DecryptMode::Key,
                key: None,
                output: PathField::default(),
            },
            sign: SignForm::default(),
            keys: KeysState::new(),
            keyinfo: HashMap::new(),
            secretinfo: HashMap::new(),
            phase: Phase::Idle,
            ask: None,
            confirm: None,
            confirm_remove: None,
        }
    }
}

fn human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let (mut v, mut u) = (bytes as f64, 0);
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

fn file_name(p: &Path) -> String {
    p.file_name().map_or_else(
        || p.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    )
}

/// `report.pdf` -> `report.pdf.enc` (or `.asc` for text armor).
fn encrypted_name(input: &Path, armor: bool) -> PathBuf {
    let mut n = input.as_os_str().to_owned();
    n.push(if armor { ".asc" } else { ".enc" });
    PathBuf::from(n)
}

/// `report.pdf` -> `report.pdf.sig`.
fn signature_name(input: &Path) -> PathBuf {
    let mut n = input.as_os_str().to_owned();
    n.push(".sig");
    PathBuf::from(n)
}

/// `report.pdf.enc` -> `report.pdf`; anything else gets `.decrypted`.
fn decrypted_name(input: &Path) -> PathBuf {
    match input.extension().and_then(|e| e.to_str()) {
        Some("enc" | "asc") => input.with_extension(""),
        _ => {
            let mut n = input.as_os_str().to_owned();
            n.push(".decrypted");
            PathBuf::from(n)
        }
    }
}

impl App {
    fn running(&self) -> bool {
        matches!(self.phase, Phase::Running { .. })
    }

    fn load_key(&mut self, path: PathBuf) {
        let info = api::key_info(&path).map_err(|e| e.to_string());
        self.keyinfo.insert(path.clone(), info);
        if !self.enc.keys.contains(&path) {
            self.enc.keys.push(path);
        }
    }

    fn set_encrypt_input(&mut self, p: PathBuf) {
        self.enc.output.suggest(encrypted_name(&p, self.enc.armor));
        self.enc.input = Some(p);
    }

    fn set_decrypt_input(&mut self, p: PathBuf) {
        self.dec.output.suggest(decrypted_name(&p));
        self.dec.input = Some(p);
    }

    fn set_sign_input(&mut self, p: PathBuf) {
        self.sign.sign_output.suggest(signature_name(&p));
        self.sign.sign_input = Some(p);
    }

    /// The signature that usually goes with a file is picked up if it is there.
    fn set_check_input(&mut self, p: PathBuf) {
        let sig = signature_name(&p);
        if sig.is_file() {
            self.sign.check_signature = Some(sig);
        }
        self.sign.check_input = Some(p);
    }

    /// Take what the worker has said since the last frame.
    fn poll(&mut self, ctx: &egui::Context) {
        let Phase::Running {
            handle,
            progress,
            what,
        } = &mut self.phase
        else {
            return;
        };
        let mut finished = None;
        while let Ok(ev) = handle.events.try_recv() {
            match ev {
                Event::Progress(p) => *progress = Some(p),
                Event::Ask(req) => {
                    self.ask = Some(AskDialog {
                        req,
                        first: Zeroizing::default(),
                        second: Zeroizing::default(),
                        error: None,
                        just_opened: true,
                    });
                }
                Event::Done(o) => finished = Some(o),
            }
        }
        let what = *what;
        if let Some(outcome) = finished {
            self.ask = None;
            if matches!(
                outcome.result,
                Ok(Summary::KeyCreated(_) | Summary::PassphraseChanged(_))
            ) {
                self.keys.needs_scan = true;
                self.keys.name.clear();
                self.keys.comment.clear();
            }
            self.phase = Phase::Finished { outcome, what };
        } else {
            ctx.request_repaint_after(Duration::from_millis(200));
        }
    }

    fn handle_drops(&mut self, ctx: &egui::Context) {
        if self.running() || self.ask.is_some() {
            return;
        }
        let dropped = ctx.input(|i| i.raw.dropped_files.first().map(|f| f.path().to_path_buf()));
        match (dropped, self.tab) {
            (Some(p), Tab::Encrypt) => self.set_encrypt_input(p),
            (Some(p), Tab::Decrypt) => self.set_decrypt_input(p),
            (Some(p), Tab::Sign) => match self.sign.mode {
                SignMode::Sign => self.set_sign_input(p),
                // a dropped .sig is the signature, anything else the file
                SignMode::Check if p.extension().is_some_and(|e| e == "sig") => {
                    self.sign.check_signature = Some(p);
                }
                SignMode::Check => self.set_check_input(p),
            },
            (_, Tab::Keys | Tab::Help) | (None, _) => {}
        }
    }

    /// Start `op`, after asking if it would replace an existing file.
    fn start(&mut self, ctx: &egui::Context, op: Op, output: PathBuf, what: &'static str) {
        if std::fs::symlink_metadata(&output).is_ok() {
            self.confirm = Some((op, output, what));
        } else {
            self.launch(ctx, op, what);
        }
    }

    fn launch(&mut self, ctx: &egui::Context, op: Op, what: &'static str) {
        let ctx = ctx.clone();
        let handle = job::spawn(op, move || ctx.request_repaint());
        self.phase = Phase::Running {
            handle,
            progress: None,
            what,
        };
    }

    // ---------- the two forms ----------

    fn encrypt_form(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("What to encrypt").strong());
        drop_zone(ui, |ui| {
            ui.horizontal(|ui| {
                match &self.enc.input {
                    Some(p) => ui.monospace(p.display().to_string()),
                    None => ui.weak("Drop a file or folder here, or choose one"),
                };
                if ui.button("File…").clicked()
                    && let Some(p) = rfd::FileDialog::new().pick_file()
                {
                    self.set_encrypt_input(p);
                }
                if ui.button("Folder…").clicked()
                    && let Some(p) = rfd::FileDialog::new().pick_folder()
                {
                    self.set_encrypt_input(p);
                }
            });
        });
        ui.add_space(8.0);

        ui.label(RichText::new("Encrypt to").strong());
        ui.horizontal(|ui| {
            ui.radio_value(&mut self.enc.mode, EncryptMode::Keys, "Public keys");
            ui.radio_value(&mut self.enc.mode, EncryptMode::Passphrase, "A passphrase");
        });
        match self.enc.mode {
            EncryptMode::Keys => self.key_list(ui),
            EncryptMode::Passphrase => {
                ui.weak("You will be asked for the passphrase. Anyone who knows it can decrypt.");
            }
        }
        ui.add_space(8.0);

        ui.label(RichText::new("Save as").strong());
        let was = self.enc.armor;
        ui.checkbox(
            &mut self.enc.armor,
            "As text, to paste into an email or chat (.asc)",
        );
        if was != self.enc.armor
            && let Some(p) = self.enc.input.clone()
        {
            self.enc.output.suggest(encrypted_name(&p, self.enc.armor));
        }
        path_field(ui, &mut self.enc.output, "Where to save the encrypted file");
        ui.add_space(8.0);
    }

    fn key_list(&mut self, ui: &mut egui::Ui) {
        let mut remove = None;
        for (i, path) in self.enc.keys.iter().enumerate() {
            ui.group(|ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(file_name(path)).strong());
                    if ui.small_button("Remove").clicked() {
                        remove = Some(i);
                    }
                });
                match self.keyinfo.get(path) {
                    Some(Ok(k)) => {
                        ui.monospace(fingerprint_lines(&k.fingerprint));
                        let mut line = match k.kind {
                            KeyKind::Hybrid => "encryption key".to_string(),
                            KeyKind::MlKemOnly => "encryption key (legacy ML-KEM only)".into(),
                            KeyKind::Signing => "signing key".to_string(),
                        };
                        if let Some(c) = &k.comment {
                            line += &format!(" · {c}");
                        }
                        ui.label(line);
                        if k.kind == KeyKind::Signing {
                            ui.colored_label(RED, "A signing key cannot encrypt.");
                        } else if k.expired {
                            let on = k.expires.as_deref().unwrap_or("?");
                            ui.colored_label(RED, format!("This key expired on {on}."));
                        } else if let (Some(on), Some(left)) = (&k.expires, k.days_left) {
                            let text = format!("Expires {on} (in {left} days)");
                            if left <= 30 {
                                ui.colored_label(AMBER, text);
                            } else {
                                ui.weak(text);
                            }
                        }
                    }
                    Some(Err(e)) => {
                        ui.colored_label(RED, e);
                    }
                    None => {}
                }
            });
        }
        if let Some(i) = remove {
            self.enc.keys.remove(i);
        }
        if ui.button("Add public key…").clicked()
            && let Some(p) = self
                .key_dialog()
                .add_filter("Public key", &["pub"])
                .pick_file()
        {
            self.load_key(p);
        }
        if !self.enc.keys.is_empty() {
            ui.weak("Check each fingerprint with the key's owner (by phone, in person).");
        }
    }

    fn encrypt_ready(&self) -> Result<(), &'static str> {
        if self.enc.input.is_none() {
            return Err("Choose what to encrypt.");
        }
        if self.enc.output.path().is_none() {
            return Err("Choose where to save the result.");
        }
        if self.enc.mode == EncryptMode::Keys {
            if self.enc.keys.is_empty() {
                return Err("Add at least one public key.");
            }
            for k in &self.enc.keys {
                match self.keyinfo.get(k) {
                    Some(Ok(i)) if i.kind != KeyKind::Signing && !i.expired => {}
                    _ => return Err("Fix or remove the key marked in red."),
                }
            }
        }
        Ok(())
    }

    fn decrypt_form(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("File to decrypt").strong());
        drop_zone(ui, |ui| {
            ui.horizontal(|ui| {
                match &self.dec.input {
                    Some(p) => ui.monospace(p.display().to_string()),
                    None => ui.weak("Drop an encrypted file here, or choose one"),
                };
                if ui.button("Choose…").clicked()
                    && let Some(p) = rfd::FileDialog::new().pick_file()
                {
                    self.set_decrypt_input(p);
                }
            });
        });
        ui.add_space(8.0);

        ui.label(RichText::new("Decrypt with").strong());
        ui.horizontal(|ui| {
            ui.radio_value(&mut self.dec.mode, DecryptMode::Key, "My secret key");
            ui.radio_value(&mut self.dec.mode, DecryptMode::Passphrase, "A passphrase");
        });
        match self.dec.mode {
            DecryptMode::Key => {
                ui.horizontal(|ui| {
                    match &self.dec.key {
                        Some(p) => ui.monospace(p.display().to_string()),
                        None => ui.weak("Choose your secret key (.sec)"),
                    };
                    if ui.button("Choose…").clicked()
                        && let Some(p) = self
                            .key_dialog()
                            .add_filter("Secret key", &["sec"])
                            .pick_file()
                    {
                        self.dec.key = Some(p);
                    }
                });
            }
            DecryptMode::Passphrase => {
                ui.weak("You will be asked for the passphrase.");
            }
        }
        ui.add_space(8.0);

        ui.label(RichText::new("Save as").strong());
        path_field(
            ui,
            &mut self.dec.output,
            "Where to save the decrypted file or folder",
        );
        ui.weak("For an encrypted folder this is the new folder to unpack it into.");
        ui.add_space(8.0);
    }

    fn decrypt_ready(&self) -> Result<(), &'static str> {
        if self.dec.input.is_none() {
            return Err("Choose the file to decrypt.");
        }
        if self.dec.mode == DecryptMode::Key && self.dec.key.is_none() {
            return Err("Choose your secret key.");
        }
        if self.dec.output.path().is_none() {
            return Err("Choose where to save the result.");
        }
        Ok(())
    }

    // ---------- sign and check ----------

    /// The keys in the key folder that can be offered for signing (our own
    /// signing keys) or for checking (any signing public key).
    fn signing_keys(&self, secret: bool) -> Vec<(String, PathBuf)> {
        self.keys
            .entries
            .iter()
            .filter_map(|e| {
                if secret {
                    let p = e.secret.as_ref()?;
                    matches!(&e.secret_info, Some(Ok(s)) if s.kind == KeyKind::Signing)
                        .then(|| (e.name.clone(), p.clone()))
                } else {
                    let p = e.public.as_ref()?;
                    matches!(&e.info, Some(Ok(i)) if i.kind == KeyKind::Signing).then(|| {
                        let who = if e.is_mine() { " (yours)" } else { "" };
                        (format!("{}{who}", e.name), p.clone())
                    })
                }
            })
            .collect()
    }

    fn secret_info(&mut self, p: &Path) -> &Result<api::SecretKeyInfo, String> {
        self.secretinfo
            .entry(p.to_path_buf())
            .or_insert_with(|| api::secret_key_info(p).map_err(|e| e.to_string()))
    }

    fn public_info(&mut self, p: &Path) -> &Result<api::KeyInfo, String> {
        self.keyinfo
            .entry(p.to_path_buf())
            .or_insert_with(|| api::key_info(p).map_err(|e| e.to_string()))
    }

    fn sign_form(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.radio_value(&mut self.sign.mode, SignMode::Sign, "Sign a file");
            ui.radio_value(&mut self.sign.mode, SignMode::Check, "Check a signature");
        });
        ui.add_space(6.0);
        match self.sign.mode {
            SignMode::Sign => self.sign_side(ui),
            SignMode::Check => self.check_side(ui),
        }
    }

    fn sign_side(&mut self, ui: &mut egui::Ui) {
        ui.weak(
            "A signature shows that a file came from you and has not been changed. It does \
             not hide what is in the file.",
        );
        ui.add_space(6.0);
        ui.label(RichText::new("File to sign").strong());
        drop_zone(ui, |ui| {
            ui.horizontal(|ui| {
                match &self.sign.sign_input {
                    Some(p) => ui.monospace(p.display().to_string()),
                    None => ui.weak("Drop a file here, or choose one"),
                };
                if ui.button("Choose…").clicked()
                    && let Some(p) = rfd::FileDialog::new().pick_file()
                {
                    self.set_sign_input(p);
                }
            });
        });
        ui.add_space(8.0);

        ui.label(RichText::new("Sign with").strong());
        let options = self.signing_keys(true);
        let dialog = self.key_dialog().add_filter("Secret key", &["sec"]);
        key_picker(
            ui,
            "sign_key",
            &mut self.sign.sign_key,
            &options,
            dialog,
            "Choose your signing key",
        );
        match self.sign.sign_key.clone() {
            Some(p) => match self.secret_info(&p).clone() {
                Err(e) => {
                    ui.colored_label(RED, e);
                }
                Ok(i) if i.kind != KeyKind::Signing => {
                    ui.colored_label(
                        RED,
                        "That is an encryption key. A signature needs a signing key: make one \
                         on the Keys tab.",
                    );
                }
                Ok(i) if i.encrypted => {
                    ui.weak("You will be asked for its passphrase.");
                }
                Ok(_) => {}
            },
            None if options.is_empty() => {
                ui.weak("You have no signing key yet. Make one on the Keys tab (type: Signing).");
            }
            None => {}
        }
        ui.add_space(8.0);

        ui.label(RichText::new("Save the signature as").strong());
        path_field(
            ui,
            &mut self.sign.sign_output,
            "Where to save the signature (.sig)",
        );
        ui.weak("Send the signature together with the file.");
        ui.add_space(8.0);
    }

    fn check_side(&mut self, ui: &mut egui::Ui) {
        ui.weak(
            "Checks that a file is exactly what the owner of a signing key signed. Nothing is \
             changed or written.",
        );
        ui.add_space(6.0);
        ui.label(RichText::new("File to check").strong());
        drop_zone(ui, |ui| {
            ui.horizontal(|ui| {
                match &self.sign.check_input {
                    Some(p) => ui.monospace(p.display().to_string()),
                    None => ui.weak("Drop the file here (or its .sig), or choose one"),
                };
                if ui.button("Choose…").clicked()
                    && let Some(p) = rfd::FileDialog::new().pick_file()
                {
                    self.set_check_input(p);
                }
            });
        });
        ui.add_space(8.0);

        ui.label(RichText::new("Signature").strong());
        ui.horizontal(|ui| {
            match &self.sign.check_signature {
                Some(p) => ui.monospace(p.display().to_string()),
                None => ui.weak("Choose the signature file (.sig)"),
            };
            if ui.button("Choose…").clicked()
                && let Some(p) = rfd::FileDialog::new()
                    .add_filter("Signature", &["sig"])
                    .add_filter("Any file", &["*"])
                    .pick_file()
            {
                self.sign.check_signature = Some(p);
            }
        });
        ui.add_space(8.0);

        ui.label(RichText::new("Signed by").strong());
        let options = self.signing_keys(false);
        let dialog = self.key_dialog().add_filter("Public key", &["pub"]);
        key_picker(
            ui,
            "check_key",
            &mut self.sign.check_key,
            &options,
            dialog,
            "Choose the signer's public key",
        );
        match self.sign.check_key.clone() {
            Some(p) => match self.public_info(&p).clone() {
                Err(e) => {
                    ui.colored_label(RED, e);
                }
                Ok(i) if i.kind != KeyKind::Signing => {
                    ui.colored_label(
                        RED,
                        "That is an encryption key. Signatures are checked with the signer's \
                         signing public key.",
                    );
                }
                Ok(i) => {
                    ui.monospace(fingerprint_lines(&i.fingerprint));
                    if let Some(c) = &i.comment {
                        ui.label(c);
                    }
                    ui.weak(
                        "A good signature only shows that this key signed the file. To know it \
                         is the person you think, compare this fingerprint with theirs (by \
                         phone or in person).",
                    );
                }
            },
            None if options.is_empty() => {
                ui.weak(
                    "No signing public key in your key folder yet. Choose a file, or add the \
                     signer's key on the Keys tab.",
                );
            }
            None => {}
        }
        ui.add_space(8.0);
    }

    fn sign_ready(&self) -> Result<(), &'static str> {
        let s = &self.sign;
        if s.sign_input.is_none() {
            return Err("Choose the file to sign.");
        }
        let Some(key) = &s.sign_key else {
            return Err("Choose your signing key.");
        };
        match self.secretinfo.get(key) {
            Some(Ok(i)) if i.kind == KeyKind::Signing => {}
            Some(_) => return Err("Choose a signing key."),
            None => return Err("Choose your signing key."),
        }
        if s.sign_output.path().is_none() {
            return Err("Choose where to save the signature.");
        }
        Ok(())
    }

    fn check_ready(&self) -> Result<(), &'static str> {
        let s = &self.sign;
        if s.check_input.is_none() {
            return Err("Choose the file to check.");
        }
        if s.check_signature.is_none() {
            return Err("Choose the signature file.");
        }
        let Some(key) = &s.check_key else {
            return Err("Choose the signer's public key.");
        };
        match self.keyinfo.get(key) {
            Some(Ok(i)) if i.kind == KeyKind::Signing => Ok(()),
            Some(_) => Err("Choose a signing public key."),
            None => Err("Choose the signer's public key."),
        }
    }

    /// A file dialog that opens in the key folder, if there is one.
    fn key_dialog(&self) -> rfd::FileDialog {
        let d = rfd::FileDialog::new();
        if self.keys.dir.is_dir() {
            d.set_directory(&self.keys.dir)
        } else {
            d
        }
    }

    // ---------- the key list ----------

    fn keys_tab(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Key folder").strong());
        ui.monospace(self.keys.dir.display().to_string());
        ui.horizontal(|ui| {
            if ui.button("Change…").clicked()
                && let Some(p) = rfd::FileDialog::new().pick_folder()
            {
                self.keys.choose_folder(p);
            }
            if ui.button("Refresh").clicked() {
                self.keys.needs_scan = true;
            }
            if self.keys.dir != keys::default_key_dir()
                && ui.button("Use the default folder").clicked()
            {
                self.keys.choose_folder(keys::default_key_dir());
            }
        });
        if let Some(note) = &self.keys.folder_note {
            ui.colored_label(AMBER, note);
        }
        if let Some(e) = &self.keys.scan_error {
            ui.colored_label(RED, e);
        }
        ui.add_space(6.0);

        let mut action = None;
        let (mine, others): (Vec<&Entry>, Vec<&Entry>) =
            self.keys.entries.iter().partition(|e| e.is_mine());
        ui.label(RichText::new(format!("Your keys ({})", mine.len())).strong());
        if mine.is_empty() {
            ui.weak("You have no keys in this folder yet. Create one below.");
        }
        for e in &mine {
            key_card(ui, e, &mut action);
        }
        ui.add_space(6.0);
        ui.label(RichText::new(format!("Public keys of others ({})", others.len())).strong());
        if others.is_empty() {
            ui.weak("Add the public key (.pub) that someone sent you, and it shows up here.");
        }
        if ui.button("Add a public key…").clicked()
            && let Some(src) = rfd::FileDialog::new()
                .set_title("Choose the public key you were sent")
                .add_filter("Public key", &["pub"])
                .add_filter("Any file", &["*"])
                .pick_file()
        {
            self.keys.added = Some(match keys::import_public(&self.keys.dir, &src) {
                Ok(got) => {
                    self.keys.needs_scan = true;
                    Ok(format!(
                        "Added “{}”. Check its fingerprint with its owner before you trust it: {}",
                        got.name,
                        fingerprint_lines(&got.fingerprint).replace('\n', "")
                    ))
                }
                Err(e) => Err(e),
            });
        }
        match &self.keys.added {
            Some(Ok(m)) => {
                ui.colored_label(GREEN, m);
            }
            Some(Err(e)) => {
                ui.colored_label(RED, e);
            }
            None => {}
        }
        for e in &others {
            key_card(ui, e, &mut action);
        }
        ui.add_space(6.0);
        self.new_key_form(ui);

        match action {
            Some(KeyAction::Copy(text)) => ui.ctx().copy_text(text),
            Some(KeyAction::Passphrase(key)) => {
                let job = PassphraseJob { key, remove: false };
                self.launch(
                    &ui.ctx().clone(),
                    Op::Passphrase(job),
                    "Changing passphrase",
                );
            }
            Some(KeyAction::RemovePassphrase(key)) => self.confirm_remove = Some(key),
            Some(KeyAction::EncryptTo(p)) => {
                self.load_key(p);
                self.enc.mode = EncryptMode::Keys;
                self.tab = Tab::Encrypt;
            }
            Some(KeyAction::DecryptWith(p)) => {
                self.dec.key = Some(p);
                self.dec.mode = DecryptMode::Key;
                self.tab = Tab::Decrypt;
            }
            None => {}
        }
    }

    fn new_key_form(&mut self, ui: &mut egui::Ui) {
        egui::CollapsingHeader::new(RichText::new("Create a new key").strong())
            .default_open(self.keys.entries.is_empty())
            .show(ui, |ui| {
                egui::Grid::new("new_key")
                    .num_columns(2)
                    .spacing([12.0, 6.0])
                    .show(ui, |ui| {
                        ui.label("Name");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.keys.name)
                                .hint_text("for example: alice")
                                .desired_width(240.0),
                        );
                        ui.end_row();

                        ui.label("Type");
                        ui.horizontal(|ui| {
                            ui.radio_value(&mut self.keys.kind, KeyKind::Hybrid, "Encryption");
                            ui.radio_value(&mut self.keys.kind, KeyKind::Signing, "Signing");
                        });
                        ui.end_row();

                        ui.label("Comment");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.keys.comment)
                                .hint_text("optional, for example your name or e-mail")
                                .char_limit(200)
                                .desired_width(360.0),
                        );
                        ui.end_row();

                        ui.label("Expires");
                        egui::ComboBox::from_id_salt("expiry")
                            .selected_text(EXPIRY_CHOICES[self.keys.expiry].0)
                            .show_ui(ui, |ui| {
                                for (i, (label, _)) in EXPIRY_CHOICES.iter().enumerate() {
                                    ui.selectable_value(&mut self.keys.expiry, i, *label);
                                }
                            });
                        ui.end_row();
                    });
                let name_ok = keys::check_name(&self.keys.dir, &self.keys.name);
                match &name_ok {
                    Err(why) if !self.keys.name.trim().is_empty() => {
                        ui.colored_label(RED, why);
                    }
                    Ok(()) => {
                        let n = self.keys.name.trim();
                        ui.weak(format!("Makes {n}.pub (to share) and {n}.sec (secret)."));
                    }
                    Err(_) => {}
                }
                if self.keys.kind == KeyKind::Signing {
                    ui.weak("A signing key proves who wrote a file. It cannot encrypt or decrypt.");
                }
                ui.weak("The comment is shown to people who add your public key.");
                ui.checkbox(
                    &mut self.keys.protect,
                    "Protect the secret key with a passphrase (recommended)",
                );
                if !self.keys.protect {
                    ui.colored_label(
                        AMBER,
                        "Without a passphrase, anyone who gets the .sec file can read your files.",
                    );
                }
                ui.add_space(4.0);
                let go = ui
                    .horizontal(|ui| {
                        let go = ui.add_enabled(name_ok.is_ok(), egui::Button::new("Create key"));
                        if name_ok.is_err() {
                            ui.weak(if self.keys.name.trim().is_empty() {
                                "Give the key a name."
                            } else {
                                "Fix the name first."
                            });
                        }
                        go
                    })
                    .inner;
                if go.clicked() {
                    let comment = self.keys.comment.trim();
                    let job = KeygenJob {
                        dir: self.keys.dir.clone(),
                        name: self.keys.name.trim().to_string(),
                        kind: self.keys.kind,
                        protect: self.keys.protect,
                        comment: (!comment.is_empty()).then(|| comment.to_string()),
                        expires: EXPIRY_CHOICES[self.keys.expiry].1.map(str::to_string),
                    };
                    self.launch(&ui.ctx().clone(), Op::Keygen(job), "Creating key");
                }
            });
    }

    // ---------- start button, status, dialogs ----------

    fn action_row(&mut self, ui: &mut egui::Ui) {
        let (ready, label) = match self.tab {
            Tab::Encrypt => (self.encrypt_ready(), "Encrypt"),
            Tab::Decrypt => (self.decrypt_ready(), "Decrypt"),
            Tab::Sign => match self.sign.mode {
                SignMode::Sign => (self.sign_ready(), "Sign"),
                SignMode::Check => (self.check_ready(), "Check signature"),
            },
            Tab::Keys | Tab::Help => return,
        };
        ui.horizontal(|ui| {
            let go = ui.add_enabled(ready.is_ok(), egui::Button::new(label));
            if let Err(why) = ready {
                ui.weak(why);
            }
            if go.clicked() {
                self.begin(ui.ctx());
            }
        });
    }

    fn begin(&mut self, ctx: &egui::Context) {
        match self.tab {
            Tab::Keys | Tab::Help => {}
            Tab::Sign => match self.sign.mode {
                SignMode::Sign => {
                    let (Some(input), Some(key), Some(output)) = (
                        self.sign.sign_input.clone(),
                        self.sign.sign_key.clone(),
                        self.sign.sign_output.path(),
                    ) else {
                        return;
                    };
                    let op = Op::Sign(SignJob {
                        key,
                        input,
                        output: output.clone(),
                    });
                    self.start(ctx, op, output, "Signing");
                }
                SignMode::Check => {
                    let (Some(input), Some(signature), Some(key)) = (
                        self.sign.check_input.clone(),
                        self.sign.check_signature.clone(),
                        self.sign.check_key.clone(),
                    ) else {
                        return;
                    };
                    let op = Op::Verify(VerifyJob {
                        key,
                        signature,
                        input,
                    });
                    self.launch(ctx, op, "Checking signature");
                }
            },
            Tab::Encrypt => {
                let (Some(input), Some(output)) = (self.enc.input.clone(), self.enc.output.path())
                else {
                    return;
                };
                let to = match self.enc.mode {
                    EncryptMode::Keys => Target::Keys(self.enc.keys.clone()),
                    EncryptMode::Passphrase => Target::Passphrase,
                };
                let op = Op::Encrypt(EncryptJob {
                    to,
                    input,
                    output: output.clone(),
                    armor: self.enc.armor,
                });
                self.start(ctx, op, output, "Encrypting");
            }
            Tab::Decrypt => {
                let (Some(input), Some(output)) = (self.dec.input.clone(), self.dec.output.path())
                else {
                    return;
                };
                let key = match self.dec.mode {
                    DecryptMode::Key => self.dec.key.clone(),
                    DecryptMode::Passphrase => None,
                };
                let op = Op::Decrypt(DecryptJob {
                    key,
                    input,
                    output: output.clone(),
                });
                self.start(ctx, op, output, "Decrypting");
            }
        }
    }

    fn status(&mut self, ui: &mut egui::Ui) {
        match &self.phase {
            Phase::Idle => {}
            Phase::Running {
                progress,
                what,
                handle,
            } => {
                ui.label(RichText::new(*what).strong());
                match progress {
                    Some(Progress {
                        done,
                        total: Some(t),
                    }) if *t > 0 => {
                        let frac = (*done as f32 / *t as f32).clamp(0.0, 1.0);
                        ui.add(egui::ProgressBar::new(frac).show_percentage().text(format!(
                            "{} of {}",
                            human(*done),
                            human(*t)
                        )));
                    }
                    Some(Progress { done, .. }) => {
                        ui.add(egui::ProgressBar::new(0.0).animate(true).text(human(*done)));
                    }
                    None => {
                        ui.add(egui::ProgressBar::new(0.0).animate(true));
                    }
                }
                if ui.button("Cancel").clicked() {
                    handle.cancel();
                }
            }
            Phase::Finished { outcome, what } => {
                match &outcome.result {
                    Ok(Summary::Encrypted(r)) => {
                        let to = match (r.passphrase, r.recipients) {
                            (true, _) => "a passphrase".to_string(),
                            (false, 1) => "1 public key".to_string(),
                            (false, n) => format!("{n} public keys"),
                        };
                        let what = if r.folder { "Folder" } else { "File" };
                        let at = r.output.as_deref().map(|p| p.display().to_string());
                        ui.colored_label(
                            GREEN,
                            format!("{what} encrypted to {to}: {}", at.unwrap_or_default()),
                        );
                    }
                    Ok(Summary::PassphraseChanged(r)) => {
                        let name = file_name(&r.key);
                        if r.encrypted {
                            ui.colored_label(
                                GREEN,
                                format!("The passphrase of “{name}” is changed."),
                            );
                        } else {
                            ui.colored_label(
                                AMBER,
                                format!("“{name}” no longer has a passphrase. Anyone who gets the file can use it."),
                            );
                        }
                    }
                    Ok(Summary::KeyCreated(r)) => {
                        let name = r
                            .public_key
                            .file_stem()
                            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
                        ui.colored_label(
                            GREEN,
                            format!("Key “{name}” created. It is listed above."),
                        );
                    }
                    Ok(Summary::Signed(r)) => {
                        let at = r.output.as_deref().map(|p| p.display().to_string());
                        ui.colored_label(
                            GREEN,
                            format!("Signature saved: {}", at.unwrap_or_default()),
                        );
                        ui.weak(
                            "Send it together with the file. The other person checks it with the \
                             public key (.pub) of your signing key, and should compare its \
                             fingerprint with you first.",
                        );
                    }
                    Ok(Summary::Verified(r)) => {
                        ui.colored_label(
                            GREEN,
                            "Good signature: the file is exactly as the key's owner signed it.",
                        );
                        ui.monospace(fingerprint_lines(&r.signer));
                        let known =
                            self.keys.entries.iter().find(
                                |e| matches!(&e.info, Some(Ok(i)) if i.fingerprint == r.signer),
                            );
                        match known {
                            Some(e) => ui
                                .label(format!("That is the key “{}” in your key folder.", e.name)),
                            None => ui.weak("That key is not in your key folder."),
                        };
                        ui.weak("This shows who holds that key, not who they are: compare the fingerprint with its owner.");
                    }
                    Ok(Summary::BadSignature) => {
                        ui.colored_label(
                            RED,
                            RichText::new("BAD SIGNATURE. Do not trust this file.").strong(),
                        );
                        ui.weak(
                            "The file was changed after it was signed, or this signature was made \
                             by a different key, or it belongs to another file.",
                        );
                    }
                    Ok(Summary::Decrypted(r)) => {
                        let at = r.output.as_deref().map(|p| p.display().to_string());
                        ui.colored_label(
                            GREEN,
                            format!(
                                "{} decrypted to {}",
                                if r.folder { "Folder" } else { "File" },
                                at.unwrap_or_default()
                            ),
                        );
                        if let Some(fp) = &r.signer {
                            ui.colored_label(
                                AMBER,
                                "This file was signed, and the signature is valid.",
                            );
                            ui.monospace(fingerprint_lines(fp));
                            ui.weak("Nobody has checked who that is: compare it with the sender's fingerprint.");
                        }
                    }
                    Err(_) if outcome.cancelled && *what == "Checking signature" => {
                        ui.colored_label(AMBER, "Checking cancelled. No result.");
                    }
                    Err(_) if outcome.cancelled => {
                        ui.colored_label(AMBER, format!("{what} cancelled. Nothing was written."));
                    }
                    Err(e) => {
                        ui.colored_label(RED, format!("{what} failed: {e}"));
                    }
                }
                for n in &outcome.notices {
                    match n {
                        Notice::Warning(t) => ui.colored_label(AMBER, format!("Warning: {t}")),
                        Notice::Note(t) => ui.weak(t),
                    };
                }
                if ui.button("Clear").clicked() {
                    self.phase = Phase::Idle;
                }
            }
        }
    }

    fn show_confirm(&mut self, ctx: &egui::Context) {
        let Some((_, output, _)) = &self.confirm else {
            return;
        };
        let name = file_name(output);
        let mut choice = None;
        let modal = egui::Modal::new(egui::Id::unique("confirm")).show(ctx, |ui| {
            ui.set_width(340.0);
            ui.heading("Replace existing file?");
            ui.label(format!(
                "“{name}” already exists. Its contents will be lost."
            ));
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("Replace").clicked() {
                    choice = Some(true);
                }
                if ui.button("Cancel").clicked() {
                    choice = Some(false);
                }
            });
        });
        if modal.should_close() {
            choice = Some(false);
        }
        match choice {
            Some(true) => {
                if let Some((op, _, what)) = self.confirm.take() {
                    self.launch(ctx, op, what);
                }
            }
            Some(false) => self.confirm = None,
            None => {}
        }
    }

    fn show_confirm_remove(&mut self, ctx: &egui::Context) {
        let Some(key) = &self.confirm_remove else {
            return;
        };
        let name = file_name(key);
        let mut choice = None;
        let modal = egui::Modal::new(egui::Id::unique("confirm_remove")).show(ctx, |ui| {
            ui.set_width(360.0);
            ui.heading("Remove the passphrase?");
            ui.label(format!(
                "“{name}” will be stored without a passphrase. Anyone who gets the file, or a \
                 backup of it, can read everything encrypted to you."
            ));
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("Cancel").clicked() {
                    choice = Some(false);
                }
                if ui
                    .button(RichText::new("Remove passphrase").color(RED))
                    .clicked()
                {
                    choice = Some(true);
                }
            });
        });
        if modal.should_close() {
            choice = Some(false);
        }
        match choice {
            Some(true) => {
                if let Some(key) = self.confirm_remove.take() {
                    let job = PassphraseJob { key, remove: true };
                    self.launch(ctx, Op::Passphrase(job), "Removing passphrase");
                }
            }
            Some(false) => self.confirm_remove = None,
            None => {}
        }
    }

    fn show_ask(&mut self, ctx: &egui::Context) {
        let Some(d) = &mut self.ask else {
            return;
        };
        let confirm = d.req.purpose == Purpose::NewPassphrase;
        let for_key = matches!(
            &self.phase,
            Phase::Running { what, .. } if what.contains("passphrase") || *what == "Creating key"
        );
        let (title, hint) = match (d.req.purpose, for_key) {
            (Purpose::UnlockKey, true) => (
                "Current passphrase",
                "The passphrase this secret key has now.",
            ),
            (Purpose::UnlockKey, false) => {
                ("Unlock your key", "The passphrase of your secret key.")
            }
            (Purpose::FilePassphrase, _) => {
                ("Passphrase", "The passphrase this file was encrypted with.")
            }
            (Purpose::NewPassphrase, true) => (
                "New passphrase for the key",
                "At least 12 characters. If you forget it, the key cannot be used: files \
                 encrypted to it cannot be opened.",
            ),
            (Purpose::NewPassphrase, false) => (
                "Choose a passphrase",
                "At least 12 characters. Anyone who knows it can decrypt, and if it is lost the \
                 file cannot be recovered.",
            ),
        };
        let (mut submit, mut cancel) = (false, false);
        let modal = egui::Modal::new(egui::Id::unique("ask")).show(ctx, |ui| {
            ui.set_width(360.0);
            ui.heading(title);
            ui.label(hint);
            ui.add_space(6.0);
            let enter = |r: &egui::Response, ui: &egui::Ui| {
                r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))
            };
            let first = ui.add(
                egui::TextEdit::singleline(&mut *d.first)
                    .password(true)
                    .hint_text("Passphrase")
                    .desired_width(f32::INFINITY),
            );
            if d.just_opened {
                first.request_focus();
                d.just_opened = false;
            }
            submit |= enter(&first, ui);
            if confirm {
                let again = ui.add(
                    egui::TextEdit::singleline(&mut *d.second)
                        .password(true)
                        .hint_text("Repeat passphrase")
                        .desired_width(f32::INFINITY),
                );
                submit |= enter(&again, ui);
            }
            if let Some(e) = &d.error {
                ui.colored_label(RED, e);
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.button("OK").clicked() {
                    submit = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
        });
        cancel |= modal.should_close();

        if submit && !cancel {
            let problem = if confirm {
                if *d.first != *d.second {
                    Some("The passphrases do not match.".to_string())
                } else {
                    pqc::check_new_passphrase(&d.first)
                        .err()
                        .map(|e| e.to_string())
                }
            } else if d.first.is_empty() {
                Some("Enter the passphrase.".to_string())
            } else {
                None
            };
            match problem {
                Some(p) => d.error = Some(p),
                None => {
                    let pass = Zeroizing::new(std::mem::take(&mut *d.first));
                    d.second.zeroize();
                    let d = self.ask.take().expect("dialog is open");
                    let _ = d.req.reply.send(Some(pass));
                }
            }
        } else if cancel {
            let d = self.ask.take().expect("dialog is open");
            let _ = d.req.reply.send(None);
        }
    }
}

/// A key chosen from a list of the keys in the key folder, or from any file.
fn key_picker(
    ui: &mut egui::Ui,
    id: &str,
    chosen: &mut Option<PathBuf>,
    options: &[(String, PathBuf)],
    dialog: rfd::FileDialog,
    hint: &str,
) {
    ui.horizontal(|ui| {
        let shown = match chosen.as_ref() {
            Some(p) => options
                .iter()
                .find(|(_, q)| q == p)
                .map_or_else(|| file_name(p), |(name, _)| name.clone()),
            None => hint.to_string(),
        };
        egui::ComboBox::from_id_salt(id)
            .selected_text(shown)
            .width(240.0)
            .show_ui(ui, |ui| {
                for (name, p) in options {
                    if ui
                        .selectable_label(chosen.as_ref() == Some(p), name)
                        .clicked()
                    {
                        *chosen = Some(p.clone());
                    }
                }
                if options.is_empty() {
                    ui.weak("None in your key folder");
                }
            });
        if ui.button("Other file…").clicked()
            && let Some(p) = dialog.pick_file()
        {
            *chosen = Some(p);
        }
    });
}

/// A fingerprint on two lines of four groups: it fits any window width, and is
/// easier to compare by eye or read aloud. Joining the lines gives it back.
fn fingerprint_lines(fp: &str) -> String {
    let groups: Vec<&str> = fp.split('-').collect();
    if groups.len() <= 4 {
        return fp.to_string();
    }
    let (first, second) = groups.split_at(4);
    format!("{}-\n{}", first.join("-"), second.join("-"))
}

/// One key: its fingerprint, dates, and what can be done with it.
fn key_card(ui: &mut egui::Ui, e: &Entry, action: &mut Option<KeyAction>) {
    ui.group(|ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(RichText::new(&e.name).strong());
            if let Some(Ok(k)) = &e.info {
                ui.weak(match k.kind {
                    KeyKind::Hybrid => "encryption key",
                    KeyKind::MlKemOnly => "encryption key (legacy ML-KEM only)",
                    KeyKind::Signing => "signing key",
                });
            }
        });
        let expired = match &e.info {
            Some(Ok(k)) => {
                ui.horizontal(|ui| {
                    ui.monospace(fingerprint_lines(&k.fingerprint));
                    if ui.small_button("Copy").clicked() {
                        *action = Some(KeyAction::Copy(k.fingerprint.clone()));
                    }
                });
                if let Some(c) = &k.comment {
                    ui.label(c);
                }
                let mut dates = Vec::new();
                if let Some(c) = &k.created {
                    dates.push(format!("created {c}"));
                }
                match (&k.expires, k.days_left) {
                    (Some(on), _) if k.expired => {
                        ui.colored_label(RED, format!("Expired on {on}."));
                    }
                    (Some(on), Some(left)) if left <= 30 => {
                        ui.colored_label(AMBER, format!("Expires {on} (in {left} days)."));
                    }
                    (Some(on), _) => dates.push(format!("expires {on}")),
                    _ => {}
                }
                if !dates.is_empty() {
                    ui.weak(dates.join(" · "));
                }
                k.expired
            }
            Some(Err(err)) => {
                ui.colored_label(RED, err);
                false
            }
            None => {
                ui.weak("There is no .pub file for this key.");
                false
            }
        };
        let signing = |k: Option<&Result<api::KeyInfo, String>>| {
            matches!(k, Some(Ok(i)) if i.kind == KeyKind::Signing)
        };
        match &e.secret_info {
            Some(Ok(s)) if s.encrypted => {
                ui.horizontal_wrapped(|ui| {
                    ui.weak("The secret key is protected by a passphrase.");
                    if let Some(p) = &e.secret {
                        if ui.small_button("Change passphrase…").clicked() {
                            *action = Some(KeyAction::Passphrase(p.clone()));
                        }
                        if ui.small_button("Remove passphrase…").clicked() {
                            *action = Some(KeyAction::RemovePassphrase(p.clone()));
                        }
                    }
                });
            }
            Some(Ok(_)) => {
                ui.horizontal(|ui| {
                    ui.colored_label(AMBER, "The secret key is NOT protected by a passphrase.");
                    if let Some(p) = &e.secret
                        && ui.small_button("Add a passphrase…").clicked()
                    {
                        *action = Some(KeyAction::Passphrase(p.clone()));
                    }
                });
            }
            Some(Err(err)) => {
                ui.colored_label(RED, err);
            }
            None => {}
        }
        ui.horizontal(|ui| {
            let can_encrypt = matches!(&e.info, Some(Ok(i)) if i.kind != KeyKind::Signing);
            if let (Some(p), true) = (&e.public, can_encrypt)
                && ui
                    .add_enabled(!expired, egui::Button::new("Encrypt to this key"))
                    .clicked()
            {
                *action = Some(KeyAction::EncryptTo(p.clone()));
            }
            if let Some(p) = &e.secret
                && !signing(e.info.as_ref())
                && matches!(&e.secret_info, Some(Ok(s)) if s.kind != KeyKind::Signing)
                && ui.button("Use to decrypt").clicked()
            {
                *action = Some(KeyAction::DecryptWith(p.clone()));
            }
        });
        if e.is_mine() && e.public.is_some() {
            ui.weak(
                "Share the .pub file. Never share the .sec file, and back it up: if it is lost, \
                 files encrypted to you cannot be opened.",
            );
        }
    });
}

/// A framed area for choosing an input: a dashed outline that lights up while
/// a file is dragged over the window, so it is clear that dropping works.
fn drop_zone<R>(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui) -> R) -> R {
    let hovering = ui.ctx().input(|i| !i.raw.hovered_files.is_empty());
    let accent = ui.visuals().selection.bg_fill;
    let (stroke_color, fill) = if hovering {
        (accent, accent.gamma_multiply(0.3))
    } else {
        (
            ui.visuals().text_color().gamma_multiply(0.35),
            Color32::TRANSPARENT,
        )
    };
    let framed = egui::Frame::new()
        .fill(fill)
        .corner_radius(6)
        .inner_margin(egui::Margin::same(10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui)
        });
    let r = framed.response.rect;
    let outline = [
        r.left_top(),
        r.right_top(),
        r.right_bottom(),
        r.left_bottom(),
        r.left_top(),
    ];
    let width = if hovering { 2.0 } else { 1.0 };
    ui.painter().extend(egui::Shape::dashed_line(
        &outline,
        egui::Stroke::new(width, stroke_color),
        6.0,
        4.0,
    ));
    framed.inner
}

/// A path text box with a "Browse…" button.
fn path_field(ui: &mut egui::Ui, field: &mut PathField, hint: &str) {
    ui.horizontal(|ui| {
        let r = ui.add(
            egui::TextEdit::singleline(&mut field.text)
                .hint_text(hint)
                .desired_width(360.0),
        );
        if r.changed() {
            field.touched = true;
        }
        if ui.button("Browse…").clicked()
            && let Some(p) = rfd::FileDialog::new().save_file()
        {
            field.text = p.display().to_string();
            field.touched = true;
        }
    });
}

/// The toolkit's default theme draws unselected radio buttons and checkboxes
/// as pale circles on a pale background; give controls a visible outline.
pub fn style(ctx: &egui::Context) {
    ctx.all_styles_mut(|style| {
        let outline = style.visuals.text_color().gamma_multiply(0.45);
        style.visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, outline);
    });
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.poll(&ctx);
        self.handle_drops(&ctx);
        if self.keys.needs_scan {
            self.keys.rescan();
        }

        // The status area is pinned to the bottom, so it stays in view while a
        // long page (the key list, the help) scrolls above it.
        if !matches!(self.phase, Phase::Idle) {
            egui::Panel::bottom("status").show(ui, |ui| {
                ui.add_space(4.0);
                self.status(ui);
                ui.add_space(4.0);
            });
        }
        egui::CentralPanel::default().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading("pqc");
                ui.weak("post-quantum encryption · prototype");
            });
            ui.separator();
            let busy = self.running()
                || self.ask.is_some()
                || self.confirm.is_some()
                || self.confirm_remove.is_some();
            ui.add_enabled_ui(!busy, |ui| {
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.tab, Tab::Encrypt, "Encrypt");
                    ui.selectable_value(&mut self.tab, Tab::Decrypt, "Decrypt");
                    ui.selectable_value(&mut self.tab, Tab::Sign, "Sign");
                    ui.selectable_value(&mut self.tab, Tab::Keys, "Keys");
                    ui.selectable_value(&mut self.tab, Tab::Help, "Help");
                });
            });
            ui.separator();
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.add_enabled_ui(!busy, |ui| {
                        match self.tab {
                            Tab::Encrypt => self.encrypt_form(ui),
                            Tab::Decrypt => self.decrypt_form(ui),
                            Tab::Sign => self.sign_form(ui),
                            Tab::Keys => self.keys_tab(ui),
                            Tab::Help => crate::help::show(ui, &self.keys.dir),
                        }
                        self.action_row(ui);
                    });
                });
        });
        self.show_confirm(&ctx);
        self.show_confirm_remove(&ctx);
        self.show_ask(&ctx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signature_is_named_after_its_file() {
        assert_eq!(
            signature_name(Path::new("/a/report.pdf")),
            Path::new("/a/report.pdf.sig")
        );
        assert_eq!(signature_name(Path::new("x")), Path::new("x.sig"));
        // two files that differ only in extension get two signatures
        assert_ne!(
            signature_name(Path::new("a.txt")),
            signature_name(Path::new("a.md"))
        );
    }

    #[test]
    fn names_are_suggested_and_sizes_are_readable() {
        assert_eq!(
            encrypted_name(Path::new("/a/report.pdf"), false),
            Path::new("/a/report.pdf.enc")
        );
        assert_eq!(
            encrypted_name(Path::new("note.txt"), true),
            Path::new("note.txt.asc")
        );
        assert_eq!(
            decrypted_name(Path::new("/a/report.pdf.enc")),
            Path::new("/a/report.pdf")
        );
        assert_eq!(decrypted_name(Path::new("x.asc")), Path::new("x"));
        assert_eq!(
            decrypted_name(Path::new("mystery")),
            Path::new("mystery.decrypted")
        );
        assert_eq!(human(0), "0 B");
        assert_eq!(human(1023), "1023 B");
        assert_eq!(human(1536), "1.5 KiB");
        assert_eq!(human(5 * 1024 * 1024), "5.0 MiB");
    }

    #[test]
    fn fingerprints_are_shown_on_two_lines_and_nothing_is_lost() {
        let fp = "f0208e16-89f83c2d-6a3a0ac2-cd70e986-e28a49c5-1bf41267-ab205f5d-0aaf9541";
        let shown = fingerprint_lines(fp);
        assert_eq!(shown.lines().count(), 2);
        assert!(shown.lines().all(|l| l.len() <= 36));
        assert_eq!(shown.replace('\n', ""), fp);
        assert_eq!(fingerprint_lines("abcd-efgh"), "abcd-efgh");
        assert_eq!(fingerprint_lines(""), "");
    }

    #[test]
    fn a_typed_path_is_never_overwritten_by_suggestions() {
        let mut f = PathField::default();
        f.suggest("a.enc".into());
        assert_eq!(f.path().unwrap(), Path::new("a.enc"));
        f.touched = true;
        f.suggest("b.enc".into());
        assert_eq!(f.path().unwrap(), Path::new("a.enc"));
        f.text = "  ".into();
        assert!(f.path().is_none());
    }
}
