//! The window: two tabs (encrypt, decrypt), a status area and a passphrase
//! dialog. Everything slow happens in `job`, on a worker thread.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use eframe::egui::{self, Color32, RichText};
use pqc::api::{self, KeyKind, Notice, Progress};
use zeroize::{Zeroize, Zeroizing};

use crate::job::{
    self, AskRequest, DecryptJob, EncryptJob, Event, Handle, Op, Outcome, Purpose, Summary, Target,
};

const GREEN: Color32 = Color32::from_rgb(70, 160, 90);
const RED: Color32 = Color32::from_rgb(210, 70, 70);
const AMBER: Color32 = Color32::from_rgb(200, 150, 40);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Encrypt,
    Decrypt,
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

pub struct App {
    tab: Tab,
    enc: EncryptForm,
    dec: DecryptForm,
    /// What each chosen public key says about itself.
    keyinfo: HashMap<PathBuf, Result<api::KeyInfo, String>>,
    phase: Phase,
    ask: Option<AskDialog>,
    /// A job waiting for the person to agree to replace an existing file.
    confirm: Option<(Op, PathBuf, &'static str)>,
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
            keyinfo: HashMap::new(),
            phase: Phase::Idle,
            ask: None,
            confirm: None,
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
            _ => {}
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
                        ui.monospace(&k.fingerprint);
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
            && let Some(p) = rfd::FileDialog::new()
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
                        && let Some(p) = rfd::FileDialog::new()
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

    // ---------- start button, status, dialogs ----------

    fn action_row(&mut self, ui: &mut egui::Ui) {
        let (ready, label) = match self.tab {
            Tab::Encrypt => (self.encrypt_ready(), "Encrypt"),
            Tab::Decrypt => (self.decrypt_ready(), "Decrypt"),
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
                            ui.monospace(fp);
                            ui.weak("Nobody has checked who that is: compare it with the sender's fingerprint.");
                        }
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

    fn show_ask(&mut self, ctx: &egui::Context) {
        let Some(d) = &mut self.ask else {
            return;
        };
        let confirm = d.req.purpose == Purpose::NewPassphrase;
        let (title, hint) = match d.req.purpose {
            Purpose::UnlockKey => ("Unlock your key", "The passphrase of your secret key."),
            Purpose::FilePassphrase => {
                ("Passphrase", "The passphrase this file was encrypted with.")
            }
            Purpose::NewPassphrase => (
                "Choose a passphrase",
                "At least 12 characters. Anyone who knows it can decrypt, and if it is lost the file cannot be recovered.",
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

        egui::CentralPanel::default().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading("pqc");
                ui.weak("post-quantum encryption · prototype");
            });
            ui.separator();
            let busy = self.running() || self.ask.is_some() || self.confirm.is_some();
            ui.add_enabled_ui(!busy, |ui| {
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.tab, Tab::Encrypt, "Encrypt");
                    ui.selectable_value(&mut self.tab, Tab::Decrypt, "Decrypt");
                });
                ui.separator();
                match self.tab {
                    Tab::Encrypt => self.encrypt_form(ui),
                    Tab::Decrypt => self.decrypt_form(ui),
                }
                self.action_row(ui);
            });
            ui.separator();
            self.status(ui);
        });
        self.show_confirm(&ctx);
        self.show_ask(&ctx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
