//! The `pqc` command-line program: a thin layer over the `pqc` library that
//! parses arguments, prompts for passphrases and prints results.

use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use pqc::api::{self, Input, KeyKind, Notice, Notify, Recipients};
use zeroize::Zeroizing;

type Result<T> = pqc::Result<T>;

#[derive(Parser)]
#[command(
    name = "pqc",
    version,
    about = "Post-quantum (ML-KEM-768) file and text encryption"
)]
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

impl From<MetaArgs> for api::MetaInput {
    fn from(m: MetaArgs) -> Self {
        api::MetaInput {
            comment: m.comment,
            expires: m.expires,
        }
    }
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
    if e.downcast_ref::<pqc::BadSignature>().is_some() {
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

// ---------- passphrase prompts ----------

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
        pqc::mem::lock_string(&p);
        if repeat.is_some() {
            pqc::check_new_passphrase(&p)?;
        }
        return Ok(p);
    }
    let p = Zeroizing::new(prompt(ask, env)?);
    pqc::mem::lock_string(&p);
    if let Some(again_msg) = repeat {
        let again = Zeroizing::new(prompt(again_msg, env)?);
        pqc::mem::lock_string(&again);
        if *p != *again {
            return Err("passphrases do not match".into());
        }
        pqc::check_new_passphrase(&p)?;
    } else if p.is_empty() {
        return Err("empty passphrase".into());
    }
    Ok(p)
}

/// Passes the library's notices to the terminal (or, with `--json`, into the
/// result).
struct Printer;

impl Notify for Printer {
    fn notice(&mut self, notice: Notice) {
        match notice {
            Notice::Warning(t) => warn!("{t}"),
            Notice::Note(t) => info!("note: {t}"),
        }
    }
}

fn print_notices(notices: Vec<Notice>) {
    for n in notices {
        Printer.notice(n);
    }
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

fn info_json(i: &api::KeyInfo) -> Json {
    Json::new("info")
        .str("type", i.kind.name())
        .str("fingerprint", &i.fingerprint)
        .opt("created", i.created.as_deref())
        .opt("expires", i.expires.as_deref())
        .bool("expired", i.expired)
        .field(
            "days_left",
            i.days_left.map_or("null".into(), |d| d.to_string()),
        )
        .opt("comment", i.comment.as_deref())
}

fn print_info(i: &api::KeyInfo) {
    let kind = match i.kind {
        KeyKind::Hybrid => "encryption key (X25519 + ML-KEM-768 hybrid)",
        KeyKind::MlKemOnly => "encryption key (ML-KEM-768 only, legacy)",
        KeyKind::Signing => "signing key (ML-DSA-65)",
    };
    println!("type:        {kind}");
    println!("fingerprint: {}", i.fingerprint);
    match &i.created {
        Some(d) => println!("created:     {d}"),
        None => println!("created:     (not recorded)"),
    }
    match (&i.expires, i.days_left) {
        (Some(d), Some(left)) if i.expired => {
            println!("expires:     {d} (EXPIRED {} days ago)", -left)
        }
        (Some(d), Some(left)) => println!("expires:     {d} (in {left} days)"),
        _ => println!("expires:     never"),
    }
    if let Some(c) = &i.comment {
        println!("comment:     {c}");
    }
}

fn is_stdout(p: Option<&Path>) -> bool {
    p.is_none_or(|p| p == Path::new("-"))
}

/// The command-line program; `src/main.rs` only calls this.
fn main() {
    pqc::mem::harden();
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
            // Ask for the passphrase before creating anything.
            let pass = if no_passphrase {
                None
            } else {
                Some(passphrase(true)?)
            };
            let kind = if sign {
                KeyKind::Signing
            } else if pq_only {
                KeyKind::MlKemOnly
            } else {
                KeyKind::Hybrid
            };
            let mut notices = Vec::new();
            let r = api::keygen(
                &api::KeygenRequest {
                    name: &name,
                    kind,
                    passphrase: pass.as_deref().map(String::as_str),
                    meta: meta.into(),
                },
                &mut notices,
            )?;
            info!(
                "wrote {} (share this)\nwrote {} (keep secret!)",
                r.public_key.display(),
                r.secret_key.display()
            );
            info!("fingerprint: {}", r.fingerprint);
            print_notices(notices);
            Ok(Json::new("keygen")
                .str("type", r.kind.name())
                .path("public_key", &r.public_key)
                .path("secret_key", &r.secret_key)
                .str("fingerprint", &r.fingerprint)
                .bool("encrypted", r.encrypted)
                .opt("created", r.created.as_deref())
                .opt("expires", r.expires.as_deref())
                .opt("comment", r.comment.as_deref()))
        }
        Cmd::Sign { key, input, output } => {
            json_needs_output(output.as_deref())?;
            let ask = || passphrase(false);
            let r = api::sign(api::SignRequest {
                key: &key,
                ask: &ask,
                input,
                output,
                progress: None,
            })?;
            Ok(Json::new("sign").opt_path("signature", r.output.as_deref()))
        }
        Cmd::Verify {
            key,
            signature,
            input,
        } => {
            let r = api::verify(
                api::VerifyRequest {
                    key: &key,
                    signature: &signature,
                    input,
                    progress: None,
                },
                &mut Printer,
            )?;
            out!("signature valid");
            Ok(Json::new("verify")
                .bool("valid", true)
                .str("signer", &r.signer))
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
            if !armor && is_stdout(output.as_deref()) && io::stdout().is_terminal() {
                return Err(
                    "refusing to write binary ciphertext to a terminal; use -o FILE or redirect"
                        .into(),
                );
            }
            let ask_key = || passphrase(false);
            let ask_new = || passphrase(true);
            let shredding = input.clone();
            let r = api::encrypt(
                api::EncryptRequest {
                    to: if use_pass {
                        Recipients::Passphrase(&ask_new)
                    } else {
                        Recipients::Keys(&key)
                    },
                    input: match (text, input) {
                        (Some(t), _) => Input::Text(t),
                        (None, Some(p)) => Input::Path(p),
                        (None, None) => Input::Stdin,
                    },
                    output,
                    armor,
                    sign_with: sign_with.as_deref().map(|p| (p, &ask_key as api::Ask)),
                    allow_expired,
                    shred,
                    progress: None,
                },
                &mut Printer,
            )?;
            if r.shredded
                && let Some(p) = shredding
            {
                info!("shredded {}", p.display());
            }
            Ok(Json::new("encrypt")
                .opt_path("output", r.output.as_deref())
                .num("recipients", r.recipients as i64)
                .bool("passphrase", r.passphrase)
                .bool("signed", r.signed)
                .bool("folder", r.folder)
                .bool("armor", r.armor)
                .bool("shredded", r.shredded))
        }
        Cmd::Passwd { key, no_passphrase } => {
            let ask_old = || passphrase(false);
            let ask_new = || {
                read_passphrase(
                    "PQC_NEW_PASSPHRASE",
                    "New passphrase: ",
                    Some("Repeat new passphrase: "),
                )
            };
            let r = api::change_passphrase(
                &api::ChangePassphraseRequest {
                    key: &key,
                    ask_old: &ask_old,
                    new: if no_passphrase {
                        api::NewPassphrase::Remove
                    } else {
                        api::NewPassphrase::Ask(&ask_new)
                    },
                },
                &mut Printer,
            )?;
            info!("updated {}", key.display());
            Ok(Json::new("passwd")
                .path("key", &r.key)
                .bool("encrypted", r.encrypted))
        }
        Cmd::Pubkey {
            key,
            meta,
            created,
            output,
        } => {
            json_needs_output(output.as_deref())?;
            let ask = || passphrase(false);
            let r = api::export_public(&api::ExportRequest {
                key: &key,
                ask: &ask,
                meta: meta.into(),
                created,
                output,
            })?;
            Ok(Json::new("pubkey")
                .opt_path("output", r.output.as_deref())
                .str("fingerprint", &r.fingerprint))
        }
        Cmd::Info { key } => {
            let i = api::key_info(&key)?;
            if !ui::json() {
                print_info(&i);
            }
            Ok(info_json(&i))
        }
        Cmd::Fingerprint { key } => {
            let fp = api::fingerprint_file(&key)?;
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
            let ask = || passphrase(false);
            let r = api::decrypt(
                api::DecryptRequest {
                    key: key.as_deref(),
                    ask: &ask,
                    verify_with: verify_with.as_deref(),
                    input,
                    output,
                    progress: None,
                },
                &mut Printer,
            )?;
            report_signature(r.signer.as_deref(), r.signer_verified);
            Ok(Json::new("decrypt")
                .opt_path("output", r.output.as_deref())
                .bool("folder", r.folder)
                .bool("signed", r.signed)
                .opt("signer", r.signer.as_deref())
                .bool("signer_verified", r.signer_verified))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let bad: Box<dyn std::error::Error> = pqc::BadSignature("nope").into();
        assert!(json_error(&*bad).contains(r#""code":"invalid_signature""#));
    }
}
