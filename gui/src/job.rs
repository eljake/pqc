//! Running an operation on a worker thread, with no GUI code in it.
//!
//! The window starts a job and then polls `Handle::events`. The worker
//! reports progress, and when the library needs a passphrase it sends an
//! `Event::Ask` and waits for the window's answer, so the passphrase dialog
//! is the window's business and the library never blocks the interface.

use std::ops::ControlFlow;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::thread;

use pqc::api::{self, Input, Notice, Progress, Recipients};
use zeroize::Zeroizing;

pub enum Op {
    Encrypt(EncryptJob),
    Decrypt(DecryptJob),
    Keygen(KeygenJob),
    Passphrase(PassphraseJob),
    Sign(SignJob),
    Verify(VerifyJob),
}

/// Write a detached signature of a file.
pub struct SignJob {
    /// The signing key (`.sec`).
    pub key: PathBuf,
    pub input: PathBuf,
    /// Where the signature goes.
    pub output: PathBuf,
}

/// Check a detached signature.
pub struct VerifyJob {
    /// The signer's public key (`.pub`).
    pub key: PathBuf,
    pub signature: PathBuf,
    pub input: PathBuf,
}

/// Change a secret key's passphrase, add one to an unprotected key, or take it off.
pub struct PassphraseJob {
    /// The secret key file (`.sec`).
    pub key: PathBuf,
    /// Store the key without a passphrase (otherwise a new one is asked for).
    pub remove: bool,
}

pub struct KeygenJob {
    /// The key folder (created if it does not exist).
    pub dir: PathBuf,
    /// The file name without extension: `<name>.pub` and `<name>.sec`.
    pub name: String,
    pub kind: api::KeyKind,
    /// Protect the secret key with a passphrase, asked for with a dialog.
    pub protect: bool,
    pub comment: Option<String>,
    /// For example `2y`; `None` never expires.
    pub expires: Option<String>,
}

pub enum Target {
    /// Public key files (`.pub`).
    Keys(Vec<PathBuf>),
    Passphrase,
}

pub struct EncryptJob {
    pub to: Target,
    /// A file or a folder.
    pub input: PathBuf,
    pub output: PathBuf,
    pub armor: bool,
    /// Also sign with this signing key (`.sec`).
    pub sign_with: Option<PathBuf>,
}

pub struct DecryptJob {
    /// The secret key, or `None` for a file encrypted with a passphrase.
    pub key: Option<PathBuf>,
    pub input: PathBuf,
    /// A file, or the new folder for an encrypted folder.
    pub output: PathBuf,
    /// Accept the file only if it is signed by this signer (`.pub`).
    pub verify_with: Option<PathBuf>,
}

/// Why a passphrase is wanted, so that the dialog can say so.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// Unlock the secret key.
    UnlockKey,
    /// Unlock the key the file is being signed with.
    UnlockSigningKey,
    /// The file was encrypted with a passphrase.
    FilePassphrase,
    /// Choose the passphrase to encrypt with (asked for twice).
    NewPassphrase,
}

/// The worker waits for `reply`: `Some` passphrase, or `None` if the person
/// cancelled, which cancels the whole job.
pub struct AskRequest {
    pub purpose: Purpose,
    pub reply: SyncSender<Option<Zeroizing<String>>>,
}

pub enum Event {
    Progress(Progress),
    Ask(AskRequest),
    Done(Outcome),
}

pub enum Summary {
    Encrypted(api::EncryptReport),
    Decrypted(api::DecryptReport),
    KeyCreated(api::KeygenReport),
    PassphraseChanged(api::ChangePassphraseReport),
    Signed(api::SignReport),
    Verified(api::VerifyReport),
    /// The signature does not match: the file was changed, or the signature
    /// is not from this key. An answer, not a failure of the program.
    BadSignature,
}

pub struct Outcome {
    pub result: Result<Summary, String>,
    /// Stopped by the person (the cancel button, or declining a passphrase).
    pub cancelled: bool,
    pub notices: Vec<Notice>,
}

pub struct Handle {
    pub events: Receiver<Event>,
    cancel: Arc<AtomicBool>,
}

impl Handle {
    /// Ask the job to stop; it does so after the block it is working on, and
    /// leaves no output file behind.
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

/// Start `op` on its own thread. `wake` is called after every event so the
/// window repaints (`ctx.request_repaint()`).
pub fn spawn(op: Op, wake: impl Fn() + Send + Sync + 'static) -> Handle {
    let (tx, rx) = mpsc::channel();
    let cancel = Arc::new(AtomicBool::new(false));
    let handle = Handle {
        events: rx,
        cancel: cancel.clone(),
    };
    thread::spawn(move || {
        let wake = Arc::new(wake);
        let outcome = run(op, &tx, &cancel, &wake);
        let _ = tx.send(Event::Done(outcome));
        wake();
    });
    handle
}

fn run(
    op: Op,
    tx: &Sender<Event>,
    cancel: &Arc<AtomicBool>,
    wake: &Arc<impl Fn() + Send + Sync + 'static>,
) -> Outcome {
    let ask = |purpose: Purpose| -> pqc::Result<Zeroizing<String>> {
        let (reply, answer) = mpsc::sync_channel(1);
        tx.send(Event::Ask(AskRequest { purpose, reply }))
            .map_err(|_| "the window was closed")?;
        wake();
        match answer.recv() {
            Ok(Some(p)) => Ok(p),
            _ => {
                cancel.store(true, Ordering::Relaxed);
                Err("cancelled".into())
            }
        }
    };
    let progress: api::ProgressFn = {
        let (tx, cancel, wake) = (tx.clone(), cancel.clone(), wake.clone());
        Box::new(move |p| {
            let _ = tx.send(Event::Progress(p));
            wake();
            if cancel.load(Ordering::Relaxed) {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        })
    };

    let mut notices = Vec::new();
    let result = match op {
        Op::Encrypt(job) => {
            let new = || ask(Purpose::NewPassphrase);
            let unlock_signer = || ask(Purpose::UnlockSigningKey);
            let sign_with = job
                .sign_with
                .as_deref()
                .map(|k| (k, &unlock_signer as api::Ask));
            let keys = match &job.to {
                Target::Keys(k) => k.clone(),
                Target::Passphrase => Vec::new(),
            };
            api::encrypt(
                api::EncryptRequest {
                    to: match job.to {
                        Target::Keys(_) => Recipients::Keys(&keys),
                        Target::Passphrase => Recipients::Passphrase(&new),
                    },
                    input: Input::Path(job.input),
                    output: Some(job.output),
                    armor: job.armor,
                    sign_with,
                    allow_expired: false,
                    shred: false,
                    progress: Some(progress),
                },
                &mut notices,
            )
            .map(Summary::Encrypted)
        }
        Op::Decrypt(job) => {
            let purpose = if job.key.is_some() {
                Purpose::UnlockKey
            } else {
                Purpose::FilePassphrase
            };
            let unlock = || ask(purpose);
            api::decrypt(
                api::DecryptRequest {
                    key: job.key.as_deref(),
                    ask: &unlock,
                    verify_with: job.verify_with.as_deref(),
                    input: Some(job.input),
                    output: Some(job.output),
                    progress: Some(progress),
                },
                &mut notices,
            )
            .map(Summary::Decrypted)
        }
        Op::Sign(job) => {
            let unlock = || ask(Purpose::UnlockSigningKey);
            api::sign(api::SignRequest {
                key: &job.key,
                ask: &unlock,
                input: Some(job.input),
                output: Some(job.output),
                progress: Some(progress),
            })
            .map(Summary::Signed)
        }
        Op::Verify(job) => api::verify(
            api::VerifyRequest {
                key: &job.key,
                signature: &job.signature,
                input: Some(job.input),
                progress: Some(progress),
            },
            &mut notices,
        )
        .map(Summary::Verified)
        .or_else(|e| match e.downcast_ref::<pqc::BadSignature>() {
            Some(_) => Ok(Summary::BadSignature),
            None => Err(e),
        }),
        Op::Passphrase(job) => {
            // The current passphrase is asked for only if the key has one.
            let old = || ask(Purpose::UnlockKey);
            let new = || ask(Purpose::NewPassphrase);
            api::change_passphrase(
                &api::ChangePassphraseRequest {
                    key: &job.key,
                    ask_old: &old,
                    new: if job.remove {
                        api::NewPassphrase::Remove
                    } else {
                        api::NewPassphrase::Ask(&new)
                    },
                },
                &mut notices,
            )
            .map(Summary::PassphraseChanged)
        }
        Op::Keygen(job) => (|| -> pqc::Result<Summary> {
            // Like the command line: ask for the passphrase before creating anything.
            let pass = if job.protect {
                Some(ask(Purpose::NewPassphrase)?)
            } else {
                None
            };
            crate::keys::ensure_dir(&job.dir)?;
            let report = api::keygen(
                &api::KeygenRequest {
                    name: &job.dir.join(job.name.trim()),
                    kind: job.kind,
                    passphrase: pass.as_deref().map(String::as_str),
                    meta: api::MetaInput {
                        comment: job.comment,
                        expires: job.expires,
                    },
                },
                &mut notices,
            )?;
            Ok(Summary::KeyCreated(report))
        })(),
    };
    let cancelled = cancel.load(Ordering::Relaxed);
    Outcome {
        result: result.map_err(|e| {
            if cancelled || api::is_cancelled(&*e) {
                "cancelled".to_string()
            } else {
                e.to_string()
            }
        }),
        cancelled,
        notices,
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Duration;

    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pqc-gui-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn keypair(dir: &Path) -> (PathBuf, PathBuf) {
        let r = api::keygen(
            &api::KeygenRequest {
                name: &dir.join("k"),
                kind: api::KeyKind::Hybrid,
                passphrase: None,
                meta: Default::default(),
            },
            &mut Vec::new(),
        )
        .unwrap();
        (r.public_key, r.secret_key)
    }

    /// Plays the part of the window: answers passphrase requests from
    /// `answers` (in order), collects progress, and returns the outcome.
    fn drive(
        h: &Handle,
        mut answers: Vec<Option<&str>>,
        mut on_progress: impl FnMut(&Handle, Progress),
    ) -> (Vec<Progress>, Vec<Purpose>, Outcome) {
        answers.reverse();
        let (mut seen, mut asked) = (Vec::new(), Vec::new());
        loop {
            match h
                .events
                .recv_timeout(Duration::from_secs(60))
                .expect("job stalled")
            {
                Event::Progress(p) => {
                    seen.push(p);
                    on_progress(h, p);
                }
                Event::Ask(a) => {
                    asked.push(a.purpose);
                    let reply = answers.pop().expect("unexpected passphrase request");
                    a.reply
                        .send(reply.map(|s| Zeroizing::new(s.to_string())))
                        .unwrap();
                }
                Event::Done(o) => return (seen, asked, o),
            }
        }
    }

    fn leftovers(dir: &Path) -> usize {
        std::fs::read_dir(dir)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".tmp")
            })
            .count()
    }

    #[test]
    fn encrypts_and_decrypts_with_keys_and_reports_progress() {
        let d = scratch("keys");
        let (public, secret) = keypair(&d);
        let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(d.join("a.bin"), &data).unwrap();

        let h = spawn(
            Op::Encrypt(EncryptJob {
                to: Target::Keys(vec![public]),
                input: d.join("a.bin"),
                output: d.join("a.enc"),
                armor: false,
                sign_with: None,
            }),
            || {},
        );
        let (seen, asked, out) = drive(&h, vec![], |_, _| {});
        assert!(asked.is_empty(), "keys without a passphrase must not ask");
        assert!(
            matches!(out.result, Ok(Summary::Encrypted(_))),
            "{:?}",
            out.result.err()
        );
        assert!(!seen.is_empty() && seen.windows(2).all(|w| w[0].done < w[1].done));
        assert_eq!(seen.last().unwrap().total, Some(300_000));

        let h = spawn(
            Op::Decrypt(DecryptJob {
                key: Some(secret),
                input: d.join("a.enc"),
                output: d.join("a.out"),
                verify_with: None,
            }),
            || {},
        );
        let (_, asked, out) = drive(&h, vec![], |_, _| {});
        assert!(asked.is_empty());
        assert!(out.result.is_ok() && !out.cancelled);
        assert_eq!(std::fs::read(d.join("a.out")).unwrap(), data);
    }

    #[test]
    fn passphrase_dialogs_are_asked_for_and_answered() {
        let d = scratch("pass");
        std::fs::write(d.join("a.txt"), "by passphrase").unwrap();
        let h = spawn(
            Op::Encrypt(EncryptJob {
                to: Target::Passphrase,
                input: d.join("a.txt"),
                output: d.join("a.enc"),
                armor: true,
                sign_with: None,
            }),
            || {},
        );
        let (_, asked, out) = drive(&h, vec![Some("a long enough passphrase")], |_, _| {});
        assert_eq!(asked, [Purpose::NewPassphrase]);
        assert!(out.result.is_ok());

        let run = |answer| {
            let h = spawn(
                Op::Decrypt(DecryptJob {
                    key: None,
                    input: d.join("a.enc"),
                    output: d.join("a.out"),
                    verify_with: None,
                }),
                || {},
            );
            drive(&h, vec![answer], |_, _| {})
        };
        // a wrong passphrase is an error, not "cancelled"
        let (_, asked, out) = run(Some("not the passphrase"));
        assert_eq!(asked, [Purpose::FilePassphrase]);
        assert!(!out.cancelled);
        assert!(out.result.is_err_and(|e| e != "cancelled"));
        assert!(!d.join("a.out").exists());
        // declining the dialog cancels the job
        let (_, _, out) = run(None);
        assert!(out.cancelled && out.result.is_err_and(|e| e == "cancelled"));
        assert!(!d.join("a.out").exists());
        // the right one works
        let (_, _, out) = run(Some("a long enough passphrase"));
        assert!(out.result.is_ok());
        assert_eq!(
            std::fs::read_to_string(d.join("a.out")).unwrap(),
            "by passphrase"
        );
        assert_eq!(leftovers(&d), 0);
    }

    #[test]
    fn cancel_stops_the_job_and_leaves_nothing() {
        let d = scratch("cancel");
        let (public, secret) = keypair(&d);
        std::fs::write(d.join("big.bin"), vec![9u8; 2_000_000]).unwrap();
        let h = spawn(
            Op::Encrypt(EncryptJob {
                to: Target::Keys(vec![public]),
                input: d.join("big.bin"),
                output: d.join("big.enc"),
                armor: false,
                sign_with: None,
            }),
            || {},
        );
        let (seen, _, out) = drive(&h, vec![], |h, p| {
            if p.done > 100_000 {
                h.cancel();
            }
        });
        assert!(out.cancelled && out.result.is_err_and(|e| e == "cancelled"));
        assert!(seen.last().unwrap().done < 2_000_000);
        assert!(!d.join("big.enc").exists());
        assert_eq!(leftovers(&d), 0);

        // an ordinary failure comes back as text and is not "cancelled"
        let h = spawn(
            Op::Decrypt(DecryptJob {
                key: Some(secret),
                input: d.join("missing.enc"),
                output: d.join("x"),
                verify_with: None,
            }),
            || {},
        );
        let (_, _, out) = drive(&h, vec![], |_, _| {});
        assert!(!out.cancelled);
        assert!(out.result.is_err_and(|e| e.contains("missing.enc")));
    }

    fn keygen_job(dir: &Path, name: &str, protect: bool) -> Op {
        Op::Keygen(KeygenJob {
            dir: dir.to_path_buf(),
            name: name.into(),
            kind: api::KeyKind::Hybrid,
            protect,
            comment: Some("for tests".into()),
            expires: Some("2y".into()),
        })
    }

    #[test]
    fn keys_are_created_in_a_new_folder_with_or_without_a_passphrase() {
        let d = scratch("keygen").join("not/yet/there");

        // unprotected: no dialog, and a warning comes back
        let h = spawn(keygen_job(&d, "plain", false), || {});
        let (_, asked, out) = drive(&h, vec![], |_, _| {});
        assert!(asked.is_empty());
        assert!(out.notices.iter().any(|n| n.text().contains("UNENCRYPTED")));
        let Ok(Summary::KeyCreated(r)) = out.result else {
            panic!("{:?}", out.result.err())
        };
        assert_eq!(r.comment.as_deref(), Some("for tests"));
        assert!(r.expires.is_some() && !r.encrypted);
        assert!(!api::secret_key_info(&r.secret_key).unwrap().encrypted);

        // protected: the dialog is asked once, and the key is really encrypted
        let h = spawn(keygen_job(&d, "locked", true), || {});
        let (_, asked, out) = drive(&h, vec![Some("a long enough passphrase")], |_, _| {});
        assert_eq!(asked, [Purpose::NewPassphrase]);
        let Ok(Summary::KeyCreated(r)) = out.result else {
            panic!("{:?}", out.result.err())
        };
        // (Windows adds a warning about file permissions, so look for the one that matters)
        assert!(r.encrypted);
        assert!(!out.notices.iter().any(|n| n.text().contains("UNENCRYPTED")));
        assert!(api::secret_key_info(&r.secret_key).unwrap().encrypted);
        assert_eq!(crate::keys::scan(&d).unwrap().len(), 2);
    }

    #[test]
    fn declining_the_passphrase_or_reusing_a_name_creates_nothing() {
        let d = scratch("keygen2");
        let h = spawn(keygen_job(&d, "k", true), || {});
        let (_, _, out) = drive(&h, vec![None], |_, _| {});
        assert!(out.cancelled);
        assert!(!d.join("k.pub").exists() && !d.join("k.sec").exists());

        let h = spawn(keygen_job(&d, "k", false), || {});
        assert!(drive(&h, vec![], |_, _| {}).2.result.is_ok());
        let before = std::fs::read(d.join("k.sec")).unwrap();
        let h = spawn(keygen_job(&d, "k", false), || {});
        let (_, _, out) = drive(&h, vec![], |_, _| {});
        assert!(!out.cancelled && out.result.is_err());
        assert_eq!(
            std::fs::read(d.join("k.sec")).unwrap(),
            before,
            "never overwritten"
        );
    }

    fn passphrase_job(key: &Path, remove: bool) -> Op {
        Op::Passphrase(PassphraseJob {
            key: key.to_path_buf(),
            remove,
        })
    }

    #[test]
    fn a_keys_passphrase_can_be_added_changed_and_removed() {
        let d = scratch("passwd");
        let h = spawn(keygen_job(&d, "k", false), || {});
        let Ok(Summary::KeyCreated(r)) = drive(&h, vec![], |_, _| {}).2.result else {
            panic!("keygen")
        };
        let key = r.secret_key;
        let state = || api::secret_key_info(&key).unwrap().encrypted;
        assert!(!state());

        // add one to an unprotected key: only the new passphrase is asked for
        let h = spawn(passphrase_job(&key, false), || {});
        let (_, asked, out) = drive(&h, vec![Some("first passphrase 1")], |_, _| {});
        assert_eq!(asked, [Purpose::NewPassphrase]);
        assert!(matches!(out.result, Ok(Summary::PassphraseChanged(ref c)) if c.encrypted));
        assert!(state());

        // change it: the old one, then the new one
        let h = spawn(passphrase_job(&key, false), || {});
        let (_, asked, out) = drive(
            &h,
            vec![Some("first passphrase 1"), Some("second passphrase 2")],
            |_, _| {},
        );
        assert_eq!(asked, [Purpose::UnlockKey, Purpose::NewPassphrase]);
        assert!(out.result.is_ok());

        // a wrong current passphrase is an error, and the file is untouched
        let before = std::fs::read(&key).unwrap();
        let h = spawn(passphrase_job(&key, false), || {});
        let (_, asked, out) = drive(&h, vec![Some("not the passphrase")], |_, _| {});
        assert_eq!(asked, [Purpose::UnlockKey]);
        assert!(!out.cancelled && out.result.is_err_and(|e| e != "cancelled"));
        assert_eq!(std::fs::read(&key).unwrap(), before);

        // declining a dialog cancels, and the file is untouched
        let h = spawn(passphrase_job(&key, false), || {});
        let (_, _, out) = drive(&h, vec![Some("second passphrase 2"), None], |_, _| {});
        assert!(out.cancelled);
        assert_eq!(std::fs::read(&key).unwrap(), before);

        // a new passphrase that is too short is refused
        let h = spawn(passphrase_job(&key, false), || {});
        let (_, _, out) = drive(
            &h,
            vec![Some("second passphrase 2"), Some("short")],
            |_, _| {},
        );
        assert!(out.result.is_err_and(|e| e.contains("too short")));
        assert_eq!(std::fs::read(&key).unwrap(), before);

        // remove it: one question, and a warning comes back
        let h = spawn(passphrase_job(&key, true), || {});
        let (_, asked, out) = drive(&h, vec![Some("second passphrase 2")], |_, _| {});
        assert_eq!(asked, [Purpose::UnlockKey]);
        assert!(matches!(out.result, Ok(Summary::PassphraseChanged(ref c)) if !c.encrypted));
        assert!(out.notices.iter().any(|n| n.text().contains("UNENCRYPTED")));
        assert!(!state());
        // the key still works: it can be exported again without any passphrase
        assert!(
            api::export_public(&api::ExportRequest {
                key: &key,
                ask: &|| Err("must not ask".into()),
                meta: Default::default(),
                created: None,
                output: Some(d.join("again.pub")),
            })
            .is_ok()
        );
    }

    fn signing_key(dir: &Path, name: &str, protect: Option<&str>) -> (PathBuf, PathBuf) {
        let r = api::keygen(
            &api::KeygenRequest {
                name: &dir.join(name),
                kind: api::KeyKind::Signing,
                passphrase: protect,
                meta: Default::default(),
            },
            &mut Vec::new(),
        )
        .unwrap();
        (r.public_key, r.secret_key)
    }

    fn sign_job(key: &Path, input: &Path, output: &Path) -> Op {
        Op::Sign(SignJob {
            key: key.to_path_buf(),
            input: input.to_path_buf(),
            output: output.to_path_buf(),
        })
    }

    fn verify_job(key: &Path, signature: &Path, input: &Path) -> Op {
        Op::Verify(VerifyJob {
            key: key.to_path_buf(),
            signature: signature.to_path_buf(),
            input: input.to_path_buf(),
        })
    }

    #[test]
    fn a_file_can_be_signed_and_the_signature_checked() {
        let d = scratch("sign");
        let (pubkey, seckey) = signing_key(&d, "s", Some("a good passphrase 1"));
        let (other_pub, _) = signing_key(&d, "o", None);
        let doc = d.join("doc.txt");
        std::fs::write(&doc, vec![b'x'; 3 * 64 * 1024 + 1]).unwrap();
        let sig = d.join("doc.txt.sig");

        // signing asks for the key's passphrase, and reports progress
        let h = spawn(sign_job(&seckey, &doc, &sig), || {});
        let (seen, asked, out) = drive(&h, vec![Some("a good passphrase 1")], |_, _| {});
        assert_eq!(asked, [Purpose::UnlockSigningKey]);
        assert!(
            matches!(out.result, Ok(Summary::Signed(_))),
            "{:?}",
            out.result.err()
        );
        assert!(!seen.is_empty() && sig.exists());

        // the right key: valid, and it names the signer
        let h = spawn(verify_job(&pubkey, &sig, &doc), || {});
        let (_, asked, out) = drive(&h, vec![], |_, _| {});
        assert!(asked.is_empty());
        let fp = api::key_info(&pubkey).unwrap().fingerprint;
        assert!(matches!(out.result, Ok(Summary::Verified(ref v)) if v.signer == fp));

        // another key, or a changed file: a bad signature, which is an answer
        let h = spawn(verify_job(&other_pub, &sig, &doc), || {});
        assert!(matches!(
            drive(&h, vec![], |_, _| {}).2.result,
            Ok(Summary::BadSignature)
        ));
        std::fs::write(&doc, "changed").unwrap();
        let h = spawn(verify_job(&pubkey, &sig, &doc), || {});
        assert!(matches!(
            drive(&h, vec![], |_, _| {}).2.result,
            Ok(Summary::BadSignature)
        ));

        // real problems are errors, not bad signatures
        let h = spawn(verify_job(&pubkey, &sig, &d.join("missing")), || {});
        let out = drive(&h, vec![], |_, _| {}).2;
        assert!(out.result.is_err() && !out.cancelled);
        let h = spawn(verify_job(&pubkey, &d.join("no.sig"), &doc), || {});
        assert!(drive(&h, vec![], |_, _| {}).2.result.is_err());
        // an encryption key cannot sign
        let (_, enc_sec) = keypair(&d);
        let h = spawn(sign_job(&enc_sec, &doc, &d.join("x.sig")), || {});
        assert!(drive(&h, vec![], |_, _| {}).2.result.is_err());
        assert!(!d.join("x.sig").exists());
    }

    fn encrypt_job(to: Target, input: &Path, output: &Path, sign_with: Option<&Path>) -> Op {
        Op::Encrypt(EncryptJob {
            to,
            input: input.to_path_buf(),
            output: output.to_path_buf(),
            armor: false,
            sign_with: sign_with.map(Path::to_path_buf),
        })
    }

    fn decrypt_job(key: &Path, input: &Path, output: &Path, verify_with: Option<&Path>) -> Op {
        Op::Decrypt(DecryptJob {
            key: Some(key.to_path_buf()),
            input: input.to_path_buf(),
            output: output.to_path_buf(),
            verify_with: verify_with.map(Path::to_path_buf),
        })
    }

    #[test]
    fn a_file_can_be_signed_while_encrypting_and_a_signer_required_when_decrypting() {
        let d = scratch("signenc");
        let (rcpt_pub, rcpt_sec) = keypair(&d);
        let (signer_pub, signer_sec) = signing_key(&d, "s", Some("signer passphrase 1"));
        let (other_pub, _) = signing_key(&d, "o", None);
        let doc = d.join("doc.txt");
        std::fs::write(&doc, "signed and sealed").unwrap();
        let fp = api::key_info(&signer_pub).unwrap().fingerprint;

        // encrypting and signing asks for the signing key's passphrase
        let h = spawn(
            encrypt_job(
                Target::Keys(vec![rcpt_pub.clone()]),
                &doc,
                &d.join("s.enc"),
                Some(&signer_sec),
            ),
            || {},
        );
        let (_, asked, out) = drive(&h, vec![Some("signer passphrase 1")], |_, _| {});
        assert_eq!(asked, [Purpose::UnlockSigningKey]);
        assert!(
            matches!(out.result, Ok(Summary::Encrypted(ref r)) if r.signed),
            "{:?}",
            out.result.err()
        );

        // without a required signer, the signature is reported but not vouched for
        let h = spawn(
            decrypt_job(&rcpt_sec, &d.join("s.enc"), &d.join("o1"), None),
            || {},
        );
        let out = drive(&h, vec![], |_, _| {}).2;
        let Ok(Summary::Decrypted(r)) = out.result else {
            panic!("decrypt")
        };
        assert!(r.signed && !r.signer_verified && r.signer.as_deref() == Some(fp.as_str()));

        // with the right signer it is verified
        let h = spawn(
            decrypt_job(
                &rcpt_sec,
                &d.join("s.enc"),
                &d.join("o2"),
                Some(&signer_pub),
            ),
            || {},
        );
        let out = drive(&h, vec![], |_, _| {}).2;
        let Ok(Summary::Decrypted(r)) = out.result else {
            panic!("decrypt")
        };
        assert!(r.signer_verified);
        assert_eq!(
            std::fs::read_to_string(d.join("o2")).unwrap(),
            "signed and sealed"
        );

        // the wrong signer is refused, and no plaintext is left behind
        let h = spawn(
            decrypt_job(&rcpt_sec, &d.join("s.enc"), &d.join("o3"), Some(&other_pub)),
            || {},
        );
        let out = drive(&h, vec![], |_, _| {}).2;
        assert!(out.result.is_err_and(|e| e.contains("signed")));
        assert!(!d.join("o3").exists());
        assert_eq!(leftovers(&d), 0);

        // an unsigned file is refused when a signature is required
        let h = spawn(
            encrypt_job(Target::Keys(vec![rcpt_pub]), &doc, &d.join("u.enc"), None),
            || {},
        );
        assert!(drive(&h, vec![], |_, _| {}).2.result.is_ok());
        let h = spawn(
            decrypt_job(
                &rcpt_sec,
                &d.join("u.enc"),
                &d.join("o4"),
                Some(&signer_pub),
            ),
            || {},
        );
        let out = drive(&h, vec![], |_, _| {}).2;
        assert!(out.result.is_err() && !out.cancelled);
        assert!(!d.join("o4").exists());

        // folders work the same way: signed, accepted from the right signer only
        let folder = d.join("folder");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("a.txt"), "in a folder").unwrap();
        let (rp2, rs2) = keypair(&scratch("signenc3"));
        let h = spawn(
            encrypt_job(
                Target::Keys(vec![rp2]),
                &folder,
                &d.join("f.enc"),
                Some(&signer_sec),
            ),
            || {},
        );
        let out = drive(&h, vec![Some("signer passphrase 1")], |_, _| {}).2;
        assert!(matches!(out.result, Ok(Summary::Encrypted(ref r)) if r.folder && r.signed));
        let h = spawn(
            decrypt_job(&rs2, &d.join("f.enc"), &d.join("f-bad"), Some(&other_pub)),
            || {},
        );
        assert!(drive(&h, vec![], |_, _| {}).2.result.is_err());
        assert!(!d.join("f-bad").exists());
        let h = spawn(
            decrypt_job(&rs2, &d.join("f.enc"), &d.join("f-ok"), Some(&signer_pub)),
            || {},
        );
        let out = drive(&h, vec![], |_, _| {}).2;
        assert!(
            matches!(out.result, Ok(Summary::Decrypted(ref r)) if r.folder && r.signer_verified)
        );
        assert_eq!(
            std::fs::read_to_string(d.join("f-ok/a.txt")).unwrap(),
            "in a folder"
        );

        // declining the signing key's dialog cancels, and writes nothing
        let (rp, _) = keypair(&scratch("signenc2"));
        let h = spawn(
            encrypt_job(
                Target::Keys(vec![rp]),
                &doc,
                &d.join("n.enc"),
                Some(&signer_sec),
            ),
            || {},
        );
        let out = drive(&h, vec![None], |_, _| {}).2;
        assert!(out.cancelled && !d.join("n.enc").exists());
    }

    #[test]
    fn a_passphrase_and_a_signing_key_are_asked_for_in_that_order() {
        let d = scratch("signpass");
        let (_, signer_sec) = signing_key(&d, "s", Some("signer passphrase 1"));
        std::fs::write(d.join("a.txt"), "x").unwrap();
        let h = spawn(
            encrypt_job(
                Target::Passphrase,
                &d.join("a.txt"),
                &d.join("a.enc"),
                Some(&signer_sec),
            ),
            || {},
        );
        let (_, asked, out) = drive(
            &h,
            vec![Some("signer passphrase 1"), Some("the file passphrase 1")],
            |_, _| {},
        );
        assert_eq!(asked, [Purpose::UnlockSigningKey, Purpose::NewPassphrase]);
        assert!(matches!(out.result, Ok(Summary::Encrypted(ref r)) if r.signed && r.passphrase));
    }

    #[test]
    fn signing_can_be_declined_or_cancelled_and_leaves_nothing() {
        let d = scratch("sign-cancel");
        let (_, seckey) = signing_key(&d, "s", Some("a good passphrase 1"));
        let doc = d.join("doc.txt");
        std::fs::write(&doc, vec![b'x'; 6 * 64 * 1024]).unwrap();
        let sig = d.join("doc.txt.sig");

        // declining the passphrase dialog cancels
        let h = spawn(sign_job(&seckey, &doc, &sig), || {});
        let out = drive(&h, vec![None], |_, _| {}).2;
        assert!(out.cancelled && !sig.exists());

        // the cancel button, during the work
        let h = spawn(sign_job(&seckey, &doc, &sig), || {});
        let (_, _, out) = drive(&h, vec![Some("a good passphrase 1")], |h, _| h.cancel());
        assert!(out.cancelled, "{:?}", out.result.err());
        assert!(!sig.exists());
        assert_eq!(leftovers(&d), 0);
    }

    #[test]
    fn the_window_is_woken_for_each_event() {
        use std::sync::atomic::AtomicUsize;
        let d = scratch("wake");
        let (public, _) = keypair(&d);
        std::fs::write(d.join("a.txt"), "x").unwrap();
        let wakes = Arc::new(AtomicUsize::new(0));
        let w = wakes.clone();
        let h = spawn(
            Op::Encrypt(EncryptJob {
                to: Target::Keys(vec![public]),
                input: d.join("a.txt"),
                output: d.join("a.enc"),
                armor: false,
                sign_with: None,
            }),
            move || {
                w.fetch_add(1, Ordering::Relaxed);
            },
        );
        let (seen, _, _) = drive(&h, vec![], |_, _| {});
        // Each event is sent and then announced, so the count of wake-ups can
        // trail what we have received: wait for the last one (progress events
        // plus the end) instead of racing it.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while wakes.load(Ordering::Relaxed) < seen.len() + 1 && std::time::Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(wakes.load(Ordering::Relaxed) > seen.len());
    }
}
