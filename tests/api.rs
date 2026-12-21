//! The public API, used the way a GUI would: no terminal, no environment
//! variables, passphrases from callbacks, warnings and progress as data.

use std::cell::Cell;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use pqc::BadSignature;
use pqc::api::{self, Ask, Input, KeyKind, Notice, Recipients};
use zeroize::Zeroizing;

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pqc-api-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn no_prompt() -> pqc::Result<Zeroizing<String>> {
    Err("a passphrase was asked for, but the key is not encrypted".into())
}

fn keypair(dir: &Path, name: &str, kind: KeyKind) -> api::KeygenReport {
    api::keygen(
        &api::KeygenRequest {
            name: &dir.join(name),
            kind,
            passphrase: None,
            meta: Default::default(),
        },
        &mut Vec::new(),
    )
    .unwrap()
}

fn encrypt_req<'a>(keys: &'a [PathBuf], input: Input, out: &Path) -> api::EncryptRequest<'a> {
    api::EncryptRequest {
        to: Recipients::Keys(keys),
        input,
        output: Some(out.to_path_buf()),
        armor: false,
        sign_with: None,
        allow_expired: false,
        shred: false,
        progress: None,
    }
}

fn decrypt_req<'a>(
    key: &'a Path,
    ask: Ask<'a>,
    input: &Path,
    out: &Path,
) -> api::DecryptRequest<'a> {
    api::DecryptRequest {
        key: Some(key),
        ask,
        verify_with: None,
        input: Some(input.to_path_buf()),
        output: Some(out.to_path_buf()),
        progress: None,
    }
}

fn leftovers(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".tmp"))
        .collect();
    v.sort();
    v
}

#[test]
fn keys_files_and_notices_without_a_terminal() {
    let d = scratch("keys");
    let mut notices = Vec::new();
    let r = api::keygen(
        &api::KeygenRequest {
            name: &d.join("alice"),
            kind: KeyKind::Hybrid,
            passphrase: None,
            meta: api::MetaInput {
                comment: Some("Alice".into()),
                expires: Some("2099-01-01".into()),
            },
        },
        &mut notices,
    )
    .unwrap();
    // (Windows adds a second warning: the key file cannot be limited to its owner)
    assert!(
        notices.contains(&Notice::Warning("secret key is stored UNENCRYPTED".into())),
        "{notices:?}"
    );
    #[cfg(unix)]
    assert_eq!(notices.len(), 1);
    assert!(!r.encrypted);
    assert_eq!(r.public_key, d.join("alice.pub"));

    let info = api::key_info(&r.public_key).unwrap();
    assert_eq!(info.kind, KeyKind::Hybrid);
    assert_eq!(info.fingerprint, r.fingerprint);
    assert_eq!(
        info.fingerprint,
        api::fingerprint_file(&r.public_key).unwrap()
    );
    assert_eq!(info.expires.as_deref(), Some("2099-01-01"));
    assert_eq!(info.comment.as_deref(), Some("Alice"));
    assert!(!info.expired && info.days_left.unwrap() > 0);

    // never overwrites, and checks a new passphrase itself
    assert!(
        api::keygen(
            &api::KeygenRequest {
                name: &d.join("alice"),
                kind: KeyKind::Hybrid,
                passphrase: None,
                meta: Default::default(),
            },
            &mut Vec::new()
        )
        .is_err()
    );
    let weak = api::keygen(
        &api::KeygenRequest {
            name: &d.join("weak"),
            kind: KeyKind::Hybrid,
            passphrase: Some("short"),
            meta: Default::default(),
        },
        &mut Vec::new(),
    );
    assert!(weak.err().unwrap().to_string().contains("too short"));
    assert!(!d.join("weak.sec").exists());
}

#[test]
fn encrypt_and_decrypt_text_and_files() {
    let d = scratch("roundtrip");
    let alice = keypair(&d, "alice", KeyKind::Hybrid);
    let keys = [alice.public_key.clone()];

    let r = api::encrypt(
        api::EncryptRequest {
            armor: true,
            ..encrypt_req(&keys, Input::Text("hello gui".into()), &d.join("t.asc"))
        },
        &mut Vec::new(),
    )
    .unwrap();
    assert!(r.armor && !r.folder && !r.signed && r.recipients == 1);
    assert!(
        std::fs::read_to_string(d.join("t.asc"))
            .unwrap()
            .starts_with("-----BEGIN PQC")
    );
    let r = api::decrypt(
        decrypt_req(
            &alice.secret_key,
            &no_prompt,
            &d.join("t.asc"),
            &d.join("t.out"),
        ),
        &mut Vec::new(),
    )
    .unwrap();
    assert!(!r.folder && !r.signed && r.signer.is_none());
    assert_eq!(
        std::fs::read_to_string(d.join("t.out")).unwrap(),
        "hello gui"
    );

    // a key that was not a recipient is refused, and nothing is left behind
    let eve = keypair(&d, "eve", KeyKind::Hybrid);
    let err = api::decrypt(
        decrypt_req(
            &eve.secret_key,
            &no_prompt,
            &d.join("t.asc"),
            &d.join("e.out"),
        ),
        &mut Vec::new(),
    );
    assert!(err.is_err() && !d.join("e.out").exists());
    assert_eq!(leftovers(&d), Vec::<String>::new());
}

#[test]
fn passphrases_come_from_callbacks_only_when_needed() {
    let d = scratch("pass");
    // an encrypted key: the callback is asked once, when the key is used
    let r = api::keygen(
        &api::KeygenRequest {
            name: &d.join("bob"),
            kind: KeyKind::Hybrid,
            passphrase: Some("correct horse battery"),
            meta: Default::default(),
        },
        &mut Vec::new(),
    )
    .unwrap();
    assert!(r.encrypted);
    let keys = [r.public_key.clone()];
    api::encrypt(
        encrypt_req(&keys, Input::Text("secret".into()), &d.join("b.enc")),
        &mut Vec::new(),
    )
    .unwrap(); // encrypting needs only the public key: no prompt

    let asked = Cell::new(0);
    let ask = || {
        asked.set(asked.get() + 1);
        Ok(Zeroizing::new("correct horse battery".to_string()))
    };
    api::decrypt(
        decrypt_req(&r.secret_key, &ask, &d.join("b.enc"), &d.join("b.out")),
        &mut Vec::new(),
    )
    .unwrap();
    assert_eq!(asked.get(), 1);
    assert_eq!(std::fs::read_to_string(d.join("b.out")).unwrap(), "secret");

    // the person declines: the error comes back and nothing is written
    let decline = || Err("cancelled by the user".into());
    let err = api::decrypt(
        decrypt_req(&r.secret_key, &decline, &d.join("b.enc"), &d.join("c.out")),
        &mut Vec::new(),
    );
    assert_eq!(err.err().unwrap().to_string(), "cancelled by the user");
    assert!(!d.join("c.out").exists());

    // a passphrase instead of keys
    let set = || Ok(Zeroizing::new("an entirely different phrase".to_string()));
    let r = api::encrypt(
        api::EncryptRequest {
            to: Recipients::Passphrase(&set),
            ..encrypt_req(&[], Input::Text("by passphrase".into()), &d.join("p.enc"))
        },
        &mut Vec::new(),
    )
    .unwrap();
    assert!(r.passphrase && r.recipients == 0);
    api::decrypt(
        api::DecryptRequest {
            key: None,
            ..decrypt_req(Path::new(""), &set, &d.join("p.enc"), &d.join("p.out"))
        },
        &mut Vec::new(),
    )
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(d.join("p.out")).unwrap(),
        "by passphrase"
    );
}

#[test]
fn signatures_and_the_signer() {
    let d = scratch("sign");
    let alice = keypair(&d, "alice", KeyKind::Hybrid);
    let signer = keypair(&d, "signer", KeyKind::Signing);
    let other = keypair(&d, "other", KeyKind::Signing);
    std::fs::write(d.join("doc.txt"), "the document").unwrap();

    api::sign(api::SignRequest {
        key: &signer.secret_key,
        ask: &no_prompt,
        input: Some(d.join("doc.txt")),
        output: Some(d.join("doc.sig")),
        progress: None,
    })
    .unwrap();
    let verify = |key: &Path| {
        api::verify(
            api::VerifyRequest {
                key,
                signature: &d.join("doc.sig"),
                input: Some(d.join("doc.txt")),
                progress: None,
            },
            &mut Vec::new(),
        )
    };
    assert_eq!(
        verify(&signer.public_key).unwrap().signer,
        signer.fingerprint
    );
    // a wrong key is a BadSignature, which a front end can tell from other errors
    let err = verify(&other.public_key).err().unwrap();
    assert!(err.downcast_ref::<BadSignature>().is_some());
    let err = verify(&d.join("missing.pub")).err().unwrap();
    assert!(err.downcast_ref::<BadSignature>().is_none());

    // sign and encrypt in one step
    let keys = [alice.public_key.clone()];
    let ask: Ask = &no_prompt;
    let r = api::encrypt(
        api::EncryptRequest {
            sign_with: Some((&signer.secret_key, ask)),
            ..encrypt_req(&keys, Input::Path(d.join("doc.txt")), &d.join("s.enc"))
        },
        &mut Vec::new(),
    )
    .unwrap();
    assert!(r.signed);
    let r = api::decrypt(
        api::DecryptRequest {
            verify_with: Some(&signer.public_key),
            ..decrypt_req(
                &alice.secret_key,
                &no_prompt,
                &d.join("s.enc"),
                &d.join("s.out"),
            )
        },
        &mut Vec::new(),
    )
    .unwrap();
    assert!(r.signed && r.signer_verified);
    assert_eq!(r.signer.as_deref(), Some(signer.fingerprint.as_str()));
    // the wrong signer fails and releases nothing
    let err = api::decrypt(
        api::DecryptRequest {
            verify_with: Some(&other.public_key),
            ..decrypt_req(
                &alice.secret_key,
                &no_prompt,
                &d.join("s.enc"),
                &d.join("w.out"),
            )
        },
        &mut Vec::new(),
    );
    // the signature is genuine, just not from the required signer: a different error
    let err = err.err().unwrap();
    assert!(err.to_string().contains("different key"), "{err}");
    assert!(err.downcast_ref::<BadSignature>().is_none());
    assert!(!d.join("w.out").exists());
    // checking a signature needs a file to write to
    let err = api::decrypt(
        api::DecryptRequest {
            verify_with: Some(&signer.public_key),
            output: None,
            ..decrypt_req(
                &alice.secret_key,
                &no_prompt,
                &d.join("s.enc"),
                &d.join("x"),
            )
        },
        &mut Vec::new(),
    );
    assert!(err.is_err());
}

#[test]
fn signing_and_verifying_report_progress_and_can_cancel() {
    let d = scratch("sign-progress");
    let signer = keypair(&d, "signer", KeyKind::Signing);
    let len = 4 * 64 * 1024 + 5;
    std::fs::write(d.join("big.bin"), vec![9u8; len]).unwrap();
    let count = |seen: &Rc<std::cell::RefCell<Vec<api::Progress>>>| {
        let log = seen.clone();
        let cb: api::ProgressFn = Box::new(move |p| {
            log.borrow_mut().push(p);
            ControlFlow::Continue(())
        });
        cb
    };
    let sign = |progress: Option<api::ProgressFn>, out: &str| {
        api::sign(api::SignRequest {
            key: &signer.secret_key,
            ask: &no_prompt,
            input: Some(d.join("big.bin")),
            output: Some(d.join(out)),
            progress,
        })
    };

    let seen = Rc::new(std::cell::RefCell::new(Vec::new()));
    sign(Some(count(&seen)), "big.sig").unwrap();
    let last = *seen.borrow().last().unwrap();
    assert_eq!((last.done, last.total), (len as u64, Some(len as u64)));
    assert!(seen.borrow().windows(2).all(|w| w[0].done < w[1].done));

    let seen = Rc::new(std::cell::RefCell::new(Vec::new()));
    let verify = |progress: Option<api::ProgressFn>| {
        api::verify(
            api::VerifyRequest {
                key: &signer.public_key,
                signature: &d.join("big.sig"),
                input: Some(d.join("big.bin")),
                progress,
            },
            &mut Vec::new(),
        )
    };
    assert_eq!(
        verify(Some(count(&seen))).unwrap().signer,
        signer.fingerprint
    );
    assert_eq!(seen.borrow().last().unwrap().done, len as u64);

    // cancelling is an error a front end can recognise, and signing leaves no file
    let stop: api::ProgressFn = Box::new(|p| {
        if p.done > 100_000 {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    });
    let err = sign(Some(stop), "never.sig").err().unwrap();
    assert!(api::is_cancelled(&*err), "{err}");
    assert!(!d.join("never.sig").exists());
    let stop: api::ProgressFn = Box::new(|_| ControlFlow::Break(()));
    let err = verify(Some(stop)).err().unwrap();
    assert!(api::is_cancelled(&*err), "{err}");
    assert!(err.downcast_ref::<BadSignature>().is_none());
}

#[test]
fn progress_is_reported_and_can_cancel() {
    let d = scratch("progress");
    let alice = keypair(&d, "alice", KeyKind::Hybrid);
    let keys = [alice.public_key.clone()];
    let len = 5 * 64 * 1024 + 123;
    std::fs::write(d.join("big.bin"), vec![7u8; len]).unwrap();

    // every block is reported, in order, with the total
    let seen = Rc::new(std::cell::RefCell::new(Vec::new()));
    let log = seen.clone();
    api::encrypt(
        api::EncryptRequest {
            progress: Some(Box::new(move |p| {
                log.borrow_mut().push(p);
                ControlFlow::Continue(())
            })),
            ..encrypt_req(&keys, Input::Path(d.join("big.bin")), &d.join("big.enc"))
        },
        &mut Vec::new(),
    )
    .unwrap();
    let seen = seen.borrow();
    assert!(seen.len() >= 5);
    assert!(seen.windows(2).all(|w| w[0].done < w[1].done));
    assert!(seen.iter().all(|p| p.total == Some(len as u64)));
    assert_eq!(seen.last().unwrap().done, len as u64);

    // cancelling stops the work and leaves no file, finished or temporary
    let stop = |p: api::Progress| {
        if p.done > 100_000 {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    };
    let err = api::encrypt(
        api::EncryptRequest {
            progress: Some(Box::new(stop)),
            ..encrypt_req(&keys, Input::Path(d.join("big.bin")), &d.join("never.enc"))
        },
        &mut Vec::new(),
    )
    .err()
    .unwrap();
    assert!(api::is_cancelled(&*err), "{err}");
    assert!(!d.join("never.enc").exists());
    assert_eq!(leftovers(&d), Vec::<String>::new());

    // and the same while decrypting (progress counts ciphertext read)
    let err = api::decrypt(
        api::DecryptRequest {
            progress: Some(Box::new(stop)),
            ..decrypt_req(
                &alice.secret_key,
                &no_prompt,
                &d.join("big.enc"),
                &d.join("never.bin"),
            )
        },
        &mut Vec::new(),
    )
    .err()
    .unwrap();
    assert!(api::is_cancelled(&*err), "{err}");
    assert!(!d.join("never.bin").exists());
    assert_eq!(leftovers(&d), Vec::<String>::new());
    // an ordinary failure is not "cancelled"
    let err = api::key_info(&d.join("missing.pub")).err().unwrap();
    assert!(!api::is_cancelled(&*err));
}

#[test]
fn folders_report_what_they_skip_and_can_be_cancelled() {
    let d = scratch("folder");
    let alice = keypair(&d, "alice", KeyKind::Hybrid);
    let keys = [alice.public_key.clone()];
    std::fs::create_dir_all(d.join("tree/sub")).unwrap();
    std::fs::write(d.join("tree/sub/a.txt"), vec![1u8; 300_000]).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("/nonexistent", d.join("tree/link")).unwrap();

    let mut notices = Vec::new();
    let r = api::encrypt(
        encrypt_req(&keys, Input::Path(d.join("tree")), &d.join("tree.enc")),
        &mut notices,
    )
    .unwrap();
    assert!(r.folder);
    #[cfg(unix)]
    assert!(
        notices
            .iter()
            .any(|n| matches!(n, Notice::Warning(t) if t.contains("skipping"))),
        "{notices:?}"
    );

    let r = api::decrypt(
        decrypt_req(
            &alice.secret_key,
            &no_prompt,
            &d.join("tree.enc"),
            &d.join("back"),
        ),
        &mut Vec::new(),
    )
    .unwrap();
    assert!(r.folder);
    assert_eq!(
        std::fs::read(d.join("back/sub/a.txt")).unwrap().len(),
        300_000
    );
    // an existing destination is refused, never merged into
    assert!(
        api::decrypt(
            decrypt_req(
                &alice.secret_key,
                &no_prompt,
                &d.join("tree.enc"),
                &d.join("back")
            ),
            &mut Vec::new()
        )
        .is_err()
    );

    // progress for a folder counts ciphertext, with no known total; cancel works
    let err = api::encrypt(
        api::EncryptRequest {
            progress: Some(Box::new(|p| {
                assert_eq!(p.total, None);
                ControlFlow::Break(())
            })),
            ..encrypt_req(&keys, Input::Path(d.join("tree")), &d.join("stop.enc"))
        },
        &mut Vec::new(),
    )
    .err()
    .unwrap();
    assert!(api::is_cancelled(&*err), "{err}");
    assert!(!d.join("stop.enc").exists());
    assert_eq!(leftovers(&d), Vec::<String>::new());
}

#[test]
fn expired_keys_are_refused_or_warned_about() {
    let d = scratch("expired");
    let alice = keypair(&d, "alice", KeyKind::Hybrid);
    let text = std::fs::read_to_string(&alice.public_key).unwrap();
    let old = d.join("old.pub");
    std::fs::write(
        &old,
        format!("{}\nexpires: 2021-01-01\n", text.lines().next().unwrap()),
    )
    .unwrap();
    assert!(api::key_info(&old).unwrap().expired);
    let keys = [old];

    let err = api::encrypt(
        encrypt_req(&keys, Input::Text("x".into()), &d.join("o.enc")),
        &mut Vec::new(),
    );
    assert!(err.err().unwrap().to_string().contains("expired"));

    let mut notices = Vec::new();
    api::encrypt(
        api::EncryptRequest {
            allow_expired: true,
            ..encrypt_req(&keys, Input::Text("x".into()), &d.join("o.enc"))
        },
        &mut notices,
    )
    .unwrap();
    assert!(matches!(&notices[..], [Notice::Warning(t)] if t.contains("expired on 2021-01-01")));
}

#[test]
fn passphrase_changes_and_public_key_export() {
    let d = scratch("passwd");
    let r = api::keygen(
        &api::KeygenRequest {
            name: &d.join("k"),
            kind: KeyKind::Signing,
            passphrase: Some("first passphrase 1"),
            meta: Default::default(),
        },
        &mut Vec::new(),
    )
    .unwrap();
    let first = || Ok(Zeroizing::new("first passphrase 1".to_string()));
    let second = || Ok(Zeroizing::new("second passphrase 2".to_string()));
    let mut notices = Vec::new();
    let c = api::change_passphrase(
        &api::ChangePassphraseRequest {
            key: &r.secret_key,
            ask_old: &first,
            new: api::NewPassphrase::Ask(&second),
        },
        &mut notices,
    )
    .unwrap();
    assert!(c.encrypted && notices.is_empty());

    let export = |ask: Ask| {
        api::export_public(&api::ExportRequest {
            key: &r.secret_key,
            ask,
            meta: api::MetaInput {
                comment: Some("exported".into()),
                expires: None,
            },
            created: Some("2024-05-06".into()),
            output: Some(d.join("k2.pub")),
        })
    };
    assert!(export(&first).is_err()); // the old passphrase no longer works
    assert_eq!(export(&second).unwrap().fingerprint, r.fingerprint);
    let info = api::key_info(&d.join("k2.pub")).unwrap();
    assert_eq!(info.created.as_deref(), Some("2024-05-06"));
    assert_eq!(info.comment.as_deref(), Some("exported"));

    let c = api::change_passphrase(
        &api::ChangePassphraseRequest {
            key: &r.secret_key,
            ask_old: &second,
            new: api::NewPassphrase::Remove,
        },
        &mut notices,
    )
    .unwrap();
    assert!(!c.encrypted);
    assert_eq!(
        notices,
        [Notice::Warning(
            "secret key is now stored UNENCRYPTED".into()
        )]
    );
    assert!(export(&no_prompt).is_ok());
}

#[test]
fn secret_keys_can_be_classified_without_a_passphrase() {
    let d = scratch("secinfo");
    let plain = keypair(&d, "plain", KeyKind::Hybrid);
    let info = api::secret_key_info(&plain.secret_key).unwrap();
    assert_eq!(info.kind, KeyKind::Hybrid);
    assert!(!info.encrypted);
    assert_eq!(
        api::secret_key_info(&keypair(&d, "sign", KeyKind::Signing).secret_key).unwrap(),
        api::SecretKeyInfo {
            kind: KeyKind::Signing,
            encrypted: false
        }
    );
    assert_eq!(
        api::secret_key_info(&keypair(&d, "old", KeyKind::MlKemOnly).secret_key)
            .unwrap()
            .kind,
        KeyKind::MlKemOnly
    );

    let locked = api::keygen(
        &api::KeygenRequest {
            name: &d.join("locked"),
            kind: KeyKind::Signing,
            passphrase: Some("correct horse battery"),
            meta: Default::default(),
        },
        &mut Vec::new(),
    )
    .unwrap();
    let info = api::secret_key_info(&locked.secret_key).unwrap();
    assert_eq!((info.kind, info.encrypted), (KeyKind::Signing, true));

    // not a secret key: a public key, text, an empty file, a missing file
    assert!(api::secret_key_info(&plain.public_key).is_err());
    std::fs::write(d.join("note.txt"), "hello").unwrap();
    std::fs::write(d.join("empty.sec"), "").unwrap();
    assert!(api::secret_key_info(&d.join("note.txt")).is_err());
    assert!(api::secret_key_info(&d.join("empty.sec")).is_err());
    assert!(api::secret_key_info(&d.join("missing.sec")).is_err());
}
