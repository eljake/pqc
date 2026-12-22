//! Where keys live and what is in the key folder. No window code here.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use pqc::api::{self, KeyInfo, SecretKeyInfo};

/// How long a new key stays valid: the label, and the text `api::keygen` takes.
pub const EXPIRY_CHOICES: [(&str, Option<&str>); 4] = [
    ("Never", None),
    ("1 year", Some("1y")),
    ("2 years", Some("2y")),
    ("5 years", Some("5y")),
];

fn env_dir(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// The per-user data folder of the system, with `pqc` in it.
pub fn data_dir() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    let base = env_dir("HOME").map(|h| h.join("Library/Application Support"));
    #[cfg(windows)]
    let base = env_dir("APPDATA");
    #[cfg(all(unix, not(target_os = "macos")))]
    let base = env_dir("XDG_DATA_HOME").or_else(|| env_dir("HOME").map(|h| h.join(".local/share")));
    #[cfg(not(any(unix, windows)))]
    let base: Option<PathBuf> = None;
    base.map(|b| b.join("pqc"))
}

/// True when the program was installed from the Microsoft Store (an MSIX
/// package), which puts it in a `WindowsApps` folder. Windows gives such a
/// program a private copy of the app-data folder and deletes it when the
/// program is uninstalled.
pub fn is_store_install() -> bool {
    cfg!(windows)
        && std::env::current_exe()
            .map(|exe| in_windows_apps(&exe))
            .unwrap_or(false)
}

/// Whether `exe` is inside a `WindowsApps` folder, where packages are installed.
fn in_windows_apps(exe: &Path) -> bool {
    exe.components()
        .any(|c| c.as_os_str().eq_ignore_ascii_case("WindowsApps"))
}

/// Where keys are kept unless the person chooses another folder. A Store
/// install keeps them in the Documents folder instead, because the app-data
/// folder is deleted with the program and the keys are the only way to open
/// the files encrypted to them.
pub fn default_key_dir() -> PathBuf {
    if is_store_install()
        && let Some(docs) = env_dir("USERPROFILE").map(|h| h.join("Documents"))
    {
        return store_key_dir(&docs);
    }
    data_dir().map_or_else(|| PathBuf::from("pqc-keys"), |d| d.join("keys"))
}

/// The key folder of a Store install, inside the given Documents folder.
fn store_key_dir(documents: &Path) -> PathBuf {
    documents.join("pqc").join("keys")
}

/// Create the key folder if needed. On Unix a folder made here is limited to
/// its owner.
pub fn ensure_dir(dir: &Path) -> std::io::Result<()> {
    let existed = dir.is_dir();
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    if !existed {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    let _ = existed;
    Ok(())
}

/// One name in the key folder: a `.pub`, a `.sec`, or both.
pub struct Entry {
    pub name: String,
    pub public: Option<PathBuf>,
    pub secret: Option<PathBuf>,
    pub info: Option<Result<KeyInfo, String>>,
    pub secret_info: Option<Result<SecretKeyInfo, String>>,
}

impl Entry {
    /// We hold the secret key, so this is one of our own keys.
    pub fn is_mine(&self) -> bool {
        self.secret.is_some()
    }
}

/// The keys in `dir`, by name. A missing folder is simply empty.
pub fn scan(dir: &Path) -> Result<Vec<Entry>, String> {
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    let mut by_name: BTreeMap<String, Entry> = BTreeMap::new();
    for e in rd.flatten() {
        let path = e.path();
        let ext = path.extension().and_then(|x| x.to_str());
        let (Some(stem), Some(ext)) = (path.file_stem().and_then(|s| s.to_str()), ext) else {
            continue;
        };
        if (ext != "pub" && ext != "sec") || !path.is_file() {
            continue;
        }
        let entry = by_name.entry(stem.to_lowercase()).or_insert_with(|| Entry {
            name: stem.to_string(),
            public: None,
            secret: None,
            info: None,
            secret_info: None,
        });
        if ext == "pub" {
            entry.info = Some(api::key_info(&path).map_err(|e| e.to_string()));
            entry.public = Some(path);
        } else {
            entry.secret_info = Some(api::secret_key_info(&path).map_err(|e| e.to_string()));
            entry.secret = Some(path);
        }
    }
    Ok(by_name.into_values().collect())
}

/// Delete a key from the key folder: its secret key first, then its public
/// key, stopping at the first error. If the secret key cannot be removed
/// nothing is lost, and a public key left behind is harmless. Only files
/// directly inside `dir` are ever touched. Returns the files removed.
pub fn delete_key(dir: &Path, entry: &Entry) -> Result<Vec<PathBuf>, String> {
    let files: Vec<&PathBuf> = entry.secret.iter().chain(entry.public.iter()).collect();
    if files.is_empty() {
        return Err("There is nothing to delete.".into());
    }
    if let Some(bad) = files.iter().find(|p| p.parent() != Some(dir)) {
        return Err(format!(
            "{} is not in the key folder, so it is not deleted.",
            bad.display()
        ));
    }
    let mut removed = Vec::new();
    for p in files {
        match fs::remove_file(p) {
            Ok(()) => removed.push(p.clone()),
            // already gone: that is what was wanted
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "{}: {e}{}",
                    p.display(),
                    if removed.is_empty() {
                        ". Nothing was deleted."
                    } else {
                        ". Part of the key was deleted already."
                    }
                ));
            }
        }
    }
    Ok(removed)
}

/// A public key that was copied into the key folder.
#[derive(Debug)]
pub struct Imported {
    pub name: String,
    pub fingerprint: String,
}

/// More than this is not a public key file (they are a few kilobytes).
const MAX_PUBLIC_KEY_FILE: u64 = 64 * 1024;

/// Copy a public key someone sent into the key folder, as `<name>.pub`, where
/// the name is the file's. Only a valid public key is accepted, nothing is
/// ever overwritten, and the messages say what is wrong and what to do.
pub fn import_public(dir: &Path, src: &Path) -> Result<Imported, String> {
    let shown = src.file_name().map_or_else(
        || src.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    );
    let meta = fs::metadata(src).map_err(|e| format!("{shown}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{shown} is not a file."));
    }
    if meta.len() > MAX_PUBLIC_KEY_FILE {
        return Err(format!("{shown} is too large to be a public key."));
    }
    let info = match api::key_info(src) {
        Ok(info) => info,
        Err(_) if api::secret_key_info(src).is_ok() => {
            return Err(format!(
                "{shown} is a SECRET key, not a public key. Choose the .pub file instead, and \
                 keep secret keys to yourself."
            ));
        }
        Err(_) => return Err(format!("{shown} is not a valid public key file.")),
    };

    let stem = src
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("{shown} has a name that cannot be used."))?
        .trim()
        .to_string();
    let dest = dir.join(format!("{stem}.pub"));
    if dest.exists() {
        return Err(match api::key_info(&dest) {
            Ok(old) if old.fingerprint == info.fingerprint => {
                format!("That key is already in the folder, as “{stem}”.")
            }
            _ => format!(
                "A different key called “{stem}” is already in the folder. Rename the file you \
                 are adding, then add it again."
            ),
        });
    }
    check_name(dir, &stem)?;

    let bytes = fs::read(src).map_err(|e| format!("{shown}: {e}"))?;
    ensure_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut out = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&dest)
        .map_err(|e| format!("{}: {e}", dest.display()))?;
    std::io::Write::write_all(&mut out, &bytes).map_err(|e| format!("{}: {e}", dest.display()))?;
    Ok(Imported {
        name: stem,
        fingerprint: info.fingerprint,
    })
}

/// Whether `name` can be used for a new key in `dir`; the message says why not.
pub fn check_name(dir: &Path, name: &str) -> Result<(), String> {
    let n = name.trim();
    if n.is_empty() {
        return Err("Give the key a name.".into());
    }
    if n.chars().count() > 100 {
        return Err("That name is too long.".into());
    }
    if n.starts_with('.') || n.ends_with(' ') || n.ends_with('.') {
        return Err("A name cannot start with a dot or end with a dot or space.".into());
    }
    if n.chars()
        .any(|c| c.is_control() || r#"/\:*?"<>|"#.contains(c))
    {
        return Err(r#"A name cannot contain / \ : * ? " < > | or control characters."#.into());
    }
    for ext in ["pub", "sec"] {
        if dir.join(format!("{n}.{ext}")).exists() {
            return Err(format!(
                "There is already a key called “{n}” in this folder."
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqc::api::{KeyKind, KeygenRequest};

    #[test]
    fn a_program_in_a_windowsapps_folder_is_a_store_install() {
        assert!(in_windows_apps(Path::new(
            "C:/Program Files/WindowsApps/eljake.pqc_0.9.10.0_x64__abc/pqc-gui.exe"
        )));
        assert!(in_windows_apps(Path::new("/x/windowsapps/pqc-gui.exe")));
        assert!(!in_windows_apps(Path::new("/usr/local/bin/pqc-gui")));
        assert!(!in_windows_apps(Path::new(
            "C:/Users/a/WindowsAppsBackup/pqc-gui.exe"
        )));
    }

    #[test]
    fn a_store_install_keeps_its_keys_in_documents() {
        let k = store_key_dir(Path::new("/home/a/Documents"));
        assert!(k.starts_with("/home/a/Documents"));
        assert!(k.ends_with(Path::new("pqc").join("keys")));
        // not under the app-data folder that is deleted with the program
        assert!(!k.to_string_lossy().contains("AppData"));
    }

    #[test]
    fn an_ordinary_install_keeps_the_usual_default() {
        // the tests are never run from a Store package
        assert!(!is_store_install());
        let expected = data_dir().map_or_else(|| PathBuf::from("pqc-keys"), |d| d.join("keys"));
        assert_eq!(default_key_dir(), expected);
    }

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pqc-gui-keys-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn make(dir: &Path, name: &str, kind: KeyKind) -> api::KeygenReport {
        api::keygen(
            &KeygenRequest {
                name: &dir.join(name),
                kind,
                passphrase: None,
                meta: api::MetaInput {
                    comment: Some(format!("{name}'s key")),
                    expires: None,
                },
            },
            &mut Vec::new(),
        )
        .unwrap()
    }

    #[test]
    fn the_folder_lists_own_keys_and_other_peoples_public_keys() {
        let d = scratch("scan");
        make(&d, "zoe", KeyKind::Hybrid);
        let bob = make(&d, "Bob", KeyKind::Signing);
        // a public key somebody sent us, and things that are not keys
        let carol = make(&scratch("elsewhere"), "carol", KeyKind::Hybrid);
        fs::copy(&carol.public_key, d.join("carol.pub")).unwrap();
        fs::write(d.join("notes.txt"), "hi").unwrap();
        fs::write(d.join("broken.pub"), "garbage").unwrap();
        fs::create_dir(d.join("dir.pub")).unwrap();

        let entries = scan(&d).unwrap();
        let names: Vec<_> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["Bob", "broken", "carol", "zoe"]); // sorted ignoring case

        let by = |n: &str| entries.iter().find(|e| e.name == n).unwrap();
        let zoe = by("zoe");
        assert!(zoe.is_mine());
        assert_eq!(
            zoe.info.as_ref().unwrap().as_ref().unwrap().kind,
            KeyKind::Hybrid
        );
        assert!(
            !zoe.secret_info
                .as_ref()
                .unwrap()
                .as_ref()
                .unwrap()
                .encrypted
        );
        assert_eq!(
            zoe.info
                .as_ref()
                .unwrap()
                .as_ref()
                .unwrap()
                .comment
                .as_deref(),
            Some("zoe's key")
        );
        assert_eq!(
            by("Bob")
                .info
                .as_ref()
                .unwrap()
                .as_ref()
                .unwrap()
                .fingerprint,
            bob.fingerprint
        );
        let carol = by("carol");
        assert!(!carol.is_mine() && carol.public.is_some());
        assert!(by("broken").info.as_ref().unwrap().is_err()); // shown, with its error
    }

    #[test]
    fn a_missing_folder_is_empty_and_ensure_dir_makes_it_private() {
        let d = scratch("missing");
        let sub = d.join("a/b");
        assert!(scan(&sub).unwrap().is_empty());
        ensure_dir(&sub).unwrap();
        assert!(sub.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&sub).unwrap().permissions().mode() & 0o777,
                0o700
            );
            // an existing folder is left as it is
            fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
            ensure_dir(&d).unwrap();
            assert_eq!(
                fs::metadata(&d).unwrap().permissions().mode() & 0o777,
                0o755
            );
        }
    }

    #[test]
    fn names_are_checked() {
        let d = scratch("names");
        make(&d, "taken", KeyKind::Hybrid);
        assert!(check_name(&d, "alice").is_ok());
        assert!(check_name(&d, "  alice  ").is_ok());
        assert!(check_name(&d, "work key 2").is_ok());
        for bad in [
            "",
            "   ",
            ".hidden",
            "a/b",
            "a\\b",
            "a:b",
            "x?",
            "trail.",
            "tab\there",
        ] {
            assert!(check_name(&d, bad).is_err(), "{bad:?}");
        }
        assert!(check_name(&d, &"x".repeat(101)).is_err());
        assert!(check_name(&d, "taken").unwrap_err().contains("already"));
        // either file existing is enough
        fs::write(d.join("half.sec"), "x").unwrap();
        assert!(check_name(&d, "half").is_err());
    }

    #[test]
    fn a_public_key_can_be_added_to_the_folder() {
        let d = scratch("import");
        let there = scratch("import-from");
        let carol = make(&there, "carol", KeyKind::Hybrid);
        // into a folder that does not exist yet, from a file with another extension
        fs::copy(&carol.public_key, there.join("carol-key.txt")).unwrap();
        let keys = d.join("new/keys");
        let got = import_public(&keys, &there.join("carol-key.txt")).unwrap();
        assert_eq!(got.name, "carol-key");
        assert_eq!(got.fingerprint, carol.fingerprint);
        assert_eq!(
            fs::read(keys.join("carol-key.pub")).unwrap(),
            fs::read(&carol.public_key).unwrap()
        );
        // it is listed as somebody else's key
        let entries = scan(&keys).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(!entries[0].is_mine());
        assert_eq!(
            entries[0]
                .info
                .as_ref()
                .unwrap()
                .as_ref()
                .unwrap()
                .fingerprint,
            carol.fingerprint
        );
    }

    #[test]
    fn only_a_valid_public_key_is_added_and_nothing_is_overwritten() {
        let d = scratch("import2");
        let there = scratch("import2-from");
        let carol = make(&there, "carol", KeyKind::Hybrid);
        let dave = make(&there, "dave", KeyKind::Hybrid);
        import_public(&d, &carol.public_key).unwrap();
        let before = fs::read(d.join("carol.pub")).unwrap();

        // the same key again, and a different key with the same file name
        let again = import_public(&d, &carol.public_key).unwrap_err();
        assert!(again.contains("already in the folder"), "{again}");
        let other = there.join("other");
        fs::create_dir_all(&other).unwrap();
        fs::copy(&dave.public_key, other.join("carol.pub")).unwrap();
        let clash = import_public(&d, &other.join("carol.pub")).unwrap_err();
        assert!(clash.contains("different key"), "{clash}");
        assert_eq!(fs::read(d.join("carol.pub")).unwrap(), before);

        // a secret key is recognised and refused with a clear message
        let secret = import_public(&d, &carol.secret_key).unwrap_err();
        assert!(secret.contains("SECRET"), "{secret}");
        assert!(!d.join("carol.sec").exists());

        // not keys at all
        fs::write(there.join("note.txt"), "hello").unwrap();
        assert!(
            import_public(&d, &there.join("note.txt"))
                .unwrap_err()
                .contains("not a valid")
        );
        assert!(
            import_public(&d, &there)
                .unwrap_err()
                .contains("not a file")
        );
        assert!(import_public(&d, &there.join("missing.pub")).is_err());
        fs::write(there.join("huge.pub"), vec![b'x'; 70_000]).unwrap();
        assert!(
            import_public(&d, &there.join("huge.pub"))
                .unwrap_err()
                .contains("too large")
        );

        // our own secret key of the same name blocks the name
        make(&d, "erin", KeyKind::Hybrid);
        fs::remove_file(d.join("erin.pub")).unwrap();
        let erin = make(&there, "erin", KeyKind::Hybrid);
        assert!(
            import_public(&d, &erin.public_key)
                .unwrap_err()
                .contains("already a key")
        );

        assert_eq!(scan(&d).unwrap().len(), 2); // carol, and erin's lone .sec
    }

    #[test]
    fn a_key_can_be_deleted_and_nothing_else_is_touched() {
        let d = scratch("delete");
        make(&d, "alice", KeyKind::Hybrid);
        make(&d, "bob", KeyKind::Signing);
        let there = scratch("delete-from");
        let carol = make(&there, "carol", KeyKind::Hybrid);
        import_public(&d, &carol.public_key).unwrap();
        fs::write(d.join("notes.txt"), "keep me").unwrap();
        let find = |name: &str| {
            scan(&d)
                .unwrap()
                .into_iter()
                .find(|e| e.name == name)
                .unwrap()
        };

        // one of our own keys: both files go, the rest stays
        let removed = delete_key(&d, &find("alice")).unwrap();
        assert_eq!(removed.len(), 2);
        assert!(!d.join("alice.sec").exists() && !d.join("alice.pub").exists());
        assert!(d.join("bob.sec").exists() && d.join("bob.pub").exists());
        assert!(d.join("notes.txt").exists());

        // somebody else's public key
        assert_eq!(delete_key(&d, &find("carol")).unwrap().len(), 1);
        assert!(!d.join("carol.pub").exists());

        // a secret key whose public half is missing
        fs::remove_file(d.join("bob.pub")).unwrap();
        assert_eq!(delete_key(&d, &find("bob")).unwrap().len(), 1);
        assert_eq!(scan(&d).unwrap().len(), 0);
        assert!(d.join("notes.txt").exists());
    }

    #[test]
    fn deleting_refuses_files_outside_the_key_folder_and_empty_entries() {
        let d = scratch("delete2");
        let elsewhere = scratch("delete2-else");
        let k = make(&elsewhere, "mallory", KeyKind::Hybrid);
        let entry = scan(&elsewhere).unwrap().remove(0);
        // an entry from another folder, or one reached through `..`, is refused
        let err = delete_key(&d, &entry).unwrap_err();
        assert!(err.contains("not in the key folder"), "{err}");
        let sneaky = Entry {
            name: "x".into(),
            public: Some(d.join("../x.pub")),
            secret: None,
            info: None,
            secret_info: None,
        };
        assert!(delete_key(&d, &sneaky).is_err());
        assert!(k.secret_key.exists() && k.public_key.exists());
        let nothing = Entry {
            name: "n".into(),
            public: None,
            secret: None,
            info: None,
            secret_info: None,
        };
        assert!(delete_key(&d, &nothing).is_err());

        // a file that vanished meanwhile is not an error
        let e = {
            make(&d, "gone", KeyKind::Hybrid);
            scan(&d).unwrap().remove(0)
        };
        fs::remove_file(d.join("gone.pub")).unwrap();
        assert_eq!(delete_key(&d, &e).unwrap().len(), 1);
    }

    #[test]
    fn the_default_folder_is_a_pqc_keys_folder() {
        let d = default_key_dir();
        assert!(d.ends_with("pqc/keys") || d.ends_with("pqc-keys"), "{d:?}");
    }
}
