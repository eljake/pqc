//! What the GUI remembers between runs: for now, which folder holds the keys.
//! It is one small text file in the per-user data folder, next to the keys:
//!
//! ```text
//! key_folder = /Users/alice/Documents/keys
//! ```
//!
//! No window code here. Everything takes the file's path as a parameter, so the
//! tests never touch the real settings.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::keys;

const FILE_NAME: &str = "gui-settings.txt";

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Settings {
    /// The key folder the person chose, if it is not the default one.
    pub key_folder: Option<PathBuf>,
}

/// Where the settings file is, or `None` if the system has no per-user data folder.
pub fn settings_path() -> Option<PathBuf> {
    keys::data_dir().map(|d| d.join(FILE_NAME))
}

/// Read settings from text. Lines it does not understand, comments and blank
/// lines are ignored, so a newer or hand-edited file never stops the app.
pub fn parse(text: &str) -> Settings {
    let mut s = Settings::default();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=')
            && key.trim() == "key_folder"
            && !value.trim().is_empty()
        {
            s.key_folder = Some(PathBuf::from(value.trim()));
        }
    }
    s
}

/// The text to store. A folder whose name cannot be written as plain text is
/// not stored; the app then simply starts in the default folder.
pub fn render(s: &Settings) -> Result<String, String> {
    let mut out = String::from("# Settings of pqc-gui. You can edit this file.\n");
    if let Some(dir) = &s.key_folder {
        let text = dir
            .to_str()
            .filter(|t| !t.contains(['\n', '\r']))
            .ok_or("its name cannot be stored as plain text")?;
        out.push_str(&format!("key_folder = {text}\n"));
    }
    Ok(out)
}

/// Load the settings; a missing or unreadable file means the defaults.
pub fn load(path: &Path) -> Settings {
    fs::read_to_string(path).map_or_else(|_| Settings::default(), |t| parse(&t))
}

/// Store the settings. The file is written whole and then moved into place, so
/// a crash never leaves half a file behind.
pub fn save(path: &Path, s: &Settings) -> io::Result<()> {
    let text = render(s).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, text)?;
    fs::rename(&tmp, path).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
}

/// Remember `dir` as the key folder for the next run. The default folder is
/// remembered by forgetting the setting, so the default can change later.
pub fn remember_folder(file: &Path, dir: &Path, default: &Path) -> io::Result<()> {
    save(
        file,
        &Settings {
            key_folder: (dir != default).then(|| dir.to_path_buf()),
        },
    )
}

/// The folder to start in: the saved one if it is still there, otherwise the
/// default, with a note saying why.
pub fn startup_folder(saved: Option<PathBuf>, default: PathBuf) -> (PathBuf, Option<String>) {
    match saved {
        Some(dir) if dir.is_dir() => (dir, None),
        Some(dir) => {
            let note = format!(
                "The key folder you chose, {}, was not found (is the drive connected?). \
                 Showing the default folder instead.",
                dir.display()
            );
            (default, Some(note))
        }
        None => (default, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("pqc-gui-settings-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn settings_survive_a_save_and_load() {
        let d = scratch("roundtrip");
        let file = d.join("deeper/gui-settings.txt");
        let want = Settings {
            key_folder: Some(PathBuf::from("/some folder/with spaces/and = signs")),
        };
        save(&file, &want).unwrap();
        assert_eq!(load(&file), want);
        // saving again replaces it, and leaves no temporary file
        let none = Settings::default();
        save(&file, &none).unwrap();
        assert_eq!(load(&file), none);
        assert_eq!(fs::read_dir(file.parent().unwrap()).unwrap().count(), 1);
    }

    #[test]
    fn a_missing_or_odd_file_means_the_defaults() {
        let d = scratch("odd");
        assert_eq!(load(&d.join("nothing-here")), Settings::default());
        assert_eq!(parse(""), Settings::default());
        assert_eq!(
            parse("\u{0}\u{1}garbage\n===\nkey_folder\n"),
            Settings::default()
        );
        assert_eq!(parse("key_folder =   \n"), Settings::default());
        // unknown lines, comments and spacing are fine; the last value wins
        let s = parse("# hi\nfuture_thing = 1\n  key_folder=/a\r\nkey_folder = /b  \n");
        assert_eq!(s.key_folder, Some(PathBuf::from("/b")));
        // the file is a directory: unreadable, so the defaults
        assert_eq!(load(&d), Settings::default());
    }

    #[test]
    fn a_folder_that_cannot_be_written_as_text_is_refused() {
        let bad = Settings {
            key_folder: Some(PathBuf::from("/one\ntwo")),
        };
        assert!(render(&bad).is_err());
        let d = scratch("refuse");
        assert!(save(&d.join("s.txt"), &bad).is_err());
        assert!(!d.join("s.txt").exists());
        assert_eq!(fs::read_dir(&d).unwrap().count(), 0);
    }

    #[test]
    fn choosing_a_folder_remembers_it_and_choosing_the_default_forgets_it() {
        let d = scratch("remember");
        let file = d.join("gui-settings.txt");
        let (default, mine) = (d.join("default"), d.join("mine"));
        remember_folder(&file, &mine, &default).unwrap();
        assert_eq!(load(&file).key_folder, Some(mine.clone()));
        let (back, _) = startup_folder(load(&file).key_folder, default.clone());
        assert_eq!(back, default); // it does not exist yet, so the default
        fs::create_dir_all(&mine).unwrap();
        assert_eq!(
            startup_folder(load(&file).key_folder, default.clone()).0,
            mine
        );
        remember_folder(&file, &default, &default).unwrap();
        assert_eq!(load(&file).key_folder, None);
        // an unwritable place is an error, not a crash
        let blocked = d.join("a-file");
        fs::write(&blocked, "x").unwrap();
        assert!(remember_folder(&blocked.join("sub/s.txt"), &mine, &default).is_err());
    }

    #[test]
    fn the_saved_folder_is_used_only_while_it_exists() {
        let d = scratch("startup");
        let default = PathBuf::from("/the/default");
        let (dir, note) = startup_folder(Some(d.clone()), default.clone());
        assert_eq!((dir, note), (d.clone(), None));
        let (dir, note) = startup_folder(None, default.clone());
        assert_eq!((dir, note), (default.clone(), None));
        let gone = d.join("unplugged");
        let (dir, note) = startup_folder(Some(gone.clone()), default.clone());
        assert_eq!(dir, default);
        let note = note.unwrap();
        assert!(
            note.contains("unplugged") && note.contains("not found"),
            "{note}"
        );
        // a file is not a folder either
        fs::write(d.join("file"), "x").unwrap();
        assert!(startup_folder(Some(d.join("file")), default).1.is_some());
    }

    #[test]
    fn the_settings_file_sits_next_to_the_keys() {
        if let Some(p) = settings_path() {
            assert_eq!(p.file_name().unwrap(), FILE_NAME);
            assert_eq!(p.parent(), keys::default_key_dir().parent());
        }
    }
}
