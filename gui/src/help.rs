//! The help page. The text is plain data so that it can be checked by tests;
//! `show` draws it. `{key_dir}` in a paragraph is replaced by the key folder,
//! and a paragraph starting with `- ` is a bullet.

use std::path::Path;

use eframe::egui::{self, RichText};

pub struct Section {
    pub title: &'static str,
    pub body: &'static [&'static str],
}

pub const SECTIONS: &[Section] = &[
    Section {
        title: "Getting started",
        body: &[
            "pqc encrypts files and folders so that only the people you choose can open them. \
             It is built to stay safe even against future quantum computers.",
            "To receive encrypted files you need a key pair: a public key (a .pub file) that you \
             give to other people, and a secret key (a .sec file) that only you keep. Make one on \
             the Keys tab with Create a new key.",
            "To send someone an encrypted file you need their public key. Or skip keys altogether \
             and encrypt with a passphrase that you share with them separately.",
        ],
    },
    Section {
        title: "Encrypting a file or folder",
        body: &[
            "- On the Encrypt tab, choose a file or folder, or drop it on the window.",
            "- Choose who can open it. Public keys: add each recipient's .pub file; any one of \
             them can decrypt. A passphrase: anyone who knows it can decrypt.",
            "- Check the name to save as, then press Encrypt. The result is a .enc file.",
            "Tick \"Also sign it\" and choose your signing key to let the recipient know it came \
             from you. They can then require your signature when they decrypt.",
            "Tick \"As text\" to get a .asc file instead, made of plain letters, which you can paste \
             into an email or chat message. Decrypting works the same for both.",
            "You are asked before an existing file is replaced. Cancel stops the work and leaves \
             nothing behind.",
        ],
    },
    Section {
        title: "Decrypting",
        body: &[
            "- On the Decrypt tab, choose the encrypted file (.enc or .asc, the app can tell).",
            "- Choose how it was locked: with your secret key, or with a passphrase.",
            "- Choose where to save it, then press Decrypt. If your secret key is protected, you \
             are asked for its passphrase.",
            "An encrypted folder is unpacked into a new folder: give a name that does not exist yet.",
            "If the sender also signed the file, the result shows the sender's fingerprint. That \
             only proves the same key signed it; compare the fingerprint with the sender's to be \
             sure who they are.",
            "To accept a file only from a particular sender, tick \"Only accept it if it was \
             signed by a particular person\" and choose their signing public key. A file that \
             someone else signed, or that is not signed, is refused and nothing is written.",
        ],
    },
    Section {
        title: "Signing and checking",
        body: &[
            "A signature shows that a file came from you and has not been changed since. It does \
             not hide the file: to keep it secret, encrypt it as well.",
            "- To sign: on the Sign tab choose the file and your signing key (make one on the Keys \
             tab with the type Signing). The signature is saved as a small .sig file. Send it \
             together with the file.",
            "- To check: choose the file, its .sig file and the signer's public key. You get a \
             clear answer: a good signature, or BAD SIGNATURE, which means the file was changed \
             or the signature is from another key. Do not trust a file with a bad signature.",
            "A good signature only proves that the holder of that key signed the file. To know \
             who that is, compare the key's fingerprint with its owner over a different channel, \
             as with encryption keys.",
        ],
    },
    Section {
        title: "Keys and fingerprints",
        body: &[
            "Your keys are kept in {key_dir}. The Keys tab lists them. When someone sends you \
             their public key, use Add a public key… to put a copy in that folder, so you can pick \
             it when you encrypt. Change… points the tab at another folder, which is remembered \
             for next time.",
            "Delete… on a key card removes the key from the folder. For one of your own keys this \
             cannot be undone, and files encrypted to it can never be opened again unless you \
             kept a backup of the .sec file.",
            "Share the .pub file freely. Never share the .sec file, and keep a backup of it: if it \
             is lost, or you forget its passphrase, files encrypted to you cannot be opened, and \
             nobody can reset that.",
            "A fingerprint is a short code that identifies one key. Before you encrypt to someone's \
             public key, check its fingerprint with them over a different channel, such as a phone \
             call or in person. If someone swapped the key on its way to you, the wrong person \
             could read your files.",
            "The comment and expiry date in a key file are not protected: anyone who can change \
             the file can change them. The fingerprint covers the key itself.",
            "Keys can expire. Encrypting to an expired key is refused; ask the owner for a new one.",
        ],
    },
    Section {
        title: "Passphrases",
        body: &[
            "A passphrase on a secret key protects the key file if someone copies it. Change \
             passphrase… on a key card sets a new one, and Remove passphrase… takes it off, which \
             you should rarely want. Use at least 12 characters; a few random words are easy to \
             remember and hard to guess.",
            "A passphrase used to encrypt a file is the only key to it: send it to the recipient \
             by a different route than the file. It cannot be recovered if forgotten.",
            "Turning the passphrase off when you create a key means anyone who gets the .sec file \
             can read your files.",
        ],
    },
    Section {
        title: "If something goes wrong",
        body: &[
            "- \"Wrong key, or data corrupted\": the file was not encrypted to this key, the \
             passphrase is wrong, or the file was damaged or changed. Nothing is written.",
            "- \"Already exists\": an encrypted folder needs a new folder name.",
            "- A key in red on the Encrypt tab is expired or is a signing key; neither can encrypt.",
            "Failed or cancelled runs never leave a half-written file.",
        ],
    },
    Section {
        title: "What this prototype cannot do yet",
        body: &[
            "- Securely erase the original after encrypting. The command-line program pqc can \
             (--shred).",
            "- Type a passphrase with an input method (for example Chinese or Japanese) while it \
             is being composed: the text appears once you confirm it. A passphrase can be at most \
             1024 bytes.",
            "The passphrase box keeps no undo history and wipes what you type as you delete it and \
             when the window closes, but it cannot reach copies the system makes before the \
             program sees a key press, and a pasted passphrase stays on the clipboard until \
             something replaces it. For the most sensitive work, prefer the command-line program.",
            "Every button, box and field has a name for screen readers, which an automatic test \
             checks, but nobody has yet tried the window with a real screen reader (VoiceOver, \
             NVDA or Orca). If you do, please report how it went.",
        ],
    },
];

const PROJECT_URL: &str = "https://github.com/eljake/pqc";

/// Draw the help page.
pub fn show(ui: &mut egui::Ui, key_dir: &Path) {
    let dir = key_dir.display().to_string();
    for (i, section) in SECTIONS.iter().enumerate() {
        egui::CollapsingHeader::new(RichText::new(section.title).strong())
            .default_open(i == 0)
            .show(ui, |ui| {
                for para in section.body {
                    let text = para.replace("{key_dir}", &dir);
                    match text.strip_prefix("- ") {
                        Some(item) => ui.label(format!("•  {item}")),
                        None => ui.label(text),
                    };
                    ui.add_space(3.0);
                }
            });
    }
    ui.add_space(8.0);
    ui.separator();
    ui.label(RichText::new("About").strong());
    ui.label(format!(
        "pqc {} · free software under the GNU GPL v3",
        env!("CARGO_PKG_VERSION")
    ));
    ui.hyperlink_to("Project page, documentation and releases", PROJECT_URL);
    ui.weak("To report a security problem, see SECURITY.md in the project.");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_section_has_text_and_a_unique_title() {
        let mut titles: Vec<_> = SECTIONS.iter().map(|s| s.title).collect();
        titles.sort_unstable();
        titles.dedup();
        assert_eq!(titles.len(), SECTIONS.len());
        for s in SECTIONS {
            assert!(!s.body.is_empty(), "{}", s.title);
            for p in s.body {
                assert!(p.trim().len() > 10, "{p:?}");
                assert_eq!(p, &p.trim(), "stray whitespace: {p:?}");
                // the only placeholder is {key_dir}; anything else would show up as typed
                assert_eq!(
                    p.replace("{key_dir}", "").matches(['{', '}']).count(),
                    0,
                    "{p:?}"
                );
            }
        }
    }

    #[test]
    fn the_help_names_the_tabs_and_buttons_that_exist() {
        let all = SECTIONS
            .iter()
            .flat_map(|s| s.body.iter().copied())
            .collect::<Vec<_>>()
            .join("\n");
        for word in [
            "Encrypt tab",
            "Decrypt tab",
            "Keys tab",
            "Create a new key",
            "As text",
            "Change…",
            "fingerprint",
        ] {
            assert!(all.contains(word), "help should mention {word:?}");
        }
        // keep the text honest about what the program offers
        assert!(all.contains("{key_dir}"));
        assert!(!all.contains('@'), "no e-mail addresses in the help");
    }
}
