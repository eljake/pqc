//! Runs the real `pqc` binary to check `--quiet` and `--json`.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

// ---------- a small strict JSON parser, so the tests do not trust our own writer ----------

#[derive(Debug, Clone, PartialEq)]
enum J {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

impl J {
    fn get(&self, key: &str) -> &J {
        match self {
            J::Obj(v) => v
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v)
                .unwrap_or_else(|| panic!("no field {key:?} in {self:?}")),
            _ => panic!("not an object: {self:?}"),
        }
    }
    fn has(&self, key: &str) -> bool {
        matches!(self, J::Obj(v) if v.iter().any(|(k, _)| k == key))
    }
    fn str(&self) -> &str {
        match self {
            J::Str(s) => s,
            _ => panic!("not a string: {self:?}"),
        }
    }
    fn bool(&self) -> bool {
        match self {
            J::Bool(b) => *b,
            _ => panic!("not a bool: {self:?}"),
        }
    }
}

struct P<'a>(&'a [u8], usize);

impl P<'_> {
    fn ws(&mut self) {
        while self.0.get(self.1).is_some_and(u8::is_ascii_whitespace) {
            self.1 += 1;
        }
    }
    fn eat(&mut self, c: u8) {
        self.ws();
        assert_eq!(
            self.0.get(self.1),
            Some(&c),
            "expected {:?} at {}",
            c as char,
            self.1
        );
        self.1 += 1;
    }
    fn lit(&mut self, word: &str, v: J) -> J {
        assert!(
            self.0[self.1..].starts_with(word.as_bytes()),
            "bad literal at {}",
            self.1
        );
        self.1 += word.len();
        v
    }
    fn string(&mut self) -> String {
        self.eat(b'"');
        let mut out = Vec::new();
        loop {
            let c = self.0[self.1];
            self.1 += 1;
            match c {
                b'"' => return String::from_utf8(out).expect("utf-8"),
                b'\\' => {
                    let e = self.0[self.1];
                    self.1 += 1;
                    match e {
                        b'"' | b'\\' | b'/' => out.push(e),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let hex = std::str::from_utf8(&self.0[self.1..self.1 + 4]).unwrap();
                            self.1 += 4;
                            let ch = char::from_u32(u32::from_str_radix(hex, 16).unwrap()).unwrap();
                            out.extend_from_slice(ch.to_string().as_bytes());
                        }
                        _ => panic!("bad escape"),
                    }
                }
                c if c < 0x20 => panic!("raw control character in a JSON string"),
                c => out.push(c),
            }
        }
    }
    fn value(&mut self) -> J {
        self.ws();
        match self.0[self.1] {
            b'{' => {
                self.1 += 1;
                let mut v = Vec::new();
                self.ws();
                if self.0[self.1] == b'}' {
                    self.1 += 1;
                    return J::Obj(v);
                }
                loop {
                    let k = self.string();
                    self.eat(b':');
                    v.push((k, self.value()));
                    self.ws();
                    match self.0[self.1] {
                        b',' => self.1 += 1,
                        b'}' => {
                            self.1 += 1;
                            return J::Obj(v);
                        }
                        _ => panic!("bad object at {}", self.1),
                    }
                }
            }
            b'[' => {
                self.1 += 1;
                let mut v = Vec::new();
                self.ws();
                if self.0[self.1] == b']' {
                    self.1 += 1;
                    return J::Arr(v);
                }
                loop {
                    v.push(self.value());
                    self.ws();
                    match self.0[self.1] {
                        b',' => self.1 += 1,
                        b']' => {
                            self.1 += 1;
                            return J::Arr(v);
                        }
                        _ => panic!("bad array at {}", self.1),
                    }
                }
            }
            b'"' => J::Str(self.string()),
            b't' => self.lit("true", J::Bool(true)),
            b'f' => self.lit("false", J::Bool(false)),
            b'n' => self.lit("null", J::Null),
            _ => {
                let start = self.1;
                while self
                    .0
                    .get(self.1)
                    .is_some_and(|c| b"+-.0123456789eE".contains(c))
                {
                    self.1 += 1;
                }
                J::Num(
                    std::str::from_utf8(&self.0[start..self.1])
                        .unwrap()
                        .parse()
                        .expect("number"),
                )
            }
        }
    }
}

fn parse(s: &str) -> J {
    let mut p = P(s.as_bytes(), 0);
    let v = p.value();
    p.ws();
    assert_eq!(p.1, s.len(), "trailing text after the JSON value: {s:?}");
    v
}

// ---------- helpers ----------

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pqc-cli-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn pqc(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pqc"))
        .current_dir(dir)
        .args(args)
        .env_remove("PQC_PASSPHRASE")
        .env_remove("PQC_NEW_PASSPHRASE")
        .output()
        .expect("run pqc")
}

fn text(b: &[u8]) -> String {
    String::from_utf8(b.to_vec()).unwrap()
}

/// Run, expect success, and return the single JSON object on stdout.
fn ok_json(dir: &Path, args: &[&str]) -> J {
    let o = pqc(dir, args);
    assert!(o.status.success(), "{args:?} failed: {}", text(&o.stderr));
    assert_eq!(text(&o.stderr), "", "{args:?} wrote to stderr");
    let out = text(&o.stdout);
    assert_eq!(out.matches('\n').count(), 1, "one line expected: {out:?}");
    let v = parse(&out);
    assert!(v.get("ok").bool());
    v
}

/// Run, expect failure, and return the JSON error on stdout.
fn err_json(dir: &Path, args: &[&str]) -> J {
    let o = pqc(dir, args);
    assert!(!o.status.success(), "{args:?} should have failed");
    assert_eq!(text(&o.stderr), "", "{args:?} wrote to stderr");
    let v = parse(&text(&o.stdout));
    assert!(!v.get("ok").bool());
    v
}

fn keys(dir: &Path) {
    for args in [
        &["keygen", "--no-passphrase", "alice"][..],
        &["keygen", "--no-passphrase", "--sign", "signer"][..],
        &["keygen", "--no-passphrase", "--sign", "other"][..],
    ] {
        assert!(pqc(dir, args).status.success());
    }
}

// ---------- tests ----------

#[test]
fn json_results_for_every_command() {
    let d = scratch("json");
    let v = ok_json(
        &d,
        &[
            "keygen",
            "--json",
            "--no-passphrase",
            "--comment",
            "Al \"the\" key",
            "--expires",
            "30d",
            "alice",
        ],
    );
    assert_eq!(v.get("command").str(), "keygen");
    assert_eq!(v.get("type").str(), "hybrid");
    assert_eq!(v.get("public_key").str(), "alice.pub");
    assert_eq!(v.get("secret_key").str(), "alice.sec");
    assert!(!v.get("encrypted").bool());
    assert_eq!(v.get("comment").str(), "Al \"the\" key");
    assert_ne!(v.get("expires"), &J::Null);
    // the unencrypted-key warning is part of the result, not on stderr
    assert!(
        matches!(v.get("warnings"), J::Arr(w) if w.iter().any(|x| x.str().contains("UNENCRYPTED")))
    );
    let fp = v.get("fingerprint").str().to_string();
    assert_eq!(fp.split('-').count(), 8);

    ok_json(
        &d,
        &["keygen", "--json", "--no-passphrase", "--sign", "signer"],
    );
    assert_eq!(
        ok_json(
            &d,
            &["keygen", "--json", "--no-passphrase", "--pq-only", "legacy"]
        )
        .get("type")
        .str(),
        "ml-kem-768"
    );

    let v = ok_json(&d, &["fingerprint", "--json", "alice.pub"]);
    assert_eq!(v.get("fingerprint").str(), fp);
    let v = ok_json(&d, &["info", "alice.pub", "--json"]);
    assert_eq!(v.get("type").str(), "hybrid");
    assert!(!v.get("expired").bool());
    assert_ne!(v.get("days_left"), &J::Null);
    assert_eq!(v.get("comment").str(), "Al \"the\" key");
    let v = ok_json(&d, &["pubkey", "--json", "alice.sec", "-o", "again.pub"]);
    assert_eq!(v.get("fingerprint").str(), fp);

    std::fs::write(d.join("msg.txt"), "hello json\n").unwrap();
    let v = ok_json(
        &d,
        &[
            "encrypt",
            "--json",
            "-k",
            "alice.pub",
            "--sign-with",
            "signer.sec",
            "-o",
            "m.enc",
            "msg.txt",
        ],
    );
    assert_eq!(v.get("output").str(), "m.enc");
    assert!(v.get("signed").bool());
    assert!(!v.get("folder").bool());
    assert!(!v.get("passphrase").bool());
    assert_eq!(v.get("recipients"), &J::Num(1.0));
    // the signer's fingerprint, found two ways
    let signer_fp = ok_json(&d, &["fingerprint", "--json", "signer.pub"])
        .get("fingerprint")
        .str()
        .to_string();

    let v = ok_json(
        &d,
        &[
            "decrypt",
            "--json",
            "-k",
            "alice.sec",
            "-o",
            "m.out",
            "m.enc",
        ],
    );
    assert!(v.get("signed").bool());
    assert_eq!(v.get("signer").str(), signer_fp);
    assert!(!v.get("signer_verified").bool());
    let v = ok_json(
        &d,
        &[
            "decrypt",
            "--json",
            "-k",
            "alice.sec",
            "--verify-with",
            "signer.pub",
            "-o",
            "m.out2",
            "m.enc",
        ],
    );
    assert!(v.get("signer_verified").bool());
    assert_eq!(
        std::fs::read_to_string(d.join("m.out2")).unwrap(),
        "hello json\n"
    );

    let v = ok_json(
        &d,
        &[
            "sign",
            "--json",
            "-k",
            "signer.sec",
            "-o",
            "msg.sig",
            "msg.txt",
        ],
    );
    assert_eq!(v.get("signature").str(), "msg.sig");
    let v = ok_json(
        &d,
        &[
            "verify",
            "--json",
            "-k",
            "signer.pub",
            "-s",
            "msg.sig",
            "msg.txt",
        ],
    );
    assert!(v.get("valid").bool());
    assert_eq!(v.get("signer").str(), signer_fp);

    let v = ok_json(&d, &["passwd", "--json", "--no-passphrase", "alice.sec"]);
    assert!(!v.get("encrypted").bool());
}

#[test]
fn json_folders_armor_and_shred() {
    let d = scratch("folder");
    keys(&d);
    std::fs::create_dir_all(d.join("tree/sub")).unwrap();
    std::fs::write(d.join("tree/sub/a.txt"), "a").unwrap();
    let v = ok_json(
        &d,
        &[
            "encrypt",
            "--json",
            "-a",
            "-k",
            "alice.pub",
            "--shred",
            "-o",
            "t.asc",
            "tree",
        ],
    );
    assert!(v.get("folder").bool() && v.get("armor").bool() && v.get("shredded").bool());
    assert!(!d.join("tree").exists());
    let v = ok_json(
        &d,
        &[
            "decrypt",
            "--json",
            "-k",
            "alice.sec",
            "-o",
            "back",
            "t.asc",
        ],
    );
    assert!(v.get("folder").bool());
    assert_eq!(
        std::fs::read_to_string(d.join("back/sub/a.txt")).unwrap(),
        "a"
    );

    // a symlink is not encrypted, so the folder stays and a warning says so
    #[cfg(unix)]
    {
        std::fs::create_dir_all(d.join("t2")).unwrap();
        std::fs::write(d.join("t2/f"), "f").unwrap();
        std::os::unix::fs::symlink("/nonexistent", d.join("t2/link")).unwrap();
        let v = ok_json(
            &d,
            &[
                "encrypt",
                "--json",
                "-k",
                "alice.pub",
                "--shred",
                "-o",
                "t2.enc",
                "t2",
            ],
        );
        assert!(!v.get("shredded").bool());
        let J::Arr(w) = v.get("warnings") else {
            panic!("warnings")
        };
        assert!(w.len() == 2, "{w:?}"); // the skipped symlink and the kept folder
    }
}

#[test]
fn json_errors_are_json_with_a_failing_status() {
    let d = scratch("errors");
    keys(&d);
    std::fs::write(d.join("msg.txt"), "data").unwrap();
    let v = err_json(
        &d,
        &[
            "encrypt",
            "--json",
            "-k",
            "missing.pub",
            "-o",
            "x.enc",
            "msg.txt",
        ],
    );
    assert_eq!(v.get("command").str(), "encrypt");
    assert!(v.get("error").str().contains("missing.pub"));
    assert!(!v.has("code"));
    assert!(!d.join("x.enc").exists());

    // stdout is for the result, so data may not go there as well
    for args in [
        &["encrypt", "--json", "-k", "alice.pub", "msg.txt"][..],
        &["decrypt", "--json", "-k", "alice.sec", "msg.txt"][..],
        &["sign", "--json", "-k", "signer.sec", "msg.txt"][..],
        &["pubkey", "--json", "alice.sec"][..],
    ] {
        let v = err_json(&d, args);
        assert!(v.get("error").str().contains("--json needs -o"), "{args:?}");
    }

    // a bad signature has its own code; a wrong key does not
    assert!(
        pqc(
            &d,
            &["sign", "-k", "signer.sec", "-o", "msg.sig", "msg.txt"]
        )
        .status
        .success()
    );
    let v = err_json(
        &d,
        &[
            "verify",
            "--json",
            "-k",
            "other.pub",
            "-s",
            "msg.sig",
            "msg.txt",
        ],
    );
    assert_eq!(v.get("code").str(), "invalid_signature");
    std::fs::write(d.join("msg.txt"), "changed").unwrap();
    let v = err_json(
        &d,
        &[
            "verify",
            "--json",
            "-k",
            "signer.pub",
            "-s",
            "msg.sig",
            "msg.txt",
        ],
    );
    assert_eq!(v.get("code").str(), "invalid_signature");

    // an encrypted file made for someone else
    assert!(
        pqc(
            &d,
            &["encrypt", "-k", "alice.pub", "-o", "m.enc", "msg.txt"]
        )
        .status
        .success()
    );
    assert!(
        pqc(&d, &["keygen", "--no-passphrase", "eve"])
            .status
            .success()
    );
    let v = err_json(
        &d,
        &["decrypt", "--json", "-k", "eve.sec", "-o", "o", "m.enc"],
    );
    assert!(!v.has("code"));
    assert!(!d.join("o").exists());
}

#[test]
fn expired_key_warning_goes_into_the_json() {
    let d = scratch("expired");
    keys(&d);
    let pubtext = std::fs::read_to_string(d.join("alice.pub")).unwrap();
    let key_line = pubtext.lines().next().unwrap();
    std::fs::write(
        d.join("old.pub"),
        format!("{key_line}\nexpires: 2021-01-01\n"),
    )
    .unwrap();
    std::fs::write(d.join("msg.txt"), "x").unwrap();
    let v = err_json(
        &d,
        &[
            "encrypt", "--json", "-k", "old.pub", "-o", "m.enc", "msg.txt",
        ],
    );
    assert!(v.get("error").str().contains("expired"));
    let v = ok_json(
        &d,
        &[
            "encrypt",
            "--json",
            "--allow-expired",
            "-k",
            "old.pub",
            "-o",
            "m.enc",
            "msg.txt",
        ],
    );
    let J::Arr(w) = v.get("warnings") else {
        panic!()
    };
    assert!(
        w.iter().any(|x| x.str().contains("expired on 2021-01-01")),
        "{w:?}"
    );
    let v = ok_json(&d, &["info", "--json", "old.pub"]);
    assert!(v.get("expired").bool());
}

#[test]
fn quiet_hides_status_but_keeps_results_warnings_and_errors() {
    let d = scratch("quiet");
    // keygen: nothing on stdout, nothing on stderr except the warning
    let o = pqc(&d, &["keygen", "-q", "--no-passphrase", "alice"]);
    assert!(o.status.success());
    assert_eq!(text(&o.stdout), "");
    let err = text(&o.stderr);
    assert!(
        err.contains("warning: secret key is stored UNENCRYPTED"),
        "{err}"
    );
    assert!(
        !err.contains("wrote") && !err.contains("fingerprint"),
        "{err}"
    );
    assert!(
        pqc(
            &d,
            &["keygen", "--quiet", "--no-passphrase", "--sign", "signer"]
        )
        .status
        .success()
    );

    // the normal run says more
    let o = pqc(&d, &["keygen", "--no-passphrase", "bob"]);
    let err = text(&o.stderr);
    assert!(
        err.contains("wrote bob.pub") && err.contains("fingerprint:"),
        "{err}"
    );

    // a fingerprint is the result itself, so quiet keeps it
    let o = pqc(&d, &["fingerprint", "-q", "alice.pub"]);
    assert_eq!(text(&o.stdout).trim().split('-').count(), 8);

    std::fs::write(d.join("msg.txt"), "data").unwrap();
    let o = pqc(
        &d,
        &["encrypt", "-q", "-k", "alice.pub", "-o", "m.enc", "msg.txt"],
    );
    assert!(o.status.success() && o.stdout.is_empty() && o.stderr.is_empty());
    let o = pqc(
        &d,
        &["sign", "-q", "-k", "signer.sec", "-o", "m.sig", "msg.txt"],
    );
    assert!(o.status.success() && o.stdout.is_empty() && o.stderr.is_empty());

    // verify: "signature valid" normally, silence with -q; the status tells
    let o = pqc(
        &d,
        &["verify", "-k", "signer.pub", "-s", "m.sig", "msg.txt"],
    );
    assert_eq!(text(&o.stdout), "signature valid\n");
    let o = pqc(
        &d,
        &["verify", "-q", "-k", "signer.pub", "-s", "m.sig", "msg.txt"],
    );
    assert!(o.status.success() && o.stdout.is_empty() && o.stderr.is_empty());

    // decrypt data still reaches stdout under -q
    let o = pqc(&d, &["decrypt", "-q", "-k", "alice.sec", "m.enc"]);
    assert_eq!(text(&o.stdout), "data");

    // errors are not hidden, and the status is still non-zero
    std::fs::write(d.join("msg.txt"), "changed").unwrap();
    let o = pqc(
        &d,
        &["verify", "-q", "-k", "signer.pub", "-s", "m.sig", "msg.txt"],
    );
    assert!(!o.status.success());
    assert!(text(&o.stderr).starts_with("error: signature is INVALID"));
}
