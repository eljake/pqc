//! Known-answer tests: the official NIST vectors for ML-KEM-768 (FIPS 203) and
//! ML-DSA-65 (FIPS 204), checked through the same entry points `pqc` uses
//! (`parse_seed`, `parse_ek`, the public key file text, the verifier), plus
//! vectors for the other algorithms from their RFCs. The NIST data is in
//! `tests/kat/` (see its `extract.py` for where it comes from).

use super::*;
use std::collections::HashMap;

type Record = HashMap<String, String>;

/// Records are blocks of `key=value` lines separated by blank lines; `#` lines
/// are comments.
fn records(text: &str) -> Vec<Record> {
    let mut out = Vec::new();
    let mut cur = Record::new();
    for line in text.lines() {
        if line.starts_with('#') {
            continue;
        }
        if line.trim().is_empty() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            continue;
        }
        let (k, v) = line.split_once('=').expect("key=value");
        cur.insert(k.to_string(), v.to_string());
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn bytes(r: &Record, key: &str) -> Vec<u8> {
    unhex(&r[key]).unwrap_or_else(|_| panic!("bad hex in {key} of test {}", r["tc"]))
}

fn of_type<'a>(all: &'a [Record], t: &str) -> Vec<&'a Record> {
    all.iter().filter(|r| r["type"] == t).collect()
}

fn sha256_hex(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}

#[test]
fn ml_kem_768_key_generation() {
    let all = records(include_str!("../tests/kat/mlkem768.txt"));
    let tests = of_type(&all, "keygen");
    assert!(tests.len() >= 25);
    for r in tests {
        let seed = bytes(r, "d")
            .into_iter()
            .chain(bytes(r, "z"))
            .collect::<Vec<u8>>();
        // the same parser a secret key file goes through
        let dk = parse_seed(&seed).unwrap();
        let ek = dk.encapsulation_key().to_bytes();
        assert_eq!(hex(ek.as_slice()), r["ek"], "tc {}", r["tc"]);
        #[allow(deprecated)]
        {
            use ml_kem::ExpandedKeyEncoding;
            assert_eq!(
                sha256_hex(dk.to_expanded_bytes().as_slice()),
                r["dk_sha256"],
                "tc {}",
                r["tc"]
            );
        }
        assert_eq!(dk.to_seed().unwrap().as_slice(), &seed[..]);
        // and the public key file it produces
        let pk = PubKey::Pq(parse_ek(&bytes(r, "ek")).unwrap());
        assert_eq!(public_key_text(&pk), format!("{PUB_PREFIX}{}\n", r["ek"]));
    }
}

#[test]
fn ml_kem_768_encapsulation() {
    let all = records(include_str!("../tests/kat/mlkem768.txt"));
    let tests = of_type(&all, "encap");
    assert!(tests.len() >= 25);
    for r in tests {
        let ek = parse_ek(&bytes(r, "ek")).unwrap();
        let m = ml_kem::B32::try_from(&bytes(r, "m")[..]).unwrap();
        let (c, k) = ek.encapsulate_deterministic(&m);
        assert_eq!(hex(c.as_slice()), r["c"], "tc {}", r["tc"]);
        assert_eq!(hex(k.as_slice()), r["k"], "tc {}", r["tc"]);
    }
}

#[test]
fn ml_kem_768_decapsulation_including_implicit_rejection() {
    let all = records(include_str!("../tests/kat/mlkem768.txt"));
    let tests = of_type(&all, "decap");
    assert!(tests.len() >= 10);
    for r in tests {
        #[allow(deprecated)]
        let dk = {
            let enc = ml_kem::ExpandedDecapsulationKey::<MlKem768>::try_from(&bytes(r, "dk")[..])
                .expect("expanded key length");
            DecapsulationKey::<MlKem768>::from_expanded(&enc).expect("valid expanded key")
        };
        let c = Ciphertext::<MlKem768>::try_from(&bytes(r, "c")[..]).unwrap();
        let k = dk.decapsulate(&c);
        assert_eq!(hex(k.as_slice()), r["k"], "tc {}: {}", r["tc"], r["reason"]);
    }
}

#[test]
fn ml_kem_768_public_key_validation() {
    let all = records(include_str!("../tests/kat/mlkem768.txt"));
    let tests = of_type(&all, "ekcheck");
    assert!(tests.len() >= 10);
    let (mut good, mut bad) = (0, 0);
    for r in tests {
        let accepted = parse_ek(&bytes(r, "ek")).is_ok();
        assert_eq!(accepted, r["ok"] == "1", "tc {}: {}", r["tc"], r["reason"]);
        if accepted {
            good += 1;
        } else {
            bad += 1;
        }
    }
    assert!(good > 0 && bad > 0, "the set should hold both kinds");
}

#[test]
fn ml_dsa_65_key_generation() {
    let all = records(include_str!("../tests/kat/mldsa65.txt"));
    let tests = of_type(&all, "keygen");
    assert!(tests.len() >= 25);
    for r in tests {
        let seed = ml_dsa::Seed::try_from(&bytes(r, "seed")[..]).unwrap();
        let sk = SigningKey::<MlDsa65>::from_seed(&seed);
        assert_eq!(
            hex(sk.verifying_key().to_bytes().as_slice()),
            r["pk"],
            "tc {}",
            r["tc"]
        );
        #[allow(deprecated)]
        {
            assert_eq!(
                sha256_hex(sk.expanded_key().to_expanded().as_slice()),
                r["sk_sha256"],
                "tc {}",
                r["tc"]
            );
        }
        // the public key file for it, and the fingerprint input
        let pk = public_of(&SecKey::Sign(sk));
        assert_eq!(
            public_key_text(&pk),
            format!("{SIGN_PUB_PREFIX}{}\n", r["pk"])
        );
    }
}

fn verifies(r: &Record) -> bool {
    let Ok(enc) = bytes(r, "pk").as_slice().try_into() else {
        return false;
    };
    let vk = VerifyingKey::<MlDsa65>::decode(&enc);
    let Ok(sig) = Signature::<MlDsa65>::try_from(bytes(r, "sig").as_slice()) else {
        return false; // a malformed signature is a rejection
    };
    vk.verify_with_context(&bytes(r, "msg"), &bytes(r, "ctx"), &sig)
}

#[test]
fn ml_dsa_65_signature_verification() {
    let all = records(include_str!("../tests/kat/mldsa65.txt"));
    let tests = of_type(&all, "sigver");
    assert!(tests.len() >= 15);
    let (mut good, mut bad) = (0, 0);
    for r in tests {
        let expected = r["ok"] == "1";
        assert_eq!(verifies(r), expected, "tc {}: {}", r["tc"], r["reason"]);
        if expected {
            good += 1;
        } else {
            bad += 1;
        }
    }
    assert!(good > 0 && bad > 0, "the set should hold both kinds");
}

#[test]
fn ml_dsa_65_deterministic_signing() {
    let all = records(include_str!("../tests/kat/mldsa65.txt"));
    let tests = of_type(&all, "siggen");
    assert!(tests.len() >= 8);
    for r in tests {
        #[allow(deprecated)]
        let sk = ml_dsa::ExpandedSigningKey::<MlDsa65>::from_expanded(
            &bytes(r, "sk")
                .as_slice()
                .try_into()
                .expect("expanded key length"),
        );
        let sig = sk
            .sign_deterministic(&bytes(r, "msg"), &bytes(r, "ctx"))
            .unwrap();
        assert_eq!(hex(sig.encode().as_slice()), r["sig"], "tc {}", r["tc"]);
        // and our verifier accepts what the official vector signed
        assert!(verifies(&Record::from([
            ("tc".into(), r["tc"].clone()),
            ("pk".into(), r["pk"].clone()),
            ("msg".into(), r["msg"].clone()),
            ("ctx".into(), r["ctx"].clone()),
            ("sig".into(), r["sig"].clone()),
        ])));
    }
}

// ---------- the other primitives, with the vectors from their RFCs ----------

fn h(s: &str) -> Vec<u8> {
    unhex(&s.split_whitespace().collect::<String>()).unwrap()
}

/// RFC 8439, section 2.8.2.
#[test]
fn chacha20_poly1305_rfc8439() {
    let key: Vec<u8> = (0x80..=0x9f).collect();
    let nonce = h("07000000 4041424344454647");
    let aad = h("50515253 c0c1c2c3 c4c5c6c7");
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let ct = h(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6
                3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36
                92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc
                3ff4def08e4b7a9de576d26586cec64b6116",
    );
    let tag = h("1ae10b594f09e26a7e902ecbd0600691");
    let cipher = cipher_from(key.as_slice().try_into().unwrap());
    let out = cipher
        .encrypt(
            &Nonce::try_from(nonce.as_slice()).unwrap(),
            Payload { msg: pt, aad: &aad },
        )
        .unwrap();
    assert_eq!(out, [ct.clone(), tag.clone()].concat());
    let back = cipher
        .decrypt(
            &Nonce::try_from(nonce.as_slice()).unwrap(),
            Payload {
                msg: &out,
                aad: &aad,
            },
        )
        .unwrap();
    assert_eq!(back, pt);
}

/// RFC 5869, appendix A.1 (the HKDF-SHA256 used to derive every file key).
#[test]
fn hkdf_sha256_rfc5869() {
    let ikm = [0x0bu8; 22];
    let salt = h("000102030405060708090a0b0c");
    let info = h("f0f1f2f3f4f5f6f7f8f9");
    let mut okm = [0u8; 42];
    Hkdf::<Sha256>::new(Some(&salt), &ikm)
        .expand(&info, &mut okm)
        .unwrap();
    assert_eq!(
        okm.to_vec(),
        h(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf
           34007208d5b887185865"
        )
    );
}

/// RFC 7748, section 6.1 (the X25519 half of the hybrid).
#[test]
fn x25519_rfc7748() {
    let a: [u8; 32] = h("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        .try_into()
        .unwrap();
    let b: [u8; 32] = h("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        .try_into()
        .unwrap();
    let (a, b) = (XSecret::from(a), XSecret::from(b));
    let (pa, pb) = (XPublic::from(&a), XPublic::from(&b));
    assert_eq!(
        pa.as_bytes().to_vec(),
        h("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    );
    assert_eq!(
        pb.as_bytes().to_vec(),
        h("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    );
    let shared = h("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    assert_eq!(a.diffie_hellman(&pb).as_bytes().to_vec(), shared);
    assert_eq!(b.diffie_hellman(&pa).as_bytes().to_vec(), shared);
}

/// FIPS 180-4 examples: the digests behind fingerprints and signatures.
#[test]
fn sha2_fips180() {
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hex(&Sha512::digest(b"abc")),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
         2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );
}

/// RFC 9106, section 5.3: Argon2id with its secret and associated data. `pqc`
/// uses neither, but this pins the parameter order and the version.
#[test]
fn argon2id_rfc9106() {
    use argon2::{AssociatedData, ParamsBuilder};
    let params = ParamsBuilder::new()
        .m_cost(32)
        .t_cost(3)
        .p_cost(4)
        .data(AssociatedData::new(&[4u8; 12]).unwrap())
        .output_len(32)
        .build()
        .unwrap();
    let argon =
        Argon2::new_with_secret(&[3u8; 8], Algorithm::Argon2id, Version::V0x13, params).unwrap();
    let mut out = [0u8; 32];
    argon
        .hash_password_into(&[1u8; 32], &[2u8; 16], &mut out)
        .unwrap();
    assert_eq!(
        out.to_vec(),
        h("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
    );
}

// ---------- the published format test vectors (tests/vectors/) ----------

const PASSPHRASE: &str = "correct horse battery staple";

fn vector(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(name)
}

fn vbytes(name: &str) -> Vec<u8> {
    fs::read(vector(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn message() -> Vec<u8> {
    vbytes("message.txt")
}

/// Decrypt a vector with a secret key, returning the plaintext and signer.
fn open_with(sk: &str, file: &str, expect: Option<&PubKey>) -> Result<(Vec<u8>, Option<String>)> {
    let sk = read_secret(&vector(sk), no_ask)?;
    let ct = dearmor(Box::new(io::Cursor::new(vbytes(file))))?;
    let mut r = BufReader::new(ct);
    let (cipher, header, archive) = read_header(Unlock::Key(&sk), &mut r)?;
    assert!(!archive);
    let mut out = Vec::new();
    let signer = decrypt_signed(&cipher, &header, &mut r, &mut out, expect)?;
    Ok((out, signer))
}

#[test]
fn vector_headers_match_the_documented_format() {
    let len = message().len();
    let tag = TAG;
    // "PQC" | version 4 | mode, then the body described in the README
    let hybrid = vbytes("hybrid.enc");
    assert_eq!(&hybrid[..5], b"PQC\x04\x02");
    assert_eq!(hybrid.len(), 5 + X_LEN + KEM_CT_LEN + len + tag);
    let pq = vbytes("pq.enc");
    assert_eq!(&pq[..5], b"PQC\x04\x01");
    assert_eq!(pq.len(), 5 + KEM_CT_LEN + len + tag);
    let multi = vbytes("multi.enc");
    assert_eq!(&multi[..5], b"PQC\x04\x03");
    assert_eq!(&multi[5..7], &[0, 2]); // two recipients, big-endian
    let entry = |kem: usize| 1 + kem + WRAPPED_KEY_LEN;
    assert_eq!(
        multi.len(),
        7 + entry(X_LEN + KEM_CT_LEN) + entry(KEM_CT_LEN) + len + tag
    );
    let pass = vbytes("passphrase.enc");
    assert_eq!(&pass[..5], b"PQC\x04\x04");
    assert_eq!(pass.len(), 5 + SALT_LEN + len + tag);
    let signed = vbytes("signed.enc");
    assert_eq!(&signed[..5], b"PQC\x04\x42"); // mode 2 | 0x40
    assert_eq!(
        signed.len(),
        5 + X_LEN + KEM_CT_LEN + len + TRAILER_LEN + tag
    );
    let folder = vbytes("folder.enc");
    assert_eq!(&folder[..5], b"PQC\x04\x82"); // mode 2 | 0x80
    let asc = String::from_utf8(vbytes("armored.asc")).unwrap();
    assert!(asc.starts_with("-----BEGIN PQC ENCRYPTED FILE-----\n"));
    assert!(asc.ends_with("-----END PQC ENCRYPTED FILE-----\n"));
}

#[test]
fn vector_single_recipient_files_decrypt() {
    let (out, signer) = open_with("alice.sec", "hybrid.enc", None).unwrap();
    assert_eq!(out, message());
    assert_eq!(signer, None);
    let (out, _) = open_with("legacy.sec", "pq.enc", None).unwrap();
    assert_eq!(out, message());
    // the armored form is the same file in base64
    let (out, _) = open_with("alice.sec", "armored.asc", None).unwrap();
    assert_eq!(out, message());
    // the wrong kind of key does not open them
    assert!(open_with("legacy.sec", "hybrid.enc", None).is_err());
    assert!(open_with("alice.sec", "pq.enc", None).is_err());
    assert!(open_with("signer.sec", "hybrid.enc", None).is_err());
}

#[test]
fn vector_multi_recipient_file_opens_for_each_recipient() {
    for sk in ["alice.sec", "legacy.sec"] {
        let (out, _) = open_with(sk, "multi.enc", None).unwrap();
        assert_eq!(out, message(), "{sk}");
    }
}

#[test]
fn vector_passphrase_file_decrypts() {
    let ct = vbytes("passphrase.enc");
    let ask = || Ok(Zeroizing::new(PASSPHRASE.to_string()));
    let mut r = &ct[..];
    let (cipher, header, _) = read_header(Unlock::Pass(&ask), &mut r).unwrap();
    let mut out = Vec::new();
    assert!(
        decrypt_signed(&cipher, &header, &mut r, &mut out, None)
            .unwrap()
            .is_none()
    );
    assert_eq!(out, message());

    let wrong = || Ok(Zeroizing::new("correct horse battery stapl".to_string()));
    let mut r = &ct[..];
    let (cipher, header, _) = read_header(Unlock::Pass(&wrong), &mut r).unwrap();
    assert!(decrypt_signed(&cipher, &header, &mut r, &mut Vec::new(), None).is_err());
}

#[test]
fn vector_signed_file_verifies_and_names_the_signer() {
    let signer_pk = read_public(&vector("signer.pub")).unwrap();
    let (out, who) = open_with("alice.sec", "signed.enc", Some(&signer_pk)).unwrap();
    assert_eq!(out, message());
    assert_eq!(who, Some(fingerprint(&signer_pk)));
    // without naming a signer it still reports whose signature it is
    let (_, who) = open_with("alice.sec", "signed.enc", None).unwrap();
    assert_eq!(who, Some(fingerprint(&signer_pk)));
    // a different signer, or an encryption key, is refused
    let other = read_public(&vector("alice.pub")).unwrap();
    assert!(open_with("alice.sec", "signed.enc", Some(&other)).is_err());
    // and an unsigned file cannot satisfy a demanded signer
    assert!(open_with("alice.sec", "hybrid.enc", Some(&signer_pk)).is_err());
}

#[test]
fn vector_detached_signature_verifies() {
    let pk = read_public(&vector("signer.pub")).unwrap();
    let sig = fs::read_to_string(vector("message.txt.sig")).unwrap();
    verify(&pk, &sig, &mut &message()[..]).unwrap();
    let mut changed = message();
    changed[0] ^= 1;
    assert!(verify(&pk, &sig, &mut &changed[..]).is_err());
}

#[test]
fn vector_keys_and_metadata_parse() {
    let (pk, meta) = read_public_full(&vector("alice.pub")).unwrap();
    assert!(matches!(pk, PubKey::Hybrid(..)));
    assert_eq!(meta.expires, Some(parse_date("2099-12-31").unwrap()));
    assert!(meta.comment.unwrap().starts_with("TEST KEY"));
    assert!(meta.created.is_some());
    // the secret key matches the public one
    let sk = read_secret(&vector("alice.sec"), no_ask).unwrap();
    assert_eq!(fingerprint(&public_of(&sk)), fingerprint(&pk));
    let sk = read_secret(&vector("signer.sec"), no_ask).unwrap();
    assert_eq!(
        fingerprint(&public_of(&sk)),
        fingerprint(&read_public(&vector("signer.pub")).unwrap())
    );
}

#[test]
fn vector_folder_file_unpacks_to_the_listed_tree() {
    let sk = read_secret(&vector("alice.sec"), no_ask).unwrap();
    let ct = vbytes("folder.enc");
    let mut r = &ct[..];
    let (cipher, header, archive) = read_header(Unlock::Key(&sk), &mut r).unwrap();
    assert!(archive);
    let dest = std::env::temp_dir().join(format!("pqc-kat-folder-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dest);
    extract_archive(&cipher, &header, &mut r, &dest, None).unwrap();

    let mut got = Vec::new();
    let mut stack = vec![dest.clone()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let (p, ft) = (e.as_ref().unwrap().path(), e.unwrap().file_type().unwrap());
            let rel = p
                .strip_prefix(&dest)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if ft.is_dir() {
                got.push(format!("d {rel}"));
                stack.push(p);
            } else {
                got.push(format!("f {rel} {}", sha256_hex(&fs::read(&p).unwrap())));
            }
        }
    }
    got.sort();
    let want = fs::read_to_string(vector("folder.expected")).unwrap();
    assert_eq!(got.join("\n") + "\n", want);
    fs::remove_dir_all(&dest).unwrap();
}
