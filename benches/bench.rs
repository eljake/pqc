//! Benchmarks for the operations `pqc` spends its time on.
//!
//!     cargo bench --features bench                 # everything
//!     cargo bench --features bench -- encrypt      # only names containing "encrypt"
//!     cargo bench --features bench -- --quick      # shorter runs, smaller data
//!     cargo bench --features bench -- --size 64    # 64 MiB of data
//!
//! No benchmark framework: each case runs for a time budget and reports the
//! median and the fastest run. Numbers depend heavily on the machine, so compare
//! runs on the same one.

use std::hint::black_box;
use std::time::{Duration, Instant};

use pqc::bench::Setup;

struct Case<'a> {
    name: &'static str,
    /// Bytes processed per run, for a MiB/s figure; 0 for none.
    bytes: usize,
    run: Box<dyn FnMut() + 'a>,
}

fn fmt_time(d: Duration) -> String {
    let s = d.as_secs_f64();
    if s >= 1.0 {
        format!("{s:.2} s")
    } else if s >= 1e-3 {
        format!("{:.2} ms", s * 1e3)
    } else if s >= 1e-6 {
        format!("{:.2} us", s * 1e6)
    } else {
        format!("{:.0} ns", s * 1e9)
    }
}

fn main() {
    let mut quick = false;
    let mut size_mib: Option<usize> = None;
    let mut filters = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--quick" => quick = true,
            "--size" => size_mib = args.next().and_then(|v| v.parse().ok()),
            "--bench" | "--nocapture" => {} // passed by cargo
            f if f.starts_with('-') => {}
            f => filters.push(f.to_string()),
        }
    }
    let size = size_mib.map_or(if quick { 1 << 20 } else { 8 << 20 }, |m| m << 20);
    let recipients = if quick { 5 } else { 10 };
    let budget = Duration::from_millis(if quick { 250 } else { 1500 });

    println!(
        "pqc {} on {}/{}, {} MiB of data, {recipients} recipients{}",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH,
        size >> 20,
        if quick { " (quick)" } else { "" },
    );
    let s = Setup::new(size, recipients);
    let n = s.len();

    let cases: Vec<Case> = vec![
        Case {
            name: "keygen hybrid (X25519 + ML-KEM-768)",
            bytes: 0,
            run: Box::new(|| {
                black_box(Setup::keygen_hybrid());
            }),
        },
        Case {
            name: "keygen ML-KEM-768 only",
            bytes: 0,
            run: Box::new(|| {
                black_box(Setup::keygen_pq());
            }),
        },
        Case {
            name: "keygen ML-DSA-65 signing",
            bytes: 0,
            run: Box::new(|| {
                black_box(Setup::keygen_sign());
            }),
        },
        Case {
            name: "unlock encrypted key (Argon2id 256 MiB)",
            bytes: 0,
            run: Box::new(|| {
                black_box(s.unlock_key());
            }),
        },
        Case {
            name: "encrypt, hybrid key",
            bytes: n,
            run: Box::new(|| {
                black_box(s.encrypt_hybrid());
            }),
        },
        Case {
            name: "encrypt, ML-KEM-only key",
            bytes: n,
            run: Box::new(|| {
                black_box(s.encrypt_pq());
            }),
        },
        Case {
            name: "encrypt, several recipients",
            bytes: n,
            run: Box::new(|| {
                black_box(s.encrypt_multi());
            }),
        },
        Case {
            name: "encrypt, hybrid key + signature",
            bytes: n,
            run: Box::new(|| {
                black_box(s.encrypt_signed());
            }),
        },
        Case {
            name: "encrypt, passphrase (Argon2id + data)",
            bytes: 0,
            run: Box::new(|| {
                black_box(s.encrypt_passphrase());
            }),
        },
        Case {
            name: "decrypt, hybrid key",
            bytes: n,
            run: Box::new(|| {
                black_box(s.decrypt_hybrid());
            }),
        },
        Case {
            name: "decrypt, ML-KEM-only key",
            bytes: n,
            run: Box::new(|| {
                black_box(s.decrypt_pq());
            }),
        },
        Case {
            name: "decrypt, hybrid key + verify signer",
            bytes: n,
            run: Box::new(|| {
                black_box(s.decrypt_signed());
            }),
        },
        Case {
            name: "open header, key not among 5-10 recipients",
            bytes: 0,
            run: Box::new(|| {
                black_box(s.scan_recipients());
            }),
        },
        Case {
            name: "sign (ML-DSA-65, detached)",
            bytes: n,
            run: Box::new(|| {
                black_box(s.sign());
            }),
        },
        Case {
            name: "verify (ML-DSA-65, detached)",
            bytes: n,
            run: Box::new(|| {
                black_box(s.verify());
            }),
        },
        Case {
            name: "armor, encode",
            bytes: s.ciphertext_len(),
            run: Box::new(|| {
                black_box(s.armor());
            }),
        },
        Case {
            name: "armor, decode",
            bytes: s.ciphertext_len(),
            run: Box::new(|| {
                black_box(s.dearmor());
            }),
        },
        Case {
            name: "encrypt folder (200 files of 4 KiB)",
            bytes: s.folder_bytes(),
            run: Box::new(|| {
                black_box(s.encrypt_folder());
            }),
        },
    ];

    println!(
        "\n{:<44} {:>10} {:>10} {:>12}",
        "", "median", "fastest", "throughput"
    );
    for mut case in cases {
        if !filters.is_empty() && !filters.iter().any(|f| case.name.contains(f.as_str())) {
            continue;
        }
        (case.run)(); // warm up
        let mut times = Vec::new();
        let start = Instant::now();
        while (start.elapsed() < budget || times.len() < 3) && times.len() < 100_000 {
            let t = Instant::now();
            (case.run)();
            times.push(t.elapsed());
        }
        times.sort();
        let median = times[times.len() / 2];
        let rate = if case.bytes > 0 {
            format!(
                "{:.0} MiB/s",
                case.bytes as f64 / median.as_secs_f64() / 1048576.0
            )
        } else {
            format!("{:.1} /s", 1.0 / median.as_secs_f64())
        };
        println!(
            "{:<44} {:>10} {:>10} {:>12}",
            case.name,
            fmt_time(median),
            fmt_time(times[0]),
            rate
        );
    }
}
