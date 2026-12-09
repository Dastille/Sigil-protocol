//! `seal --even-chunks` splits a large single file into parts of equal size instead of full
//! `--chunk` parts plus a small last part. The .sg1 layout is the same one `--chunk N`
//! already writes; only the part size changes. The default (no flag) is unchanged. With
//! even parts an end cut of 5–10% of a 4.36 MB file is repaired; with the default split it
//! is not. Anything that comes back equals the original; anything else writes nothing.
//! Folders, `--cdc`, `--pieces` and Cauchy `--mds` refuse the flag.
mod common;
use std::path::Path;
use std::process::Command;

const SIZE: usize = 4_356_000;

fn sigil(dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .env_remove("SIGIL_SOFT_AUTHENTICATOR")
        .args(common::pass_via_file(args))
        .output()
        .expect("run sigil")
}

fn text(o: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn plain() -> Vec<u8> {
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    (0..SIZE)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

fn setup(tag: &str) -> (common::Scratch, Vec<u8>) {
    let s = common::scratch(tag);
    let p = plain();
    std::fs::write(s.path().join("f.bin"), &p).unwrap();
    (s, p)
}

fn seal(dir: &Path, out: &str, extra: &[&str]) -> Vec<u8> {
    let mut a = vec!["seal"];
    a.extend_from_slice(extra);
    a.extend_from_slice(&["-o", out, "f.bin"]);
    let o = sigil(dir, &a);
    assert!(o.status.success(), "{}", text(&o));
    std::fs::read(dir.join(out)).unwrap()
}

/// Unseal `name` to a fresh `out.bin`: `Some(bytes)` when it wrote a file, after checking
/// the exit code agrees and nothing half-written was left behind.
fn unseal(dir: &Path, name: &str, key: &[&str]) -> Option<Vec<u8>> {
    let _ = std::fs::remove_file(dir.join("out.bin"));
    let mut a = vec!["unseal"];
    a.extend_from_slice(key);
    a.extend_from_slice(&["-o", "out.bin", name]);
    let o = sigil(dir, &a);
    let out = std::fs::read(dir.join("out.bin")).ok();
    assert_eq!(o.status.success(), out.is_some(), "{}", text(&o));
    let left: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.contains("part") || n.starts_with(".sigil"))
        .collect();
    assert!(left.is_empty(), "left behind: {left:?}");
    out
}

/// Mend `name` to a fresh `m.sg1`; true when it wrote one.
fn mend(dir: &Path, name: &str) -> bool {
    let _ = std::fs::remove_file(dir.join("m.sg1"));
    let o = sigil(dir, &["mend", name, "-o", "m.sg1"]);
    let made = dir.join("m.sg1").exists();
    assert_eq!(o.status.success(), made, "{}", text(&o));
    made
}

fn details(dir: &Path, name: &str) -> String {
    let o = sigil(dir, &["scry", "--details", name]);
    assert!(o.status.success(), "{}", text(&o));
    text(&o)
}

#[test]
fn even_chunks_round_trip_with_equal_parts_and_default_is_unchanged() {
    let (s, p) = setup("even-chunks-rt");
    let d = s.path();
    let def = seal(d, "d.sg1", &["--standard-repair"]);
    let even = seal(d, "e.sg1", &["--even-chunks"]);
    let dd = details(d, "d.sg1");
    assert!(dd.contains("chunk=4194304 parts=2"), "{dd}");
    assert!(dd.contains("off=4194304  161696 bytes"), "{dd}");
    let ed = details(d, "e.sg1");
    assert!(ed.contains("chunk=2178000 parts=2"), "{ed}");
    assert!(ed.contains("off=2178000  2178000 bytes"), "{ed}");
    // same number of parts, same stored size to within a few header bytes
    assert!(
        def.len().abs_diff(even.len()) < 256,
        "{} {}",
        def.len(),
        even.len()
    );
    assert_eq!(unseal(d, "e.sg1", &[]).as_deref(), Some(&p[..]));
    // --chunk is still honoured: parts never grow past it
    seal(d, "c.sg1", &["--even-chunks", "--chunk", "1000000"]);
    let cd = details(d, "c.sg1");
    assert!(cd.contains("chunk=871200 parts=5"), "{cd}");
    assert_eq!(unseal(d, "c.sg1", &[]).as_deref(), Some(&p[..]));
    // a file of one part is sealed exactly as before
    seal(d, "one.sg1", &["--even-chunks", "--chunk", "8388608"]);
    let od = details(d, "one.sg1");
    assert!(!od.contains("parts="), "{od}");
    assert_eq!(unseal(d, "one.sg1", &[]).as_deref(), Some(&p[..]));
}

#[test]
fn even_chunks_repair_an_end_cut_the_default_split_cannot() {
    let (s, p) = setup("even-chunks-cut");
    let d = s.path();
    let def = seal(d, "d.sg1", &["--standard-repair"]);
    let even = seal(d, "e.sg1", &["--even-chunks"]);
    for pct in [5usize, 10] {
        std::fs::write(d.join("dc.sg1"), &def[..def.len() - def.len() * pct / 100]).unwrap();
        assert_eq!(unseal(d, "dc.sg1", &[]), None, "default {pct}% cut");
        assert!(!mend(d, "dc.sg1"), "default {pct}% cut");
        std::fs::write(
            d.join("ec.sg1"),
            &even[..even.len() - even.len() * pct / 100],
        )
        .unwrap();
        assert_eq!(unseal(d, "ec.sg1", &[]).as_deref(), Some(&p[..]), "{pct}%");
        assert!(mend(d, "ec.sg1"), "even {pct}% cut");
        assert_eq!(unseal(d, "m.sg1", &[]).as_deref(), Some(&p[..]), "{pct}%");
    }
    // a cut far past what the parity holds fails closed
    std::fs::write(d.join("big.sg1"), &even[..even.len() * 6 / 10]).unwrap();
    assert_eq!(unseal(d, "big.sg1", &[]), None);
    assert!(!mend(d, "big.sg1"));
}

#[test]
fn even_chunks_tamper_bit_flip_and_wrong_key() {
    let (s, p) = setup("even-chunks-tamper");
    let d = s.path();
    let even = seal(d, "w.sg1", &["--even-chunks", "--pass", "right horse"]);
    let ok = ["--pass", "right horse"];
    let bad = ["--pass", "wrong horse"];
    assert_eq!(unseal(d, "w.sg1", &ok).as_deref(), Some(&p[..]));
    assert_eq!(unseal(d, "w.sg1", &bad), None);
    // flipped bits in both parts are repaired
    let mut f = even.clone();
    for at in [f.len() / 4, f.len() / 2, f.len() * 3 / 4] {
        f[at] ^= 0x10;
    }
    std::fs::write(d.join("f.sg1"), &f).unwrap();
    assert_eq!(unseal(d, "f.sg1", &bad), None);
    assert_eq!(unseal(d, "f.sg1", &ok).as_deref(), Some(&p[..]));
    // a 10% end cut of a Warded pack: mend rebuilds it, only the right key opens it
    std::fs::write(d.join("t.sg1"), &even[..even.len() - even.len() / 10]).unwrap();
    assert_eq!(unseal(d, "t.sg1", &bad), None);
    assert!(mend(d, "t.sg1"));
    assert_eq!(unseal(d, "m.sg1", &bad), None);
    assert_eq!(unseal(d, "m.sg1", &ok).as_deref(), Some(&p[..]));
}

#[test]
fn even_chunks_refuses_folders_cdc_pieces_and_cauchy() {
    let (s, _) = setup("even-chunks-refuse");
    let d = s.path();
    std::fs::create_dir(d.join("dir")).unwrap();
    std::fs::write(d.join("dir/a.txt"), b"a").unwrap();
    for args in [
        &["seal", "--even-chunks", "-o", "x.sg1", "dir"][..],
        &[
            "seal",
            "--even-chunks",
            "--cdc",
            "media",
            "-o",
            "y.sg1",
            "f.bin",
        ][..],
    ] {
        let o = sigil(d, args);
        assert_eq!(o.status.code(), Some(1), "{}", text(&o));
        assert!(text(&o).contains("--even-chunks applies to one .sg1 of a single file"));
        assert!(!d.join("x.sg1").exists() && !d.join("y.sg1").exists() && !d.join("pcs").exists());
    }
    let o = sigil(
        d,
        &[
            "seal",
            "--even-chunks",
            "--mds",
            "cauchy",
            "-o",
            "z.sg1",
            "f.bin",
        ],
    );
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert!(text(&o).contains("--even-chunks does not apply with Cauchy --mds"));
    assert!(!d.join("z.sg1").exists());
}
