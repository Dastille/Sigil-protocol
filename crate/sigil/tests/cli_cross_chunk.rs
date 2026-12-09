//! `seal --cross-chunk-repair` (opt-in, pack head version 3): parts carry no repair pieces
//! of their own and a group repair section after the part list spends the same bytes on
//! Reed–Solomon parity across the whole pack. The default seal is unchanged (head version
//! 2, no section). Measured here on a 4.36 MB file of two parts: a 20% burst, a 10% front or
//! end loss, 1e-3/B bit rot and inserted bytes come back exactly; `unseal`, `mend` and `scry`
//! agree; anything else fails closed with nothing written.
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

fn put(dir: &Path, name: &str, b: &[u8]) {
    std::fs::write(dir.join(name), b).unwrap();
}

fn scry(dir: &Path, name: &str) -> (Option<i32>, String) {
    let o = sigil(dir, &["scry", name]);
    (o.status.code(), text(&o))
}

fn xorshift(seed: u64) -> impl FnMut() -> u64 {
    let mut x = seed | 1;
    move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    }
}

#[test]
fn cross_chunk_is_opt_in_fits_the_default_bytes_and_round_trips() {
    let (s, p) = setup("xchunk-rt");
    let d = s.path();
    for mode in ["reflection", "seal"] {
        // The standard layout (the default seal of a file this size is combined repair).
        let def = seal(
            d,
            &format!("d-{mode}.sg1"),
            &["--mode", mode, "--standard-repair"],
        );
        let xn = format!("x-{mode}.sg1");
        let x = seal(d, &xn, &["--mode", mode, "--cross-chunk-repair"]);
        // default unchanged: version-2 head, no section; the new layout says version 3
        assert_eq!(&def[..5], b"SGWK\x02");
        assert!(!def.windows(16).any(|w| w == b"SIGIL-GROUP-RPR1"));
        assert_eq!(&x[..5], b"SGWK\x03");
        assert_eq!(&x[x.len() - 512..x.len() - 496], b"SIGIL-GROUP-RPR1");
        assert!(x.len() <= def.len(), "{mode}: {} > {}", x.len(), def.len());
        assert_eq!(unseal(d, &xn, &[]).as_deref(), Some(&p[..]), "{mode}");
        let (code, t) = scry(d, &xn);
        assert_eq!(code, Some(0), "{t}");
        assert!(!t.contains("needs repair"), "{t}");
    }
}

#[test]
fn cross_chunk_repairs_what_the_default_layout_loses() {
    let (s, p) = setup("xchunk-dmg");
    let d = s.path();
    let def = seal(d, "d.sg1", &["--standard-repair"]);
    let x = seal(d, "x.sg1", &["--cross-chunk-repair"]);
    let mut r = xorshift(42);
    type Hurt = fn(&mut Vec<u8>, &mut dyn FnMut() -> u64);
    let cases: [(&str, Hurt); 5] = [
        ("burst 20%", |b, r| {
            let n = b.len() / 5;
            let a = (r() as usize) % (b.len() - n);
            for x in &mut b[a..a + n] {
                *x = r() as u8;
            }
        }),
        ("front 10%", |b, _| {
            let n = b.len() / 10;
            b.drain(..n);
        }),
        ("end 10%", |b, _| {
            let n = b.len() / 10;
            b.truncate(b.len() - n);
        }),
        ("bit rot 1e-3/B", |b, r| {
            for _ in 0..b.len() / 1000 {
                let i = (r() as usize) % b.len();
                b[i] ^= 1 << (r() % 8);
            }
        }),
        ("insert 4096 B", |b, r| {
            let a = (r() as usize) % b.len();
            let ins: Vec<u8> = (0..4096).map(|_| r() as u8).collect();
            b.splice(a..a, ins);
        }),
    ];
    for (what, hurt) in cases {
        let mut b = x.clone();
        hurt(&mut b, &mut r);
        put(d, "h.sg1", &b);
        assert_eq!(unseal(d, "h.sg1", &[]).as_deref(), Some(&p[..]), "{what}");
        // streaming to stdout, whole and one part, reads through the same repair
        let o = sigil(d, &["unseal", "-o", "-", "h.sg1"]);
        assert!(o.status.success(), "{what}: {}", text(&o));
        assert!(o.stdout == p, "{what}: stdout bytes differ");
        let o = sigil(d, &["unseal", "--star", "1", "-o", "-", "h.sg1"]);
        assert!(o.status.success(), "{what}: {}", text(&o));
        assert!(o.stdout[..] == p[4 << 20..], "{what}: part 2 differs");
        // scry agrees: it opens as it is, and says a mend is due
        let (code, t) = scry(d, "h.sg1");
        assert_eq!(code, Some(0), "{what}: {t}");
        assert!(t.contains("needs repair"), "{what}: {t}");
        // mend writes the pack back exactly as sealed
        assert!(mend(d, "h.sg1"), "{what}");
        assert!(
            std::fs::read(d.join("m.sg1")).unwrap() == x,
            "{what}: mended bytes differ"
        );
    }
    // the same 10% end cut on the default layout is lost (one reason for the feature)
    put(d, "dh.sg1", &def[..def.len() - def.len() / 10]);
    assert_eq!(unseal(d, "dh.sg1", &[]), None);
    assert!(!mend(d, "dh.sg1"));
}

#[test]
fn cross_chunk_fails_closed_and_all_readers_agree() {
    let (s, p) = setup("xchunk-closed");
    let d = s.path();
    let x = seal(d, "x.sg1", &["--cross-chunk-repair"]);
    // 40% of the end gone (the whole section and more): nothing written anywhere
    put(d, "c.sg1", &x[..x.len() * 6 / 10]);
    let u = sigil(d, &["unseal", "-o", "out.bin", "c.sg1"]);
    assert_eq!(u.status.code(), Some(2), "{}", text(&u));
    assert!(!d.join("out.bin").exists());
    // mend refuses like it does for any pack it cannot rebuild (exit 1 today), writing nothing
    let m = sigil(d, &["mend", "c.sg1", "-o", "m.sg1"]);
    assert!(!m.status.success(), "{}", text(&m));
    assert!(!d.join("m.sg1").exists());
    let (code, t) = scry(d, "c.sg1");
    assert_eq!(code, Some(2), "{t}");
    // half the file overwritten: refused the same way
    let mut b = x.clone();
    let h = b.len() / 2;
    for v in &mut b[h / 2..h / 2 + h] {
        *v = 0;
    }
    put(d, "z.sg1", &b);
    assert_eq!(unseal(d, "z.sg1", &[]), None);
    assert!(!mend(d, "z.sg1"));
    assert_eq!(scry(d, "z.sg1").0, Some(2));
    // damage only in the repair section: the file opens; scry and mend agree it needs a mend
    let mut b = x.clone();
    let n = b.len();
    for v in &mut b[n - n / 8..n - n / 16] {
        *v ^= 0xff;
    }
    put(d, "s.sg1", &b);
    assert_eq!(unseal(d, "s.sg1", &[]).as_deref(), Some(&p[..]));
    let (code, t) = scry(d, "s.sg1");
    assert_eq!(code, Some(0), "{t}");
    assert!(t.contains("needs repair"), "{t}");
    assert!(mend(d, "s.sg1"));
    assert!(std::fs::read(d.join("m.sg1")).unwrap() == x);
}

#[test]
fn cross_chunk_wrong_ward_and_wrong_identity_never_open() {
    let (s, p) = setup("xchunk-key");
    let d = s.path();
    let ok = ["--pass", "right horse"];
    let bad = ["--pass", "wrong horse"];
    let x = seal(
        d,
        "w.sg1",
        &["--cross-chunk-repair", "--pass", "right horse"],
    );
    assert_eq!(unseal(d, "w.sg1", &ok).as_deref(), Some(&p[..]));
    assert_eq!(unseal(d, "w.sg1", &bad), None);
    let mut b = x.clone();
    let n = b.len() / 5;
    for v in &mut b[n..2 * n] {
        *v = 0;
    }
    put(d, "h.sg1", &b);
    assert_eq!(unseal(d, "h.sg1", &bad), None);
    assert_eq!(unseal(d, "h.sg1", &ok).as_deref(), Some(&p[..]));
    // mend needs no key and keeps the lock
    assert!(mend(d, "h.sg1"));
    assert_eq!(unseal(d, "m.sg1", &bad), None);
    assert_eq!(unseal(d, "m.sg1", &ok).as_deref(), Some(&p[..]));
}

#[test]
fn cross_chunk_refuses_what_it_does_not_cover() {
    let (s, _) = setup("xchunk-refuse");
    let d = s.path();
    std::fs::create_dir(d.join("dir")).unwrap();
    std::fs::write(d.join("dir/a.txt"), b"a").unwrap();
    std::fs::write(d.join("small.bin"), vec![7u8; 100_000]).unwrap();
    for (args, want) in [
        (
            &["seal", "--cross-chunk-repair", "-o", "a.sg1", "dir"][..],
            "--cross-chunk-repair applies to one .sg1 of a single file",
        ),
        (
            &[
                "seal",
                "--cross-chunk-repair",
                "--even-chunks",
                "-o",
                "a.sg1",
                "f.bin",
            ][..],
            "--cross-chunk-repair applies",
        ),
        (
            &[
                "seal",
                "--cross-chunk-repair",
                "--cdc",
                "media",
                "-o",
                "a.sg1",
                "f.bin",
            ][..],
            "--cross-chunk-repair applies",
        ),
        (
            &[
                "seal",
                "--cross-chunk-repair",
                "--mode",
                "glyph",
                "-o",
                "a.sg1",
                "f.bin",
            ][..],
            "Glyph",
        ),
        (
            &["seal", "--cross-chunk-repair", "-o", "a.sg1", "small.bin"][..],
            "larger than one part",
        ),
    ] {
        let o = sigil(d, args);
        assert!(!o.status.success(), "{}", text(&o));
        assert!(text(&o).contains(want), "{}", text(&o));
        assert!(!d.join("a.sg1").exists());
    }
}
