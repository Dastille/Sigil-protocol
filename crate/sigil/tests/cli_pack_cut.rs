//! CLI: a large-file pack cut short at the end, or with bytes cut out of one part,
//! is read by padding that part and letting its own repair and checks decide
//! (decoder-only; nothing on disk changes). `unseal`, `mend` and `scry` must agree:
//! byte-exact or nothing written, never wrong bytes.
mod common;
use std::path::Path;
use std::process::{Command, Output};

/// Time limit for scry's in-memory repair check, well above its 3 s default: under load
/// the default can run out, and scry then reports "repair not checked" instead of the
/// verdict these tests compare with `unseal` and `mend`.
const PROBE_SECS: &str = "120";

fn sigil(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .env("SIGIL_SCRY_PROBE_SECS", PROBE_SECS)
        .env_remove("NO_COLOR")
        .env_remove("SIGIL_SUMMARY")
        .args(common::pass_via_file(args))
        .output()
        .expect("run sigil")
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn noise(n: usize, seed: u64) -> Vec<u8> {
    let mut x = 0x2545f4914f6cdd1du64 ^ seed;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// `(offset of the star bytes, length)` of every framed star (head intact).
fn frames(p: &[u8]) -> Vec<(usize, usize)> {
    assert_eq!(&p[..4], b"SGWK");
    let ver = p[4];
    let nl = p[17] as usize;
    let mut o = 18 + nl;
    let n = u32::from_le_bytes(p[o..o + 4].try_into().unwrap()) as usize;
    o += 4;
    if ver == 2 {
        o += 4;
    }
    let mut out = Vec::new();
    for _ in 0..n {
        let len = u64::from_le_bytes(p[o..o + 8].try_into().unwrap()) as usize;
        out.push((o + 8, len));
        o += 8 + len;
    }
    out
}

/// 8 parts of 1 MiB.
fn sealed(dir: &Path, extra: &[&str]) -> (Vec<u8>, Vec<u8>) {
    let plain = noise(8 << 20, 7);
    std::fs::write(dir.join("film.bin"), &plain).unwrap();
    let mut args = vec!["seal", "--chunk", "1048576", "-o", "film.sg1"];
    args.extend_from_slice(extra);
    args.push("film.bin");
    let o = sigil(dir, &args);
    assert!(o.status.success(), "{}", text(&o));
    let pack = std::fs::read(dir.join("film.sg1")).unwrap();
    assert_eq!(frames(&pack).len(), 8);
    (plain, pack)
}

fn tail_cut(pack: &[u8], pct: usize) -> Vec<u8> {
    pack[..pack.len() - pack.len() * pct / 100].to_vec()
}

/// Cut `n` bytes out of the part holding the middle of the pack, starting a third
/// of the way into it (so a 64 KiB cut stays inside that part).
fn middle_cut(pack: &[u8], n: usize) -> Vec<u8> {
    let f = frames(pack);
    let (off, len) = f[f.len() / 2];
    let a = off + len / 3;
    let mut v = pack[..a].to_vec();
    v.extend_from_slice(&pack[a + n..]);
    v
}

struct Verdict {
    restored: bool,
    mended: bool,
    scry_lost: bool,
    default_lost: bool,
    /// The default view's own text.
    default_text: String,
    /// The default view's exit code.
    default_code: Option<i32>,
}

/// Run unseal, mend, full scry and the default scry view on `bad`; check nothing
/// wrong is ever written and that a mended copy is a clean, full pack.
fn verdict(dir: &Path, bad: &[u8], plain: &[u8], key: &[&str]) -> Verdict {
    for f in ["x.sg1", "out.bin", "m.sg1", "m.bin"] {
        let _ = std::fs::remove_file(dir.join(f));
    }
    std::fs::write(dir.join("x.sg1"), bad).unwrap();
    let mut a = vec!["unseal"];
    a.extend_from_slice(key);
    a.extend_from_slice(&["-o", "out.bin", "x.sg1"]);
    let o = sigil(dir, &a);
    let out = std::fs::read(dir.join("out.bin")).ok();
    if let Some(b) = &out {
        assert!(b == plain, "unseal wrote wrong bytes: {}", text(&o));
    }
    assert_eq!(o.status.success(), out.is_some(), "{}", text(&o));
    let left: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.contains("part") || n.starts_with(".sigil"))
        .collect();
    assert!(left.is_empty(), "left behind: {left:?}");

    let o = sigil(dir, &["mend", "x.sg1", "-o", "m.sg1"]);
    let mended = dir.join("m.sg1").exists();
    assert_eq!(o.status.success(), mended, "{}", text(&o));
    if mended {
        let m = std::fs::read(dir.join("m.sg1")).unwrap();
        assert_eq!(frames(&m).len(), 8, "mended pack is whole");
        let o = sigil(dir, &["scry", "m.sg1"]);
        assert_eq!(
            o.status.code(),
            Some(0),
            "mended copy is healthy: {}",
            text(&o)
        );
        let mut a = vec!["unseal"];
        a.extend_from_slice(key);
        a.extend_from_slice(&["-o", "m.bin", "m.sg1"]);
        let o = sigil(dir, &a);
        assert!(o.status.success(), "{}", text(&o));
        assert!(std::fs::read(dir.join("m.bin")).unwrap() == plain);
    }

    let o = sigil(dir, &["scry", "x.sg1"]);
    let scry_lost = text(&o).contains("NOT recoverable");
    let o = Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .env("SIGIL_SUMMARY", "minimal")
        .env("SIGIL_SCRY_PROBE_SECS", PROBE_SECS)
        .args(["scry", "x.sg1"])
        .output()
        .expect("run sigil");
    let default_lost = text(&o).contains("NOT recoverable");
    let (default_text, default_code) = (text(&o), o.status.code());
    Verdict {
        restored: out.is_some(),
        mended,
        scry_lost,
        default_lost,
        default_text,
        default_code,
    }
}

fn agree(v: &Verdict, what: &str) {
    assert_eq!(v.restored, v.mended, "{what}: unseal and mend disagree");
    assert_eq!(v.restored, !v.scry_lost, "{what}: unseal and scry disagree");
    if v.restored {
        assert!(
            !v.default_lost,
            "{what}: default scry calls a readable file lost"
        );
        // Cut, but restorable: the default view says it is cut short and where to look,
        // and does not say the label checks out.
        assert!(
            v.default_text.contains("cut short") && v.default_text.contains("scry --details"),
            "{what}: default scry does not say the file is cut short: {}",
            v.default_text
        );
        assert_eq!(v.default_code, Some(6), "{what}: not confirmed is exit 6");
    } else {
        // The default view only reads the label: it may say "not recoverable" (2) or,
        // when it cannot tell without the full check, "cut short, not confirmed" (6).
        assert!(
            matches!(v.default_code, Some(2 | 6)),
            "{what}: default scry exit code {:?}",
            v.default_code
        );
    }
    assert!(
        !v.default_text.contains("label checks out"),
        "{what}: default scry calls a cut file good: {}",
        v.default_text
    );
}

#[test]
fn a_one_percent_tail_cut_restores_byte_exact_and_mends_whole() {
    let d = common::scratch("pack-cut-tail");
    let (plain, pack) = sealed(&d, &[]);
    let v = verdict(&d, &tail_cut(&pack, 1), &plain, &[]);
    assert!(v.restored && v.mended, "1% tail cut must restore");
    agree(&v, "1% tail");
}

#[test]
fn a_64_kib_middle_cut_restores_byte_exact_and_mends_whole() {
    let d = common::scratch("pack-cut-mid");
    let (plain, pack) = sealed(&d, &[]);
    let v = verdict(&d, &middle_cut(&pack, 64 << 10), &plain, &[]);
    assert!(v.restored && v.mended, "64 KiB middle cut must restore");
    agree(&v, "64 KiB middle");
}

#[test]
fn a_five_percent_tail_or_three_mib_middle_cut_is_refused_with_nothing_written() {
    let d = common::scratch("pack-cut-refuse");
    let (plain, pack) = sealed(&d, &[]);
    for (what, bad) in [
        ("5% tail", tail_cut(&pack, 5)),
        ("3 MiB middle", middle_cut(&pack, 3 << 20)),
    ] {
        let v = verdict(&d, &bad, &plain, &[]);
        assert!(!v.restored && !v.mended, "{what} must be refused");
        agree(&v, what);
    }
}

#[test]
fn a_planted_false_frame_never_yields_wrong_bytes() {
    let d = common::scratch("pack-cut-plant");
    let (plain, pack) = sealed(&d, &[]);
    let f = frames(&pack);
    let (off, len) = f[f.len() / 2];
    let (next, next_len) = f[f.len() / 2 + 1];
    // Inside the part that will be cut, after the cut: a copy of the next part's
    // frame and header, and a bare "SGIL" with a plausible length.
    let mut forged = pack.clone();
    let at = off + len * 2 / 3;
    forged[at..at + 8].copy_from_slice(&(next_len as u64).to_le_bytes());
    forged[at + 8..at + 8 + 4096].copy_from_slice(&pack[next..next + 4096]);
    let at2 = off + len / 2;
    forged[at2..at2 + 8].copy_from_slice(&(next_len as u64).to_le_bytes());
    forged[at2 + 8..at2 + 12].copy_from_slice(b"SGIL");
    let bad = middle_cut(&forged, 64 << 10);
    // `verdict` asserts that whatever is written is exactly the original.
    let v = verdict(&d, &bad, &plain, &[]);
    agree(&v, "planted copy of the next header");

    // A bare false "SGIL" with a plausible length, alone: the search must step
    // past it to the real next part, and the cut must still open exactly.
    let mut lone = pack.clone();
    lone[at2..at2 + 8].copy_from_slice(&(next_len as u64).to_le_bytes());
    lone[at2 + 8..at2 + 12].copy_from_slice(b"SGIL");
    let bad = middle_cut(&lone, 64 << 10);
    let v = verdict(&d, &bad, &plain, &[]);
    assert!(
        v.restored && v.mended,
        "lone false SGIL: the real part must still be found"
    );
    agree(&v, "lone false SGIL");
}

#[test]
fn an_encrypted_pack_cut_short_opens_only_with_its_key_and_only_exact() {
    let d = common::scratch("pack-cut-enc");
    let (plain, pack) = sealed(&d, &["--pass", "pw-cut-test"]);
    for (what, bad) in [
        ("1% tail", tail_cut(&pack, 1)),
        ("64 KiB middle", middle_cut(&pack, 64 << 10)),
    ] {
        let v = verdict(&d, &bad, &plain, &["--pass", "pw-cut-test"]);
        assert!(v.restored && v.mended, "{what}: must restore with the key");
        agree(&v, what);
        for key in [&[][..], &["--pass", "wrong-pass"][..]] {
            let _ = std::fs::remove_file(d.join("out.bin"));
            let mut a = vec!["unseal"];
            a.extend_from_slice(key);
            a.extend_from_slice(&["-o", "out.bin", "x.sg1"]);
            let o = sigil(&d, &a);
            assert!(!o.status.success(), "{what} {key:?}: {}", text(&o));
            assert!(!d.join("out.bin").exists(), "{what} {key:?}: wrote output");
        }
    }
}

/// Words a person at the terminal should never meet for a cut pack.
fn no_jargon(t: &str, what: &str) {
    let low = t.to_lowercase().replace("to start", "");
    for w in ["archive", "star", "sgfc", "work pack", "framing"] {
        assert!(!low.contains(w), "{what}: says {w:?}:\n{t}");
    }
}

#[test]
fn a_cut_pack_is_described_in_plain_words_everywhere() {
    let d = common::scratch("pack-cut-words");
    let (plain, pack) = sealed(&d, &[]);
    let _ = plain;
    // Restorable cuts: the repair lead names the cut, not "torn but healable".
    for (what, bad, lead, part) in [
        (
            "1% tail",
            tail_cut(&pack, 1),
            "the end of the file is cut off",
            "part 8 of 8 is short",
        ),
        (
            "64 KiB middle",
            middle_cut(&pack, 64 << 10),
            "bytes are missing inside the file",
            "part 5 of 8 is short",
        ),
    ] {
        std::fs::write(d.join("x.sg1"), &bad).unwrap();
        for args in [&["scry", "--details", "x.sg1"][..], &["scry", "x.sg1"][..]] {
            let t = text(&sigil(&d, args));
            no_jargon(&t, what);
            assert!(
                t.contains(&format!("needs repair: {lead} ({part})")),
                "{what}: {t}"
            );
            assert!(!t.contains("torn but healable"), "{what}: {t}");
        }
        let _ = std::fs::remove_file(d.join("m.sg1"));
        let t = text(&sigil(&d, &["mend", "x.sg1", "-o", "m.sg1"]));
        no_jargon(&t, what);
        assert!(t.contains("healed 1 part:"), "{what}: {t}");
    }
    // Cuts that cannot be rebuilt say so in one plain sentence, with the part.
    for (what, bad) in [
        ("20% tail", tail_cut(&pack, 20)),
        ("3 MiB middle", middle_cut(&pack, 3 << 20)),
    ] {
        std::fs::write(d.join("x.sg1"), &bad).unwrap();
        for args in [
            &["scry", "--details", "x.sg1"][..],
            &["unseal", "-o", "out.bin", "x.sg1"][..],
            &["mend", "x.sg1", "-o", "m2.sg1"][..],
        ] {
            let t = text(&sigil(&d, args));
            no_jargon(&t, what);
            assert!(
                t.contains("the file is cut short or damaged at part ")
                    && t.contains(" of 8 and can't be rebuilt"),
                "{what} {args:?}: {t}"
            );
        }
    }
    // A cut inside the last part that its own repair cannot fill: plain words too.
    std::fs::write(d.join("x.sg1"), tail_cut(&pack, 5)).unwrap();
    for args in [
        &["scry", "--details", "x.sg1"][..],
        &["mend", "x.sg1", "-o", "m3.sg1"][..],
    ] {
        let t = text(&sigil(&d, args));
        no_jargon(&t, "5% tail");
        assert!(!d.join("m3.sg1").exists(), "{t}");
    }
}

#[test]
fn the_default_view_of_a_whole_pack_is_unchanged_and_still_says_the_label_checks_out() {
    let d = common::scratch("pack-cut-whole");
    let (_plain, pack) = sealed(&d, &[]);
    std::fs::write(d.join("x.sg1"), &pack).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(&d)
        .env("SIGIL_SUMMARY", "minimal")
        .env("SIGIL_SCRY_PROBE_SECS", PROBE_SECS)
        .args(["scry", "x.sg1"])
        .output()
        .expect("run sigil");
    let t = text(&o);
    assert_eq!(o.status.code(), Some(0), "{t}");
    assert!(t.contains("label checks out"), "{t}");
    assert!(
        !t.contains("cut short") && !t.contains("NOT recoverable"),
        "{t}"
    );
}

/// 40 MB, 10 parts of 4 MiB: the four cut shapes plus an intact copy, default view only.
#[test]
fn the_default_view_of_a_forty_megabyte_pack_sees_each_kind_of_cut() {
    let d = common::scratch("pack-cut-40m");
    let plain = noise(40_000_000, 7);
    std::fs::write(d.join("film.bin"), &plain).unwrap();
    let o = sigil(
        &d,
        &["seal", "--chunk", "4194304", "-o", "film.sg1", "film.bin"],
    );
    assert!(o.status.success(), "{}", text(&o));
    let pack = std::fs::read(d.join("film.sg1")).unwrap();
    assert_eq!(frames(&pack).len(), 10);

    let default = |bytes: &[u8]| {
        std::fs::write(d.join("x.sg1"), bytes).unwrap();
        Command::new(env!("CARGO_BIN_EXE_sigil"))
            .current_dir(&d)
            .env("SIGIL_SUMMARY", "minimal")
            .env("SIGIL_SCRY_PROBE_SECS", PROBE_SECS)
            .args(["scry", "x.sg1"])
            .output()
            .expect("run sigil")
    };

    let o = default(&pack);
    let t = text(&o);
    assert_eq!(o.status.code(), Some(0), "intact: {t}");
    assert!(t.contains("label checks out"), "intact: {t}");
    assert!(
        !t.contains("cut short") && !t.contains("NOT recoverable"),
        "{t}"
    );

    for (what, bad) in [
        ("1% tail", tail_cut(&pack, 1)),
        ("5% tail", tail_cut(&pack, 5)),
        ("64 KiB middle", middle_cut(&pack, 64 << 10)),
        ("3 MiB middle", middle_cut(&pack, 3 << 20)),
    ] {
        let o = default(&bad);
        let t = text(&o);
        assert!(
            !t.contains("label checks out"),
            "{what}: default scry calls a cut file good: {t}"
        );
        assert!(
            t.contains("cut short") || t.contains("NOT recoverable"),
            "{what}: default scry does not say the file is cut: {t}"
        );
        assert!(
            matches!(o.status.code(), Some(2 | 6)),
            "{what}: exit {:?}",
            o.status.code()
        );
    }
}
