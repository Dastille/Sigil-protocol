//! Combined repair: a large-file pack whose parts carry no repair pieces, wrapped in two
//! layers of Reed–Solomon coding (a code inside every 512-byte block, and long parity across
//! the whole file). `sigil seal` picks it by default for a single file of at least 1 MiB;
//! `--standard-repair` keeps the standard layout and `--combined-repair` asks for it on a
//! smaller file. Checked here: the cutoff (one byte below stays standard, the cutoff itself
//! is combined), round trips at many sizes (empty to several parts), the standard stored
//! size is not exceeded, sector loss, bit rot, a burst, a cut-off end and a wiped front come
//! back exactly through `unseal` and `mend`; a wrong key, forged repair data, truncation and
//! too much damage fail closed with nothing written, and the failure says what could not be
//! rebuilt.
mod common;
use std::path::Path;
use std::process::Command;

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

fn xorshift(seed: u64) -> impl FnMut() -> u64 {
    let mut x = seed | 1;
    move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    }
}

fn plain(n: usize, seed: u64) -> Vec<u8> {
    let mut r = xorshift(seed);
    (0..n).map(|_| r() as u8).collect()
}

fn seal(dir: &Path, input: &str, out: &str, extra: &[&str]) -> Vec<u8> {
    let mut a = vec!["seal"];
    a.extend_from_slice(extra);
    a.extend_from_slice(&["-o", out, input]);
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
        .filter(|n| n.contains("part") || n.starts_with(".sigil") || n.ends_with(".sgcb"))
        .collect();
    assert!(left.is_empty(), "left behind: {left:?}");
    out
}

/// Mend `name` to a fresh `m.sg1`: whether it wrote one, and the output text.
fn mend(dir: &Path, name: &str) -> (bool, String) {
    let _ = std::fs::remove_file(dir.join("m.sg1"));
    let o = sigil(dir, &["mend", name, "-o", "m.sg1", "-y"]);
    let made = dir.join("m.sg1").exists();
    assert_eq!(o.status.success(), made, "{}", text(&o));
    (made, text(&o))
}

fn wipe_sectors(b: &mut [u8], pct: u64, seed: u64) {
    let mut r = xorshift(seed);
    for s in b.chunks_mut(512) {
        if r() % 100 < pct {
            s.fill(0);
        }
    }
}

#[test]
fn round_trips_at_many_sizes_within_the_standard_size() {
    let s = common::scratch("cmb-rt");
    let d = s.path();
    for (i, n) in [0usize, 1, 511, 70_001, 1 << 20, 9_000_001]
        .into_iter()
        .enumerate()
    {
        let p = plain(n, 11 + i as u64);
        std::fs::write(d.join("f.bin"), &p).unwrap();
        let def = seal(d, "f.bin", "d.sg1", &["--standard-repair"]);
        let c = seal(d, "f.bin", "c.sg1", &["--combined-repair"]);
        assert_eq!(&c[..8], b"SGDRWRAP", "size {n}");
        assert_ne!(
            &def[..8],
            b"SGDRWRAP",
            "--standard-repair keeps the standard layout"
        );
        if n >= 1 << 20 {
            assert!(
                c.len() <= def.len(),
                "size {n}: {} > {}",
                c.len(),
                def.len()
            );
        }
        assert_eq!(unseal(d, "c.sg1", &[]).as_deref(), Some(&p[..]), "size {n}");
        // The summary names the file's real repair, not the parts' (which have none).
        let o = Command::new(env!("CARGO_BIN_EXE_sigil"))
            .current_dir(d)
            .env("SIGIL_SUMMARY", "1")
            .args(["scry", "c.sg1"])
            .output()
            .expect("run sigil");
        let s = text(&o);
        assert!(o.status.success(), "size {n}: {s}");
        // An empty file has no part label, so its summary has no repair row.
        assert!(
            n == 0 || s.contains("Repair data:         combined: every 512-byte block"),
            "size {n}: {s}"
        );
        // A healthy file mends to a healthy file that still has combined repair.
        let (made, out) = mend(d, "c.sg1");
        assert!(made, "size {n}: {out}");
        assert_eq!(&std::fs::read(d.join("m.sg1")).unwrap()[..8], b"SGDRWRAP");
        assert_eq!(unseal(d, "m.sg1", &[]).as_deref(), Some(&p[..]), "size {n}");
        for f in ["d.sg1", "c.sg1", "m.sg1"] {
            let _ = std::fs::remove_file(d.join(f));
        }
    }
}

#[test]
fn damage_is_repaired_by_unseal_and_mend() {
    let s = common::scratch("cmb-dmg");
    let d = s.path();
    let p = plain(6_000_000, 21);
    std::fs::write(d.join("f.bin"), &p).unwrap();
    let c = seal(d, "f.bin", "c.sg1", &["--combined-repair"]);
    let len = c.len();
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("15% sector loss", {
            let mut b = c.clone();
            wipe_sectors(&mut b, 15, 1);
            b
        }),
        ("bit rot 1e-3", {
            let mut b = c.clone();
            let mut r = xorshift(2);
            for _ in 0..(len * 8 / 1000) {
                let j = (r() % (len as u64 * 8)) as usize;
                b[j / 8] ^= 1 << (j % 8);
            }
            b
        }),
        ("burst 15%", {
            let mut b = c.clone();
            b[len / 2..len / 2 + len * 15 / 100].fill(0x5A);
            b
        }),
        ("front 64 KiB wiped", {
            let mut b = c.clone();
            b[..65_536].fill(0);
            b
        }),
        ("last 10% cut off", c[..len * 9 / 10].to_vec()),
    ];
    for (what, b) in cases {
        std::fs::write(d.join("x.sg1"), &b).unwrap();
        assert_eq!(
            unseal(d, "x.sg1", &[]).as_deref(),
            Some(&p[..]),
            "{what}: unseal"
        );
        let (made, out) = mend(d, "x.sg1");
        assert!(made, "{what}: {out}");
        assert!(
            out.contains("512-byte block") || out.contains("repair data written again"),
            "{what}: {out}"
        );
        assert_eq!(
            unseal(d, "m.sg1", &[]).as_deref(),
            Some(&p[..]),
            "{what}: mended"
        );
        let v = sigil(d, &["verify", "m.sg1"]);
        assert!(!text(&v).contains("needs repair"), "{what}: {}", text(&v));
    }
}

#[test]
fn wrong_key_forged_repair_data_and_too_much_damage_fail_closed() {
    let s = common::scratch("cmb-closed");
    let d = s.path();
    let p = plain(3_000_000, 31);
    std::fs::write(d.join("f.bin"), &p).unwrap();
    let c = seal(
        d,
        "f.bin",
        "c.sg1",
        &["--combined-repair", "--pass", "right horse"],
    );
    assert_eq!(&c[..8], b"SGDRWRAP");
    assert_eq!(unseal(d, "c.sg1", &["--pass", "wrong horse"]), None);
    assert_eq!(
        unseal(d, "c.sg1", &["--pass", "right horse"]).as_deref(),
        Some(&p[..])
    );
    // Repair needs no key, and the mended copy keeps the lock.
    let mut b = c.clone();
    wipe_sectors(&mut b, 10, 7);
    std::fs::write(d.join("x.sg1"), &b).unwrap();
    assert!(mend(d, "x.sg1").0);
    assert_eq!(unseal(d, "m.sg1", &["--pass", "wrong horse"]), None);
    assert_eq!(
        unseal(d, "m.sg1", &["--pass", "right horse"]).as_deref(),
        Some(&p[..])
    );
    // Forged body: everything after the first third (payload and repair blocks) replaced
    // with random bytes. Nothing wrong may come out.
    let mut f = c.clone();
    let mut r = xorshift(9);
    let from = f.len() / 3;
    let to = f.len() - 32_768;
    for x in &mut f[from..to] {
        *x = r() as u8;
    }
    std::fs::write(d.join("f.sg1"), &f).unwrap();
    assert_eq!(unseal(d, "f.sg1", &["--pass", "right horse"]), None);
    assert!(!mend(d, "f.sg1").0);
    // Too much damage: refused, nothing written, and the message says what was lost.
    let mut t = c.clone();
    wipe_sectors(&mut t, 40, 8);
    std::fs::write(d.join("t.sg1"), &t).unwrap();
    assert_eq!(unseal(d, "t.sg1", &["--pass", "right horse"]), None);
    let (made, out) = mend(d, "t.sg1");
    assert!(!made);
    assert!(out.contains("combined repair tried"), "{out}");
    assert!(out.contains("could not be rebuilt"), "{out}");
}

/// The default seal of a single file: standard below `COMBINED_DEFAULT_MIN_BYTES`, combined
/// from it on, and every way out of the default still works.
#[test]
fn default_seal_switches_to_combined_at_one_mib() {
    let s = common::scratch("cmb-cut");
    let d = s.path();
    let cut = sigil::COMBINED_DEFAULT_MIN_BYTES;
    assert_eq!(cut, 1_048_576);
    assert!(!sigil::combined_by_default(cut - 1));
    assert!(sigil::combined_by_default(cut));
    let cut = usize::try_from(cut).unwrap();
    for (n, combined) in [(cut - 1, false), (cut, true), (cut + 1, true)] {
        let p = plain(n, 51);
        std::fs::write(d.join("f.bin"), &p).unwrap();
        let b = seal(d, "f.bin", "a.sg1", &[]);
        assert_eq!(&b[..8] == b"SGDRWRAP", combined, "size {n}");
        assert_eq!(unseal(d, "a.sg1", &[]).as_deref(), Some(&p[..]), "size {n}");
        // The old flag still works and changes nothing at or over the cutoff.
        let c = seal(d, "f.bin", "c.sg1", &["--combined-repair"]);
        assert_eq!(&c[..8], b"SGDRWRAP", "size {n}");
        assert_eq!(unseal(d, "c.sg1", &[]).as_deref(), Some(&p[..]), "size {n}");
        let st = seal(d, "f.bin", "s.sg1", &["--standard-repair"]);
        assert_ne!(&st[..8], b"SGDRWRAP", "size {n}");
        assert_eq!(unseal(d, "s.sg1", &[]).as_deref(), Some(&p[..]), "size {n}");
        if combined {
            assert!(b.len() <= st.len(), "size {n}: {} > {}", b.len(), st.len());
        }
        for f in ["a.sg1", "c.sg1", "s.sg1"] {
            std::fs::remove_file(d.join(f)).unwrap();
        }
    }
    // Options combined repair does not take keep the layout they ask for, by default.
    let p = plain(cut, 52);
    std::fs::write(d.join("f.bin"), &p).unwrap();
    for extra in [
        &["--cross-chunk-repair", "--chunk", "262144"][..],
        &["--mode", "glyph"][..],
        &["--even-chunks"][..],
    ] {
        let _ = std::fs::remove_file(d.join("o.sg1"));
        let b = seal(d, "f.bin", "o.sg1", extra);
        assert_ne!(&b[..8], b"SGDRWRAP", "{extra:?}");
        assert_eq!(
            unseal(d, "o.sg1", &[]).as_deref(),
            Some(&p[..]),
            "{extra:?}"
        );
    }
    // The file's type is the mode its repair was sized for, not the repair-free parts'
    // Glyph, and a mend keeps it.
    for mode in ["reflection", "seal"] {
        let style = format!("\"style\":\"{mode}\"");
        let _ = std::fs::remove_file(d.join("x.sg1"));
        seal(d, "f.bin", "x.sg1", &["--mode", mode]);
        let o = sigil(d, &["scry", "--json", "x.sg1"]);
        assert!(text(&o).contains(&style), "{mode}: {}", text(&o));
        let (made, out) = mend(d, "x.sg1");
        assert!(made, "{out}");
        let o = sigil(d, &["scry", "--json", "m.sg1"]);
        assert!(text(&o).contains(&style), "mended {mode}: {}", text(&o));
    }
    // A folder is never combined.
    std::fs::create_dir(d.join("dir")).unwrap();
    std::fs::write(d.join("dir").join("big.bin"), &p).unwrap();
    let b = seal(d, "dir", "dir.sg1", &[]);
    assert_ne!(&b[..8], b"SGDRWRAP");
}

/// The new default path fails closed: wrong key, bit flips past repair, truncation past the
/// repair share. Nothing is written and no wrong bytes come out.
#[test]
fn default_path_fails_closed_on_tamper() {
    let s = common::scratch("cmb-def-closed");
    let d = s.path();
    let p = plain(2_000_000, 61);
    std::fs::write(d.join("f.bin"), &p).unwrap();
    let c = seal(d, "f.bin", "c.sg1", &["--pass", "right horse"]);
    assert_eq!(&c[..8], b"SGDRWRAP");
    assert_eq!(unseal(d, "c.sg1", &["--pass", "wrong horse"]), None);
    // Heavy bit flips (about 1 in 50 bits) are past every layer.
    let mut f = c.clone();
    let mut r = xorshift(62);
    let bits = f.len() as u64 * 8;
    for _ in 0..bits / 50 {
        let j = (r() % bits) as usize;
        f[j / 8] ^= 1 << (j % 8);
    }
    std::fs::write(d.join("f.sg1"), &f).unwrap();
    assert_eq!(unseal(d, "f.sg1", &["--pass", "right horse"]), None);
    assert!(!mend(d, "f.sg1").0);
    // Cut to half: more is missing than the repair share can rebuild.
    std::fs::write(d.join("t.sg1"), &c[..c.len() / 2]).unwrap();
    assert_eq!(unseal(d, "t.sg1", &["--pass", "right horse"]), None);
    assert!(!mend(d, "t.sg1").0);
    // A light flip is repaired and the right key still opens it.
    let mut l = c.clone();
    l[c.len() / 2] ^= 0x10;
    std::fs::write(d.join("l.sg1"), &l).unwrap();
    assert_eq!(
        unseal(d, "l.sg1", &["--pass", "right horse"]).as_deref(),
        Some(&p[..])
    );
}

#[test]
fn flag_combinations_are_refused_clearly() {
    let s = common::scratch("cmb-flags");
    let d = s.path();
    std::fs::write(d.join("f.bin"), plain(1000, 41)).unwrap();
    for extra in [
        &["--combined-repair", "--cross-chunk-repair"][..],
        &["--combined-repair", "--mode", "glyph"][..],
        &["--combined-repair", "--even-chunks"][..],
        &["--combined-repair", "--standard-repair"][..],
        &["--standard-repair", "--cross-chunk-repair"][..],
    ] {
        let mut a = vec!["seal"];
        a.extend_from_slice(extra);
        a.extend_from_slice(&["-o", "c.sg1", "f.bin"]);
        let o = sigil(d, &a);
        assert!(!o.status.success(), "{extra:?}");
        assert!(!d.join("c.sg1").exists(), "{extra:?}");
    }
}

/// Rewrite every head record in the head slots numbered `slots` (0–3 at the start of the
/// file, 4–7 at its end) with `edit`, then fix each record's checksum so it still passes.
/// Layout: 4 KiB slots of 128-byte records, 96 bytes of fields then their SHA-256.
fn forge_head(file: &mut [u8], slots: std::ops::Range<usize>, edit: impl Fn(&mut [u8])) {
    use sha2::{Digest, Sha256};
    const SLOT: usize = 4096;
    const REC: usize = 128;
    let end = file.len() - 4 * SLOT;
    for s in slots {
        let base = if s < 4 {
            s * SLOT
        } else {
            end + (s - 4) * SLOT
        };
        for rec in file[base..base + SLOT].chunks_mut(REC) {
            assert_eq!(&rec[..8], b"SGDRWRAP", "slot {s} holds head records");
            edit(rec);
            let sum = Sha256::digest(&rec[..96]);
            rec[96..].copy_from_slice(&sum);
        }
    }
}

/// Every command that reads a seal says the same thing about a refused combined head, and
/// none of them calls the file damaged or writes anything.
fn assert_head_refused(d: &Path, name: &str, why: &str) {
    for args in [
        vec!["unseal", "-o", "out.bin", name],
        vec!["scry", name],
        vec!["verify", name],
        vec!["mend", name, "-o", "m.sg1", "-y"],
    ] {
        let o = sigil(d, &args);
        let t = text(&o);
        assert!(t.contains(why), "{args:?} should say {why:?}: {t}");
        assert!(
            !t.contains("NOT recoverable") && !t.contains("too damaged"),
            "{args:?} calls a refused head damage: {t}"
        );
        assert!(!d.join("out.bin").exists() && !d.join("m.sg1").exists());
    }
}

#[test]
fn a_newer_head_version_says_update_sigil_everywhere() {
    let s = common::scratch("cmb-newer");
    let d = s.path();
    std::fs::write(d.join("f.bin"), plain(1 << 20, 41)).unwrap();
    let mut c = seal(d, "f.bin", "c.sg1", &[]);
    assert_eq!(&c[..8], b"SGDRWRAP");
    // A well-formed record of layout version 2 in every head slot.
    forge_head(&mut c, 0..8, |r| r[8] = 2);
    std::fs::write(d.join("v2.sg1"), &c).unwrap();
    assert_head_refused(d, "v2.sg1", "update Sigil");
}

#[test]
fn head_copies_that_disagree_are_refused_not_called_damage() {
    let s = common::scratch("cmb-disagree");
    let d = s.path();
    std::fs::write(d.join("f.bin"), plain(1 << 20, 42)).unwrap();
    let mut c = seal(d, "f.bin", "c.sg1", &[]);
    // The four slots at the start say another seal mode (each record still passes its
    // checksum); the four at the end are untouched.
    forge_head(&mut c, 0..4, |r| r[10] = 2);
    std::fs::write(d.join("split.sg1"), &c).unwrap();
    assert_head_refused(d, "split.sg1", "head copies disagree");
}

/// The combined file is never larger than the standard file for the same input and
/// options: at the 1 MiB cutoff, at 3,000,000 bytes (not a multiple of any block) and one
/// byte past a chunk (a second part), for Reflection and Seal, plain and encrypted. It is
/// also within one 512-byte block of it: nothing is left unspent.
#[test]
fn combined_is_never_larger_than_standard() {
    let s = common::scratch("cmb-size");
    let d = s.path();
    let pass = ["--pass", "right horse"];
    let cases: [(&str, usize, Vec<&str>); 7] = [
        ("cutoff reflection", 1 << 20, vec![]),
        ("cutoff seal", 1 << 20, vec!["--mode", "seal"]),
        ("cutoff reflection encrypted", 1 << 20, pass.to_vec()),
        ("3,000,000 reflection", 3_000_000, vec![]),
        ("3,000,000 seal", 3_000_000, vec!["--mode", "seal"]),
        (
            "3,000,000 seal encrypted",
            3_000_000,
            ["--mode", "seal", "--pass", "right horse"].to_vec(),
        ),
        (
            "two parts seal encrypted",
            4_194_305,
            ["--mode", "seal", "--pass", "right horse"].to_vec(),
        ),
    ];
    for (i, (label, n, extra)) in cases.into_iter().enumerate() {
        std::fs::write(d.join("f.bin"), plain(n, 51 + i as u64)).unwrap();
        let _ = std::fs::remove_file(d.join("s.sg1"));
        let _ = std::fs::remove_file(d.join("c.sg1"));
        let std_args = [&["--standard-repair"][..], &extra[..]].concat();
        let std_len = seal(d, "f.bin", "s.sg1", &std_args).len();
        let c = seal(d, "f.bin", "c.sg1", &extra);
        assert_eq!(&c[..8], b"SGDRWRAP", "{label}");
        assert!(c.len() <= std_len, "{label}: {} > {std_len}", c.len());
        assert!(std_len - c.len() < 512, "{label}: {} < {std_len}", c.len());
    }
}

/// The one exception to "never larger": the combined layout has a floor of two 16 KiB head
/// areas plus its repair data, so data that compresses to a few KB (the standard file is
/// then under about 24 KB) is stored a little over 32 KiB larger. Pinned here so the
/// documented bound stays true.
#[test]
fn highly_compressible_data_pays_the_fixed_head_floor() {
    let s = common::scratch("cmb-floor");
    let d = s.path();
    let data: Vec<u8> = b"hello sigil, hello sigil\n"
        .iter()
        .cycle()
        .take(3_000_000)
        .copied()
        .collect();
    std::fs::write(d.join("f.bin"), &data).unwrap();
    let extra = ["--mode", "seal", "--pass", "right horse"];
    let std_args = [&["--standard-repair"][..], &extra[..]].concat();
    let std_len = seal(d, "f.bin", "s.sg1", &std_args).len();
    let c = seal(d, "f.bin", "c.sg1", &extra);
    assert_eq!(&c[..8], b"SGDRWRAP");
    assert!(std_len < 24 * 1024, "the standard file is tiny: {std_len}");
    assert!(
        c.len() > std_len && c.len() <= std_len + 32 * 1024 + 4096,
        "{} vs {std_len}",
        c.len()
    );
    assert_eq!(
        unseal(d, "c.sg1", &["--pass", "right horse"]).as_deref(),
        Some(&data[..])
    );
}

/// The combined marker is the Tome magic plus the reserved version byte (87).
#[test]
fn combined_seal_uses_the_reserved_tome_version() {
    let s = common::scratch("cmb-marker");
    let d = s.path();
    std::fs::write(d.join("f.bin"), [0x5a]).unwrap();
    let c = seal(d, "f.bin", "c.sg1", &["--combined-repair"]);
    assert_eq!(
        &c[..8],
        b"SGDRWRAP",
        "marker {}",
        String::from_utf8_lossy(&c[..8])
    );
    assert_eq!(c[4], 87, "Tome version position");
    assert_eq!(unseal(d, "c.sg1", &[]).as_deref(), Some(&[0x5a][..]));
}

/// An unknown seal-mode byte is a newer sigil on every reader, not damage.
#[test]
fn unknown_seal_mode_says_newer_sigil_everywhere() {
    let s = common::scratch("cmb-mode");
    let d = s.path();
    std::fs::write(d.join("f.bin"), plain(1 << 20, 43)).unwrap();
    let mut c = seal(d, "f.bin", "c.sg1", &[]);
    forge_head(&mut c, 0..8, |r| r[10] = 4);
    std::fs::write(d.join("mode.sg1"), &c).unwrap();
    assert_head_refused(d, "mode.sg1", "made by a newer sigil");
    assert_head_refused(d, "mode.sg1", "update Sigil");
}

/// Bit flip in the marker, a cut-off file, and a wrong key write nothing.
#[test]
fn marker_bitflip_truncation_and_wrong_key_fail_closed() {
    let s = common::scratch("cmb-marker-tamper");
    let d = s.path();
    std::fs::write(d.join("f.bin"), plain(1 << 20, 44)).unwrap();
    let c = seal(
        d,
        "f.bin",
        "c.sg1",
        &["--combined-repair", "--pass", "right horse"],
    );
    assert_eq!(&c[..8], b"SGDRWRAP");
    assert_eq!(unseal(d, "c.sg1", &["--pass", "wrong horse"]), None);
    // The same bit flipped in every head-record marker, checksum left stale.
    let mut flipped = c.clone();
    const SLOT: usize = 4096;
    const REC: usize = 128;
    let end = flipped.len() - 4 * SLOT;
    for s in 0..8 {
        let base = if s < 4 {
            s * SLOT
        } else {
            end + (s - 4) * SLOT
        };
        for rec in flipped[base..base + SLOT].chunks_mut(REC) {
            rec[0] ^= 0x01;
        }
    }
    std::fs::write(d.join("flip.sg1"), &flipped).unwrap();
    assert_eq!(unseal(d, "flip.sg1", &["--pass", "right horse"]), None);
    let (made, out) = mend(d, "flip.sg1");
    assert!(!made, "{out}");
    for args in [vec!["scry", "flip.sg1"], vec!["verify", "flip.sg1"]] {
        let o = sigil(d, &args);
        assert!(!o.status.success(), "{args:?}: {}", text(&o));
        assert!(!d.join("out.bin").exists() && !d.join("m.sg1").exists());
    }
    // Shorter than the marker, and cut off after the front slots.
    for (name, n) in [("short.sg1", 7usize), ("front.sg1", 16 * 1024)] {
        std::fs::write(d.join(name), &c[..n]).unwrap();
        assert_eq!(unseal(d, name, &["--pass", "right horse"]), None, "{name}");
        assert!(!mend(d, name).0, "{name}");
    }
}

/// Default seals round-trip at the cutoff and around a multi-part file, plain and encrypted.
/// A Tome, a classic seal and a cross-chunk file still open.
#[test]
fn round_trips_cutoff_and_old_layouts_still_open() {
    let s = common::scratch("cmb-bounds");
    let d = s.path();
    let multi = (4 << 20) + 1;
    let cases: [(usize, bool); 10] = [
        (1_048_575, false),
        (1_048_576, true),
        (1_048_577, true),
        (3_000_000, true),
        (multi, true),
        (1_048_575, false),
        (1_048_576, true),
        (1_048_577, true),
        (3_000_000, true),
        (multi, true),
    ];
    for (i, (n, combined)) in cases.into_iter().enumerate() {
        let enc = i >= 5;
        let p = plain(n, 70 + i as u64);
        std::fs::write(d.join("f.bin"), &p).unwrap();
        let extra: &[&str] = if enc { &["--pass", "right horse"] } else { &[] };
        let b = seal(d, "f.bin", "a.sg1", extra);
        assert_eq!(
            &b[..8] == b"SGDRWRAP",
            combined,
            "size {n} enc {enc}: {}",
            String::from_utf8_lossy(&b[..8.min(b.len())])
        );
        let key: &[&str] = if enc { &["--pass", "right horse"] } else { &[] };
        assert_eq!(unseal(d, "a.sg1", key).as_deref(), Some(&p[..]), "size {n}");
        let _ = std::fs::remove_file(d.join("a.sg1"));
    }
    // Classic seal (below the cutoff, and an explicit standard seal).
    let classic = plain(32, 80);
    std::fs::write(d.join("f.bin"), &classic).unwrap();
    let b = seal(d, "f.bin", "a.sg1", &["--standard-repair"]);
    assert_ne!(&b[..8], b"SGDRWRAP");
    assert_eq!(unseal(d, "a.sg1", &[]).as_deref(), Some(&classic[..]));
    // Tome.
    let _ = std::fs::remove_dir_all(d.join("dir"));
    std::fs::create_dir(d.join("dir")).unwrap();
    std::fs::write(d.join("dir").join("a.txt"), b"hello").unwrap();
    let b = seal(d, "dir", "tome.sg1", &[]);
    assert_eq!(&b[..4], b"SGDR");
    assert!((1..=5).contains(&b[4]), "real Tome version {}", b[4]);
    assert_ne!(&b[..8], b"SGDRWRAP");
    let _ = std::fs::remove_dir_all(d.join("out"));
    let o = sigil(d, &["unseal", "-o", "out", "tome.sg1"]);
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(
        std::fs::read(d.join("out").join("a.txt")).unwrap(),
        b"hello"
    );
    // Cross-chunk file, the layout an older build already knows how to refuse by version.
    let p = plain(1 << 20, 81);
    std::fs::write(d.join("f.bin"), &p).unwrap();
    let b = seal(
        d,
        "f.bin",
        "x.sg1",
        &["--cross-chunk-repair", "--chunk", "262144"],
    );
    assert_ne!(&b[..8], b"SGDRWRAP");
    assert_eq!(unseal(d, "x.sg1", &[]).as_deref(), Some(&p[..]));
}

/// The head copies, not the first bytes, say what the file is. Damage to the marker at the
/// start of the file (the Tome version byte above all: one flipped bit makes it an unknown
/// Tome version) must not turn a repairable file into a refusal.
#[test]
fn a_damaged_marker_at_the_start_of_the_file_still_restores() {
    let s = common::scratch("cmb-front-marker");
    let d = s.path();
    let p = plain(1 << 20, 45);
    std::fs::write(d.join("f.bin"), &p).unwrap();
    let c = seal(d, "f.bin", "c.sg1", &[]);
    assert_eq!(&c[..8], b"SGDRWRAP");
    // Every single-bit flip of the version byte, and values a Tome could hold or not.
    let mut cases: Vec<(String, usize, u8)> = (0..8)
        .map(|bit| (format!("byte 4 bit {bit}"), 4usize, c[4] ^ (1 << bit)))
        .collect();
    for v in [0u8, 6, 0xFF] {
        cases.push((format!("byte 4 = {v}"), 4, v));
    }
    cases.push(("byte 0 bit 0".into(), 0, c[0] ^ 1));
    for (name, at, v) in &cases {
        let mut b = c.clone();
        b[*at] = *v;
        std::fs::write(d.join("dmg.sg1"), &b).unwrap();
        assert_eq!(unseal(d, "dmg.sg1", &[]).as_deref(), Some(&p[..]), "{name}");
    }
    // The other commands on three kinds of damage: one bit, a zeroed byte, 8 zeroed bytes.
    let flip: fn(u8) -> u8 = |x| x ^ 1;
    let zero: fn(u8) -> u8 = |_| 0;
    for (name, at, n, how) in [
        ("one bit", 4usize, 1usize, flip),
        ("zero byte", 4, 1, zero),
        ("zero marker", 0, 8, zero),
    ] {
        let mut b = c.clone();
        for x in &mut b[at..at + n] {
            *x = how(*x);
        }
        std::fs::write(d.join("dmg.sg1"), &b).unwrap();
        for args in [vec!["scry", "dmg.sg1"], vec!["verify", "dmg.sg1"]] {
            let o = sigil(d, &args);
            let t = text(&o);
            assert!(o.status.success(), "{name} {args:?}: {t}");
            assert!(!t.contains("unknown Tome version"), "{name} {args:?}: {t}");
        }
        let (made, out) = mend(d, "dmg.sg1");
        assert!(made, "{name}: {out}");
        assert_eq!(&std::fs::read(d.join("m.sg1")).unwrap()[..8], b"SGDRWRAP");
        assert_eq!(unseal(d, "m.sg1", &[]).as_deref(), Some(&p[..]), "{name}");
    }
}

#[path = "cli_combined_repair/folder_combined.rs"]
mod folder_combined;
