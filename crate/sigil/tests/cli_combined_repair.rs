//! `seal --combined-repair` (opt-in): a large-file pack whose parts carry no repair pieces,
//! wrapped in two layers of Reed–Solomon coding (a code inside every 512-byte block, and
//! long parity across the whole file). The default seal is unchanged. Checked here: round
//! trips at many sizes (empty to several parts), the default stored size is not exceeded,
//! sector loss, bit rot, a burst, a cut-off end and a wiped front come back exactly through
//! `unseal` and `mend`; a wrong key, forged repair data and too much damage fail closed with
//! nothing written, and the failure says what could not be rebuilt.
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
fn opt_in_round_trips_at_many_sizes_within_the_default_size() {
    let s = common::scratch("cmb-rt");
    let d = s.path();
    for (i, n) in [0usize, 1, 511, 70_001, 1 << 20, 9_000_001]
        .into_iter()
        .enumerate()
    {
        let p = plain(n, 11 + i as u64);
        std::fs::write(d.join("f.bin"), &p).unwrap();
        let def = seal(d, "f.bin", "d.sg1", &[]);
        let c = seal(d, "f.bin", "c.sg1", &["--combined-repair"]);
        assert_eq!(&c[..8], b"SGCBWRAP", "size {n}");
        assert_ne!(&def[..4], b"SGCB", "the default seal is unchanged");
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
        assert_eq!(&std::fs::read(d.join("m.sg1")).unwrap()[..8], b"SGCBWRAP");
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
    assert_eq!(&c[..8], b"SGCBWRAP");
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

#[test]
fn flag_combinations_are_refused_clearly() {
    let s = common::scratch("cmb-flags");
    let d = s.path();
    std::fs::write(d.join("f.bin"), plain(1000, 41)).unwrap();
    for extra in [
        &["--combined-repair", "--cross-chunk-repair"][..],
        &["--combined-repair", "--mode", "glyph"][..],
        &["--combined-repair", "--even-chunks"][..],
    ] {
        let mut a = vec!["seal"];
        a.extend_from_slice(extra);
        a.extend_from_slice(&["-o", "c.sg1", "f.bin"]);
        let o = sigil(d, &a);
        assert!(!o.status.success(), "{extra:?}");
        assert!(!d.join("c.sg1").exists(), "{extra:?}");
    }
}
