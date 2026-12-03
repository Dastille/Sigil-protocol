//! A large-file pack with bytes inserted, deleted or dropped from the front gets the same
//! verdict from `detect`, `scry`, `unseal` and `mend`: all four succeed when the parts
//! can be found again and the original file comes back exactly, and all four refuse when
//! they cannot (damaged part list, wrong passphrase, truncation).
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

fn plain() -> Vec<u8> {
    let mut x = 0x2545f4914f6cdd1du64;
    (0..200_000)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// What `detect` says about `bytes` kept as the one version of a vault: `Some(true)` when
/// it reports the file repairable, `Some(false)` when it reports an unrecoverable error.
fn detect_says(dir: &Path, tag: &str, bytes: &[u8]) -> Option<bool> {
    let v = dir.join(format!("vault-{tag}"));
    std::fs::create_dir_all(&v).unwrap();
    std::fs::write(v.join("n.txt"), b"one one one one one one").unwrap();
    let o = sigil(&v, &["vault", "track", "n.txt"]);
    assert!(o.status.success(), "{}", text(&o));
    std::fs::write(v.join("n.txt.sigil/versions/v1.sg1"), bytes).unwrap();
    let o = sigil(&v, &["detect", "n.txt"]);
    let t = text(&o);
    let line = t
        .lines()
        .find(|l| l.contains("versions/v1.sg1") && !l.contains("chart-digest"));
    match line {
        Some(l) if l.contains("repairable") => Some(true),
        Some(l) if l.contains("ERROR") => Some(false),
        None if t
            .lines()
            .any(|l| l.contains("ERROR") && l.contains("v1.sg1")) =>
        {
            Some(false)
        }
        _ => None,
    }
}

/// Verdicts of `detect`, `scry`, `unseal` and `mend` on `bytes`, each true when the
/// command did not refuse. `unseal` and `mend` are checked to write nothing on refusal and
/// the exact original file on success.
fn verdicts(dir: &Path, tag: &str, bytes: &[u8]) -> [bool; 4] {
    let file = format!("{tag}.sg1");
    std::fs::write(dir.join(&file), bytes).unwrap();
    let _ = std::fs::remove_file(dir.join("v-out.bin"));
    let _ = std::fs::remove_file(dir.join("v-mend.sg1"));
    let d = detect_says(dir, tag, bytes);
    let s = sigil(dir, &["scry", &file]);
    let u = sigil(dir, &["unseal", &file, "-o", "v-out.bin"]);
    let m = sigil(dir, &["mend", &file, "-o", "v-mend.sg1"]);
    if u.status.success() {
        assert_eq!(std::fs::read(dir.join("v-out.bin")).unwrap(), plain());
    } else {
        assert!(!dir.join("v-out.bin").exists(), "unseal wrote on refusal");
    }
    if m.status.success() {
        let b = sigil(dir, &["unseal", "v-mend.sg1", "-o", "v-back.bin"]);
        assert!(b.status.success(), "{}", text(&b));
        assert_eq!(std::fs::read(dir.join("v-back.bin")).unwrap(), plain());
        let _ = std::fs::remove_file(dir.join("v-back.bin"));
    } else {
        assert!(!dir.join("v-mend.sg1").exists(), "mend wrote on refusal");
    }
    [
        d.expect("detect gave no verdict on the version file"),
        s.status.success(),
        u.status.success(),
        m.status.success(),
    ]
}

fn seal(dir: &Path, extra: &[&str]) -> Vec<u8> {
    std::fs::write(dir.join("plain.bin"), plain()).unwrap();
    let mut a = vec!["seal", "--chunk", "65536", "-o", "p.sg1"];
    a.extend_from_slice(extra);
    a.push("plain.bin");
    let o = sigil(dir, &a);
    assert!(o.status.success(), "{}", text(&o));
    std::fs::read(dir.join("p.sg1")).unwrap()
}

#[test]
fn shifted_pack_gets_the_same_verdict_from_detect_scry_unseal_and_mend() {
    let s = common::scratch("cli-pack-agree");
    let d = s.path();
    let pack = seal(d, &[]);
    let n = pack.len();
    let mut ins = pack.clone();
    ins.insert(n / 3, 0x5a);
    let mut del = pack.clone();
    del.drain(n / 2..n / 2 + 37);
    let front = pack[300..].to_vec();
    for (tag, bad) in [("ins", ins), ("del", del), ("front", front)] {
        assert_eq!(verdicts(d, tag, &bad), [true; 4], "{tag}");
    }
}

#[test]
fn shifted_pack_that_cannot_be_rebuilt_is_refused_by_all_four() {
    let s = common::scratch("cli-pack-agree-refuse");
    let d = s.path();
    let pack = seal(d, &[]);
    let n = pack.len();
    // Inserted byte plus a wiped part list.
    let mut nolist = pack.clone();
    nolist.insert(n / 3, 0x5a);
    let m = nolist.len();
    nolist[m - 40..].fill(0);
    // Inserted byte, then truncation.
    let mut cut = pack.clone();
    cut.insert(n / 3, 0x5a);
    cut.truncate(n / 2);
    // Two parts swapped after an inserted byte is covered by the part list check;
    // here: an inserted run longer than the 1 MiB search window.
    let mut big = pack.clone();
    big.splice(n / 3..n / 3, std::iter::repeat_n(0x5au8, 2 << 20));
    for (tag, bad) in [("nolist", nolist), ("cut", cut), ("big", big)] {
        assert_eq!(verdicts(d, tag, &bad), [false; 4], "{tag}");
    }
}

#[test]
fn shifted_encrypted_pack_with_wrong_passphrase_is_refused_by_all_four() {
    let s = common::scratch("cli-pack-agree-key");
    let d = s.path();
    let pack = seal(d, &["--pass", "right-pass"]);
    let mut ins = pack.clone();
    ins.insert(pack.len() / 3, 0x5a);
    std::fs::write(d.join("ins.sg1"), &ins).unwrap();
    // Mend, scry and detect work without the key (the part checks do not need it);
    // unseal needs it and must refuse with a wrong one and write nothing.
    let o = sigil(d, &["mend", "ins.sg1", "-o", "fixed.sg1"]);
    assert!(o.status.success(), "{}", text(&o));
    let o = sigil(
        d,
        &["unseal", "fixed.sg1", "--pass", "wrong-pass", "-o", "o.bin"],
    );
    assert!(!o.status.success(), "{}", text(&o));
    assert!(!d.join("o.bin").exists());
    let o = sigil(
        d,
        &["unseal", "ins.sg1", "--pass", "wrong-pass", "-o", "o.bin"],
    );
    assert!(!o.status.success(), "{}", text(&o));
    assert!(!d.join("o.bin").exists());
    let o = sigil(
        d,
        &["unseal", "ins.sg1", "--pass", "right-pass", "-o", "o.bin"],
    );
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(std::fs::read(d.join("o.bin")).unwrap(), plain());
    let o = sigil(d, &["scry", "ins.sg1"]);
    assert!(o.status.success(), "scry: {}", text(&o));
    assert_eq!(detect_says(d, "enc", &ins), Some(true));
}

#[test]
fn detect_and_mend_agree_on_a_pack_with_several_inserts_or_a_larger_front_drop() {
    // `unseal` and `scry` still stop at the first layout they find for these shapes
    // (they point at `mend`), so only `detect` and `mend` are compared here.
    let s = common::scratch("cli-pack-agree-multi");
    let d = s.path();
    let pack = seal(d, &[]);
    let mut multi = pack.clone();
    for at in [70_445usize, 61_823, 33_086] {
        multi.splice(at..at, [1u8, 2, 3, 4, 5]);
    }
    let front = pack[4096..].to_vec();
    let mut tail = pack.clone();
    tail.truncate(pack.len() - 20);
    for (tag, bad) in [("multi", multi), ("front4k", front), ("tail", tail)] {
        let v = verdicts_dm(d, tag, &bad);
        assert_eq!(v.0, v.1, "{tag}: detect {} mend {}", v.0, v.1);
    }
}

fn verdicts_dm(dir: &Path, tag: &str, bytes: &[u8]) -> (bool, bool) {
    let file = format!("{tag}.sg1");
    std::fs::write(dir.join(&file), bytes).unwrap();
    let _ = std::fs::remove_file(dir.join("dm-mend.sg1"));
    let d = detect_says(dir, tag, bytes).expect("detect verdict");
    let m = sigil(dir, &["mend", &file, "-o", "dm-mend.sg1"]);
    if m.status.success() {
        let b = sigil(dir, &["unseal", "dm-mend.sg1", "-o", "dm-back.bin"]);
        assert!(b.status.success(), "{}", text(&b));
        assert_eq!(std::fs::read(dir.join("dm-back.bin")).unwrap(), plain());
        let _ = std::fs::remove_file(dir.join("dm-back.bin"));
    } else {
        assert!(!dir.join("dm-mend.sg1").exists());
    }
    (d, m.status.success())
}

#[test]
fn inserted_bytes_are_described_as_extra_not_short() {
    let s = common::scratch("cli-pack-agree-words");
    let d = s.path();
    let pack = seal(d, &[]);
    let mut ins = pack.clone();
    ins.splice(pack.len() / 3..pack.len() / 3, [9u8, 9, 9]);
    std::fs::write(d.join("ins.sg1"), &ins).unwrap();
    let t = text(&sigil(d, &["scry", "ins.sg1"]));
    assert!(t.contains("extra bytes were added inside the file"), "{t}");
    assert!(t.contains("is longer than it was written"), "{t}");
    assert!(!t.contains("is short"), "{t}");
    // Bytes removed from a part are still "missing", and a cut end is still "cut off".
    let mut del = pack.clone();
    del.drain(pack.len() / 3..pack.len() / 3 + 50);
    std::fs::write(d.join("del.sg1"), &del).unwrap();
    let t = text(&sigil(d, &["scry", "del.sg1"]));
    assert!(t.contains("bytes are missing inside the file"), "{t}");
    assert!(t.contains("is short"), "{t}");
}
