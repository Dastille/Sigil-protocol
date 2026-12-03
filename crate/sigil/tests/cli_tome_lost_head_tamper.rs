//! Fail-closed tamper cases for a Tome whose head is lost: a wrong key, a truncated
//! copy, a flipped bit in the body, and a planted fake header must not write a folder
//! of unverified members (and must not bring back the one-file "success").
mod common;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn sigil(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .args(common::pass_via_file(args))
        .stdin(Stdio::null())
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

fn ok(dir: &Path, args: &[&str]) -> String {
    let o = sigil(dir, args);
    let t = text(&o);
    assert!(o.status.success(), "{args:?}: {t}");
    t
}

fn data(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

fn folder(d: &Path) {
    std::fs::create_dir_all(d.join("f/sub")).expect("mkdir");
    for i in 0..8 {
        std::fs::write(
            d.join(format!("f/sub/file{i}.bin")),
            data(12_000 + 500 * i, i as u64 + 9),
        )
        .expect("write");
    }
}

fn zero_front(d: &Path, name: &str, n: usize) {
    let p = d.join(name);
    let mut raw = std::fs::read(&p).expect("read");
    let n = n.min(raw.len());
    raw[..n].fill(0);
    std::fs::write(&p, raw).expect("write");
}

fn drop_front(d: &Path, name: &str, n: usize) {
    let p = d.join(name);
    let raw = std::fs::read(&p).expect("read");
    assert!(raw.len() > n, "{} is only {} bytes", name, raw.len());
    std::fs::write(&p, &raw[n..]).expect("write");
}

fn assert_wrote_nothing(d: &Path, un: &Output, tag: &str) {
    assert!(!un.status.success(), "{tag} must refuse: {}", text(un));
    let out = d.join("out");
    assert!(
        !out.exists() || (out.is_dir() && out.read_dir().ok().and_then(|mut i| i.next()).is_none()),
        "{tag} wrote output: {}",
        text(un)
    );
}

#[test]
fn wrong_key_writes_nothing() {
    let s = common::scratch("tome-lost-head-wrong-key");
    let d = s.path();
    folder(d);
    ok(d, &["keygen", "-o", "k.sgk", "--pub-out", "k.pub"]);
    ok(d, &["keygen", "-o", "o.sgk", "--pub-out", "o.pub"]);
    ok(d, &["seal", "--to", "k.pub", "-o", "t.sg1", "f"]);
    zero_front(d, "t.sg1", 17);
    let un = sigil(d, &["unseal", "--identity", "o.sgk", "-o", "out", "t.sg1"]);
    assert_wrote_nothing(d, &un, "wrong identity");
    let un = sigil(d, &["unseal", "-o", "out", "t.sg1"]);
    assert_wrote_nothing(d, &un, "no key");
}

#[test]
fn truncated_body_writes_nothing() {
    let s = common::scratch("tome-lost-head-trunc");
    let d = s.path();
    folder(d);
    ok(d, &["seal", "-o", "t.sg1", "f"]);
    let mut raw = std::fs::read(d.join("t.sg1")).expect("read");
    raw[..17].fill(0);
    raw.truncate(raw.len() / 2);
    std::fs::write(d.join("t.sg1"), raw).expect("write");
    let un = sigil(d, &["unseal", "-o", "out", "t.sg1"]);
    assert_wrote_nothing(d, &un, "truncated");
}

#[test]
fn flipped_bit_in_the_body_writes_nothing() {
    let s = common::scratch("tome-lost-head-flip");
    let d = s.path();
    folder(d);
    ok(d, &["seal", "-o", "t.sg1", "f"]);
    let mut raw = std::fs::read(d.join("t.sg1")).expect("read");
    raw[..17].fill(0);
    // Flip a bit well into the body, past the 17-byte hole and any small header copies.
    let at = (raw.len() * 2 / 3).min(raw.len() - 1);
    raw[at] ^= 0x01;
    std::fs::write(d.join("t.sg1"), raw).expect("write");
    let un = sigil(d, &["unseal", "-o", "out", "t.sg1"]);
    // Classic body AEAD, or a work-pack star check, must refuse rather than emit members.
    if un.status.success() {
        // If RS repaired a single flip, the folder must still match the original bytes.
        let probe = data(12_000, 9);
        assert_eq!(
            std::fs::read(d.join("out/sub/file0.bin")).expect("read"),
            probe,
            "restored members must match: {}",
            text(&un)
        );
    } else {
        assert_wrote_nothing(d, &un, "bit flip");
    }
}

#[test]
fn planted_fake_headers_do_not_invent_a_folder() {
    let s = common::scratch("tome-lost-head-planted");
    let d = s.path();
    // Random bytes with a planted SGDR v4 head and a planted SGIL/SGWK magic must not
    // become a folder of members.
    let mut junk = data(80_000, 77);
    junk[..4].copy_from_slice(b"SGDR");
    junk[4] = 4;
    junk[5..9].copy_from_slice(&3u32.to_le_bytes());
    junk[9..17].copy_from_slice(&1000u64.to_le_bytes());
    std::fs::write(d.join("planted.sg1"), &junk).expect("write");
    let un = sigil(d, &["unseal", "-o", "out", "planted.sg1"]);
    assert!(
        !un.status.success()
            || !d.join("out").is_dir()
            || d.join("out").read_dir().unwrap().next().is_none(),
        "planted SGDR became a folder: {}",
        text(&un)
    );
    let _ = std::fs::remove_dir_all(d.join("out"));
    let _ = std::fs::remove_file(d.join("out"));

    // A Tome body with a fake pack magic planted at offset 0 (so it no longer looks
    // head-lost) must not write unverified members under their names.
    folder(d);
    ok(d, &["seal", "-o", "t.sg1", "f"]);
    let mut raw = std::fs::read(d.join("t.sg1")).expect("read");
    raw[..4].copy_from_slice(b"SGWK");
    std::fs::write(d.join("t.sg1"), raw).expect("write");
    let un = sigil(d, &["unseal", "-o", "out", "t.sg1"]);
    if d.join("out").is_dir() {
        // Must not be the original folder (that would mean we trusted a planted head).
        assert!(
            !d.join("out/sub/file0.bin").is_file()
                || std::fs::read(d.join("out/sub/file0.bin")).unwrap() != data(12_000, 9)
                || !un.status.success(),
            "planted SGWK restored the Tome folder: {}",
            text(&un)
        );
    }
}

#[test]
fn dropped_front_then_truncated_body_writes_nothing() {
    let s = common::scratch("tome-head-drop-trunc");
    let d = s.path();
    folder(d);
    ok(d, &["seal", "-o", "t.sg1", "f"]);
    drop_front(d, "t.sg1", 4096);
    let mut raw = std::fs::read(d.join("t.sg1")).expect("read");
    raw.truncate(raw.len() / 2);
    std::fs::write(d.join("t.sg1"), raw).expect("write");
    let un = sigil(d, &["unseal", "-o", "out", "t.sg1"]);
    assert_wrote_nothing(d, &un, "drop then truncate");
    let mend = sigil(d, &["mend", "t.sg1", "-o", "mended.sg1"]);
    assert!(!mend.status.success(), "mend: {}", text(&mend));
    assert!(!d.join("mended.sg1").exists(), "mend wrote output");
}

#[test]
fn dropped_front_then_flipped_bit_does_not_write_wrong_bytes() {
    let s = common::scratch("tome-head-drop-flip");
    let d = s.path();
    folder(d);
    ok(d, &["seal", "-o", "t.sg1", "f"]);
    drop_front(d, "t.sg1", 4096);
    let mut raw = std::fs::read(d.join("t.sg1")).expect("read");
    let at = (raw.len() * 2 / 3).min(raw.len() - 1);
    raw[at] ^= 0x01;
    std::fs::write(d.join("t.sg1"), raw).expect("write");
    let un = sigil(d, &["unseal", "-o", "out", "t.sg1"]);
    if un.status.success() {
        let probe = data(12_000, 9);
        assert_eq!(
            std::fs::read(d.join("out/sub/file0.bin")).expect("read"),
            probe,
            "restored members must match: {}",
            text(&un)
        );
        assert!(
            d.join("out").is_dir(),
            "unseal wrote a file, not the folder"
        );
    } else {
        assert_wrote_nothing(d, &un, "drop then bit flip");
    }
}

#[test]
fn dropped_front_with_trailing_junk_writes_nothing_or_the_exact_folder() {
    let s = common::scratch("tome-head-drop-junk");
    let d = s.path();
    folder(d);
    ok(d, &["seal", "-o", "t.sg1", "f"]);
    drop_front(d, "t.sg1", 4096);
    let mut raw = std::fs::read(d.join("t.sg1")).expect("read");
    raw.extend_from_slice(&data(64, 99));
    std::fs::write(d.join("t.sg1"), raw).expect("write");
    let un = sigil(d, &["unseal", "-o", "out", "t.sg1"]);
    if un.status.success() {
        assert!(d.join("out").is_dir(), "unseal wrote a file: {}", text(&un));
        assert_eq!(
            std::fs::read(d.join("out/sub/file0.bin")).expect("read"),
            data(12_000, 9)
        );
    } else {
        assert_wrote_nothing(d, &un, "drop then trailing junk");
    }
    assert!(!d.join("out").is_file(), "unseal wrote one SGMT file");
}

#[test]
fn planted_folder_name_on_random_bytes_writes_nothing() {
    let s = common::scratch("tome-head-drop-planted");
    let d = s.path();
    // Random bytes are not a proven Tome body, even if a later hunt might find
    // a header-shaped sequence. unseal must not invent a folder or exit 0 with
    // one SGMT file.
    let junk = data(120_000, 55);
    std::fs::write(d.join("planted.sg1"), junk).expect("write");
    let un = sigil(d, &["unseal", "-o", "out", "planted.sg1"]);
    assert!(
        !un.status.success()
            || !d.join("out").exists()
            || (d.join("out").is_dir() && d.join("out").read_dir().unwrap().next().is_none()),
        "random bytes became output: {}",
        text(&un)
    );
    assert!(
        !d.join("out").is_file() || !un.status.success() || {
            let got = std::fs::read(d.join("out")).unwrap();
            // Never a "success" that is a folder list we did not seal.
            got.get(..4) != Some(&b"SGMT"[..])
        },
        "unseal invented an SGMT file: {}",
        text(&un)
    );
}
