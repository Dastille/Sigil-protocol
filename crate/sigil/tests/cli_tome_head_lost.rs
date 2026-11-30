//! A Tome whose first bytes (the 17-byte folder header in front of its body) are lost,
//! for example zeroed by a bad sector, used to open as one file: `unseal` exited 0 and
//! wrote the body's packed contents instead of the folder, `scry` said it only needed
//! repair, and `mend` wrote a "repaired" single archive without the folder header.
//! Scry, unseal (also `-o -`) and Mend now refuse such a copy and write nothing, while
//! healthy Tomes and ordinary single archives with a damaged front behave as before.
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

/// A folder `f` of 12 incompressible files, about 240 KB in all.
fn folder(d: &Path) {
    std::fs::create_dir_all(d.join("f/sub")).expect("mkdir");
    for i in 0..12 {
        std::fs::write(
            d.join(format!("f/sub/file{i}.bin")),
            data(15_000 + 1_000 * i, i as u64 + 3),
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

/// Every reader refuses the copy, says why, and writes nothing.
fn assert_refused(d: &Path, name: &str, key: &[&str]) {
    let scry = sigil(d, &["scry", name]);
    assert_eq!(scry.status.code(), Some(2), "scry: {}", text(&scry));
    assert!(text(&scry).contains("Tome head lost"), "{}", text(&scry));

    let mut args = vec!["unseal", "-o", "out"];
    args.extend_from_slice(key);
    args.push(name);
    let un = sigil(d, &args);
    assert!(!un.status.success(), "unseal must refuse: {}", text(&un));
    assert!(text(&un).contains("Tome head lost"), "{}", text(&un));
    assert!(!d.join("out").exists(), "unseal wrote output");

    let mut args = vec!["unseal", "-o", "-"];
    args.extend_from_slice(key);
    args.push(name);
    let st = sigil(d, &args);
    assert!(!st.status.success(), "unseal -o - must refuse");
    assert!(st.stdout.is_empty(), "unseal -o - wrote to stdout");

    let mend = sigil(d, &["mend", name, "-o", "mended.sg1"]);
    assert!(!mend.status.success(), "mend must refuse: {}", text(&mend));
    assert!(text(&mend).contains("Tome head lost"), "{}", text(&mend));
    assert!(!d.join("mended.sg1").exists(), "mend wrote output");
}

#[test]
fn plain_tome_with_lost_head_is_refused_everywhere() {
    let s = common::scratch("tome-head-lost-plain");
    let d = s.path();
    folder(d);
    ok(d, &["seal", "-o", "t.sg1", "f"]);
    let healthy = std::fs::read(d.join("t.sg1")).expect("read");
    assert_eq!(&healthy[..4], b"SGDR");
    for n in [4usize, 17, 64, 4096] {
        std::fs::write(d.join("t.sg1"), &healthy).expect("write");
        zero_front(d, "t.sg1", n);
        assert_refused(d, "t.sg1", &[]);
    }
    // The healthy copy still opens as the folder.
    std::fs::write(d.join("t.sg1"), &healthy).expect("write");
    let scry = sigil(d, &["scry", "t.sg1"]);
    assert_eq!(scry.status.code(), Some(0), "{}", text(&scry));
    ok(d, &["unseal", "-o", "back", "t.sg1"]);
    assert_eq!(
        std::fs::read(d.join("back/sub/file3.bin")).expect("restored"),
        data(18_000, 6)
    );
}

#[test]
fn chunked_tome_body_with_lost_head_is_refused() {
    let s = common::scratch("tome-head-lost-chunked");
    let d = s.path();
    folder(d);
    ok(d, &["seal", "--chunk", "65536", "-o", "t.sg1", "f"]);
    let healthy = std::fs::read(d.join("t.sg1")).expect("read");
    for n in [17usize, 4096] {
        std::fs::write(d.join("t.sg1"), &healthy).expect("write");
        zero_front(d, "t.sg1", n);
        assert_refused(d, "t.sg1", &[]);
    }
    std::fs::write(d.join("t.sg1"), &healthy).expect("write");
    ok(d, &["unseal", "-o", "back", "t.sg1"]);
    assert!(d.join("back/sub/file11.bin").is_file());
}

#[test]
fn warded_tome_with_lost_head_is_refused() {
    let s = common::scratch("tome-head-lost-warded");
    let d = s.path();
    folder(d);
    ok(d, &["keygen", "-o", "k.sgk", "--pub-out", "k.pub"]);
    ok(d, &["seal", "--to", "k.pub", "-o", "t.sg1", "f"]);
    zero_front(d, "t.sg1", 64);
    assert_refused(d, "t.sg1", &["--identity", "k.sgk"]);
}

#[test]
fn single_archive_with_damaged_front_still_opens() {
    let s = common::scratch("tome-head-lost-single");
    let d = s.path();
    let body = data(300_000, 11);
    // Also a file whose name is the one a Tome gives its body.
    for (file, chunk) in [
        ("one.bin", None),
        ("folder.sgdr", None),
        ("big.bin", Some("65536")),
    ] {
        std::fs::write(d.join(file), &body).expect("write");
        let mut args = vec!["seal", "-o", "s.sg1"];
        if let Some(c) = chunk {
            args.extend_from_slice(&["--chunk", c]);
        }
        args.push(file);
        let _ = std::fs::remove_file(d.join("s.sg1"));
        ok(d, &args);
        let healthy = std::fs::read(d.join("s.sg1")).expect("read");
        for n in [4usize, 64] {
            std::fs::write(d.join("s.sg1"), &healthy).expect("write");
            zero_front(d, "s.sg1", n);
            let _ = std::fs::remove_file(d.join("out.bin"));
            let un = sigil(d, &["unseal", "-o", "out.bin", "s.sg1"]);
            assert!(
                !text(&un).contains("Tome head lost"),
                "{file} zero {n}: {}",
                text(&un)
            );
            if un.status.success() {
                assert_eq!(std::fs::read(d.join("out.bin")).expect("out"), body);
            }
        }
    }
}
