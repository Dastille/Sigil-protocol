//! A Tome whose first bytes (the 17-byte folder header in front of its body) are lost,
//! for example zeroed by a bad sector, used to open as one file: `unseal` exited 0 and
//! wrote the body's packed contents instead of the folder, `scry` said it only needed
//! repair, and `mend` wrote a "repaired" single archive without the folder header.
//! Scry, unseal (also `-o -`) and Mend now refuse such a copy and write nothing, while
//! healthy Tomes and ordinary single archives with a damaged front behave as before.
//! Every Tome layout is covered: the default, `--no-file-details` (v3), `--old-tome-layout`
//! (v1), a chunked body and a Warded Tome.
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
fn tome_without_file_details_with_lost_head_is_refused() {
    // `--no-file-details` writes the previous protected layout (v3), and
    // `--old-tome-layout` the oldest (v1, file list outside the repair data). Both carry
    // the same folder header in front of the body, so losing it must be refused too.
    let s = common::scratch("tome-head-lost-no-details");
    let d = s.path();
    folder(d);
    for (flag, name) in [
        ("--no-file-details", "nd.sg1"),
        ("--old-tome-layout", "old.sg1"),
    ] {
        ok(d, &["seal", flag, "-o", name, "f"]);
        let healthy = std::fs::read(d.join(name)).expect("read");
        assert_eq!(&healthy[..4], b"SGDR", "{flag}");
        for n in [4usize, 17, 64, 4096] {
            std::fs::write(d.join(name), &healthy).expect("write");
            zero_front(d, name, n);
            assert_refused(d, name, &[]);
        }
        // The healthy copy still opens as the folder, without file details.
        std::fs::write(d.join(name), &healthy).expect("write");
        let scry = sigil(d, &["scry", name]);
        assert_eq!(scry.status.code(), Some(0), "{flag}: {}", text(&scry));
        let back = format!("back-{}", name.trim_end_matches(".sg1"));
        ok(d, &["unseal", "-o", &back, name]);
        assert_eq!(
            std::fs::read(d.join(&back).join("sub/file5.bin")).expect("restored"),
            data(20_000, 8),
            "{flag}"
        );
    }
}

#[test]
fn one_member_old_layout_tome_with_lost_head_is_refused() {
    // A v1 Tome of one file is `SGDR | 1 | count | name_len | name | star_len | star`, and
    // the star runs to the end of the file. While the member's name and `star_len` survive,
    // the copy is refused. (With them lost too, nothing marks the member as framed: the file
    // reads as one archive behind some damaged bytes, and opens as that one file with its
    // own name.)
    let s = common::scratch("tome-head-lost-one-member");
    let d = s.path();
    std::fs::create_dir_all(d.join("one")).expect("mkdir");
    std::fs::write(d.join("one/only.bin"), data(30_000, 21)).expect("write");
    ok(d, &["seal", "--old-tome-layout", "-o", "one.sg1", "one"]);
    let healthy = std::fs::read(d.join("one.sg1")).expect("read");
    for n in [4usize, 9] {
        std::fs::write(d.join("one.sg1"), &healthy).expect("write");
        zero_front(d, "one.sg1", n);
        assert_refused(d, "one.sg1", &[]);
    }
}

#[test]
fn archive_holding_an_old_layout_tome_still_opens_with_a_damaged_front() {
    // A Sigil whose contents are a v1 Tome file (a nested archive) keeps its own header
    // copies: a damaged front is repaired as before and the Tome file comes back intact.
    let s = common::scratch("tome-head-lost-nested");
    let d = s.path();
    folder(d);
    ok(d, &["seal", "--old-tome-layout", "-o", "t.sg1", "f"]);
    ok(d, &["seal", "-o", "nest.sg1", "t.sg1"]);
    let healthy = std::fs::read(d.join("nest.sg1")).expect("read");
    for n in [17usize, 64, 4096] {
        std::fs::write(d.join("nest.sg1"), &healthy).expect("write");
        zero_front(d, "nest.sg1", n);
        let scry = sigil(d, &["scry", "nest.sg1"]);
        assert_eq!(scry.status.code(), Some(0), "n={n}: {}", text(&scry));
        let back = format!("back-{n}.sg1");
        ok(d, &["unseal", "-o", &back, "nest.sg1"]);
        assert_eq!(
            std::fs::read(d.join(&back)).expect("restored"),
            std::fs::read(d.join("t.sg1")).expect("tome")
        );
    }
    // A single archive behind a byte-order mark still opens too.
    std::fs::write(d.join("p.bin"), data(200_000, 31)).expect("write");
    ok(d, &["seal", "-o", "p.sg1", "p.bin"]);
    let mut bom = vec![0xef, 0xbb, 0xbf];
    bom.extend(std::fs::read(d.join("p.sg1")).expect("read"));
    std::fs::write(d.join("bom.sg1"), bom).expect("write");
    let scry = sigil(d, &["scry", "bom.sg1"]);
    assert_eq!(scry.status.code(), Some(0), "{}", text(&scry));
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

#[test]
fn large_file_pack_with_a_damaged_front_still_opens() {
    // A large-file pack is stars back to back, each behind a u64 length, like v1 Tome
    // members; it has no member names in front of them, so it is not taken for a Tome.
    let s = common::scratch("tome-head-lost-pack");
    let d = s.path();
    std::fs::write(d.join("big.bin"), data(9_000_000, 41)).expect("write");
    ok(d, &["seal", "-o", "big.sg1", "big.bin"]);
    let healthy = std::fs::read(d.join("big.sg1")).expect("read");
    for n in [4usize, 30] {
        std::fs::write(d.join("big.sg1"), &healthy).expect("write");
        zero_front(d, "big.sg1", n);
        let scry = sigil(d, &["scry", "big.sg1"]);
        assert_eq!(scry.status.code(), Some(0), "n={n}: {}", text(&scry));
        let back = format!("back-{n}.bin");
        ok(d, &["unseal", "-o", &back, "big.sg1"]);
        assert!(
            std::fs::read(d.join(&back)).expect("restored") == data(9_000_000, 41),
            "n={n}"
        );
    }
}
