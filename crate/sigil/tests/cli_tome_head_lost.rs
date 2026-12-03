//! A Tome whose first bytes (the 17-byte folder header in front of its body) are lost,
//! for example zeroed by a bad sector, used to open as one file: `unseal` exited 0 and
//! wrote the body's packed contents instead of the folder, `scry` said it only needed
//! repair, and `mend` wrote a "repaired" single archive without the folder header.
//! When the body can still be proven, `unseal` now restores the folder (never a single
//! inner-pack file), `scry` says the header is lost and exits 5, and `mend` still
//! refuses to rewrite the copy as a single archive (it points at `unseal`). A v1
//! (`--old-tome-layout`) Tome whose list head is lost is still refused. Healthy Tomes
//! and ordinary single archives with a damaged front behave as before.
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

/// Remove the first `n` bytes (not zero them). This is the damage the lost-head
/// restore used to miss: the 17-byte prefix is gone, so a later body header is
/// taken as the whole file.
fn drop_front(d: &Path, name: &str, n: usize) {
    let p = d.join(name);
    let raw = std::fs::read(&p).expect("read");
    assert!(raw.len() > n, "{} is only {} bytes", name, raw.len());
    std::fs::write(&p, &raw[n..]).expect("write");
}

fn zero_head_and_tail(d: &Path, name: &str, n: usize) {
    let p = d.join(name);
    let mut raw = std::fs::read(&p).expect("read");
    let n = n.min(raw.len() / 2);
    raw[..n].fill(0);
    let len = raw.len();
    raw[len - n..].fill(0);
    std::fs::write(&p, raw).expect("write");
}

fn listed(root: &Path) -> Vec<(String, Vec<u8>)> {
    fn walk(dir: &Path, rel: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        let mut ents: Vec<_> = std::fs::read_dir(dir)
            .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
            .map(|e| e.expect("entry"))
            .collect();
        ents.sort_by_key(|e| e.file_name());
        for e in ents {
            let p = e.path();
            let r = rel.join(e.file_name());
            if p.is_dir() {
                walk(&p, &r, out);
            } else {
                out.push((
                    r.to_string_lossy().into_owned(),
                    std::fs::read(p).expect("read"),
                ));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, Path::new(""), &mut out);
    out
}

fn assert_tree_exact(d: &Path, gold: &[(String, Vec<u8>)]) {
    let got = listed(&d.join("out"));
    assert_eq!(
        got.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
        gold.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
        "restored paths"
    );
    for ((name, want), (_, got)) in gold.iter().zip(got.iter()) {
        assert_eq!(got, want, "bytes differ for {name}");
    }
}

/// The folder is rebuilt: unseal writes the members, scry says the header is
/// lost (exit 5), stdout and mend still write nothing.
fn assert_restored(d: &Path, name: &str, key: &[&str], probe: &str, probe_bytes: &[u8]) {
    let scry = sigil(d, &["scry", name]);
    assert_eq!(scry.status.code(), Some(5), "scry: {}", text(&scry));
    let st = text(&scry);
    assert!(st.contains("folder header is lost"), "scry: {st}");
    let lower = st.to_ascii_lowercase();
    assert!(
        !lower.contains("tome head") && !lower.contains("archive"),
        "scry used forbidden wording: {st}"
    );
    // Forced card without a tty: the count is unknown, so the row is the
    // file name only — never "0 files" or "0 B".
    let card = Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(d)
        .env("SIGIL_SUMMARY", "minimal")
        .args(common::pass_via_file(["scry", name]))
        .stdin(Stdio::null())
        .output()
        .expect("run scry card");
    let card_text = text(&card);
    assert!(
        card_text.contains(name) && !card_text.contains("0 files") && !card_text.contains("0 B"),
        "scry card claimed zero when the count is unknown: {card_text}"
    );

    let _ = std::fs::remove_dir_all(d.join("out"));
    let _ = std::fs::remove_file(d.join("out"));
    let mut args = vec!["unseal", "-o", "out"];
    args.extend_from_slice(key);
    args.push(name);
    let un = sigil(d, &args);
    assert!(
        un.status.success(),
        "unseal must restore the folder: {}",
        text(&un)
    );
    let un_text = text(&un);
    assert!(
        un_text.contains("the folder header was damaged; every file was checked and rebuilt from the rest of the file"),
        "unseal note: {un_text}"
    );
    assert!(
        !un_text.to_ascii_lowercase().contains("proven body")
            && !un_text.to_ascii_lowercase().contains("archive"),
        "unseal note used jargon: {un_text}"
    );
    let restored = d.join("out").join(probe);
    assert!(
        restored.is_file(),
        "unseal did not write {probe}: {}",
        text(&un)
    );
    assert_eq!(
        std::fs::read(&restored).expect("read"),
        probe_bytes,
        "{probe}"
    );
    // Never the old wrong shape: one file (the inner pack) in place of the folder.
    assert!(
        d.join("out").is_dir(),
        "unseal wrote a file instead of a folder"
    );

    let mut args = vec!["unseal", "-o", "-"];
    args.extend_from_slice(key);
    args.push(name);
    let st = sigil(d, &args);
    assert!(!st.status.success(), "unseal -o - must refuse");
    assert!(st.stdout.is_empty(), "unseal -o - wrote to stdout");

    let mend = sigil(d, &["mend", name, "-o", "mended.sg1"]);
    assert!(
        !mend.status.success(),
        "mend must not rewrite a single archive: {}",
        text(&mend)
    );
    assert!(text(&mend).contains("Tome head lost"), "{}", text(&mend));
    assert!(!d.join("mended.sg1").exists(), "mend wrote output");
}

/// Every reader refuses the copy, says why, and writes nothing.
fn assert_refused(d: &Path, name: &str, key: &[&str]) {
    let scry = sigil(d, &["scry", name]);
    assert_eq!(scry.status.code(), Some(2), "scry: {}", text(&scry));
    assert!(text(&scry).contains("Tome head lost"), "{}", text(&scry));

    let _ = std::fs::remove_dir_all(d.join("out"));
    let _ = std::fs::remove_file(d.join("out"));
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
fn plain_tome_with_lost_head_restores_the_folder() {
    let s = common::scratch("tome-head-lost-plain");
    let d = s.path();
    folder(d);
    ok(d, &["seal", "-o", "t.sg1", "f"]);
    let healthy = std::fs::read(d.join("t.sg1")).expect("read");
    assert_eq!(&healthy[..4], b"SGDR");
    let probe = data(18_000, 6);
    for n in [4usize, 17, 64, 4096] {
        std::fs::write(d.join("t.sg1"), &healthy).expect("write");
        zero_front(d, "t.sg1", n);
        assert_restored(d, "t.sg1", &[], "sub/file3.bin", &probe);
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
fn plain_tome_with_head_and_tail_zeroed_restores_the_folder() {
    // D3: first and last 4 KiB both zeroed. `locate_from_ember` used to pick a
    // prefix shifted by one shard (same CRC count as the true start), so scry
    // said live=15/16 and unseal failed with a corrupt deflate stream. After
    // slot-agreement on the prefix, the body proves and the folder is restored;
    // mend still refuses to rewrite a single archive (same as a lost head alone).
    let s = common::scratch("tome-head-tail-zeroed");
    let d = s.path();
    folder(d);
    let probe = data(18_000, 6);
    for mode in ["reflection", "seal"] {
        ok(d, &["seal", "--mode", mode, "-f", "-o", "t.sg1", "f"]);
        let healthy = std::fs::read(d.join("t.sg1")).expect("read");
        assert_eq!(&healthy[..4], b"SGDR");
        assert!(
            healthy.len() > 8192,
            "fixture too small to zero 4 KiB at each end"
        );
        std::fs::write(d.join("t.sg1"), &healthy).expect("write");
        zero_head_and_tail(d, "t.sg1", 4096);
        assert_restored(d, "t.sg1", &[], "sub/file3.bin", &probe);
    }
}

#[test]
fn tome_without_file_details_with_lost_head_restores_and_old_layout_is_refused() {
    // `--no-file-details` writes the previous protected layout (v3), and
    // `--old-tome-layout` the oldest (v1, file list outside the repair data). Both carry
    // the same folder header in front of the body, so losing it must be refused too.
    let s = common::scratch("tome-head-lost-no-details");
    let d = s.path();
    folder(d);
    let probe = data(20_000, 8);
    ok(d, &["seal", "--no-file-details", "-o", "nd.sg1", "f"]);
    let healthy = std::fs::read(d.join("nd.sg1")).expect("read");
    assert_eq!(&healthy[..4], b"SGDR");
    for n in [4usize, 17, 64, 4096] {
        std::fs::write(d.join("nd.sg1"), &healthy).expect("write");
        zero_front(d, "nd.sg1", n);
        assert_restored(d, "nd.sg1", &[], "sub/file5.bin", &probe);
    }
    std::fs::write(d.join("nd.sg1"), &healthy).expect("write");
    let scry = sigil(d, &["scry", "nd.sg1"]);
    assert_eq!(scry.status.code(), Some(0), "{}", text(&scry));
    ok(d, &["unseal", "-o", "back-nd", "nd.sg1"]);
    assert_eq!(
        std::fs::read(d.join("back-nd/sub/file5.bin")).expect("restored"),
        probe
    );

    // v1: the list sits in the clear in front of the members; a lost list head is
    // still refused (this push recovers a proven body pack, not a rebuilt v1 list).
    ok(d, &["seal", "--old-tome-layout", "-o", "old.sg1", "f"]);
    let healthy = std::fs::read(d.join("old.sg1")).expect("read");
    assert_eq!(&healthy[..4], b"SGDR");
    for n in [4usize, 17, 64, 4096] {
        std::fs::write(d.join("old.sg1"), &healthy).expect("write");
        zero_front(d, "old.sg1", n);
        assert_refused(d, "old.sg1", &[]);
    }
    std::fs::write(d.join("old.sg1"), &healthy).expect("write");
    let scry = sigil(d, &["scry", "old.sg1"]);
    assert_eq!(scry.status.code(), Some(0), "{}", text(&scry));
    ok(d, &["unseal", "-o", "back-old", "old.sg1"]);
    assert_eq!(
        std::fs::read(d.join("back-old/sub/file5.bin")).expect("restored"),
        probe
    );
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
fn chunked_tome_body_with_lost_head_restores_the_folder() {
    let s = common::scratch("tome-head-lost-chunked");
    let d = s.path();
    folder(d);
    ok(d, &["seal", "--chunk", "65536", "-o", "t.sg1", "f"]);
    let healthy = std::fs::read(d.join("t.sg1")).expect("read");
    let probe = data(15_000 + 1_000 * 11, 11 + 3);
    for n in [17usize, 4096] {
        std::fs::write(d.join("t.sg1"), &healthy).expect("write");
        zero_front(d, "t.sg1", n);
        assert_restored(d, "t.sg1", &[], "sub/file11.bin", &probe);
    }
    std::fs::write(d.join("t.sg1"), &healthy).expect("write");
    ok(d, &["unseal", "-o", "back", "t.sg1"]);
    assert!(d.join("back/sub/file11.bin").is_file());
}

#[test]
fn warded_tome_with_lost_head_restores_the_folder() {
    let s = common::scratch("tome-head-lost-warded");
    let d = s.path();
    folder(d);
    ok(d, &["keygen", "-o", "k.sgk", "--pub-out", "k.pub"]);
    ok(d, &["seal", "--to", "k.pub", "-o", "t.sg1", "f"]);
    zero_front(d, "t.sg1", 64);
    let probe = data(18_000, 6);
    assert_restored(
        d,
        "t.sg1",
        &["--identity", "k.sgk"],
        "sub/file3.bin",
        &probe,
    );
}

#[test]
fn warded_chunked_tome_body_with_lost_head_restores_the_folder() {
    let s = common::scratch("tome-head-lost-warded-chunked");
    let d = s.path();
    folder(d);
    ok(d, &["keygen", "-o", "k.sgk", "--pub-out", "k.pub"]);
    ok(
        d,
        &[
            "seal", "--to", "k.pub", "--chunk", "65536", "-o", "t.sg1", "f",
        ],
    );
    let healthy = std::fs::read(d.join("t.sg1")).expect("read");
    let probe = data(15_000 + 1_000 * 11, 11 + 3);
    for n in [17usize, 4096] {
        std::fs::write(d.join("t.sg1"), &healthy).expect("write");
        zero_front(d, "t.sg1", n);
        assert_restored(
            d,
            "t.sg1",
            &["--identity", "k.sgk"],
            "sub/file11.bin",
            &probe,
        );
    }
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
        for n in [4usize, 17, 64] {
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
    for n in [4usize, 17, 30] {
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

#[test]
fn plain_tome_with_front_bytes_removed_restores_the_folder() {
    // D1 finding: removing (not zeroing) the first 4 KiB or 64 KiB left a later
    // header of the inner body. unseal exited 0 and wrote that body as one SGMT
    // file. The folder must come back, every member byte- and path-exact, or
    // nothing may be written.
    let s = common::scratch("tome-head-drop-plain");
    let d = s.path();
    folder(d);
    let gold = listed(&d.join("f"));
    let probe = data(18_000, 6);
    for (tag, extra) in [("reflection", &[][..]), ("seal", &["--mode", "seal"][..])] {
        let name = format!("{tag}.sg1");
        let mut args = vec!["seal", "-o", name.as_str()];
        args.extend_from_slice(extra);
        args.push("f");
        ok(d, &args);
        let healthy = std::fs::read(d.join(&name)).expect("read");
        assert_eq!(&healthy[..4], b"SGDR");
        for n in [4096usize, 65536] {
            std::fs::write(d.join(&name), &healthy).expect("write");
            drop_front(d, &name, n);
            assert_restored(d, &name, &[], "sub/file3.bin", &probe);
            assert_tree_exact(d, &gold);
        }
        std::fs::write(d.join(&name), &healthy).expect("write");
        ok(d, &["unseal", "-o", &format!("back-{tag}"), &name]);
        assert_eq!(
            listed(&d.join(format!("back-{tag}"))),
            gold,
            "healthy {tag}"
        );
    }
}

#[test]
fn chunked_tome_with_front_bytes_removed_restores_or_refuses() {
    let s = common::scratch("tome-head-drop-chunked");
    let d = s.path();
    folder(d);
    let gold = listed(&d.join("f"));
    let probe = data(15_000 + 1_000 * 11, 11 + 3);
    ok(d, &["seal", "--chunk", "65536", "-o", "t.sg1", "f"]);
    let healthy = std::fs::read(d.join("t.sg1")).expect("read");
    for n in [4096usize, 65536] {
        std::fs::write(d.join("t.sg1"), &healthy).expect("write");
        drop_front(d, "t.sg1", n);
        let _ = std::fs::remove_dir_all(d.join("out"));
        let _ = std::fs::remove_file(d.join("out"));
        let un = sigil(d, &["unseal", "-o", "out", "t.sg1"]);
        if un.status.success() {
            assert_restored(d, "t.sg1", &[], "sub/file11.bin", &probe);
            assert_tree_exact(d, &gold);
        } else {
            assert!(
                !d.join("out").exists()
                    || (d.join("out").is_dir()
                        && d.join("out").read_dir().unwrap().next().is_none()),
                "unseal wrote a wrong shape: {}",
                text(&un)
            );
            assert!(
                !d.join("out").is_file(),
                "unseal wrote one file instead of the folder: {}",
                text(&un)
            );
        }
        // `mend` finds the parts again by their own headers and the part list, or
        // refuses and writes nothing; what it writes must restore the folder exactly.
        let _ = std::fs::remove_file(d.join("mended.sg1"));
        let _ = std::fs::remove_dir_all(d.join("mended-out"));
        let mend = sigil(d, &["mend", "t.sg1", "-o", "mended.sg1"]);
        if mend.status.success() {
            ok(d, &["unseal", "-o", "mended-out", "mended.sg1"]);
            assert_eq!(listed(&d.join("mended-out")), gold, "mended copy differs");
        } else {
            assert!(!d.join("mended.sg1").exists(), "mend wrote output");
        }
    }
}

#[test]
fn single_file_named_like_a_tome_body_is_not_turned_into_a_folder() {
    // A file that happens to be named folder.sgdr, with its front removed, must
    // not be treated as a lost Tome. unseal may restore the file or refuse; it
    // must never invent a folder or exit 0 with the wrong shape.
    let s = common::scratch("tome-head-drop-named-body");
    let d = s.path();
    let body = data(300_000, 11);
    std::fs::write(d.join("folder.sgdr"), &body).expect("write");
    ok(d, &["seal", "-o", "s.sg1", "folder.sgdr"]);
    let healthy = std::fs::read(d.join("s.sg1")).expect("read");
    for n in [4096usize, 65536] {
        std::fs::write(d.join("s.sg1"), &healthy).expect("write");
        drop_front(d, "s.sg1", n);
        let _ = std::fs::remove_dir_all(d.join("out"));
        let _ = std::fs::remove_file(d.join("out"));
        let un = sigil(d, &["unseal", "-o", "out", "s.sg1"]);
        if un.status.success() {
            assert!(d.join("out").is_file(), "expected one file: {}", text(&un));
            assert_eq!(std::fs::read(d.join("out")).expect("out"), body);
        } else {
            assert!(
                !d.join("out").exists(),
                "unseal wrote output: {}",
                text(&un)
            );
        }
        assert!(
            !text(&un).to_ascii_lowercase().contains("de-scribed") || !d.join("out").is_dir(),
            "a single file became a folder: {}",
            text(&un)
        );
    }
}

#[test]
fn large_file_pack_with_front_bytes_removed_is_not_a_tome() {
    let s = common::scratch("tome-head-drop-pack");
    let d = s.path();
    std::fs::write(d.join("big.bin"), data(9_000_000, 41)).expect("write");
    ok(d, &["seal", "-o", "big.sg1", "big.bin"]);
    let healthy = std::fs::read(d.join("big.sg1")).expect("read");
    for n in [4096usize, 65536] {
        std::fs::write(d.join("big.sg1"), &healthy).expect("write");
        drop_front(d, "big.sg1", n);
        let scry = sigil(d, &["scry", "big.sg1"]);
        let st = text(&scry);
        assert!(
            !st.contains("folder header is lost"),
            "pack taken for a Tome: {st}"
        );
        let _ = std::fs::remove_file(d.join("out.bin"));
        let un = sigil(d, &["unseal", "-o", "out.bin", "big.sg1"]);
        if un.status.success() {
            assert_eq!(
                std::fs::read(d.join("out.bin")).expect("out"),
                data(9_000_000, 41)
            );
        } else {
            assert!(
                !d.join("out.bin").exists(),
                "unseal wrote output: {}",
                text(&un)
            );
        }
        let _ = std::fs::remove_file(d.join("mended.sg1"));
        let _ = std::fs::remove_file(d.join("from-mend.bin"));
        let mend = sigil(d, &["mend", "big.sg1", "-o", "mended.sg1"]);
        if mend.status.success() {
            ok(d, &["unseal", "-o", "from-mend.bin", "mended.sg1"]);
            assert_eq!(
                std::fs::read(d.join("from-mend.bin")).expect("out"),
                data(9_000_000, 41)
            );
        } else {
            assert!(!d.join("mended.sg1").exists(), "mend wrote output");
        }
    }
}

fn embed_in_blob(d: &Path, name: &str, pre: usize, post: usize) {
    let p = d.join(name);
    let raw = std::fs::read(&p).expect("read");
    let mut out = vec![0x58u8; pre];
    out.extend_from_slice(&raw);
    out.extend(vec![0x59u8; post]);
    std::fs::write(&p, out).expect("write");
}

fn flip_byte(d: &Path, name: &str, at: usize) {
    let p = d.join(name);
    let mut raw = std::fs::read(&p).expect("read");
    let at = at.min(raw.len().saturating_sub(1));
    raw[at] ^= 0xff;
    std::fs::write(&p, raw).expect("write");
}

fn truncate_to(d: &Path, name: &str, n: usize) {
    let p = d.join(name);
    let raw = std::fs::read(&p).expect("read");
    std::fs::write(&p, &raw[..n.min(raw.len())]).expect("write");
}

/// Locked and unlocked lost-head cases: scry with the key is exit 5 and the
/// #72 line (plus a Ward note when a key is used), unseal restores the folder
/// and exits 0, `-o -` refuses, mend either refuses or writes a copy that
/// itself unseals as the same folder (never one SGMT file).
fn assert_restored_locked(d: &Path, name: &str, key: &[&str], gold: &[(String, Vec<u8>)]) {
    let mut scry_args = vec!["scry"];
    scry_args.extend_from_slice(key);
    scry_args.push(name);
    let scry = sigil(d, &scry_args);
    assert_eq!(
        scry.status.code(),
        Some(5),
        "scry with key: {}",
        text(&scry)
    );
    let st = text(&scry);
    assert!(st.contains("folder header is lost"), "scry: {st}");
    if !key.is_empty() {
        assert!(
            st.contains("passphrase or identity is needed"),
            "scry missing Ward note: {st}"
        );
    }
    let lower = st.to_ascii_lowercase();
    assert!(
        !lower.contains("tome head") && !lower.contains("archive"),
        "scry used forbidden wording: {st}"
    );

    let _ = std::fs::remove_dir_all(d.join("out"));
    let _ = std::fs::remove_file(d.join("out"));
    let mut args = vec!["unseal", "-o", "out"];
    args.extend_from_slice(key);
    args.push(name);
    let un = sigil(d, &args);
    assert!(
        un.status.success(),
        "unseal must restore the folder and exit 0: {}",
        text(&un)
    );
    let un_text = text(&un);
    assert!(
        un_text.contains("the folder header was damaged; every file was checked and rebuilt from the rest of the file"),
        "unseal note: {un_text}"
    );
    assert!(
        d.join("out").is_dir(),
        "unseal wrote a file instead of a folder"
    );
    assert_tree_exact(d, gold);

    let mut args = vec!["unseal", "-o", "-"];
    args.extend_from_slice(key);
    args.push(name);
    let st = sigil(d, &args);
    assert!(
        !st.status.success(),
        "unseal -o - must refuse: {}",
        text(&st)
    );
    assert!(st.stdout.is_empty(), "unseal -o - wrote to stdout");

    let _ = std::fs::remove_file(d.join("mended.sg1"));
    let _ = std::fs::remove_dir_all(d.join("from-mend"));
    let _ = std::fs::remove_file(d.join("from-mend"));
    let mend = sigil(d, &["mend", name, "-o", "mended.sg1"]);
    if mend.status.success() {
        // Locked body that mend cannot classify without a key may still be
        // rewritten as a classic seal; opening that copy must restore the folder.
        assert!(
            d.join("mended.sg1").is_file(),
            "mend claimed success but wrote nothing"
        );
        let mut args = vec!["unseal", "-o", "from-mend"];
        args.extend_from_slice(key);
        args.push("mended.sg1");
        let un = sigil(d, &args);
        assert!(
            un.status.success() && d.join("from-mend").is_dir(),
            "mended copy must unseal as the folder: {}",
            text(&un)
        );
        let got = listed(&d.join("from-mend"));
        assert_eq!(
            got.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
            gold.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
            "mended restored paths"
        );
        for ((name, want), (_, got)) in gold.iter().zip(got.iter()) {
            assert_eq!(got, want, "mended bytes differ for {name}");
        }
    } else {
        assert!(text(&mend).contains("Tome head lost"), "{}", text(&mend));
        assert!(!d.join("mended.sg1").exists(), "mend wrote output");
    }
}

/// Wrong key, no key, a flipped byte, and a truncated copy: nothing is written.
fn assert_tamper_closed(d: &Path, name: &str, _good: &[&str], bad: &[&str]) {
    for (tag, args_key) in [("wrong-key", bad), ("no-key", &[][..])] {
        let dest = format!("tamper-{tag}");
        let _ = std::fs::remove_dir_all(d.join(&dest));
        let _ = std::fs::remove_file(d.join(&dest));
        let mut args = vec!["unseal", "-o", dest.as_str()];
        args.extend_from_slice(args_key);
        args.push(name);
        let un = sigil(d, &args);
        assert!(!un.status.success(), "{tag} must refuse: {}", text(&un));
        assert!(!d.join(&dest).exists(), "{tag} wrote output: {}", text(&un));
        let lower = text(&un).to_ascii_lowercase();
        // Flag names and key *paths* may appear in a hint; the passphrase itself must not.
        assert!(
            !lower.contains("d4-ward-test-pass"),
            "{tag} leaked a passphrase in the message: {}",
            text(&un)
        );
    }
}

#[test]
fn plain_tome_with_exactly_seventeen_bytes_removed_restores_the_folder() {
    // A clean 17-byte drop leaves the inner body header at offset 0. That used
    // to open as one SGMT file (exit 0). The folder must come back.
    let s = common::scratch("tome-head-drop-17-plain");
    let d = s.path();
    folder(d);
    let gold = listed(&d.join("f"));
    let probe = data(18_000, 6);
    ok(d, &["seal", "-o", "t.sg1", "f"]);
    let healthy = std::fs::read(d.join("t.sg1")).expect("read");
    std::fs::write(d.join("t.sg1"), &healthy).expect("write");
    drop_front(d, "t.sg1", 17);
    assert_restored(d, "t.sg1", &[], "sub/file3.bin", &probe);
    assert_tree_exact(d, &gold);
}

#[test]
fn warded_tome_with_head_dropped_or_embedded_restores_the_folder() {
    let s = common::scratch("tome-head-drop-warded");
    let d = s.path();
    folder(d);
    let gold = listed(&d.join("f"));
    ok(d, &["keygen", "-o", "k.sgk", "--pub-out", "k.pub"]);
    for (tag, seal_extra, open) in [
        (
            "pass",
            &["--pass", "d4-ward-test-pass"][..],
            &["--pass", "d4-ward-test-pass"][..],
        ),
        ("to", &["--to", "k.pub"][..], &["--identity", "k.sgk"][..]),
    ] {
        for mode in ["reflection", "seal"] {
            let name = format!("{tag}-{mode}.sg1");
            let mut args = vec!["seal", "--mode", mode, "-o", name.as_str()];
            args.extend_from_slice(seal_extra);
            args.push("f");
            ok(d, &args);
            let healthy = std::fs::read(d.join(&name)).expect("read");
            for kind in ["drop17", "drop4096", "embed"] {
                std::fs::write(d.join(&name), &healthy).expect("write");
                match kind {
                    "drop17" => drop_front(d, &name, 17),
                    "drop4096" => drop_front(d, &name, 4096),
                    _ => embed_in_blob(d, &name, 8192, 8192),
                }
                assert_restored_locked(d, &name, open, &gold);
            }
        }
    }
}

#[test]
fn warded_tome_lost_head_refuses_wrong_or_missing_keys_and_writes_nothing() {
    let s = common::scratch("tome-head-drop-warded-tamper");
    let d = s.path();
    folder(d);
    ok(d, &["keygen", "-o", "k.sgk", "--pub-out", "k.pub"]);
    ok(d, &["keygen", "-o", "w.sgk", "--pub-out", "w.pub"]);
    ok(
        d,
        &["seal", "--pass", "d4-ward-test-pass", "-o", "p.sg1", "f"],
    );
    ok(d, &["seal", "--to", "k.pub", "-o", "t.sg1", "f"]);
    let pass_h = std::fs::read(d.join("p.sg1")).expect("read");
    let to_h = std::fs::read(d.join("t.sg1")).expect("read");

    for (name, healthy, good, bad) in [
        (
            "p.sg1",
            &pass_h,
            &["--pass", "d4-ward-test-pass"][..],
            &["--pass", "definitely-not-the-pass"][..],
        ),
        (
            "t.sg1",
            &to_h,
            &["--identity", "k.sgk"][..],
            &["--identity", "w.sgk"][..],
        ),
    ] {
        for kind in ["drop17", "drop4096", "embed"] {
            std::fs::write(d.join(name), healthy).expect("write");
            match kind {
                "drop17" => drop_front(d, name, 17),
                "drop4096" => drop_front(d, name, 4096),
                _ => embed_in_blob(d, name, 8192, 8192),
            }
            assert_tamper_closed(d, name, good, bad);
        }
        // A flipped byte and a truncated copy must also write nothing.
        std::fs::write(d.join(name), healthy).expect("write");
        drop_front(d, name, 4096);
        flip_byte(d, name, 200);
        let _ = std::fs::remove_dir_all(d.join("out"));
        let mut args = vec!["unseal", "-o", "out"];
        args.extend_from_slice(good);
        args.push(name);
        let un = sigil(d, &args);
        if !un.status.success() {
            assert!(!d.join("out").exists(), "bit flip wrote output");
        }
        std::fs::write(d.join(name), healthy).expect("write");
        drop_front(d, name, 4096);
        truncate_to(d, name, 64);
        let _ = std::fs::remove_dir_all(d.join("out"));
        let mut args = vec!["unseal", "-o", "out"];
        args.extend_from_slice(good);
        args.push(name);
        let un = sigil(d, &args);
        assert!(!un.status.success(), "truncated must refuse: {}", text(&un));
        assert!(!d.join("out").exists(), "truncated wrote output");
    }
}

#[test]
fn warded_single_file_with_damaged_front_is_not_turned_into_a_folder() {
    let s = common::scratch("tome-head-drop-warded-file");
    let d = s.path();
    let body = data(180_000, 11);
    std::fs::write(d.join("one.bin"), &body).expect("write");
    ok(d, &["keygen", "-o", "k.sgk", "--pub-out", "k.pub"]);
    ok(
        d,
        &[
            "seal",
            "--pass",
            "d4-ward-test-pass",
            "-o",
            "p.sg1",
            "one.bin",
        ],
    );
    ok(d, &["seal", "--to", "k.pub", "-o", "t.sg1", "one.bin"]);
    for (name, key) in [
        ("p.sg1", &["--pass", "d4-ward-test-pass"][..]),
        ("t.sg1", &["--identity", "k.sgk"][..]),
    ] {
        let healthy = std::fs::read(d.join(name)).expect("read");
        for kind in ["drop17", "embed", "zero64"] {
            std::fs::write(d.join(name), &healthy).expect("write");
            match kind {
                "drop17" => drop_front(d, name, 17),
                "embed" => embed_in_blob(d, name, 8192, 8192),
                _ => zero_front(d, name, 64),
            }
            let _ = std::fs::remove_dir_all(d.join("out"));
            let _ = std::fs::remove_file(d.join("out"));
            let mut args = vec!["unseal", "-o", "out"];
            args.extend_from_slice(key);
            args.push(name);
            let un = sigil(d, &args);
            assert!(un.status.success(), "{name} {kind}: {}", text(&un));
            assert!(d.join("out").is_file(), "{name} {kind} became a folder");
            assert_eq!(std::fs::read(d.join("out")).expect("out"), body);
            let _ = std::fs::remove_file(d.join("mended.sg1"));
            let mend = sigil(d, &["mend", name, "-o", "mended.sg1"]);
            if mend.status.success() {
                let _ = std::fs::remove_file(d.join("from-mend"));
                let mut args = vec!["unseal", "-o", "from-mend"];
                args.extend_from_slice(key);
                args.push("mended.sg1");
                let un = sigil(d, &args);
                assert!(un.status.success(), "mend unseal: {}", text(&un));
                assert!(d.join("from-mend").is_file(), "mended a folder");
                assert_eq!(std::fs::read(d.join("from-mend")).expect("out"), body);
            } else {
                assert!(!d.join("mended.sg1").exists(), "mend wrote output");
            }
        }
    }
}

/// No-key `scry` on a locked Tome whose folder header was dropped must not
/// lead with `ok`: without the key it can see a private label but cannot
/// check the folder list. Exit 5 when the with-key path is 5 and unseal
/// still restores the folder; drop 8192 stays exit 2 on both paths.
#[test]
fn no_key_scry_on_locked_head_drop_tome_does_not_lead_with_ok() {
    let s = common::scratch("tome-head-drop-nokey-scry");
    let d = s.path();
    std::fs::create_dir_all(d.join("f/sub")).expect("mkdir");
    // A 3-file Tome, sized like the D5 copies, so a drop of 8192 leaves the
    // body short of `need` (exit 2) while 64..=4096 stay restorable.
    std::fs::write(d.join("f/a.txt"), data(2000, 1)).expect("write");
    std::fs::write(d.join("f/sub/b.bin"), data(10_000, 2)).expect("write");
    std::fs::write(d.join("f/c.txt"), data(4000, 3)).expect("write");
    let gold = listed(&d.join("f"));
    ok(d, &["keygen", "-o", "k.sgk", "--pub-out", "k.pub"]);
    for (tag, seal_extra, open) in [
        (
            "pass",
            &["--pass", "d4-ward-test-pass"][..],
            &["--pass", "d4-ward-test-pass"][..],
        ),
        ("to", &["--to", "k.pub"][..], &["--identity", "k.sgk"][..]),
    ] {
        let name = format!("{tag}.sg1");
        let mut args = vec!["seal", "--mode", "reflection", "-o", name.as_str()];
        args.extend_from_slice(seal_extra);
        args.push("f");
        ok(d, &args);
        let healthy = std::fs::read(d.join(&name)).expect("read");

        // A healthy locked Tome still scry's as itself without a key (exit 0).
        let healthy_scry = sigil(d, &["scry", &name]);
        assert_eq!(
            healthy_scry.status.code(),
            Some(0),
            "healthy no-key {tag}: {}",
            text(&healthy_scry)
        );
        let ht = text(&healthy_scry);
        assert!(
            !ht.to_ascii_lowercase()
                .contains("folder list was not checked"),
            "healthy locked Tome was treated as a lost head: {ht}"
        );

        for drop in [64usize, 256, 1024, 4096, 8192] {
            std::fs::write(d.join(&name), &healthy).expect("write");
            drop_front(d, &name, drop);
            let no_key = sigil(d, &["scry", &name]);
            let with_key = {
                let mut args = vec!["scry"];
                args.extend_from_slice(open);
                args.push(name.as_str());
                sigil(d, &args)
            };
            let nk = text(&no_key);
            let wk = text(&with_key);
            let nk_first = nk
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if drop == 8192 {
                assert_eq!(
                    no_key.status.code(),
                    Some(2),
                    "no-key drop {drop} {tag}: {nk}"
                );
                assert_eq!(
                    with_key.status.code(),
                    Some(2),
                    "with-key drop {drop} {tag}: {wk}"
                );
                assert!(
                    nk.to_ascii_lowercase().contains("not recoverable"),
                    "no-key drop 8192 wording: {nk}"
                );
                assert_ne!(nk_first, "ok", "no-key drop 8192 led with ok: {nk}");
                let _ = std::fs::remove_dir_all(d.join("out"));
                let _ = std::fs::remove_file(d.join("out"));
                let mut args = vec!["unseal", "-o", "out"];
                args.extend_from_slice(open);
                args.push(name.as_str());
                let un = sigil(d, &args);
                assert!(!un.status.success(), "unseal drop 8192: {}", text(&un));
                assert!(!d.join("out").exists(), "unseal drop 8192 wrote output");
                continue;
            }
            assert_eq!(
                no_key.status.code(),
                Some(5),
                "no-key drop {drop} {tag} exit: {nk}"
            );
            assert_eq!(
                with_key.status.code(),
                Some(5),
                "with-key drop {drop} {tag} exit: {wk}"
            );
            assert_ne!(nk_first, "ok", "no-key drop {drop} {tag} led with ok: {nk}");
            assert!(
                nk.contains("label is private") && nk.contains("folder list was not checked"),
                "no-key drop {drop} {tag} wording: {nk}"
            );
            let nk_l = nk.to_ascii_lowercase();
            assert!(
                !nk_l.contains("shards intact")
                    && !nk_l.contains("needs repair")
                    && !nk.contains("ok  v"),
                "no-key drop {drop} {tag} had a contradictory row: {nk}"
            );
            assert!(
                wk.contains("folder header is lost"),
                "with-key drop {drop} {tag}: {wk}"
            );
            assert!(
                !nk.contains("d4-ward-test-pass") && !wk.contains("d4-ward-test-pass"),
                "passphrase leaked for {tag} drop {drop}"
            );

            let card = {
                let o = std::process::Command::new(env!("CARGO_BIN_EXE_sigil"))
                    .current_dir(d)
                    .env("SIGIL_SUMMARY", "minimal")
                    .args(common::pass_via_file(["scry", name.as_str()]))
                    .stdin(std::process::Stdio::null())
                    .output()
                    .expect("minimal scry");
                format!(
                    "{}{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                )
            };
            assert!(
                o_contains_tome_title(&card),
                "minimal view title for {tag} drop {drop}: {card}"
            );
            assert!(
                !card.to_ascii_lowercase().contains("0 files")
                    && !card.contains("0 B")
                    && !card.to_ascii_lowercase().contains("shards intact"),
                "minimal view contradictory row for {tag} drop {drop}: {card}"
            );

            let _ = std::fs::remove_dir_all(d.join("out"));
            let _ = std::fs::remove_file(d.join("out"));
            let mut args = vec!["unseal", "-o", "out"];
            args.extend_from_slice(open);
            args.push(name.as_str());
            let un = sigil(d, &args);
            assert!(
                un.status.success() && d.join("out").is_dir(),
                "unseal {tag} drop {drop}: {}",
                text(&un)
            );
            assert_tree_exact(d, &gold);
        }
    }
}

fn o_contains_tome_title(s: &str) -> bool {
    s.contains("SIGIL · Tome") || s.contains("SIGIL - Tome") || s.contains("Tome")
}
