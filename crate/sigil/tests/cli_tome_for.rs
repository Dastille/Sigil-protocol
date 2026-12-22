//! Per-file readers in a Tome (roadmap step 11, Tier B, piece 1):
//! `sigil seal DIR --to OWNER --for PATH=KEY` and `sigil unseal --mine`.
//!
//! A key opens exactly the files it was given; the others are reported locked and never
//! written. Anything that is not "no key for this file" (damage, edits, a cut-off copy)
//! refuses the whole Tome and writes nothing, as a plain unseal does.
mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .args(args)
        .env("NO_COLOR", "1")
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
    let o = run(dir, args);
    assert!(o.status.success(), "{args:?}: {}", text(&o));
    text(&o)
}

fn fails(dir: &Path, args: &[&str], want: &str) -> String {
    let o = run(dir, args);
    let t = text(&o);
    assert!(!o.status.success(), "{args:?} should fail: {t}");
    assert!(t.contains(want), "{args:?}: want {want:?} in {t}");
    t
}

/// Every file under `root` (relative path -> bytes); empty when `root` is missing.
fn snap(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(base: &Path, d: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for e in fs::read_dir(d).expect("read_dir") {
            let p = e.expect("entry").path();
            if p.is_dir() {
                walk(base, &p, out);
            } else {
                let rel = p.strip_prefix(base).expect("rel").to_path_buf();
                out.insert(rel, fs::read(&p).expect("read"));
            }
        }
    }
    let mut m = BTreeMap::new();
    if root.exists() {
        walk(root, root, &mut m);
    }
    m
}

fn keep(m: &BTreeMap<PathBuf, Vec<u8>>, under: &[&str]) -> BTreeMap<PathBuf, Vec<u8>> {
    m.iter()
        .filter(|(p, _)| {
            let s = p.to_string_lossy();
            under
                .iter()
                .any(|u| s == *u || s.starts_with(&format!("{u}/")))
        })
        .map(|(p, b)| (p.clone(), b.clone()))
        .collect()
}

/// Keys owner, bob, carol, eve. Folder `album` with a large member (a work pack: larger
/// than the 64 KiB --chunk used here) under photos/. `album.sg1`: owner reads all, bob
/// reads photos/, carol reads docs/readme.md.
fn setup(tag: &str) -> common::Scratch {
    let d = common::scratch(tag);
    for k in ["owner", "bob", "carol", "eve"] {
        ok(&d, &["keygen", "-o", &format!("{k}.sgk")]);
    }
    let a = d.join("album");
    fs::create_dir_all(a.join("photos/trip")).expect("mkdir");
    fs::create_dir_all(a.join("docs")).expect("mkdir");
    fs::write(a.join("photos/a.jpg"), vec![7u8; 5000]).expect("w");
    let big: Vec<u8> = (0..200_000u32).map(|i| (i * 31 % 251) as u8).collect();
    fs::write(a.join("photos/trip/big.mov"), big).expect("w");
    fs::write(a.join("docs/readme.md"), b"readme\n").expect("w");
    fs::write(a.join("docs/budget.txt"), b"budget\n").expect("w");
    fs::write(a.join("notes.txt"), b"notes\n").expect("w");
    ok(
        &d,
        &[
            "seal",
            "album",
            "-o",
            "album.sg1",
            "--chunk",
            "65536",
            "--to",
            "owner.sgk.pub",
            "--for",
            "photos/=bob.sgk.pub",
            "--for",
            "docs/readme.md=carol.sgk.pub",
        ],
    );
    d
}

#[test]
fn owner_opens_everything_with_plain_unseal() {
    let d = setup("for-owner");
    ok(
        &d,
        &[
            "unseal",
            "album.sg1",
            "-o",
            "out",
            "--identity",
            "owner.sgk",
        ],
    );
    assert_eq!(snap(&d.join("out")), snap(&d.join("album")));
}

#[test]
fn each_key_opens_exactly_its_files() {
    let d = setup("for-each");
    let all = snap(&d.join("album"));
    // bob: photos/ (a classic member and a large one), three files locked, exit 7.
    let o = run(
        &d,
        &[
            "unseal",
            "album.sg1",
            "-o",
            "bob",
            "--identity",
            "bob.sgk",
            "--mine",
        ],
    );
    let t = text(&o);
    assert_eq!(o.status.code(), Some(7), "{t}");
    for p in ["docs/budget.txt", "docs/readme.md", "notes.txt"] {
        assert!(t.contains(&format!("locked: {p}")), "{p}: {t}");
    }
    assert!(t.contains("(3 locked)"), "{t}");
    assert!(
        !t.contains("cannot be taken back"),
        "no how-it-behaves note: {t}"
    );
    assert_eq!(snap(&d.join("bob")), keep(&all, &["photos"]));
    assert!(!d.join("bob/docs").exists(), "no folder for locked files");
    // carol: one file; no empty photos/ folder is left behind.
    let o = run(
        &d,
        &[
            "unseal",
            "album.sg1",
            "-o",
            "carol",
            "--identity",
            "carol.sgk",
            "--mine",
        ],
    );
    assert_eq!(o.status.code(), Some(7), "{}", text(&o));
    assert_eq!(snap(&d.join("carol")), keep(&all, &["docs/readme.md"]));
    assert!(
        !d.join("carol/photos").exists(),
        "no folder for locked files"
    );
    // owner with --mine: nothing locked, exit 0.
    let t = ok(
        &d,
        &[
            "unseal",
            "album.sg1",
            "-o",
            "own",
            "--identity",
            "owner.sgk",
            "--mine",
        ],
    );
    assert!(!t.contains("locked"), "{t}");
    assert_eq!(snap(&d.join("own")), all);
}

#[test]
fn without_mine_a_partial_key_writes_nothing() {
    let d = setup("for-nomine");
    let t = fails(
        &d,
        &["unseal", "album.sg1", "-o", "bob", "--identity", "bob.sgk"],
        "Wrong passphrase or key",
    );
    assert!(
        !t.contains("hint:") && !t.contains("--mine"),
        "no how-to line: {t}"
    );
    assert!(!d.join("bob").exists(), "nothing written");
}

#[test]
fn wrong_key_writes_nothing() {
    let d = setup("for-eve");
    fails(
        &d,
        &[
            "unseal",
            "album.sg1",
            "-o",
            "eve",
            "--identity",
            "eve.sgk",
            "--mine",
        ],
        "Wrong passphrase or key",
    );
    assert!(!d.join("eve").exists(), "nothing written");
    fails(
        &d,
        &["unseal", "album.sg1", "-o", "eve", "--identity", "eve.sgk"],
        "Wrong passphrase or key",
    );
    assert!(!d.join("eve").exists(), "nothing written");
}

#[test]
fn mine_with_only() {
    let d = setup("for-only");
    let all = snap(&d.join("album"));
    // Every asked-for file opens: exit 0.
    ok(
        &d,
        &[
            "unseal",
            "album.sg1",
            "-o",
            "o1",
            "--identity",
            "bob.sgk",
            "--mine",
            "--only",
            "photos/a.jpg",
        ],
    );
    assert_eq!(snap(&d.join("o1")), keep(&all, &["photos/a.jpg"]));
    // Only locked files asked for: refused, nothing written.
    fails(
        &d,
        &[
            "unseal",
            "album.sg1",
            "-o",
            "o2",
            "--identity",
            "bob.sgk",
            "--mine",
            "--only",
            "docs",
        ],
        "opens none of these files",
    );
    assert!(!d.join("o2").exists());
}

#[test]
fn for_is_refused_before_anything_is_written() {
    let d = setup("for-refuse");
    // No owner key: refused.
    fails(
        &d,
        &[
            "seal",
            "album",
            "-o",
            "x1.sg1",
            "--for",
            "photos=bob.sgk.pub",
        ],
        "--for needs --to",
    );
    // A path that matches no file (a typo): refused.
    fails(
        &d,
        &[
            "seal",
            "album",
            "-o",
            "x2.sg1",
            "--to",
            "owner.sgk.pub",
            "--for",
            "photo=bob.sgk.pub",
        ],
        "no file in the folder is under that path",
    );
    // Not PATH=KEY.
    fails(
        &d,
        &[
            "seal",
            "album",
            "-o",
            "x3.sg1",
            "--to",
            "owner.sgk.pub",
            "--for",
            "photos",
        ],
        "--for needs PATH=KEY",
    );
    // A single file, or the older layout: refused.
    fails(
        &d,
        &[
            "seal",
            "album/notes.txt",
            "-o",
            "x4.sg1",
            "--to",
            "owner.sgk.pub",
            "--for",
            "notes.txt=bob.sgk.pub",
        ],
        "folder Inscribe only",
    );
    fails(
        &d,
        &[
            "seal",
            "album",
            "-o",
            "x5.sg1",
            "--to",
            "owner.sgk.pub",
            "--old-tome-layout",
            "--for",
            "photos=bob.sgk.pub",
        ],
        "--old-tome-layout",
    );
    for x in ["x1", "x2", "x3", "x4", "x5"] {
        assert!(!d.join(format!("{x}.sg1")).exists(), "{x} written");
    }
    // --mine is not combined with --json or --salvage.
    for extra in ["--json", "--salvage"] {
        let o = run(
            &d,
            &[
                "unseal",
                "album.sg1",
                "-o",
                "j",
                "--identity",
                "bob.sgk",
                "--mine",
                extra,
            ],
        );
        assert!(!o.status.success(), "{extra}: {}", text(&o));
        assert!(
            text(&o).contains("cannot be used with"),
            "{extra}: {}",
            text(&o)
        );
        assert!(!d.join("j").exists());
    }
    // --mine is for a Tome only.
    ok(
        &d,
        &[
            "seal",
            "album/notes.txt",
            "-o",
            "n.sg1",
            "--to",
            "bob.sgk.pub",
        ],
    );
    fails(
        &d,
        &[
            "unseal",
            "n.sg1",
            "-o",
            "n.txt",
            "--identity",
            "bob.sgk",
            "--mine",
        ],
        "--mine is for a Tome",
    );
    assert!(!d.join("n.txt").exists());
}

#[test]
fn passphrase_owner_and_scoped_key() {
    let d = setup("for-pass");
    let all = snap(&d.join("album"));
    let args = common::pass_via_file([
        "seal",
        "album",
        "-o",
        "p.sg1",
        "--pass",
        "pw-test",
        "--for",
        "docs=bob.sgk.pub",
    ]);
    let o = Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(&*d)
        .args(&args)
        .stdin(Stdio::null())
        .output()
        .expect("run");
    assert!(o.status.success(), "{}", text(&o));
    let o = run(
        &d,
        &[
            "unseal",
            "p.sg1",
            "-o",
            "b",
            "--identity",
            "bob.sgk",
            "--mine",
        ],
    );
    assert_eq!(o.status.code(), Some(7), "{}", text(&o));
    assert_eq!(snap(&d.join("b")), keep(&all, &["docs"]));
    let args = common::pass_via_file(["unseal", "p.sg1", "-o", "all", "--pass", "pw-test"]);
    let o = Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(&*d)
        .args(&args)
        .stdin(Stdio::null())
        .output()
        .expect("run");
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(snap(&d.join("all")), all);
}

/// A cut-off or damaged copy: never a wrong file, never a locked file; refused or
/// repaired to the exact original.
#[test]
fn truncated_or_damaged_tome_fails_closed() {
    let d = setup("for-damage");
    let all = snap(&d.join("album"));
    let full = fs::read(d.join("album.sg1")).expect("read");
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("cut-half", full[..full.len() / 2].to_vec()),
        ("cut-head", full[..100].to_vec()),
        ("cut-tail", full[..full.len() - 7].to_vec()),
        ("zeroed", {
            let mut v = full.clone();
            let m = v.len() / 3;
            for b in &mut v[m..m + 4096] {
                *b = 0;
            }
            v
        }),
        ("flipped", {
            let mut v = full.clone();
            for i in (200..v.len()).step_by(997) {
                v[i] ^= 0x5a;
            }
            v
        }),
    ];
    for (name, bytes) in cases {
        let f = format!("{name}.sg1");
        fs::write(d.join(&f), &bytes).expect("w");
        let out = format!("o-{name}");
        let o = run(
            &d,
            &["unseal", &f, "-o", &out, "--identity", "bob.sgk", "--mine"],
        );
        let got = snap(&d.join(&out));
        if o.status.success() || o.status.code() == Some(7) {
            assert_eq!(got, keep(&all, &["photos"]), "{name}: {}", text(&o));
        } else {
            assert!(got.is_empty(), "{name}: wrote {:?}", got.keys());
        }
    }
}

/// Role as a named group: a role is a key of its own, sealed to its members; files are
/// given to the role with --for. Adding a member re-seals the small role key only.
#[test]
fn role_as_named_group() {
    let d = setup("for-role");
    let all = snap(&d.join("album"));
    ok(&d, &["keygen", "-o", "editors.sgk"]);
    ok(
        &d,
        &[
            "seal",
            "editors.sgk",
            "-o",
            "editors.sgk.sg1",
            "--to",
            "bob.sgk.pub",
            "--to",
            "carol.sgk.pub",
        ],
    );
    ok(
        &d,
        &[
            "seal",
            "album",
            "-o",
            "r.sg1",
            "--to",
            "owner.sgk.pub",
            "--for",
            "docs=editors.sgk.pub",
        ],
    );
    // The role key is an ordinary identity file: key splitting works on it unchanged.
    ok(&d, &["keysplit", "editors.sgk", "--need", "2", "--of", "3"]);
    ok(
        &d,
        &[
            "keyjoin",
            "editors.sgk.share-1-of-3",
            "editors.sgk.share-3-of-3",
            "-o",
            "joined.sgk",
        ],
    );
    assert_eq!(
        fs::read(d.join("joined.sgk")).expect("r"),
        fs::read(d.join("editors.sgk")).expect("r")
    );
    fs::remove_file(d.join("editors.sgk")).expect("rm");
    // carol, a member, opens the role key, then the role's files.
    ok(
        &d,
        &[
            "unseal",
            "editors.sgk.sg1",
            "-o",
            "role.sgk",
            "--identity",
            "carol.sgk",
        ],
    );
    let o = run(
        &d,
        &[
            "unseal",
            "r.sg1",
            "-o",
            "c",
            "--identity",
            "role.sgk",
            "--mine",
        ],
    );
    assert_eq!(o.status.code(), Some(7), "{}", text(&o));
    assert_eq!(snap(&d.join("c")), keep(&all, &["docs"]));
    // eve, not a member, cannot open the role key.
    fails(
        &d,
        &[
            "unseal",
            "editors.sgk.sg1",
            "-o",
            "e.sgk",
            "--identity",
            "eve.sgk",
        ],
        "Wrong passphrase or key",
    );
    assert!(!d.join("e.sgk").exists());
}

fn no_part_files(root: &Path) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        if !d.exists() {
            continue;
        }
        for e in fs::read_dir(&d).expect("read_dir") {
            let p = e.expect("entry").path();
            if p.is_dir() {
                stack.push(p);
            } else {
                let name = p.file_name().unwrap().to_string_lossy();
                assert!(
                    !name.contains("sigil-part"),
                    "leftover part file {}",
                    p.display()
                );
            }
        }
    }
}

/// Reverse every shard body of the classic seal that starts at `sg`.
fn reverse_shard_bodies(sg: &mut [u8]) {
    let (h, prefix, _) = sigil::locate_header(sg).expect("header");
    let lead = if h.ember() { sigil::HEADER_SIZE } else { 0 } + if h.vow() { 128 } else { 0 };
    let sl = h.shard_len as usize;
    let stride = lead + sl + 4;
    let n = h.n as usize;
    assert!(n >= 2, "need at least two shards");
    let mut bodies: Vec<Vec<u8>> = (0..n)
        .map(|i| {
            let start = prefix + i * stride + lead;
            sg[start..start + sl + 4].to_vec()
        })
        .collect();
    bodies.reverse();
    for (i, body) in bodies.iter().enumerate() {
        let start = prefix + i * stride + lead;
        sg[start..start + sl + 4].copy_from_slice(body);
    }
}

/// v1 Tome members: `(name, star_start, star_end)`.
fn v1_members(raw: &[u8]) -> Vec<(Vec<u8>, usize, usize)> {
    assert_eq!(&raw[..5], b"SGDR\x01", "plain v1 Tome");
    let count = u32::from_le_bytes(raw[5..9].try_into().expect("count"));
    let mut at = 9usize;
    let mut out = Vec::new();
    for _ in 0..count {
        let nlen = u16::from_le_bytes(raw[at..at + 2].try_into().expect("nlen")) as usize;
        at += 2;
        let name = raw[at..at + nlen].to_vec();
        at += nlen;
        let slen = u64::from_le_bytes(raw[at..at + 8].try_into().expect("slen")) as usize;
        at += 8;
        out.push((name, at, at + slen));
        at += slen;
    }
    out
}

fn tome_fails_closed(d: &Path, args: &[&str], out: &str) {
    let o = run(d, args);
    assert!(
        !o.status.success(),
        "{args:?} must fail closed: {}",
        text(&o)
    );
    assert!(!d.join(out).exists(), "{out} must not be written");
    no_part_files(d);
}

/// Folder Tome sealed `--to` recipient A fails closed with recipient B's key.
#[test]
fn tome_wrong_recipient_fails_closed() {
    let d = common::scratch("for-tome-wrong-recip");
    ok(&d, &["keygen", "-o", "a.sgk"]);
    ok(&d, &["keygen", "-o", "b.sgk"]);
    fs::create_dir_all(d.join("album")).expect("mkdir");
    fs::write(d.join("album/one.txt"), b"one\n").expect("w");
    fs::write(d.join("album/two.txt"), b"two\n").expect("w");
    ok(
        &d,
        &["seal", "album", "-o", "album.sg1", "--to", "a.sgk.pub"],
    );
    ok(
        &d,
        &["unseal", "album.sg1", "-o", "ok", "--identity", "a.sgk"],
    );
    assert_eq!(snap(&d.join("ok")), snap(&d.join("album")));
    tome_fails_closed(
        &d,
        &["unseal", "album.sg1", "-o", "wrong", "--identity", "b.sgk"],
        "wrong",
    );
}

/// Multi-file Tome: swap two equal-length member stars, keep the names. Unseal
/// must not write one member's bytes under the other member's name.
#[test]
fn swapped_tome_members_fail_closed() {
    let d = common::scratch("for-tome-swap");
    fs::create_dir_all(d.join("pair")).expect("mkdir");
    fs::write(d.join("pair/a.bin"), vec![0xA1; 800]).expect("w");
    fs::write(d.join("pair/b.bin"), vec![0xB2; 800]).expect("w");
    ok(&d, &["seal", "--old-tome-layout", "pair", "-o", "pair.sg1"]);
    let mut raw = fs::read(d.join("pair.sg1")).expect("r");
    let members = v1_members(&raw);
    assert_eq!(members.len(), 2);
    let (_, a0, a1) = members[0];
    let (_, b0, b1) = members[1];
    assert_eq!(a1 - a0, b1 - b0, "equal-length member stars");
    let first = raw[a0..a1].to_vec();
    let second = raw[b0..b1].to_vec();
    raw[a0..a1].copy_from_slice(&second);
    raw[b0..b1].copy_from_slice(&first);
    fs::write(d.join("swapped.sg1"), &raw).expect("w");
    tome_fails_closed(&d, &["unseal", "swapped.sg1", "-o", "out"], "out");
    let v = run(&d, &["verify", "swapped.sg1"]);
    assert!(!v.status.success(), "verify swapped members: {}", text(&v));
    // Intact Tome still restores both members under their own names.
    ok(&d, &["unseal", "pair.sg1", "-o", "good"]);
    assert_eq!(fs::read(d.join("good/a.bin")).expect("a"), vec![0xA1; 800]);
    assert_eq!(fs::read(d.join("good/b.bin")).expect("b"), vec![0xB2; 800]);
}

/// Default (protected) Tome: reverse the body seal's shards. Unseal and verify
/// fail closed; no member is written.
#[test]
fn reversed_default_tome_body_shards_fail_closed() {
    let d = common::scratch("for-tome-body-rev");
    fs::create_dir_all(d.join("pair")).expect("mkdir");
    fs::write(d.join("pair/a.bin"), vec![0x11; 400]).expect("w");
    fs::write(d.join("pair/b.bin"), vec![0x22; 400]).expect("w");
    ok(&d, &["seal", "--mode", "glyph", "pair", "-o", "pair.sg1"]);
    let mut raw = fs::read(d.join("pair.sg1")).expect("r");
    assert_eq!(&raw[..5], b"SGDR\x04", "default protected Tome");
    reverse_shard_bodies(&mut raw[17..]);
    fs::write(d.join("rev.sg1"), &raw).expect("w");
    tome_fails_closed(&d, &["unseal", "rev.sg1", "-o", "out"], "out");
    let v = run(&d, &["verify", "rev.sg1"]);
    assert!(
        !v.status.success(),
        "verify reversed Tome body: {}",
        text(&v)
    );
}

/// Encrypted Tome body: reverse shards after sealing `--to`. Wrong order fails
/// closed even with the right recipient key.
#[test]
fn reversed_encrypted_tome_body_shards_fail_closed() {
    let d = common::scratch("for-tome-enc-rev");
    ok(&d, &["keygen", "-o", "a.sgk"]);
    fs::create_dir_all(d.join("pair")).expect("mkdir");
    fs::write(d.join("pair/a.bin"), vec![0x33; 400]).expect("w");
    fs::write(d.join("pair/b.bin"), vec![0x44; 400]).expect("w");
    ok(
        &d,
        &[
            "seal",
            "--mode",
            "glyph",
            "pair",
            "-o",
            "pair.sg1",
            "--to",
            "a.sgk.pub",
        ],
    );
    let mut raw = fs::read(d.join("pair.sg1")).expect("r");
    assert_eq!(&raw[..5], b"SGDR\x05", "warded Tome");
    reverse_shard_bodies(&mut raw[17..]);
    fs::write(d.join("rev.sg1"), &raw).expect("w");
    tome_fails_closed(
        &d,
        &["unseal", "rev.sg1", "-o", "out", "--identity", "a.sgk"],
        "out",
    );
}
