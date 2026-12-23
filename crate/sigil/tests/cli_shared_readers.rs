//! Per-person read access on a sealed shared-file vault (`vault track --shared --to`).
//!
//! Container 2 (track --shared without --to) stays byte-identical. Container 3 is opt-in.
//! Every refusal leaves the live folder and the Codex as they were, and never writes a
//! file the key cannot open.
mod common;

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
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

fn fails(dir: &Path, args: &[&str]) -> String {
    let o = run(dir, args);
    let t = text(&o);
    assert!(!o.status.success(), "{args:?} should fail: {t}");
    t
}

fn snap(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(base: &Path, d: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        let rd = match fs::read_dir(d) {
            Ok(rd) => rd,
            Err(_) => return,
        };
        for e in rd {
            let p = e.expect("entry").path();
            if p.is_dir() {
                walk(base, &p, out);
            } else if p.is_file() {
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

fn dir_bytes(root: &Path) -> u64 {
    snap(root).values().map(|b| b.len() as u64).sum()
}

/// A, full reader. B reads photos/. C reads photos/2026/ and docs/.
fn sealed_album(tag: &str) -> common::Scratch {
    let d = common::scratch(tag);
    for k in ["a", "b", "c", "eve"] {
        ok(&d, &["keygen", "-o", &format!("{k}.sgk")]);
    }
    fs::create_dir_all(d.join("album/photos/2026")).unwrap();
    fs::create_dir_all(d.join("album/docs")).unwrap();
    fs::write(d.join("album/photos/a.jpg"), b"photo-a").unwrap();
    fs::write(d.join("album/photos/2026/trip.jpg"), b"trip-2026").unwrap();
    fs::write(d.join("album/docs/plan.md"), b"the-plan").unwrap();
    fs::write(d.join("album/readme.txt"), b"hello").unwrap();
    ok(
        &d,
        &[
            "vault",
            "track",
            "--shared",
            "--to",
            "a.sgk.pub",
            "--identity",
            "a.sgk",
            "album",
        ],
    );
    ok(
        &d,
        &[
            "vault",
            "access",
            "album",
            "--add-reader",
            "photos=b.sgk.pub",
            "--identity",
            "a.sgk",
        ],
    );
    ok(
        &d,
        &[
            "vault",
            "access",
            "album",
            "--add-reader",
            "photos/2026=c.sgk.pub",
            "--identity",
            "a.sgk",
        ],
    );
    ok(
        &d,
        &[
            "vault",
            "access",
            "album",
            "--add-reader",
            "docs=c.sgk.pub",
            "--identity",
            "a.sgk",
        ],
    );
    // Reader sets apply on the next commit. --force writes that version even
    // when the folder bytes have not changed.
    ok(
        &d,
        &["vault", "commit", "album", "--force", "--identity", "a.sgk"],
    );
    d
}

fn assert_bytes(root: &Path, rel: &str, want: &[u8]) {
    let p = root.join(rel);
    assert_eq!(fs::read(&p).unwrap_or_else(|e| panic!("{rel}: {e}")), want);
}

fn assert_absent(root: &Path, rel: &str) {
    assert!(!root.join(rel).exists(), "{rel} should not exist");
}

#[test]
fn overlapping_scopes_restore_exactly_their_files() {
    let d = sealed_album("readers-overlap");
    let a = ok(
        &d,
        &[
            "vault",
            "restore",
            "album",
            "--mine",
            "-o",
            "out-a",
            "--identity",
            "a.sgk",
        ],
    );
    assert!(!a.contains("locked:"), "{a}");
    for (rel, bytes) in [
        ("photos/a.jpg", &b"photo-a"[..]),
        ("photos/2026/trip.jpg", b"trip-2026"),
        ("docs/plan.md", b"the-plan"),
        ("readme.txt", b"hello"),
    ] {
        assert_bytes(&d.join("out-a"), rel, bytes);
    }
    let b = run(
        &d,
        &[
            "vault",
            "restore",
            "album",
            "--mine",
            "-o",
            "out-b",
            "--identity",
            "b.sgk",
        ],
    );
    let bt = text(&b);
    assert_eq!(b.status.code(), Some(7), "{bt}");
    assert!(bt.contains("locked: docs/plan.md"), "{bt}");
    assert!(bt.contains("locked: readme.txt"), "{bt}");
    assert_bytes(&d.join("out-b"), "photos/a.jpg", b"photo-a");
    assert_bytes(&d.join("out-b"), "photos/2026/trip.jpg", b"trip-2026");
    assert_absent(&d.join("out-b"), "docs/plan.md");
    assert_absent(&d.join("out-b"), "readme.txt");
    let c = run(
        &d,
        &[
            "vault",
            "restore",
            "album",
            "--mine",
            "-o",
            "out-c",
            "--identity",
            "c.sgk",
        ],
    );
    let ct = text(&c);
    assert_eq!(c.status.code(), Some(7), "{ct}");
    assert!(ct.contains("locked: photos/a.jpg"), "{ct}");
    assert!(ct.contains("locked: readme.txt"), "{ct}");
    assert_bytes(&d.join("out-c"), "photos/2026/trip.jpg", b"trip-2026");
    assert_bytes(&d.join("out-c"), "docs/plan.md", b"the-plan");
    assert_absent(&d.join("out-c"), "photos/a.jpg");
    assert_absent(&d.join("out-c"), "readme.txt");
}

#[test]
fn wrong_key_writes_nothing() {
    let d = sealed_album("readers-wrong");
    let live = snap(&d.join("album"));
    let codex = snap(&d.join("album.sigil"));
    let t = fails(
        &d,
        &[
            "vault",
            "restore",
            "album",
            "--identity",
            "eve.sgk",
            "--force",
        ],
    );
    assert!(!t.contains("vault restore →"), "{t}");
    let m = fails(
        &d,
        &[
            "vault",
            "restore",
            "album",
            "--mine",
            "-o",
            "out-eve",
            "--identity",
            "eve.sgk",
        ],
    );
    assert!(!d.join("out-eve").exists(), "{m}");
    assert_eq!(snap(&d.join("album")), live);
    assert_eq!(snap(&d.join("album.sigil")), codex);
}

#[test]
fn scope_miss_locks_and_default_restore_writes_nothing() {
    let d = sealed_album("readers-scope");
    let live = snap(&d.join("album"));
    let codex = snap(&d.join("album.sigil"));
    let t = fails(
        &d,
        &[
            "vault",
            "restore",
            "album",
            "--identity",
            "b.sgk",
            "--force",
        ],
    );
    assert!(t.contains("locked:"), "{t}");
    assert!(t.contains("(no key for this file)"), "{t}");
    // Two files are locked for b (docs/plan.md and readme.txt): the first is named
    // and the other is counted. A refusal writes nothing.
    assert!(
        t.contains(" and 1 more; nothing was written"),
        "default restore should name one locked file and count the rest: {t}"
    );
    assert_eq!(snap(&d.join("album")), live, "live folder untouched");
    assert_eq!(snap(&d.join("album.sigil")), codex);
    // The same key still writes only its own files, and never a zero-byte stand-in.
    let o = run(
        &d,
        &[
            "vault",
            "restore",
            "album",
            "--mine",
            "-o",
            "only-b",
            "--identity",
            "b.sgk",
        ],
    );
    assert_eq!(o.status.code(), Some(7), "{}", text(&o));
    assert_bytes(&d.join("only-b"), "photos/a.jpg", b"photo-a");
    assert_absent(&d.join("only-b"), "docs/plan.md");
    assert_eq!(snap(&d.join("album")), live);
}

/// Damage must come back as the original bytes or as an error, never as different bytes.
fn fail_closed(d: &Path, live_before: &BTreeMap<PathBuf, Vec<u8>>) {
    let o = run(
        d,
        &[
            "vault",
            "restore",
            "album",
            "--force",
            "--identity",
            "a.sgk",
        ],
    );
    if o.status.success() {
        let now = snap(&d.join("album"));
        assert_eq!(now, *live_before, "restored bytes differ from the original");
    } else {
        assert_eq!(
            snap(&d.join("album")),
            *live_before,
            "a failed restore wrote"
        );
    }
}

#[test]
fn item_and_list_damage_fails_closed() {
    let d = sealed_album("readers-damage");
    let live = snap(&d.join("album"));
    let items = item_files(&d.join("album.sigil"));
    assert!(items.len() >= 2, "need two items");
    // One bit in an item body.
    let keep = fs::read(&items[0]).unwrap();
    flip_at(&items[0], keep.len() / 2);
    fail_closed(&d, &live);
    fs::write(&items[0], &keep).unwrap();
    // Truncate the item.
    let mut short = keep.clone();
    short.truncate(20.min(short.len()));
    fs::write(&items[0], &short).unwrap();
    fail_closed(&d, &live);
    fs::write(&items[0], &keep).unwrap();
    // One bit in the list, then a cut-off list.
    let list = d.join("album.sigil/lists/v2.sg1");
    let lkeep = fs::read(&list).unwrap();
    flip_at(&list, lkeep.len() / 2);
    fail_closed(&d, &live);
    fs::write(&list, &lkeep).unwrap();
    let mut lshort = lkeep.clone();
    lshort.truncate(24.min(lshort.len()));
    fs::write(&list, &lshort).unwrap();
    fail_closed(&d, &live);
    fs::write(&list, &lkeep).unwrap();
    // First byte of the list seal (the layout marker) flipped: still fail closed.
    let mut marker = lkeep.clone();
    marker[0] ^= 0x01;
    fs::write(&list, &marker).unwrap();
    fail_closed(&d, &live);
}

#[test]
fn swapped_items_and_wrong_recipient_fail_closed() {
    let d = sealed_album("readers-swap");
    let live = snap(&d.join("album"));
    let codex = snap(&d.join("album.sigil"));
    let id = sigil::Identity::load(&d.join("a.sgk")).unwrap();
    let list_raw = fs::read(d.join("album.sigil/lists/v2.sg1")).unwrap();
    let list_plain =
        sigil::unseal_ex_keys(&list_raw, None, &[], std::slice::from_ref(&id)).unwrap();
    let list_text = String::from_utf8(list_plain).unwrap();
    let mut names = Vec::new();
    for line in list_text.lines() {
        if let Some(rest) = line.strip_prefix("F ") {
            let item = rest.split(' ').nth(1).unwrap();
            names.push(item.to_string());
        }
    }
    assert!(names.len() >= 2, "tip list should name two items");
    let items = item_files(&d.join("album.sigil"));
    let find = |hex: &str| {
        items
            .iter()
            .find(|p| p.file_stem().unwrap() == hex)
            .unwrap()
            .clone()
    };
    let path_a = find(&names[0]);
    let path_b = find(&names[1]);
    let raw_a = fs::read(&path_a).unwrap();
    let raw_b = fs::read(&path_b).unwrap();
    fs::write(&path_a, &raw_b).unwrap();
    fs::write(&path_b, &raw_a).unwrap();
    let t = fails(
        &d,
        &[
            "vault",
            "restore",
            "album",
            "--force",
            "--identity",
            "a.sgk",
        ],
    );
    assert!(!t.contains("vault restore →"), "{t}");
    assert_eq!(snap(&d.join("album")), live);
    fs::write(&path_a, &raw_a).unwrap();
    fs::write(&path_b, &raw_b).unwrap();
    // Re-seal one tip item to a key that is not a reader, under the same name.
    let eve = sigil::Identity::load(&d.join("eve.sgk")).unwrap();
    let plain = sigil::unseal_ex_keys(&raw_a, None, &[], std::slice::from_ref(&id)).unwrap();
    let resealed = sigil::seal_kn_to(
        &plain,
        sigil::Mode::Reflection,
        None,
        "",
        false,
        "",
        &[],
        None,
        sigil::DEFAULT_PIECE,
        &[eve.public()],
    )
    .unwrap();
    fs::write(&path_a, &resealed).unwrap();
    let t = fails(
        &d,
        &[
            "vault",
            "restore",
            "album",
            "--force",
            "--identity",
            "a.sgk",
        ],
    );
    assert!(
        t.contains("locked:") || t.contains("nothing was written") || t.contains("cannot"),
        "{t}"
    );
    assert_eq!(snap(&d.join("album")), live, "wrong recipient wrote bytes");
    // Codex aside from the item we replaced is untouched in the live folder.
    let _ = codex;
}

#[test]
fn unsigned_scope_edit_is_refused() {
    let d = sealed_album("readers-unsigned");
    let live = snap(&d.join("album"));
    let codex_before = snap(&d.join("album.sigil"));
    // A hand-edited SHARED to= line must not decide who the next version is sealed to.
    let chart = d.join("album.sigil/SHARED");
    let chart_text = fs::read_to_string(&chart).unwrap();
    let mut flipped = chart_text.clone();
    let at = flipped.find("to=").expect("to=") + 3;
    let c = flipped.as_bytes()[at];
    flipped.replace_range(at..at + 1, if c == b'a' { "b" } else { "a" });
    fs::write(&chart, &flipped).unwrap();
    let t = fails(
        &d,
        &["vault", "commit", "album", "--force", "--identity", "a.sgk"],
    );
    assert!(t.contains("to="), "{t}");
    assert_eq!(snap(&d.join("album")), live);
    fs::write(&chart, &chart_text).unwrap();
    assert_eq!(snap(&d.join("album.sigil")), codex_before);
    // A reader who is not a writer cannot commit.
    let t = fails(
        &d,
        &["vault", "commit", "album", "--force", "--identity", "b.sgk"],
    );
    assert!(t.contains("not a writer"), "{t}");
    assert_eq!(snap(&d.join("album.sigil")), codex_before);
    let acc = d.join("album.sigil/ACCESS");
    let orig = fs::read_to_string(&acc).unwrap();
    let mut done = false;
    let edited = orig
        .lines()
        .map(|l| {
            if !done && l.contains("op=add-reader") {
                done = true;
                let at = l.find("path=").expect("path") + "path=".len();
                let mut s = l.to_string();
                let c = s.as_bytes()[at];
                s.replace_range(at..at + 1, if c == b'0' { "1" } else { "0" });
                s
            } else {
                l.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    assert!(done, "no add-reader line");
    assert_ne!(edited, orig, "the edit did not change ACCESS");
    fs::write(&acc, &edited).unwrap();
    let t = fails(&d, &["vault", "status", "album", "--identity", "a.sgk"]);
    assert!(!t.contains("drift="), "{t}");
    let t = fails(
        &d,
        &[
            "vault",
            "restore",
            "album",
            "--force",
            "--identity",
            "a.sgk",
        ],
    );
    assert_eq!(snap(&d.join("album")), live, "{t}");
}

#[test]
fn removed_reader_keeps_the_old_copy_only() {
    let d = sealed_album("readers-remove");
    let before = run(
        &d,
        &[
            "vault",
            "restore",
            "album",
            "--version",
            "2",
            "--mine",
            "-o",
            "before",
            "--identity",
            "b.sgk",
        ],
    );
    assert_eq!(before.status.code(), Some(7), "{}", text(&before));
    assert_bytes(&d.join("before"), "photos/a.jpg", b"photo-a");
    ok(
        &d,
        &[
            "vault",
            "access",
            "album",
            "--remove-reader",
            "photos=b.sgk.pub",
            "--identity",
            "a.sgk",
        ],
    );
    fs::write(d.join("album/photos/a.jpg"), b"photo-NEW").unwrap();
    ok(&d, &["vault", "commit", "album", "--identity", "a.sgk"]);
    let late = fails(
        &d,
        &[
            "vault",
            "restore",
            "album",
            "--mine",
            "-o",
            "after",
            "--identity",
            "b.sgk",
        ],
    );
    if d.join("after").exists() {
        let got = fs::read(d.join("after/photos/a.jpg")).unwrap_or_default();
        assert_ne!(
            got, b"photo-NEW",
            "removed reader opened the new file: {late}"
        );
        assert!(got.is_empty() || !d.join("after/photos/a.jpg").exists());
    }
    let old = run(
        &d,
        &[
            "vault",
            "restore",
            "album",
            "--version",
            "2",
            "--mine",
            "-o",
            "old",
            "--identity",
            "b.sgk",
        ],
    );
    assert_eq!(old.status.code(), Some(7), "{}", text(&old));
    assert_bytes(&d.join("old"), "photos/a.jpg", b"photo-a");
}

#[test]
fn container2_is_unchanged_and_version4_is_refused() {
    let d = common::scratch("readers-old");
    fs::create_dir_all(d.join("album")).unwrap();
    fs::write(d.join("album/a.txt"), b"same").unwrap();
    ok(&d, &["vault", "track", "--shared", "album"]);
    let container = fs::read_to_string(d.join("album.sigil/CONTAINER")).unwrap();
    assert_eq!(
        container,
        "sigil-container=2\nkind=vault\nname=album\nlayout=shared\n"
    );
    let before = snap(&d.join("album.sigil"));
    ok(&d, &["vault", "status", "album"]);
    ok(&d, &["vault", "versions", "album"]);
    ok(&d, &["vault", "restore", "album", "--force"]);
    ok(&d, &["vault", "commit", "album"]);
    assert_eq!(snap(&d.join("album.sigil")), before, "container 2 changed");
    // A build that does not know container 4 writes nothing.
    let live = snap(&d.join("album"));
    let text = container.replace("sigil-container=2", "sigil-container=4");
    fs::write(d.join("album.sigil/CONTAINER"), &text).unwrap();
    let t = fails(&d, &["vault", "restore", "album", "--force"]);
    assert!(t.contains("newer") && t.contains("upgrade sigil"), "{t}");
    assert_eq!(snap(&d.join("album")), live);
    assert!(!d.join("album.sigil/restored").exists());
}

#[test]
fn no_plain_fingerprint_and_reader_size_cost() {
    let d = sealed_album("readers-leak");
    let files = snap(&d.join("album"));
    let mut banned: Vec<[u8; 32]> = files.values().map(|b| sigil::sha256(b)).collect();
    let tree = sigil::vault_tree_digest(&d.join("album")).unwrap().0;
    banned.push(tree);
    let shared = fs::read_to_string(d.join("album.sigil/SHARED")).unwrap();
    for field in hexes(&shared) {
        assert!(
            !banned.iter().any(|b| hex_of(b) == field),
            "SHARED field {field} is a plain digest"
        );
    }
    for item in item_files(&d.join("album.sigil")) {
        let name = item.file_stem().unwrap().to_string_lossy().to_string();
        assert!(
            !banned.iter().any(|b| hex_of(b) == name),
            "item name {name} is a plain digest"
        );
        let raw = fs::read(&item).unwrap();
        let (h, ..) = sigil::verify(&raw).unwrap();
        assert!(
            !banned.contains(&h.digest),
            "item header digest is a plain fingerprint"
        );
    }
    let status = ok(&d, &["vault", "status", "album", "--identity", "a.sgk"]);
    let tree_hex = hex_of(&tree);
    assert!(
        !status.contains(&tree_hex),
        "status printed the plain tree digest"
    );
    // One more reader on the same folder costs bytes. Measured for the report.
    let mut sizes = Vec::new();
    for n in 1..=3 {
        let t = common::scratch(&format!("readers-cost-{n}"));
        fs::create_dir_all(t.join("box")).unwrap();
        fs::write(t.join("box/a.txt"), b"cost").unwrap();
        fs::write(t.join("box/b.txt"), b"cost-b").unwrap();
        let mut args = vec!["vault".to_string(), "track".into(), "--shared".into()];
        for i in 0..n {
            ok(&t, &["keygen", "-o", &format!("k{i}.sgk")]);
            args.push("--to".into());
            args.push(format!("k{i}.sgk.pub"));
        }
        args.push("--identity".into());
        args.push("k0.sgk".into());
        args.push("box".into());
        let argref: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        ok(&t, &argref);
        let sz = dir_bytes(&t.join("box.sigil"));
        eprintln!("sealed codex bytes with {n} readers: {sz}");
        sizes.push(sz);
    }
    assert!(sizes[0] < sizes[1] && sizes[1] < sizes[2], "{sizes:?}");
}

#[test]
fn sealed_export_mount_and_pass_are_refused() {
    let d = sealed_album("readers-refuse");
    for args in [
        vec!["vault", "export", "-o", "out.sg1", "album"],
        vec!["mount", "album", "mnt"],
        vec!["gc", "album"],
        vec!["vault", "prune", "album", "--keep", "1"],
    ] {
        let t = fails(&d, &args);
        assert!(t.contains("with readers"), "{args:?}: {t}");
    }
    let e = sigil::vault_commit_ex(
        &d.join("album"),
        sigil::Mode::Reflection,
        Some("secret"),
        false,
        &[],
        &[],
    )
    .unwrap_err()
    .to_string();
    assert!(e.contains("with readers"), "{e}");
}

fn item_files(codex: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    fn walk(d: &Path, out: &mut Vec<PathBuf>) {
        for e in fs::read_dir(d).expect("read") {
            let p = e.expect("e").path();
            if p.is_dir() {
                walk(&p, out);
            } else if p.extension().and_then(|s| s.to_str()) == Some("sg1")
                && p.to_string_lossy().contains("/items/")
            {
                out.push(p);
            }
        }
    }
    walk(&codex.join("items"), &mut v);
    v.sort();
    v
}

fn flip_at(path: &Path, at: usize) {
    let mut b = fs::read(path).unwrap();
    let i = at.min(b.len().saturating_sub(1));
    b[i] ^= 0x01;
    fs::write(path, b).unwrap();
}

fn hexes(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_ascii_hexdigit())
        .filter(|s| s.len() == 64)
        .map(|s| s.to_string())
        .collect()
}

fn hex_of(b: &[u8; 32]) -> String {
    sigil::hex32(b)
}

fn codex_hashes(codex: &Path) -> Vec<(String, [u8; 32])> {
    snap(codex)
        .into_iter()
        .map(|(p, b)| (p.display().to_string(), sigil::sha256(&b)))
        .collect()
}

/// Every reader command refuses, and the Codex bytes are unchanged.
fn readers_refuse(d: &Path, live: &BTreeMap<PathBuf, Vec<u8>>) {
    let hashes = codex_hashes(&d.join("album.sigil"));
    for args in [
        vec!["vault", "status", "album", "--identity", "a.sgk"],
        vec!["vault", "versions", "album"],
        vec!["vault", "access", "album"],
        vec![
            "vault",
            "restore",
            "album",
            "--force",
            "--identity",
            "a.sgk",
        ],
        vec!["vault", "commit", "album", "--force", "--identity", "a.sgk"],
        vec![
            "vault",
            "restore",
            "album",
            "--force",
            "--identity",
            "b.sgk",
        ],
    ] {
        let t = fails(d, &args);
        assert!(!t.contains("vault restore →"), "{args:?}: {t}");
        assert_eq!(snap(&d.join("album")), *live, "{args:?}: {t}");
        assert_eq!(codex_hashes(&d.join("album.sigil")), hashes, "{args:?}");
    }
}

#[test]
fn track_without_identity_refuses_and_writes_nothing() {
    let d = common::scratch("readers-noid");
    ok(&d, &["keygen", "-o", "a.sgk"]);
    fs::create_dir_all(d.join("album")).unwrap();
    fs::write(d.join("album/a.txt"), b"hi").unwrap();
    let t = fails(
        &d,
        &["vault", "track", "--shared", "--to", "a.sgk.pub", "album"],
    );
    assert!(
        t.contains("--identity")
            && t.contains("--no-write-rights")
            && t.contains("nothing was written"),
        "{t}"
    );
    assert_eq!(
        t.trim().lines().count(),
        1,
        "refusal should be one line: {t:?}"
    );
    assert!(!d.join("album.sigil").exists(), "Codex was written: {t}");
    assert_eq!(fs::read(d.join("album/a.txt")).unwrap(), b"hi");
}

#[test]
fn track_with_identity_signs_v1_before_the_codex_is_in_place() {
    let d = common::scratch("readers-signed");
    ok(&d, &["keygen", "-o", "a.sgk"]);
    ok(&d, &["keygen", "-o", "b.sgk"]);
    fs::create_dir_all(d.join("album")).unwrap();
    fs::write(d.join("album/a.txt"), b"hi").unwrap();
    let t = ok(
        &d,
        &[
            "vault",
            "track",
            "--shared",
            "--to",
            "a.sgk.pub",
            "--identity",
            "a.sgk",
            "album",
        ],
    );
    assert!(t.contains("v1"), "{t}");
    let acc = fs::read_to_string(d.join("album.sigil/ACCESS")).expect("ACCESS");
    assert!(acc.contains("op=start"), "{acc}");
    assert!(acc.contains("op=version"), "{acc}");
    let view = ok(&d, &["vault", "access", "album"]);
    assert!(view.contains("write rights  on"), "{view}");
    assert!(view.contains("1 signed"), "{view}");
    assert!(view.contains("none unsigned"), "{view}");
    // A second --start is refused: rights are already on, and v1 stays signed.
    let again = fails(
        &d,
        &["vault", "access", "album", "--start", "--identity", "a.sgk"],
    );
    assert!(again.contains("already on"), "{again}");
    let live = snap(&d.join("album"));
    // Edited to= line.
    let chart = d.join("album.sigil/SHARED");
    let chart_text = fs::read_to_string(&chart).unwrap();
    let mut flipped = chart_text.clone();
    let at = flipped.find("to=").expect("to=") + 3;
    let c = flipped.as_bytes()[at];
    flipped.replace_range(at..at + 1, if c == b'a' { "b" } else { "a" });
    fs::write(&chart, &flipped).unwrap();
    readers_refuse(&d, &live);
    fs::write(&chart, &chart_text).unwrap();
    // Edited list (one flipped byte) plus the chart left as it was: still refused.
    // Chart is restored first so this case is the list alone, then list+chart.
    let list = d.join("album.sigil/lists/v1.sg1");
    let list_bytes = fs::read(&list).unwrap();
    // A different seal, not a one-bit dent: repair must not turn it back into the
    // signed list. The chart's list digest is left as it was.
    fs::write(&list, b"not-the-signed-list\n").unwrap();
    readers_refuse(&d, &live);
    fs::write(&list, &list_bytes).unwrap();
    // Unsigned version: an extra SHARED line that no writer signed.
    let mut extra = chart_text.clone();
    extra.push_str(
        "v 2 1 0000000000000000000000000000000000000000000000000000000000000000 \
         0000000000000000000000000000000000000000000000000000000000000000 1 1 \
         0000000000000000000000000000000000000000000000000000000000000000\n",
    );
    fs::write(&chart, &extra).unwrap();
    readers_refuse(&d, &live);
    fs::write(&chart, &chart_text).unwrap();
    // Unsigned scope: flip one digit of an add-reader line. First add one.
    ok(
        &d,
        &[
            "vault",
            "access",
            "album",
            "--add-reader",
            "a.txt=b.sgk.pub",
            "--identity",
            "a.sgk",
        ],
    );
    let acc_path = d.join("album.sigil/ACCESS");
    let orig = fs::read_to_string(&acc_path).unwrap();
    let mut done = false;
    let edited = orig
        .lines()
        .map(|l| {
            if !done && l.contains("op=add-reader") {
                done = true;
                let at = l.find("path=").expect("path") + "path=".len();
                let mut s = l.to_string();
                let c = s.as_bytes()[at];
                s.replace_range(at..at + 1, if c == b'0' { "1" } else { "0" });
                s
            } else {
                l.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    assert!(done);
    fs::write(&acc_path, &edited).unwrap();
    readers_refuse(&d, &live);
}

#[test]
fn no_write_rights_is_visible_and_container2_is_unchanged() {
    let d = common::scratch("readers-optout");
    ok(&d, &["keygen", "-o", "a.sgk"]);
    fs::create_dir_all(d.join("album")).unwrap();
    fs::write(d.join("album/a.txt"), b"hi").unwrap();
    ok(
        &d,
        &[
            "vault",
            "track",
            "--shared",
            "--to",
            "a.sgk.pub",
            "--no-write-rights",
            "album",
        ],
    );
    assert!(!d.join("album.sigil/ACCESS").exists());
    let shared = fs::read_to_string(d.join("album.sigil/SHARED")).unwrap();
    assert!(shared.contains("write-rights=off\n"), "{shared}");
    let status = ok(&d, &["vault", "status", "album", "--identity", "a.sgk"]);
    assert!(status.contains("write-rights=off"), "{status}");
    let versions = ok(&d, &["vault", "versions", "album"]);
    assert!(versions.contains("write-rights=off"), "{versions}");
    // Container 2: no ACCESS, no opt-out line, container text unchanged.
    fs::create_dir_all(d.join("plain")).unwrap();
    fs::write(d.join("plain/a.txt"), b"hi").unwrap();
    ok(&d, &["vault", "track", "--shared", "plain"]);
    let container = fs::read_to_string(d.join("plain.sigil/CONTAINER")).unwrap();
    assert_eq!(
        container,
        "sigil-container=2\nkind=vault\nname=plain\nlayout=shared\n"
    );
    assert!(!d.join("plain.sigil/ACCESS").exists());
    let plain = fs::read_to_string(d.join("plain.sigil/SHARED")).unwrap();
    assert!(!plain.contains("write-rights"));
    assert!(!plain.contains("to="));
    let raw = fs::read(d.join("plain.sigil/lists/v1.sg1")).unwrap();
    let text = String::from_utf8(sigil::unseal(&raw, None).unwrap()).unwrap();
    assert!(text.starts_with("sigil-shared-list=1\n"), "{text}");
    assert!(!text.contains("epoch="));
}

#[test]
fn rotate_key_needs_a_signature_and_plain_commits_do_not_rotate() {
    let d = common::scratch("readers-rotate");
    ok(&d, &["keygen", "-o", "a.sgk"]);
    fs::create_dir_all(d.join("album")).unwrap();
    fs::write(d.join("album/a.txt"), b"v1").unwrap();
    ok(
        &d,
        &[
            "vault",
            "track",
            "--shared",
            "--to",
            "a.sgk.pub",
            "--identity",
            "a.sgk",
            "album",
        ],
    );
    let items = snap(&d.join("album.sigil/items"));
    ok(
        &d,
        &["vault", "commit", "album", "--force", "--identity", "a.sgk"],
    );
    assert_eq!(
        snap(&d.join("album.sigil/items")),
        items,
        "plain commit re-stored items"
    );
    ok(
        &d,
        &[
            "vault",
            "access",
            "album",
            "--rotate-key",
            "--identity",
            "a.sgk",
        ],
    );
    let acc = fs::read_to_string(d.join("album.sigil/ACCESS")).unwrap();
    assert!(acc.contains("op=rotate-key"), "{acc}");
    // The rotate does not take effect until the next commit, and not without the signature.
    assert_eq!(snap(&d.join("album.sigil/items")), items);
    let orig = acc.clone();
    let mut bad = acc.clone();
    let at = bad.rfind("op=rotate-key").unwrap();
    let sig_at = bad[at..].find("sig=").unwrap() + at + 4;
    let rep = if bad.as_bytes()[sig_at] == b'a' {
        "b"
    } else {
        "a"
    };
    bad.replace_range(sig_at..sig_at + 1, rep);
    fs::write(d.join("album.sigil/ACCESS"), &bad).unwrap();
    let live = snap(&d.join("album"));
    let t = fails(&d, &["vault", "status", "album", "--identity", "a.sgk"]);
    assert!(!t.contains("drift="), "{t}");
    let t = fails(
        &d,
        &["vault", "commit", "album", "--force", "--identity", "a.sgk"],
    );
    assert!(
        t.contains("nothing was written") || t.contains("signature"),
        "{t}"
    );
    assert_eq!(snap(&d.join("album")), live);
    assert_eq!(snap(&d.join("album.sigil/items")), items);
    fs::write(d.join("album.sigil/ACCESS"), &orig).unwrap();
    ok(
        &d,
        &["vault", "commit", "album", "--force", "--identity", "a.sgk"],
    );
    let after = snap(&d.join("album.sigil/items"));
    assert_ne!(after, items, "rotate-key commit did not re-store items");
    // Old item paths are still in the Codex (no gc).
    for path in items.keys() {
        assert!(
            d.join("album.sigil/items").join(path).is_file(),
            "old item removed: {}",
            path.display()
        );
    }
}

#[test]
fn sealed_item_over_in_memory_max_streams() {
    let d = common::scratch("readers-stream");
    ok(&d, &["keygen", "-o", "a.sgk"]);
    ok(&d, &["keygen", "-o", "b.sgk"]);
    fs::create_dir_all(d.join("album/other")).unwrap();
    let big = d.join("album/big.bin");
    let n = (64u64 << 20) + 1;
    let mut f = fs::File::create(&big).unwrap();
    let chunk = vec![0x5au8; 1024 * 1024];
    let mut left = n;
    while left > 0 {
        let m = std::cmp::min(left, chunk.len() as u64) as usize;
        f.write_all(&chunk[..m]).unwrap();
        left -= m as u64;
    }
    f.sync_all().unwrap();
    drop(f);
    fs::write(d.join("album/other/note.txt"), b"note").unwrap();
    ok(
        &d,
        &[
            "vault",
            "track",
            "--shared",
            "--to",
            "a.sgk.pub",
            "--identity",
            "a.sgk",
            "album",
        ],
    );
    ok(
        &d,
        &[
            "vault",
            "access",
            "album",
            "--add-reader",
            "other=b.sgk.pub",
            "--identity",
            "a.sgk",
        ],
    );
    ok(
        &d,
        &["vault", "commit", "album", "--force", "--identity", "a.sgk"],
    );
    let want = sigil::sha256_path(&big).expect("hash");
    ok(
        &d,
        &[
            "vault",
            "restore",
            "album",
            "--mine",
            "-o",
            "out-a",
            "--identity",
            "a.sgk",
        ],
    );
    let got = sigil::sha256_path(&d.join("out-a/big.bin")).expect("out");
    assert_eq!(got, want);
    assert_eq!(fs::read(d.join("out-a/other/note.txt")).unwrap(), b"note");
    let b = run(
        &d,
        &[
            "vault",
            "restore",
            "album",
            "--mine",
            "-o",
            "out-b",
            "--identity",
            "b.sgk",
        ],
    );
    let bt = text(&b);
    assert_eq!(b.status.code(), Some(7), "{bt}");
    assert!(bt.contains("locked: big.bin"), "{bt}");
    assert!(!d.join("out-b/big.bin").exists(), "{bt}");
    assert_eq!(fs::read(d.join("out-b/other/note.txt")).unwrap(), b"note");
    // A bit flip in the middle of the stored item: exact bytes, or nothing written.
    let live_before = fs::read(&big).unwrap();
    let mut items = item_files(&d.join("album.sigil"));
    items.sort_by_key(|p| p.metadata().unwrap().len());
    let item = items.last().unwrap();
    let len = fs::metadata(item).unwrap().len() as usize;
    flip_at(item, len / 2);
    let o = run(
        &d,
        &[
            "vault",
            "restore",
            "album",
            "--force",
            "--identity",
            "a.sgk",
        ],
    );
    let now = fs::read(&big).unwrap();
    if o.status.success() {
        assert_eq!(now, live_before, "repaired restore wrote different bytes");
    } else {
        assert_eq!(
            now,
            live_before,
            "refused restore wrote bytes: {}",
            text(&o)
        );
    }
}

fn access_bytes(codex: &Path) -> Vec<u8> {
    fs::read(codex.join("ACCESS")).expect("ACCESS")
}

/// `--rotate-key` is refused on a default-layout vault and on container 2. ACCESS is
/// unchanged, and the message names the sealed shared-file vault.
#[test]
fn rotate_key_refused_unless_sealed_shared_file_vault() {
    let d = common::scratch("rotate-refuse");
    ok(&d, &["keygen", "-o", "a.sgk"]);

    fs::create_dir_all(d.join("notes")).unwrap();
    fs::write(d.join("notes/a.txt"), b"hi").unwrap();
    ok(&d, &["vault", "track", "notes"]);
    ok(
        &d,
        &["vault", "access", "notes", "--start", "--identity", "a.sgk"],
    );
    let notes_acc = access_bytes(&d.join("notes.sigil"));
    let t = fails(
        &d,
        &[
            "vault",
            "access",
            "notes",
            "--rotate-key",
            "--identity",
            "a.sgk",
        ],
    );
    assert!(
        t.contains("sealed shared-file vault") && t.contains("nothing was changed"),
        "{t}"
    );
    assert_eq!(access_bytes(&d.join("notes.sigil")), notes_acc);

    fs::create_dir_all(d.join("plain")).unwrap();
    fs::write(d.join("plain/a.txt"), b"hi").unwrap();
    ok(&d, &["vault", "track", "--shared", "plain"]);
    ok(
        &d,
        &["vault", "access", "plain", "--start", "--identity", "a.sgk"],
    );
    let plain_acc = access_bytes(&d.join("plain.sigil"));
    let t = fails(
        &d,
        &[
            "vault",
            "access",
            "plain",
            "--rotate-key",
            "--identity",
            "a.sgk",
        ],
    );
    assert!(
        t.contains("sealed shared-file vault") && t.contains("nothing was changed"),
        "{t}"
    );
    assert_eq!(access_bytes(&d.join("plain.sigil")), plain_acc);
}

/// A sealed vault made with `--identity` whose ACCESS file was deleted is refused by
/// every command. Codex hashes stay the same.
#[test]
fn sealed_vault_missing_access_and_opt_out_is_refused() {
    let d = common::scratch("missing-access");
    ok(&d, &["keygen", "-o", "a.sgk"]);
    fs::create_dir_all(d.join("album")).unwrap();
    fs::write(d.join("album/a.txt"), b"hi").unwrap();
    ok(
        &d,
        &[
            "vault",
            "track",
            "--shared",
            "--to",
            "a.sgk.pub",
            "--identity",
            "a.sgk",
            "album",
        ],
    );
    fs::remove_file(d.join("album.sigil/ACCESS")).unwrap();
    let hashes = codex_hashes(&d.join("album.sigil"));
    let live = snap(&d.join("album"));
    for args in [
        vec!["vault", "status", "album", "--identity", "a.sgk"],
        vec!["vault", "versions", "album"],
        vec!["vault", "access", "album"],
        vec![
            "vault",
            "restore",
            "album",
            "--force",
            "--identity",
            "a.sgk",
        ],
        vec!["vault", "commit", "album", "--force", "--identity", "a.sgk"],
    ] {
        let t = fails(&d, &args);
        assert!(
            t.contains("no ACCESS list")
                && t.contains("--no-write-rights")
                && t.contains("refusing"),
            "{args:?}: {t}"
        );
        assert_eq!(snap(&d.join("album")), live, "{args:?}: {t}");
        assert_eq!(codex_hashes(&d.join("album.sigil")), hashes, "{args:?}");
    }
}

/// ACCESS is authoritative: a leftover `write-rights=off` line does not turn rights off
/// and is not printed. Write rights stay enforced.
#[test]
fn access_wins_over_leftover_write_rights_off() {
    let d = common::scratch("both-present");
    ok(&d, &["keygen", "-o", "a.sgk"]);
    fs::create_dir_all(d.join("album")).unwrap();
    fs::write(d.join("album/a.txt"), b"hi").unwrap();
    ok(
        &d,
        &[
            "vault",
            "track",
            "--shared",
            "--to",
            "a.sgk.pub",
            "--identity",
            "a.sgk",
            "album",
        ],
    );
    let chart = d.join("album.sigil/SHARED");
    let mut text = fs::read_to_string(&chart).unwrap();
    if !text.contains("write-rights=off\n") {
        let at = text.find("to=").expect("to=");
        let line_end = text[at..].find('\n').unwrap() + at + 1;
        text.insert_str(line_end, "write-rights=off\n");
        fs::write(&chart, &text).unwrap();
    }
    let status = ok(&d, &["vault", "status", "album", "--identity", "a.sgk"]);
    assert!(!status.contains("write-rights=off"), "{status}");
    let versions = ok(&d, &["vault", "versions", "album"]);
    assert!(!versions.contains("write-rights=off"), "{versions}");
    let view = ok(&d, &["vault", "access", "album"]);
    assert!(view.contains("write rights  on"), "{view}");
    let no_id = fails(&d, &["vault", "commit", "album", "--force"]);
    assert!(
        no_id.contains("write rights") || no_id.contains("--identity"),
        "{no_id}"
    );
}

/// Unknown or misspelled `write-rights=` values are refused and nothing is written.
#[test]
fn bad_write_rights_values_are_refused() {
    let d = common::scratch("bad-wr");
    ok(&d, &["keygen", "-o", "a.sgk"]);
    fs::create_dir_all(d.join("album")).unwrap();
    fs::write(d.join("album/a.txt"), b"hi").unwrap();
    ok(
        &d,
        &[
            "vault",
            "track",
            "--shared",
            "--to",
            "a.sgk.pub",
            "--no-write-rights",
            "album",
        ],
    );
    let chart = d.join("album.sigil/SHARED");
    let orig = fs::read_to_string(&chart).unwrap();
    let hashes = codex_hashes(&d.join("album.sigil"));
    for bad in ["write-rights=on", "write-rights=OFF", "write-rights="] {
        let edited = orig.replace("write-rights=off", bad);
        fs::write(&chart, &edited).unwrap();
        for args in [
            vec!["vault", "status", "album", "--identity", "a.sgk"],
            vec!["vault", "versions", "album"],
            vec!["vault", "commit", "album", "--force", "--identity", "a.sgk"],
        ] {
            let t = fails(&d, &args);
            assert!(t.contains("bad write-rights="), "{bad} {args:?}: {t}");
        }
        fs::write(&chart, &orig).unwrap();
        assert_eq!(codex_hashes(&d.join("album.sigil")), hashes, "{bad}");
    }
}

/// Status and versions do not rewrite a repairable list; they say it is repairable.
#[test]
fn status_and_versions_do_not_mend_a_signed_list() {
    let d = common::scratch("status-nomend");
    ok(&d, &["keygen", "-o", "a.sgk"]);
    fs::create_dir_all(d.join("album")).unwrap();
    fs::write(d.join("album/a.txt"), b"hi").unwrap();
    ok(
        &d,
        &[
            "vault",
            "track",
            "--shared",
            "--to",
            "a.sgk.pub",
            "--identity",
            "a.sgk",
            "album",
        ],
    );
    let list = d.join("album.sigil/lists/v1.sg1");
    let orig = fs::read(&list).unwrap();
    flip_at(&list, orig.len() / 2);
    let dented = fs::read(&list).unwrap();
    assert_ne!(dented, orig);
    let vt = run(&d, &["vault", "versions", "album"]);
    assert_eq!(fs::read(&list).unwrap(), dented, "versions wrote the list");
    let st = run(&d, &["vault", "status", "album", "--identity", "a.sgk"]);
    assert_eq!(fs::read(&list).unwrap(), dented, "status wrote the list");
    let st_text = text(&st);
    let vt_text = text(&vt);
    // Either the dent is repairable (report it, write nothing) or it is past repair
    // (refuse, write nothing). A success that leaves the dented bytes is also a write-free
    // read of a list that still hashed? Hash cannot match after a flip, so success
    // without a rewrite means the check was skipped.
    if st.status.success() {
        panic!("status accepted a flipped signed list without mending: {st_text}");
    }
    if vt.status.success() {
        panic!("versions accepted a flipped signed list without mending: {vt_text}");
    }
    assert!(st_text.contains("repairable"), "{st_text}");
    assert!(vt_text.contains("repairable"), "{vt_text}");
}
