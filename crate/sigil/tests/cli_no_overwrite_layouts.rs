//! CLI: the commands that write several files into a folder, and `sign`, never replace a
//! file that is already there with other contents unless `--force` is given:
//! `scatter`, `deluge` (numbered pieces), `seal --pieces` (the star layout) and `sign`.
//! Writing the same bytes again (the same Sigil's pieces, the same key's signature) is
//! allowed. `unseal --salvage` and Channel mana already never replace anything; that is
//! pinned here too.
mod common;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn sigil(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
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

fn ok(dir: &Path, args: &[&str]) -> Output {
    let o = sigil(dir, args);
    assert!(o.status.success(), "{args:?} failed: {}", text(&o));
    o
}

fn refused(dir: &Path, args: &[&str], needles: &[&str]) {
    let o = sigil(dir, args);
    assert_eq!(o.status.code(), Some(1), "{args:?}: {}", text(&o));
    let t = text(&o);
    for n in needles {
        assert!(t.contains(n), "{args:?}: missing {n:?} in: {t}");
    }
}

fn noise(n: usize, mut x: u64) -> Vec<u8> {
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// Every file in `dir` with its bytes, sorted by name.
fn snapshot(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<(String, Vec<u8>)> = fs::read_dir(dir)
        .expect("read dir")
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_file())
        .map(|e| {
            (
                e.file_name().to_string_lossy().into_owned(),
                fs::read(e.path()).expect("read"),
            )
        })
        .collect();
    v.sort();
    v
}

fn two_sigils(d: &Path) {
    fs::write(d.join("a.bin"), noise(40_000, 3)).unwrap();
    fs::write(d.join("b.bin"), noise(40_000, 11)).unwrap();
    ok(d, &["seal", "-o", "a.sg1", "a.bin"]);
    ok(d, &["seal", "-o", "b.sg1", "b.bin"]);
}

#[test]
fn scatter_never_replaces_another_sigils_pieces() {
    let d = common::scratch("noclobber-scatter");
    two_sigils(&d);
    ok(&d, &["scatter", "-o", "p", "a.sg1"]);
    let before = snapshot(&d.join("p"));
    // The same Sigil again changes nothing and is allowed.
    ok(&d, &["scatter", "-o", "p", "a.sg1"]);
    assert_eq!(snapshot(&d.join("p")), before);
    // Another Sigil's pieces are refused, and every file stays exactly as it was.
    refused(
        &d,
        &["scatter", "-o", "p", "b.sg1"],
        &[
            "piece-000.sgp",
            "already exists, so nothing was written",
            "--force",
        ],
    );
    assert_eq!(snapshot(&d.join("p")), before);
    // A damaged piece of the same Sigil is not silently replaced either.
    let mut b = fs::read(d.join("p/piece-003.sgp")).unwrap();
    let mid = b.len() / 2;
    b[mid] ^= 1;
    fs::write(d.join("p/piece-003.sgp"), &b).unwrap();
    refused(&d, &["scatter", "-o", "p", "a.sg1"], &["piece-003.sgp"]);
    assert_eq!(fs::read(d.join("p/piece-003.sgp")).unwrap(), b);
    // --force replaces them; the folder then gathers back to b.
    ok(&d, &["scatter", "--force", "-o", "p", "b.sg1"]);
    ok(&d, &["gather", "-o", "back.sg1", "p"]);
    assert_eq!(
        fs::read(d.join("back.sg1")).unwrap(),
        fs::read(d.join("b.sg1")).unwrap()
    );
}

#[test]
fn deluge_never_replaces_another_sigils_pieces() {
    let d = common::scratch("noclobber-deluge");
    two_sigils(&d);
    ok(&d, &["deluge", "-o", "r", "a.sg1"]);
    let pieces = |dir: &Path| -> Vec<(String, Vec<u8>)> {
        snapshot(dir)
            .into_iter()
            .filter(|(n, _)| n.ends_with(".sgp"))
            .collect()
    };
    let first = pieces(&d.join("r"));
    // The same Sigil again keeps every piece (only the manifest's count line changes).
    ok(&d, &["deluge", "-o", "r", "a.sg1"]);
    assert_eq!(pieces(&d.join("r")), first);
    let before = snapshot(&d.join("r"));
    refused(
        &d,
        &["deluge", "-o", "r", "b.sg1"],
        &["already exists, so nothing was written"],
    );
    assert_eq!(snapshot(&d.join("r")), before);
    // A manifest of another Sigil alone is enough to refuse.
    let e = d.join("e");
    fs::create_dir_all(&e).unwrap();
    fs::write(
        e.join("manifest.txt"),
        b"n=16\nk=12\nshard_len=1\nname=other\n",
    )
    .unwrap();
    refused(&d, &["scatter", "-o", "e", "a.sg1"], &["manifest.txt"]);
    assert_eq!(fs::read_dir(&e).unwrap().count(), 1);
    ok(&d, &["deluge", "-f", "-o", "r", "b.sg1"]);
}

#[test]
fn sign_never_replaces_another_signature() {
    let d = common::scratch("noclobber-sign");
    two_sigils(&d);
    ok(&d, &["keygen", "-o", "one.sgk"]);
    ok(&d, &["keygen", "-o", "two.sgk"]);
    ok(&d, &["sign", "--key", "one.sgk", "a.sg1"]);
    let first = fs::read(d.join("a.sg1.sig")).unwrap();
    // Signing again with the same key gives the same bytes: allowed.
    ok(&d, &["sign", "--key", "one.sgk", "a.sg1"]);
    assert_eq!(fs::read(d.join("a.sg1.sig")).unwrap(), first);
    refused(
        &d,
        &["sign", "--key", "two.sgk", "a.sg1"],
        &[
            "a.sg1.sig",
            "already exists, so nothing was written",
            "--force",
        ],
    );
    assert_eq!(fs::read(d.join("a.sg1.sig")).unwrap(), first);
    // After the archive changed, its old signature is not silently replaced either.
    fs::copy(d.join("b.sg1"), d.join("a.sg1")).unwrap();
    refused(&d, &["sign", "--key", "one.sgk", "a.sg1"], &["a.sg1.sig"]);
    assert_eq!(fs::read(d.join("a.sg1.sig")).unwrap(), first);
    ok(&d, &["sign", "--force", "--key", "two.sgk", "a.sg1"]);
    assert_ne!(fs::read(d.join("a.sg1.sig")).unwrap(), first);
    // The replacement signature is intact; without --signer its signer is not trusted.
    let unpinned = sigil(&d, &["scry", "a.sg1"]);
    assert_eq!(unpinned.status.code(), Some(8), "{}", text(&unpinned));
    let o = ok(&d, &["scry", "a.sg1", "--signer", "two.sgk.pub"]);
    assert!(!text(&o).contains("FAILED"), "{}", text(&o));
    let left: Vec<_> = fs::read_dir(&*d)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains("sigil-out"))
        .collect();
    assert!(left.is_empty());
}

#[test]
fn seal_pieces_star_layout_is_not_replaced() {
    let d = common::scratch("noclobber-stars");
    fs::write(d.join("big.bin"), noise(300_000, 5)).unwrap();
    fs::write(d.join("big2.bin"), noise(300_000, 6)).unwrap();
    ok(
        &d,
        &[
            "seal", "--chunk", "65536", "--pieces", "s", "-o", "x.sg1", "big.bin",
        ],
    );
    let before = snapshot(&d.join("s"));
    assert!(
        before.iter().any(|(n, _)| n == "star-0000.sg1"),
        "{before:?}"
    );
    refused(
        &d,
        &[
            "seal", "--chunk", "65536", "--pieces", "s", "-o", "x.sg1", "big2.bin",
        ],
        &["star-0000.sg1", "already exists, so nothing was written"],
    );
    assert_eq!(snapshot(&d.join("s")), before);
    ok(
        &d,
        &[
            "seal", "--force", "--chunk", "65536", "--pieces", "s", "-o", "x.sg1", "big2.bin",
        ],
    );
    assert_ne!(snapshot(&d.join("s")), before);
}

#[test]
fn salvage_and_channel_already_leave_existing_files_alone() {
    let d = common::scratch("noclobber-salvage");
    fs::create_dir_all(d.join("docs")).unwrap();
    fs::write(d.join("docs/a.txt"), b"alpha").unwrap();
    fs::write(d.join("docs/b.bin"), noise(30_000, 9)).unwrap();
    ok(&d, &["seal", "-o", "docs.sg1", "docs"]);
    fs::create_dir_all(d.join("out")).unwrap();
    fs::write(d.join("out/a.txt"), b"mine, keep me").unwrap();
    let o = sigil(&d, &["unseal", "--salvage", "-o", "out", "docs.sg1"]);
    assert!(matches!(o.status.code(), Some(0) | Some(7)), "{}", text(&o));
    assert_eq!(fs::read(d.join("out/a.txt")).unwrap(), b"mine, keep me");
    fs::write(d.join("out.salvage-report.txt"), b"old report").unwrap();
    let _ = sigil(&d, &["unseal", "--salvage", "-o", "out", "docs.sg1"]);
    assert_eq!(
        fs::read(d.join("out.salvage-report.txt")).unwrap(),
        b"old report"
    );
    // Channel: a file with a packet's name but other contents is left in place.
    fs::write(d.join("a.bin"), noise(40_000, 3)).unwrap();
    ok(&d, &["seal", "-o", "a.sg1", "a.bin"]);
    fs::create_dir_all(d.join("m")).unwrap();
    fs::write(d.join("m/mana-00000.mana"), b"not a packet").unwrap();
    let _ = sigil(
        &d,
        &["deluge", "--channel", "--sequential", "-o", "m", "a.sg1"],
    );
    assert_eq!(
        fs::read(d.join("m/mana-00000.mana")).unwrap(),
        b"not a packet"
    );
}

#[cfg(unix)]
#[test]
fn links_in_the_pieces_folder_are_never_written_through() {
    let d = common::scratch("noclobber-links");
    two_sigils(&d);
    fs::create_dir_all(d.join("p")).unwrap();
    fs::write(d.join("keep-man.txt"), b"keep me\n").unwrap();
    fs::write(d.join("keep-piece.bin"), b"keep me too\n").unwrap();
    std::os::unix::fs::symlink(d.join("keep-man.txt"), d.join("p/manifest.txt")).unwrap();
    std::os::unix::fs::symlink(d.join("keep-piece.bin"), d.join("p/piece-000.sgp")).unwrap();
    // Without --force both links count as taken names.
    refused(
        &d,
        &["scatter", "-o", "p", "a.sg1"],
        &["piece-000.sgp", "manifest.txt"],
    );
    // With --force the links are replaced by real files; their targets are untouched.
    ok(&d, &["scatter", "--force", "-o", "p", "a.sg1"]);
    assert_eq!(fs::read(d.join("keep-man.txt")).unwrap(), b"keep me\n");
    assert_eq!(
        fs::read(d.join("keep-piece.bin")).unwrap(),
        b"keep me too\n"
    );
    for name in ["manifest.txt", "piece-000.sgp"] {
        let m = fs::symlink_metadata(d.join("p").join(name)).unwrap();
        assert!(m.file_type().is_file(), "{name}");
    }
    ok(&d, &["gather", "-o", "back.sg1", "p"]);
    assert_eq!(
        fs::read(d.join("back.sg1")).unwrap(),
        fs::read(d.join("a.sg1")).unwrap()
    );
}
