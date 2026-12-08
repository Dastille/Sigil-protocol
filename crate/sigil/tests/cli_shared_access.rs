//! `sigil vault access` on a shared-file vault (`vault track --shared`): write rights by
//! signature with the same signed `ACCESS` list as the default layout, and no change to
//! any file of the layout.
//!
//! Every refusal must exit non-zero, say why, and leave the Codex and the live folder
//! byte for byte as they were (fail closed).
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

/// Every file under `root` (relative path -> bytes).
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
    walk(root, root, &mut m);
    m
}

/// Codex and live folder together, for "nothing was changed" checks.
fn both(d: &Path) -> (BTreeMap<PathBuf, Vec<u8>>, BTreeMap<PathBuf, Vec<u8>>) {
    (snap(&d.join("album.sigil")), snap(&d.join("album")))
}

/// alice (admin + writer), bob (writer), eve (no right). A shared-file vault `album`
/// with v1 (alice, vouched by --start) and v2 (bob).
fn setup(tag: &str) -> common::Scratch {
    let d = common::scratch(tag);
    for k in ["alice", "bob", "eve"] {
        ok(&d, &["keygen", "-o", &format!("{k}.sgk")]);
    }
    fs::create_dir_all(d.join("album/photos")).expect("mkdir");
    fs::create_dir_all(d.join("album/docs")).expect("mkdir");
    fs::write(d.join("album/photos/a.jpg"), b"photo one\n").expect("w");
    fs::write(d.join("album/docs/d.txt"), b"doc one\n").expect("w");
    ok(&d, &["vault", "track", "--shared", "album"]);
    ok(
        &d,
        &[
            "vault",
            "access",
            "album",
            "--start",
            "--identity",
            "alice.sgk",
        ],
    );
    ok(
        &d,
        &[
            "vault",
            "access",
            "album",
            "--add-writer",
            "bob.sgk.pub",
            "--identity",
            "alice.sgk",
        ],
    );
    fs::write(d.join("album/photos/a.jpg"), b"photo two\n").expect("w");
    let t = ok(&d, &["vault", "commit", "album", "--identity", "bob.sgk"]);
    assert!(t.contains("signed by"), "{t}");
    d
}

/// The head the vault shows now (`vault access`).
fn head(d: &Path) -> String {
    let t = ok(d, &["vault", "access", "album", "--json"]);
    let i = t.find("\"head\":\"").expect("head in json") + 8;
    t[i..i + 64].to_string()
}

/// Every reader and the writer must refuse with `want`, and change nothing.
fn every_command_refuses(d: &Path, want: &str) {
    let before = both(d);
    for args in [
        &["vault", "status", "album"][..],
        &["vault", "versions", "album"],
        &["vault", "access", "album"],
        &["vault", "export", "album", "-o", "out.sg1"],
        &["vault", "restore", "album", "--version", "1", "--force"],
        &[
            "vault",
            "commit",
            "album",
            "--force",
            "--identity",
            "bob.sgk",
        ],
    ] {
        let t = fails(d, args, want);
        assert!(!t.contains("CHART"), "shared-vault errors say SHARED: {t}");
    }
    assert!(!d.join("out.sg1").exists(), "export wrote nothing");
    assert_eq!(both(d), before, "nothing was changed");
}

fn chart(d: &Path) -> String {
    fs::read_to_string(d.join("album.sigil/SHARED")).expect("SHARED")
}

#[test]
fn round_trip_signed_versions_restore_and_export() {
    let d = setup("shared-acc-rt");
    let t = ok(&d, &["vault", "access", "album"]);
    assert!(t.contains("versions      2 signed by writers"), "{t}");
    // No file of the layout changed: the Codex holds only the usual files plus ACCESS.
    let mut top: Vec<String> = fs::read_dir(d.join("album.sigil"))
        .expect("ls")
        .map(|e| e.expect("e").file_name().to_string_lossy().into_owned())
        .collect();
    top.sort();
    assert_eq!(top, ["ACCESS", "CONTAINER", "SHARED", "items", "lists"]);
    assert!(fs::read_to_string(d.join("album.sigil/CONTAINER"))
        .expect("manifest")
        .contains("sigil-container=2"));
    ok(&d, &["vault", "restore", "album", "--version", "1"]);
    assert_eq!(
        fs::read(d.join("album/photos/a.jpg")).expect("r"),
        b"photo one\n"
    );
    ok(&d, &["vault", "restore", "album", "--version", "2"]);
    assert_eq!(
        fs::read(d.join("album/photos/a.jpg")).expect("r"),
        b"photo two\n"
    );
    ok(
        &d,
        &["vault", "export", "album", "--version", "2", "-o", "v2.sg1"],
    );
    ok(&d, &["unseal", "v2.sg1", "-o", "back"]);
    assert_eq!(
        fs::read(d.join("back/photos/a.jpg")).expect("r"),
        b"photo two\n"
    );
    let pinned = head(&d);
    let t = ok(&d, &["vault", "access", "album", "--pin", &pinned]);
    assert!(t.contains("cut short     no"), "{t}");
}

#[test]
fn unauthorized_writers_are_refused_and_nothing_is_written() {
    let d = setup("shared-acc-unauth");
    fs::write(d.join("album/docs/d.txt"), b"doc by someone\n").expect("w");
    let before = both(&d);
    fails(
        &d,
        &["vault", "commit", "album"],
        "only its writers can add versions",
    );
    fails(
        &d,
        &["vault", "commit", "album", "--identity", "eve.sgk"],
        "is not a writer",
    );
    // Only an admin changes rights: bob (writer) and eve cannot.
    for who in ["bob.sgk", "eve.sgk"] {
        fails(
            &d,
            &[
                "vault",
                "access",
                "album",
                "--add-writer",
                "eve.sgk.pub",
                "--identity",
                who,
            ],
            "is not an admin",
        );
    }
    assert_eq!(both(&d), before, "nothing was changed");
    // A writer whose right was taken away is refused from then on.
    ok(
        &d,
        &[
            "vault",
            "access",
            "album",
            "--remove",
            "bob.sgk.pub",
            "--identity",
            "alice.sgk",
        ],
    );
    let before = both(&d);
    fails(
        &d,
        &["vault", "commit", "album", "--identity", "bob.sgk"],
        "is not a writer",
    );
    assert_eq!(both(&d), before, "nothing was changed");
    // Read scopes need a per-file lock this layout does not have.
    fails(
        &d,
        &[
            "vault",
            "access",
            "album",
            "--add-reader",
            "docs=eve.sgk.pub",
            "--identity",
            "alice.sgk",
        ],
        "read scopes are not available for a shared-file vault",
    );
    assert_eq!(both(&d), before, "nothing was changed");
}

#[test]
fn unsigned_version_from_an_older_sigil_is_refused() {
    let d = setup("shared-acc-unsigned");
    // An older sigil ignores ACCESS: emulate by committing with the list moved away.
    let acc = d.join("album.sigil/ACCESS");
    fs::rename(&acc, d.join("ACCESS.kept")).expect("mv");
    fs::write(d.join("album/docs/d.txt"), b"unsigned\n").expect("w");
    ok(&d, &["vault", "commit", "album"]);
    fs::rename(d.join("ACCESS.kept"), &acc).expect("mv back");
    every_command_refuses(&d, "v3 is not signed by a writer");
}

#[test]
fn tampered_chart_lines_are_refused() {
    for (tag, edit) in [("time", 2usize), ("tree", 3), ("modes", 4), ("size", 5)] {
        let d = setup(&format!("shared-acc-chart-{tag}"));
        let c = chart(&d);
        let mut out = String::new();
        for line in c.lines() {
            if let Some(rest) = line.strip_prefix("v 2 ") {
                let mut f: Vec<String> = format!("2 {rest}").split(' ').map(String::from).collect();
                let i = edit - 1;
                f[i] = if f[i].len() == 64 {
                    format!(
                        "{}{}",
                        if f[i].starts_with('0') { "1" } else { "0" },
                        &f[i][1..]
                    )
                } else {
                    (f[i].parse::<u64>().expect("num") + 1).to_string()
                };
                out.push_str(&format!("v {}\n", f.join(" ")));
            } else {
                out.push_str(line);
                out.push('\n');
            }
        }
        assert_ne!(out, c, "{tag}: edited");
        fs::write(d.join("album.sigil/SHARED"), out).expect("w");
        every_command_refuses(&d, "SHARED details differ from the signed record");
    }
}

#[test]
fn shortened_chart_is_refused() {
    // The newest line removed and tip lowered; or only tip lowered.
    for (tag, drop_line) in [("cut", true), ("tip", false)] {
        let d = setup(&format!("shared-acc-short-{tag}"));
        let c = chart(&d);
        let out: String = c
            .lines()
            .filter(|l| !(drop_line && l.starts_with("v 2 ")))
            .map(|l| {
                if l == "tip=2" {
                    "tip=1\n".to_string()
                } else {
                    format!("{l}\n")
                }
            })
            .collect();
        fs::write(d.join("album.sigil/SHARED"), out).expect("w");
        every_command_refuses(&d, "v2");
    }
}

#[test]
fn rollback_of_list_and_chart_together_is_caught_by_a_pin() {
    let d = setup("shared-acc-rollback");
    let old_access = fs::read(d.join("album.sigil/ACCESS")).expect("r");
    let old_chart = chart(&d);
    fs::write(d.join("album/docs/d.txt"), b"doc three\n").expect("w");
    ok(&d, &["vault", "commit", "album", "--identity", "bob.sgk"]);
    let pinned = head(&d);
    // Put both files back as they were before v3: consistent, but cut short.
    fs::write(d.join("album.sigil/ACCESS"), &old_access).expect("w");
    fs::write(d.join("album.sigil/SHARED"), &old_chart).expect("w");
    ok(&d, &["vault", "status", "album"]);
    fails(
        &d,
        &["vault", "access", "album", "--pin", &pinned],
        "the pinned head is not in this vault's signed list",
    );
    // The whole list removed: the pinned head cannot be found.
    fs::remove_file(d.join("album.sigil/ACCESS")).expect("rm");
    fails(
        &d,
        &["vault", "access", "album", "--pin", &pinned],
        "the pinned head cannot be found",
    );
}

#[test]
fn replaced_list_signed_by_another_key_is_caught_by_a_pin() {
    let d = setup("shared-acc-replace");
    let pinned = head(&d);
    // eve rebuilds a list of her own that vouches for the same versions.
    fs::remove_file(d.join("album.sigil/ACCESS")).expect("rm");
    ok(
        &d,
        &[
            "vault",
            "access",
            "album",
            "--start",
            "--identity",
            "eve.sgk",
        ],
    );
    fails(
        &d,
        &["vault", "access", "album", "--pin", &pinned],
        "the pinned head is not in this vault's signed list",
    );
}

#[test]
fn damaged_or_forged_access_list_is_refused() {
    let d = setup("shared-acc-forged");
    let p = d.join("album.sigil/ACCESS");
    let good = fs::read_to_string(&p).expect("r");
    // 1. A bit flip in the last signature.
    let mut b = good.clone().into_bytes();
    let i = b.len() - 2;
    b[i] = if b[i] == b'0' { b'1' } else { b'0' };
    fs::write(&p, &b).expect("w");
    every_command_refuses(&d, "ACCESS");
    // 2. Truncated (cut off before the final newline, and mid-line).
    for cut in [good.len() - 1, good.len() / 2] {
        fs::write(&p, &good.as_bytes()[..cut]).expect("w");
        every_command_refuses(&d, "ACCESS");
    }
    // 3. eve appends an entry that makes her a writer, signed with her own key: the
    //    signature checks out but she is no admin, so the list is refused.
    fs::write(&p, &good).expect("w");
    let e = d.join("e");
    fs::create_dir_all(e.join("x")).expect("mkdir");
    fs::write(e.join("x/f"), b"f\n").expect("w");
    fs::copy(d.join("eve.sgk"), e.join("eve.sgk")).expect("cp");
    ok(&e, &["vault", "track", "--shared", "x"]);
    ok(
        &e,
        &["vault", "access", "x", "--start", "--identity", "eve.sgk"],
    );
    let theirs = fs::read_to_string(e.join("x.sigil/ACCESS")).expect("r");
    let foreign = theirs.lines().nth(2).expect("entry 1");
    // Renumber it as the next entry of alice's list: the prev hash and vault id differ.
    let n = good.lines().count() - 1;
    let forged_line = foreign.replacen("entry=1 ", &format!("entry={n} "), 1);
    fs::write(&p, format!("{good}{forged_line}\n")).expect("w");
    every_command_refuses(&d, "ACCESS");
    // 4. A list copied from another vault.
    fs::write(&p, &theirs).expect("w");
    every_command_refuses(&d, "differ from the signed record");
    fs::write(&p, &good).expect("w");
    ok(&d, &["vault", "status", "album"]);
}

#[test]
fn replaced_damaged_or_truncated_version_list_fails_closed() {
    let d = setup("shared-acc-lists");
    let v2 = d.join("album.sigil/lists/v2.sg1");
    let good = fs::read(&v2).expect("r");
    // Another valid list in its place (v1's): it is not the signed v2.
    fs::write(
        &v2,
        fs::read(d.join("album.sigil/lists/v1.sg1")).expect("r"),
    )
    .expect("w");
    let before = both(&d);
    fails(
        &d,
        &["vault", "restore", "album", "--version", "2", "--force"],
        "differs from the signed record",
    );
    fails(
        &d,
        &["vault", "export", "album", "-o", "out.sg1"],
        "differs from the signed record",
    );
    assert_eq!(both(&d), before, "nothing was changed");
    // A flipped bit anywhere (header, data or repair pieces): repair rebuilds the signed
    // bytes, the healed list is stored, and the version restores.
    for at in [0.02, 0.1, 0.5, 0.9] {
        let mut b = good.clone();
        let i = (b.len() as f64 * at) as usize;
        b[i] ^= 0x01;
        fs::write(&v2, &b).expect("w");
        fs::write(d.join("album/photos/a.jpg"), b"photo one\n").expect("w");
        ok(
            &d,
            &["vault", "restore", "album", "--version", "2", "--force"],
        );
        assert_eq!(
            fs::read(&v2).expect("r"),
            good,
            "flip at {at}: healed to the signed bytes"
        );
        assert_eq!(
            fs::read(d.join("album/photos/a.jpg")).expect("r"),
            b"photo two\n"
        );
    }
    // Truncated to a third: past repair, refused, and nothing is restored or rewritten.
    fs::write(&v2, &good[..good.len() / 3]).expect("w");
    fs::write(d.join("album/photos/a.jpg"), b"photo one\n").expect("w");
    let before = both(&d);
    fails(
        &d,
        &["vault", "restore", "album", "--version", "2", "--force"],
        "differs from the signed record",
    );
    assert_eq!(both(&d), before, "nothing was changed");
}

#[test]
fn file_count_edit_in_the_chart_is_refused_on_read() {
    let d = setup("shared-acc-files");
    let c = chart(&d);
    let out: String = c
        .lines()
        .map(|l| {
            if let Some(rest) = l.strip_prefix("v 2 ") {
                let mut f: Vec<&str> = rest.split(' ').collect();
                f[4] = "9";
                format!("v 2 {}\n", f.join(" "))
            } else {
                format!("{l}\n")
            }
        })
        .collect();
    fs::write(d.join("album.sigil/SHARED"), out).expect("w");
    let before = both(&d);
    fails(
        &d,
        &["vault", "restore", "album", "--version", "2", "--force"],
        "holds 2 files but the SHARED chart says 9",
    );
    assert_eq!(both(&d), before, "nothing was changed");
}

#[test]
fn limited_writer_changes_only_its_paths() {
    let d = setup("shared-acc-limit");
    ok(
        &d,
        &[
            "vault",
            "access",
            "album",
            "--limit-writer",
            "photos=bob.sgk.pub",
            "--identity",
            "alice.sgk",
        ],
    );
    fs::write(d.join("album/docs/d.txt"), b"doc by bob\n").expect("w");
    let before = both(&d);
    fails(
        &d,
        &["vault", "commit", "album", "--identity", "bob.sgk"],
        "outside your paths",
    );
    assert_eq!(both(&d), before, "nothing was changed");
    // Added outside, and permissions changed outside, are refused too.
    fs::write(d.join("album/docs/d.txt"), b"doc one\n").expect("w");
    fs::write(d.join("album/new.txt"), b"new\n").expect("w");
    fails(
        &d,
        &["vault", "commit", "album", "--identity", "bob.sgk"],
        "added",
    );
    fs::remove_file(d.join("album/new.txt")).expect("rm");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let p = d.join("album/docs/d.txt");
        // Put back the mode the file was created with: it follows the umask (0664 under
        // 002), and the product rightly refuses any other mode.
        let was = fs::metadata(&p).expect("stat").permissions().mode() & 0o7777;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).expect("chmod");
        fails(
            &d,
            &["vault", "commit", "album", "--identity", "bob.sgk"],
            "given other permissions",
        );
        fs::set_permissions(&p, fs::Permissions::from_mode(was)).expect("chmod");
    }
    fs::write(d.join("album/photos/b.jpg"), b"photo b\n").expect("w");
    ok(&d, &["vault", "commit", "album", "--identity", "bob.sgk"]);
    ok(&d, &["vault", "restore", "album", "--version", "3"]);
    ok(&d, &["vault", "versions", "album"]);
    // A second path, then taken away again: docs is outside once more.
    ok(
        &d,
        &[
            "vault",
            "access",
            "album",
            "--limit-writer",
            "docs=bob.sgk.pub",
            "--identity",
            "alice.sgk",
        ],
    );
    fs::write(d.join("album/docs/d.txt"), b"doc by bob\n").expect("w");
    ok(&d, &["vault", "commit", "album", "--identity", "bob.sgk"]);
    ok(
        &d,
        &[
            "vault",
            "access",
            "album",
            "--unlimit-writer",
            "docs=bob.sgk.pub",
            "--identity",
            "alice.sgk",
        ],
    );
    fs::write(d.join("album/docs/d.txt"), b"doc by bob again\n").expect("w");
    fails(
        &d,
        &["vault", "commit", "album", "--identity", "bob.sgk"],
        "outside your paths",
    );
    // The last path cannot be taken away (that would widen bob to everything).
    fails(
        &d,
        &[
            "vault",
            "access",
            "album",
            "--unlimit-writer",
            "photos=bob.sgk.pub",
            "--identity",
            "alice.sgk",
        ],
        "takes away the last path of a limited writer",
    );
}

#[test]
fn restore_saves_unsaved_edits_only_with_a_writer_key() {
    let d = setup("shared-acc-restore-save");
    fs::write(d.join("album/docs/d.txt"), b"unsaved\n").expect("w");
    let before = both(&d);
    fails(
        &d,
        &["vault", "restore", "album", "--version", "1"],
        "only its writers can add versions",
    );
    assert_eq!(both(&d), before, "nothing was changed");
    let t = ok(
        &d,
        &[
            "vault",
            "restore",
            "album",
            "--version",
            "1",
            "--identity",
            "bob.sgk",
        ],
    );
    assert!(t.contains("v3"), "{t}");
    let t = ok(&d, &["vault", "access", "album"]);
    assert!(t.contains("versions      3 signed by writers"), "{t}");
}
