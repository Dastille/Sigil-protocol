//! CLI: `sigil vault restore` never throws away unsaved edits, in a single-file or a
//! folder vault. When the live file (or folder) matches no saved version, the edits are saved as a new version
//! first and the output says so; `--force` discards them on purpose. Reproduces the
//! usability-review case (draft three, never committed, lost by `restore --version 1`).
mod common;
use std::fs;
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

fn ok(dir: &Path, args: &[&str]) -> String {
    let o = sigil(dir, args);
    let t = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(o.status.success(), "{args:?}: {t}");
    t
}

fn versions(dir: &Path, live: &str) -> usize {
    ok(dir, &["vault", "versions", live])
        .lines()
        .filter(|l| l.trim_start().starts_with('v') && l.contains(".sg1"))
        .count()
}

#[test]
fn restore_saves_unsaved_edits_first() {
    let d = common::scratch("vault-unsaved");
    fs::write(d.join("essay.txt"), b"draft one\n").expect("write");
    ok(&d, &["vault", "track", "essay.txt"]);
    fs::write(d.join("essay.txt"), b"draft two\n").expect("write");
    ok(&d, &["vault", "commit", "essay.txt"]);
    fs::write(d.join("essay.txt"), b"draft three UNSAVED WORK\n").expect("write");

    let t = ok(&d, &["vault", "restore", "--version", "1", "essay.txt"]);
    assert!(t.contains("unsaved edits: saved them first as v3"), "{t}");
    assert_eq!(fs::read(d.join("essay.txt")).expect("read"), b"draft one\n");
    assert_eq!(versions(&d, "essay.txt"), 3);

    // The saved edits come back intact.
    let t = ok(&d, &["vault", "restore", "--version", "3", "essay.txt"]);
    assert!(
        !t.contains("saved them first"),
        "live matched v1, nothing to save: {t}"
    );
    assert_eq!(
        fs::read(d.join("essay.txt")).expect("read"),
        b"draft three UNSAVED WORK\n"
    );
    assert_eq!(versions(&d, "essay.txt"), 3);
}

#[test]
fn force_discards_unsaved_edits_and_json_reports_saved_version() {
    let d = common::scratch("vault-unsaved-force");
    fs::write(d.join("n.txt"), b"one\n").expect("write");
    ok(&d, &["vault", "track", "n.txt"]);
    fs::write(d.join("n.txt"), b"scratch I do not want\n").expect("write");
    ok(&d, &["vault", "restore", "--force", "n.txt"]);
    assert_eq!(fs::read(d.join("n.txt")).expect("read"), b"one\n");
    assert_eq!(versions(&d, "n.txt"), 1);

    fs::write(d.join("n.txt"), b"keep me\n").expect("write");
    let o = sigil(&d, &["vault", "restore", "--json", "n.txt"]);
    assert!(o.status.success());
    let json = String::from_utf8_lossy(&o.stdout);
    assert!(json.contains("\"saved_first\":2"), "{json}");
    let o = sigil(&d, &["vault", "restore", "--json", "n.txt"]);
    assert!(String::from_utf8_lossy(&o.stdout).contains("\"saved_first\":null"));
}

#[test]
fn locked_vault_saves_edits_under_the_same_passphrase() {
    let d = common::scratch("vault-unsaved-locked");
    fs::write(d.join("s.txt"), b"secret one\n").expect("write");
    ok(&d, &["vault", "track", "s.txt", "--pass", "house"]);
    fs::write(d.join("s.txt"), b"secret two, unsaved\n").expect("write");
    // Without the passphrase nothing opens, so nothing is saved or restored.
    let o = sigil(&d, &["vault", "restore", "--version", "1", "s.txt"]);
    assert!(!o.status.success());
    assert_eq!(
        fs::read(d.join("s.txt")).expect("read"),
        b"secret two, unsaved\n"
    );
    let t = ok(
        &d,
        &[
            "vault",
            "restore",
            "--pass",
            "house",
            "--version",
            "1",
            "s.txt",
        ],
    );
    assert!(t.contains("saved them first as v2"), "{t}");
    assert_eq!(fs::read(d.join("s.txt")).expect("read"), b"secret one\n");
    ok(
        &d,
        &[
            "vault",
            "restore",
            "--pass",
            "house",
            "--version",
            "2",
            "s.txt",
        ],
    );
    assert_eq!(
        fs::read(d.join("s.txt")).expect("read"),
        b"secret two, unsaved\n"
    );
    // The saved version is locked like the others.
    let seal = fs::read(d.join("s.txt.sigil/versions/v2.sg1")).expect("read seal");
    assert!(!seal.windows(10).any(|w| w == b"secret two"));
}

fn tree(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut v = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(p) = stack.pop() {
        for e in fs::read_dir(&p).expect("read dir") {
            let e = e.expect("entry");
            let path = e.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let rel = path.strip_prefix(dir).expect("rel");
                v.push((
                    rel.to_string_lossy().into_owned(),
                    fs::read(&path).expect("read"),
                ));
            }
        }
    }
    v.sort();
    v
}

#[test]
fn folder_restore_saves_unsaved_edits_first() {
    let d = common::scratch("vault-unsaved-folder");
    fs::create_dir_all(d.join("notes/sub")).expect("mkdir");
    fs::write(d.join("notes/a.txt"), b"a one\n").expect("write");
    fs::write(d.join("notes/sub/b.txt"), b"b one\n").expect("write");
    ok(&d, &["vault", "track", "notes"]);
    let v1 = tree(&d.join("notes"));
    fs::write(d.join("notes/a.txt"), b"a two\n").expect("write");
    ok(&d, &["vault", "commit", "notes"]);
    // Unsaved: an edit, a new file and a deleted file.
    fs::write(d.join("notes/a.txt"), b"a three UNSAVED\n").expect("write");
    fs::write(d.join("notes/new.txt"), b"brand new\n").expect("write");
    fs::remove_file(d.join("notes/sub/b.txt")).expect("rm");
    let edits = tree(&d.join("notes"));

    let t = ok(&d, &["vault", "restore", "--version", "1", "notes"]);
    assert!(t.contains("unsaved edits: saved them first as v3"), "{t}");
    assert_eq!(tree(&d.join("notes")), v1);
    assert_eq!(versions(&d, "notes"), 3);

    let t = ok(&d, &["vault", "restore", "--version", "3", "notes"]);
    assert!(!t.contains("saved them first"), "matched v1: {t}");
    assert_eq!(tree(&d.join("notes")), edits);
    assert_eq!(versions(&d, "notes"), 3);

    // --force discards edits on purpose; no version is added.
    fs::write(d.join("notes/a.txt"), b"scratch\n").expect("write");
    let o = sigil(
        &d,
        &[
            "vault",
            "restore",
            "--json",
            "--force",
            "--version",
            "1",
            "notes",
        ],
    );
    assert!(o.status.success());
    assert!(String::from_utf8_lossy(&o.stdout).contains("\"saved_first\":null"));
    assert_eq!(tree(&d.join("notes")), v1);
    assert_eq!(versions(&d, "notes"), 3);
}

#[test]
fn locked_folder_vault_saves_edits_locked_and_only_with_the_key() {
    let d = common::scratch("vault-unsaved-folder-locked");
    fs::create_dir_all(d.join("box")).expect("mkdir");
    fs::write(d.join("box/s.txt"), b"secret one\n").expect("write");
    ok(&d, &["vault", "track", "box", "--pass", "house"]);
    fs::write(d.join("box/s.txt"), b"secret two, unsaved\n").expect("write");
    // Without the passphrase the version does not open: nothing saved, nothing restored.
    let o = sigil(&d, &["vault", "restore", "--version", "1", "box"]);
    assert!(!o.status.success());
    assert_eq!(
        fs::read(d.join("box/s.txt")).expect("read"),
        b"secret two, unsaved\n"
    );
    assert_eq!(versions(&d, "box"), 1);
    let t = ok(
        &d,
        &[
            "vault",
            "restore",
            "--pass",
            "house",
            "--version",
            "1",
            "box",
        ],
    );
    assert!(t.contains("saved them first as v2"), "{t}");
    assert_eq!(
        fs::read(d.join("box/s.txt")).expect("read"),
        b"secret one\n"
    );
    // The saved version is locked like the others.
    let seal = fs::read(d.join("box.sigil/versions/v2.sg1")).expect("read seal");
    assert!(!seal.windows(10).any(|w| w == b"secret two"));
    ok(
        &d,
        &[
            "vault",
            "restore",
            "--pass",
            "house",
            "--version",
            "2",
            "box",
        ],
    );
    assert_eq!(
        fs::read(d.join("box/s.txt")).expect("read"),
        b"secret two, unsaved\n"
    );
}

#[cfg(unix)]
#[test]
fn folder_edits_that_cannot_be_saved_block_the_restore() {
    use std::os::unix::fs::PermissionsExt;
    let d = common::scratch("vault-unsaved-folder-ro");
    fs::create_dir_all(d.join("docs")).expect("mkdir");
    fs::write(d.join("docs/a.txt"), b"one\n").expect("write");
    ok(&d, &["vault", "track", "docs"]);
    fs::write(d.join("docs/a.txt"), b"two, unsaved\n").expect("write");
    let versions_dir = d.join("docs.sigil/versions");
    let before = fs::metadata(&versions_dir).expect("meta").permissions();
    fs::set_permissions(&versions_dir, fs::Permissions::from_mode(0o500)).expect("chmod");
    let o = sigil(&d, &["vault", "restore", "--version", "1", "docs"]);
    fs::set_permissions(&versions_dir, before).expect("chmod back");
    let t = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(!o.status.success(), "{t}");
    assert!(
        t.contains("could not be saved as a new version first"),
        "{t}"
    );
    assert!(t.contains("nothing was restored"), "{t}");
    assert_eq!(
        fs::read(d.join("docs/a.txt")).expect("read"),
        b"two, unsaved\n"
    );
}
