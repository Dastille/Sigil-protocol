//! CLI: `sigil vault restore` on a single-file vault never throws away unsaved edits.
//! When the live file matches no saved version, the edits are saved as a new version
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
