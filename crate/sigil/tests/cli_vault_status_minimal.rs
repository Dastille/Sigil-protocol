//! Default `vault status` names the live file, tip and drift only.
//! Full paths and digests are behind `--details`. `--json` is unchanged.
mod common;

use std::fs;
use std::path::Path;
use std::process::Command;

fn run(d: &Path, a: &[&str]) -> (i32, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(d)
        .args(a)
        .output()
        .expect("run sigil");
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).to_string(),
        String::from_utf8_lossy(&o.stderr).to_string(),
    )
}

fn ok(d: &Path, a: &[&str]) -> String {
    let (c, o, e) = run(d, a);
    assert_eq!(c, 0, "{a:?}: {o}{e}");
    format!("{o}{e}")
}

#[test]
fn default_hides_paths_and_digests_details_shows_them() {
    let d = common::scratch("vault-status-min");
    fs::write(d.join("notes.txt"), b"hello vault\n").unwrap();
    ok(&d, &["vault", "track", "notes.txt"]);

    let t = ok(&d, &["vault", "status", "notes.txt"]);
    assert!(t.contains("vault notes.txt"), "{t}");
    assert!(t.contains("tip=v1"), "{t}");
    assert!(t.contains("drift=match"), "{t}");
    assert!(!t.contains("tip_digest="), "{t}");
    assert!(!t.contains("live_digest="), "{t}");
    assert!(!t.contains("digest="), "{t}");
    let parent = d.to_string_lossy();
    assert!(
        !t.contains(parent.as_ref()),
        "default status leaked the live path {parent:?}: {t}"
    );

    let t = ok(&d, &["vault", "status", "--details", "notes.txt"]);
    assert!(t.contains("tip=v1") && t.contains("drift=match"), "{t}");
    assert!(
        t.contains("tip_digest=") && t.contains("live_digest="),
        "{t}"
    );
    assert!(
        t.contains(parent.as_ref()) || t.contains("notes.txt"),
        "{t}"
    );

    let (c, o, e) = run(&d, &["vault", "status", "--json", "notes.txt"]);
    assert_eq!(c, 0, "{o}{e}");
    assert!(
        o.contains("\"ok\":true") && o.contains("\"cmd\":\"vault status\""),
        "{o}"
    );
    assert!(
        o.contains("\"live_sha256\"") && o.contains("\"tip_sha256\""),
        "{o}"
    );
    assert!(o.contains("\"drift\":\"match\""), "{o}");
}

#[test]
fn status_help_mentions_details() {
    let d = common::scratch("vault-status-help");
    let t = ok(&d, &["vault", "status", "--help"]);
    assert!(t.contains("--details"), "{t}");
}
