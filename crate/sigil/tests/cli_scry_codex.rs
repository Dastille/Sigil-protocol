//! `sigil scry` on a vault or segment-log Codex folder: exit 0, title SIGIL · Codex
//! (or SIGIL · Segment log), facts only, no "is a folder" follow-on.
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

fn run_env(d: &Path, a: &[&str], k: &str, v: &str) -> (i32, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(d)
        .env(k, v)
        .args(a)
        .output()
        .expect("run sigil");
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).to_string(),
        String::from_utf8_lossy(&o.stderr).to_string(),
    )
}

fn ok(d: &Path, a: &[&str]) {
    let (c, o, e) = run(d, a);
    assert_eq!(c, 0, "{a:?}: {o}{e}");
}

fn assert_not_folder_error(text: &str) {
    let t = text.to_ascii_lowercase();
    assert!(!t.contains("is a directory"), "{text}");
    assert!(!t.contains("os error 21"), "{text}");
    assert!(!t.contains("is a folder"), "{text}");
}

#[test]
fn scry_on_a_vault_codex_is_a_check_not_a_folder_error() {
    let d = common::scratch("scry-codex-vault");
    fs::write(d.join("notes.txt"), b"hello\n").unwrap();
    ok(&d, &["vault", "track", "notes.txt"]);

    let (c, o, e) = run(&d, &["scry", "--json", "notes.txt.sigil"]);
    assert_eq!(c, 0, "{o}{e}");
    assert!(o.contains("\"ok\":true"), "{o}");
    assert!(o.contains("\"what\":\"codex-vault\""), "{o}");
    assert!(o.contains("\"count\":1"), "{o}");
    assert_not_folder_error(&format!("{o}{e}"));

    let (c, o, e) = run_env(&d, &["scry", "notes.txt.sigil"], "SIGIL_SUMMARY", "minimal");
    assert_eq!(c, 0, "{o}{e}");
    let text = format!("{o}{e}");
    assert!(text.contains("SIGIL · Codex"), "{text}");
    assert!(text.contains("v1") || text.contains("1 version"), "{text}");
    assert!(!text.contains("run: sigil doctor"), "{text}");
    assert_not_folder_error(&text);

    let (c, o, e) = run_env(
        &d,
        &["scry", "--details", "notes.txt.sigil"],
        "SIGIL_SUMMARY",
        "card",
    );
    assert_eq!(c, 0, "{o}{e}");
    let text = format!("{o}{e}");
    assert!(
        text.contains("SIGIL · Codex") || text.contains("Codex: vault"),
        "{text}"
    );
    assert_not_folder_error(&text);

    // A generic folder is still not a Sigil.
    fs::create_dir(d.join("plain")).unwrap();
    let (c, o, e) = run(&d, &["scry", "plain"]);
    assert_ne!(c, 0, "generic folder should still fail: {o}{e}");
}

#[test]
fn scry_on_a_segment_log_codex_is_a_check() {
    let d = common::scratch("scry-codex-log");
    fs::write(d.join("a.json"), b"{\"a\":1}\n").unwrap();
    ok(&d, &["log", "init", "ev"]);
    ok(&d, &["log", "append", "ev", "a.json"]);

    // `log init ev` writes ev.sigil
    let log = if d.join("ev.sigil").is_dir() {
        "ev.sigil"
    } else if d.join("ev").is_dir() {
        "ev"
    } else {
        panic!("log dir not found in {}", d.display());
    };

    let (c, o, e) = run(&d, &["scry", "--json", log]);
    assert_eq!(c, 0, "{o}{e}");
    assert!(o.contains("\"ok\":true"), "{o}");
    assert!(o.contains("\"what\":\"codex-log\""), "{o}");
    assert!(o.contains("\"count\":1"), "{o}");
    assert_not_folder_error(&format!("{o}{e}"));

    let (c, o, e) = run_env(&d, &["scry", log], "SIGIL_SUMMARY", "minimal");
    assert_eq!(c, 0, "{o}{e}");
    let text = format!("{o}{e}");
    assert!(
        text.contains("SIGIL · Segment log") || text.contains("Codex: segment log"),
        "{text}"
    );
    assert!(!text.contains("run: sigil log verify"), "{text}");
    assert_not_folder_error(&text);
}

#[test]
fn scry_help_mentions_a_vault_codex() {
    let d = common::scratch("scry-codex-help");
    let (c, o, e) = run(&d, &["scry", "--help"]);
    assert_eq!(c, 0, "{o}{e}");
    let text = format!("{o}{e}");
    assert!(
        text.to_ascii_lowercase().contains("codex") || text.to_ascii_lowercase().contains("vault"),
        "{text}"
    );
}
