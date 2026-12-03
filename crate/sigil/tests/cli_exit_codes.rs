//! Help, START.md, the README table and the wiki Glossary must list the same
//! exit codes the code actually uses (`sigil::recovery::EXIT_CODES_HELP`).
//! A few everyday cases pin the numbers themselves.
mod common;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn sigil(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .env_remove("SIGIL_SOFT_AUTHENTICATOR")
        .args(args)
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

fn repo_file(rel: &str) -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

const EVERY_CODE: [i32; 9] = [0, 1, 2, 3, 4, 5, 6, 7, 130];

fn lists_every_code(t: &str, where_: &str) {
    for c in EVERY_CODE {
        let ok = t.contains(&c.to_string());
        assert!(ok, "{where_} does not mention exit code {c}:\n{t}");
    }
}

#[test]
fn top_help_uses_the_code_table() {
    let d = common::scratch("exit-help");
    let t = text(&sigil(&d, &["--help"]));
    assert!(
        t.contains(sigil::recovery::EXIT_CODES_HELP),
        "--help must print EXIT_CODES_HELP verbatim:\n{t}"
    );
    lists_every_code(&t, "sigil --help");
    assert!(
        t.contains("usage error") || t.contains("a usage error"),
        "help must say exit 2 is also a usage error:\n{t}"
    );
    assert!(
        t.contains("unseal --salvage") && t.contains("32 MiB"),
        "help must name salvage (7) and the 32 MiB probe cap (6):\n{t}"
    );
}

#[test]
fn docs_list_the_same_codes() {
    let readme = repo_file("README.md");
    let start = readme
        .find("### Exit codes")
        .expect("README ### Exit codes");
    let table = &readme[start..];
    let end = table[20..]
        .find("\n### ")
        .map(|i| i + 20)
        .unwrap_or(table.len());
    let table = &table[..end];
    lists_every_code(table, "README.md Exit codes table");
    assert!(
        table.contains("usage error") || table.contains("mistyped"),
        "README table must say exit 2 is also a usage error:\n{table}"
    );
    assert!(
        table.contains("unseal --salvage") && table.contains("32 MiB"),
        "README table must name salvage and the 32 MiB cap:\n{table}"
    );

    let start_md = repo_file("docs/START.md");
    lists_every_code(&start_md, "docs/START.md");
    assert!(
        start_md.contains("mistyped command") || start_md.contains("usage"),
        "START.md must say exit 2 is also a typo or usage error"
    );
    assert!(
        start_md.contains("unseal --salvage") && start_md.contains("32 MiB"),
        "START.md must name salvage and the 32 MiB cap"
    );

    let gloss = repo_file("docs/wiki/Glossary.md");
    let row = gloss
        .lines()
        .find(|l| l.contains("Result code (exit code)"))
        .expect("Glossary Result code row");
    lists_every_code(row, "docs/wiki/Glossary.md Result code");
    assert!(
        row.contains("mistyped") || row.contains("usage") || row.contains("option"),
        "Glossary must say exit 2 is also a typo or usage error:\n{row}"
    );
    assert!(
        row.contains("unseal --salvage"),
        "Glossary must name salvage for exit 7:\n{row}"
    );
}

#[test]
fn unseal_help_names_salvage_exits() {
    let d = common::scratch("exit-unseal-help");
    let t = text(&sigil(&d, &["unseal", "--help"]));
    assert!(
        t.contains("Exit 0") && t.contains("7 ") && t.contains("2 "),
        "unseal --help must name salvage exits 0, 7 and 2:\n{t}"
    );
}

#[test]
fn a_usage_error_exits_2() {
    let d = common::scratch("exit-usage");
    fs::write(d.join("photo.jpg"), b"xx").unwrap();
    let o = sigil(&d, &["photo.jpg"]);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    let o = sigil(&d, &["--definitely-not-a-flag"]);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
}

#[test]
fn an_existing_output_exits_1() {
    let d = common::scratch("exit-exists");
    fs::write(d.join("a.txt"), b"hello").unwrap();
    let o = sigil(&d, &["seal", "a.txt", "-o", "a.sg1"]);
    assert!(o.status.success(), "{}", text(&o));
    let o = sigil(&d, &["seal", "a.txt", "-o", "a.sg1"]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    let t = text(&o);
    assert!(
        t.to_lowercase().contains("already") || t.contains("exists"),
        "{t}"
    );
}

#[test]
fn scrub_on_an_empty_folder_exits_3() {
    let d = common::scratch("exit-scrub");
    fs::create_dir(d.join("empty")).unwrap();
    let o = sigil(&d, &["doctor", "--scrub", "empty"]);
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
}

#[test]
fn untracked_vault_status_exits_1() {
    let d = common::scratch("exit-vault");
    fs::write(d.join("nosuch.txt"), b"x").unwrap();
    let o = sigil(&d, &["vault", "status", "nosuch.txt"]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    let t = text(&o);
    assert!(
        t.contains("not kept in a vault") && t.contains("sigil vault track"),
        "{t}"
    );
}
