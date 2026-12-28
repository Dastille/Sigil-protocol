//! `sigil seal DIR --exclude PATTERN` and `DIR/.sigilignore`: matching files and whole
//! folders stay out of the Tome, a matching folder is not entered, `--no-ignore-file`
//! skips the ignore file, bad patterns refuse the run, and a folder with neither
//! `--exclude` nor `.sigilignore` packs as before. Unseal restores included files
//! byte-exact.
#![cfg(unix)]
mod common;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn sigil(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run sigil")
}

fn text(o: &Output) -> (String, String) {
    (
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn ok(dir: &Path, args: &[&str]) -> (String, String) {
    let o = sigil(dir, args);
    let (out, err) = text(&o);
    assert!(o.status.success(), "{args:?}: {out}\n{err}");
    (out, err)
}

fn fails(dir: &Path, args: &[&str]) -> (String, String) {
    let o = sigil(dir, args);
    let (out, err) = text(&o);
    assert!(
        !o.status.success(),
        "expected failure {args:?}: {out}\n{err}"
    );
    (out, err)
}

fn put(root: &Path, rel: &str, body: &[u8]) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, body).unwrap();
}

fn snapshot(c: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![c.to_path_buf()];
    while let Some(p) = stack.pop() {
        for e in fs::read_dir(&p).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.insert(
                    p.strip_prefix(c).unwrap().to_path_buf(),
                    fs::read(&p).unwrap(),
                );
            }
        }
    }
    out
}

fn listed(dir: &Path, tome: &str) -> Vec<String> {
    let (out, err) = ok(dir, &["scry", "--details", tome]);
    let mut names = Vec::new();
    for line in out.lines().chain(err.lines()) {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("file  ") {
            names.push(rest.split("  ").next().unwrap_or(rest).to_string());
        }
    }
    names.sort();
    names
}

fn tree(dir: &Path) {
    let src = dir.join("src");
    put(&src, "keep.txt", b"keep-bytes");
    put(&src, "notes.tmp", b"tmp");
    put(&src, "sub/a.log", b"log");
    put(&src, "sub/b.txt", b"bee");
    put(&src, "target/out.bin", b"built");
    put(&src, "node_modules/pkg/index.js", b"js");
    put(&src, "my notes.txt", b"spaces");
    put(&src, "café.txt", "unicode".as_bytes());
}

#[test]
fn help_lists_exclude_and_no_ignore_file() {
    let dir = common::scratch("tome-excl-help");
    let (out, err) = ok(&dir, &["seal", "-h"]);
    let help = format!("{out}{err}");
    assert!(help.contains("--exclude"), "{help}");
    assert!(help.contains("--no-ignore-file"), "{help}");
    assert!(help.contains(".sigilignore"), "{help}");
}

#[test]
fn no_exclude_and_no_sigilignore_packs_as_before() {
    let dir = common::scratch("tome-excl-plain");
    tree(&dir);
    let (out, err) = ok(&dir, &["inscribe", "src", "-o", "t.sg1"]);
    assert!(out.contains("folder 8 files"), "{out}\n{err}");
    let names = listed(&dir, "t.sg1");
    assert_eq!(
        names,
        vec![
            "café.txt",
            "keep.txt",
            "my notes.txt",
            "node_modules/pkg/index.js",
            "notes.tmp",
            "sub/a.log",
            "sub/b.txt",
            "target/out.bin",
        ]
    );
}

#[test]
fn repeatable_exclude_leaves_matching_files_and_folders_out() {
    let dir = common::scratch("tome-excl-cli");
    tree(&dir);
    let (out, err) = ok(
        &dir,
        &[
            "inscribe",
            "src",
            "-o",
            "t.sg1",
            "--exclude",
            "*.tmp",
            "--exclude",
            "target/",
            "--exclude",
            "node_modules/",
        ],
    );
    assert!(
        err.contains("excluded") && err.contains("notes.tmp") && err.contains("target"),
        "{out}\n{err}"
    );
    assert!(out.contains("folder 5 files"), "{out}\n{err}");
    let names = listed(&dir, "t.sg1");
    assert_eq!(
        names,
        vec![
            "café.txt",
            "keep.txt",
            "my notes.txt",
            "sub/a.log",
            "sub/b.txt"
        ]
    );
}

#[test]
fn sigilignore_comments_blanks_crlf_and_directory_rules() {
    let dir = common::scratch("tome-excl-ignore");
    tree(&dir);
    fs::write(
        dir.join("src/.sigilignore"),
        b"# build leftovers\r\n\r\n*.tmp\r\n  \r\ntarget/\r\nnode_modules/\r\n*.log\r\n",
    )
    .unwrap();
    let (out, err) = ok(&dir, &["inscribe", "src", "-o", "t.sg1"]);
    assert!(err.contains(".sigilignore"), "{out}\n{err}");
    let names = listed(&dir, "t.sg1");
    assert_eq!(
        names,
        vec!["café.txt", "keep.txt", "my notes.txt", "sub/b.txt"]
    );
}

#[test]
fn no_ignore_file_keeps_sigilignore_patterns_from_applying() {
    let dir = common::scratch("tome-excl-noign");
    tree(&dir);
    fs::write(dir.join("src/.sigilignore"), b"*.tmp\ntarget/\n").unwrap();
    let (out, _) = ok(
        &dir,
        &["inscribe", "src", "-o", "t.sg1", "--no-ignore-file"],
    );
    assert!(out.contains("folder 8 files"), "{out}");
}

#[test]
fn exclude_still_applies_with_no_ignore_file() {
    let dir = common::scratch("tome-excl-cli-only");
    tree(&dir);
    fs::write(dir.join("src/.sigilignore"), b"keep.txt\n").unwrap();
    let (out, _) = ok(
        &dir,
        &[
            "inscribe",
            "src",
            "-o",
            "t.sg1",
            "--no-ignore-file",
            "--exclude",
            "*.tmp",
        ],
    );
    assert!(out.contains("folder 7 files"), "{out}");
    let names = listed(&dir, "t.sg1");
    assert!(names.contains(&"keep.txt".into()), "{names:?}");
    assert!(!names.iter().any(|n| n.ends_with(".tmp")), "{names:?}");
}

#[test]
fn excluded_directory_is_not_entered() {
    let dir = common::scratch("tome-excl-unread");
    tree(&dir);
    let locked = dir.join("src/target");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let o = sigil(
        &dir,
        &["inscribe", "src", "-o", "t.sg1", "--exclude", "target/"],
    );
    let (out, err) = text(&o);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(o.status.success(), "{out}\n{err}");
    let names = listed(&dir, "t.sg1");
    assert!(!names.iter().any(|n| n.starts_with("target/")), "{names:?}");
    assert!(names.contains(&"keep.txt".into()), "{names:?}");
}

#[test]
fn round_trip_unseal_is_byte_exact_for_kept_files() {
    let dir = common::scratch("tome-excl-round");
    tree(&dir);
    put(&dir.join("src"), "empty.dat", b"");
    put(&dir.join("src"), "one.bin", &[0x5a]);
    fs::write(
        dir.join("src/.sigilignore"),
        b"*.tmp\n*.log\ntarget/\nnode_modules/\n",
    )
    .unwrap();
    ok(&dir, &["inscribe", "src", "-o", "t.sg1"]);
    ok(&dir, &["unseal", "t.sg1", "-o", "out"]);
    let got = snapshot(&dir.join("out"));
    assert_eq!(
        got.get(Path::new("keep.txt")).map(Vec::as_slice),
        Some(&b"keep-bytes"[..])
    );
    assert_eq!(
        got.get(Path::new("empty.dat")).map(Vec::as_slice),
        Some(&b""[..])
    );
    assert_eq!(
        got.get(Path::new("one.bin")).map(Vec::as_slice),
        Some(&[0x5a][..])
    );
    assert_eq!(
        got.get(Path::new("café.txt")).map(Vec::as_slice),
        Some("unicode".as_bytes())
    );
    assert_eq!(
        got.get(Path::new("my notes.txt")).map(Vec::as_slice),
        Some(&b"spaces"[..])
    );
    assert_eq!(
        got.get(Path::new("sub/b.txt")).map(Vec::as_slice),
        Some(&b"bee"[..])
    );
    assert!(!got.contains_key(Path::new("notes.tmp")));
    assert!(!got.contains_key(Path::new("sub/a.log")));
    assert!(!got.contains_key(Path::new("target/out.bin")));
    assert!(!got.keys().any(|p| p.starts_with("node_modules")));
    // `.sigilignore` is a hidden file: left out of the Tome by the existing dotfile rule.
    assert!(!got.contains_key(Path::new(".sigilignore")));
}

#[test]
fn dotfiles_packs_sigilignore_unless_a_pattern_matches_it() {
    let dir = common::scratch("tome-excl-dot");
    tree(&dir);
    fs::write(dir.join("src/.sigilignore"), b"*.tmp\n").unwrap();
    ok(&dir, &["inscribe", "src", "-o", "with.sg1", "--dotfiles"]);
    let names = listed(&dir, "with.sg1");
    assert!(names.contains(&".sigilignore".into()), "{names:?}");
    ok(
        &dir,
        &[
            "inscribe",
            "src",
            "-o",
            "without.sg1",
            "--dotfiles",
            "--exclude",
            ".sigilignore",
        ],
    );
    let names = listed(&dir, "without.sg1");
    assert!(!names.contains(&".sigilignore".into()), "{names:?}");
}

#[test]
fn bad_patterns_and_unreadable_ignore_file_write_nothing() {
    let dir = common::scratch("tome-excl-bad");
    tree(&dir);
    for pat in ["", "/", "./", "!x", "[abc", "a\\"] {
        let (_, err) = fails(&dir, &["inscribe", "src", "-o", "t.sg1", "--exclude", pat]);
        assert!(
            err.contains("bad exclude pattern") || err.contains("exclude"),
            "{pat:?}: {err}"
        );
        assert!(!dir.join("t.sg1").exists(), "{pat:?}");
    }
    fs::write(dir.join("src/.sigilignore"), b"ok\n!nope\n").unwrap();
    let (_, err) = fails(&dir, &["inscribe", "src", "-o", "t.sg1"]);
    assert!(err.contains("line 2") || err.contains("!"), "{err}");
    assert!(!dir.join("t.sg1").exists());
    fs::remove_file(dir.join("src/.sigilignore")).unwrap();
    fs::create_dir(dir.join("src/.sigilignore")).unwrap();
    let (_, err) = fails(&dir, &["inscribe", "src", "-o", "t.sg1"]);
    assert!(err.contains("not a regular file"), "{err}");
    assert!(!dir.join("t.sg1").exists());
}

#[test]
fn all_files_excluded_is_the_existing_empty_folder_error() {
    let dir = common::scratch("tome-excl-empty");
    let src = dir.join("src");
    put(&src, "a.tmp", b"x");
    put(&src, "b.tmp", b"y");
    let (_, err) = fails(
        &dir,
        &["inscribe", "src", "-o", "t.sg1", "--exclude", "*.tmp"],
    );
    assert!(err.contains("folder is empty"), "{err}");
    assert!(!dir.join("t.sg1").exists());
}

#[test]
fn flags_are_folder_only_and_fail_on_skip_ignores_intentional_excludes() {
    let dir = common::scratch("tome-excl-flags");
    tree(&dir);
    put(&dir, "alone.txt", b"one");
    let (_, err) = fails(
        &dir,
        &["inscribe", "alone.txt", "-o", "f.sg1", "--exclude", "*.tmp"],
    );
    assert!(err.contains("folder"), "{err}");
    assert!(!dir.join("f.sg1").exists());
    let (_, err) = fails(
        &dir,
        &["inscribe", "alone.txt", "-o", "f.sg1", "--no-ignore-file"],
    );
    assert!(err.contains("folder"), "{err}");
    ok(
        &dir,
        &[
            "inscribe",
            "src",
            "-o",
            "t.sg1",
            "--fail-on-skip",
            "--exclude",
            "*.tmp",
            "--exclude",
            "target/",
            "--exclude",
            "node_modules/",
            "--exclude",
            "*.log",
        ],
    );
}

#[test]
fn nested_globs_starstar_and_anchored_paths() {
    let dir = common::scratch("tome-excl-glob");
    let src = dir.join("src");
    put(&src, "keep.txt", b"k");
    put(&src, "raw/a.dng", b"dng");
    put(&src, "raw/sub/b.dng", b"deep");
    put(&src, "other/raw/c.dng", b"no");
    put(&src, "cache/x", b"c");
    put(&src, "sub/cache/y", b"c2");
    put(&src, "notes.bak", b"bak");
    put(&src, "deep/notes.bak", b"bak2");
    ok(
        &dir,
        &[
            "inscribe",
            "src",
            "-o",
            "t.sg1",
            "--exclude",
            "raw/*.dng",
            "--exclude",
            "cache/",
            "--exclude",
            "**/*.bak",
        ],
    );
    let names = listed(&dir, "t.sg1");
    assert_eq!(names, vec!["keep.txt", "other/raw/c.dng", "raw/sub/b.dng"]);
}

#[test]
fn leading_dot_slash_and_backslash_in_pattern_stay_inside_the_folder() {
    let dir = common::scratch("tome-excl-path");
    let src = dir.join("src");
    put(&src, "keep.txt", b"k");
    put(&src, "drop.txt", b"d");
    // A leading `./` on the folder argument is fine. A pattern with `..` is just a
    // name matcher; it cannot walk out of the folder.
    ok(
        &dir,
        &[
            "inscribe",
            "./src",
            "-o",
            "t.sg1",
            "--exclude",
            "drop.txt",
            "--exclude",
            "../keep.txt",
        ],
    );
    let names = listed(&dir, "t.sg1");
    assert_eq!(names, vec!["keep.txt"]);
}

#[test]
fn utf8_bom_in_sigilignore_still_applies_the_first_rule() {
    let dir = common::scratch("tome-excl-bom");
    tree(&dir);
    let mut body = b"\xEF\xBB\xBF".to_vec();
    body.extend_from_slice(b"*.tmp\ntarget/\nnode_modules/\n*.log\n");
    fs::write(dir.join("src/.sigilignore"), body).unwrap();
    let (out, err) = ok(&dir, &["inscribe", "src", "-o", "t.sg1"]);
    assert!(err.contains(".sigilignore"), "{out}\n{err}");
    let names = listed(&dir, "t.sg1");
    assert_eq!(
        names,
        vec!["café.txt", "keep.txt", "my notes.txt", "sub/b.txt"]
    );
}

#[test]
fn leading_dot_slash_exclude_patterns_match() {
    let dir = common::scratch("tome-excl-dotslash");
    tree(&dir);
    let (out, err) = ok(
        &dir,
        &[
            "inscribe",
            "src",
            "-o",
            "t.sg1",
            "--exclude",
            "./notes.tmp",
            "--exclude",
            "./target/",
            "--exclude",
            "././node_modules/",
            "--exclude",
            "./sub/a.log",
        ],
    );
    assert!(
        err.contains("excluded") && err.contains("notes.tmp") && err.contains("target"),
        "{out}\n{err}"
    );
    let names = listed(&dir, "t.sg1");
    assert_eq!(
        names,
        vec!["café.txt", "keep.txt", "my notes.txt", "sub/b.txt"]
    );
}

#[test]
fn repeated_utf8_boms_are_ignored_in_sigilignore_and_cli_exclude() {
    let bom = "\u{feff}";
    let kept = vec!["café.txt", "keep.txt", "my notes.txt", "sub/b.txt"];
    for n in [2usize, 3] {
        let dir = common::scratch("tome-excl-bom-repeat");
        tree(&dir);
        let body = format!("{}*.tmp\ntarget/\nnode_modules/\n*.log\n", bom.repeat(n));
        fs::write(dir.join("src/.sigilignore"), body).unwrap();
        ok(&dir, &["inscribe", "src", "-o", "t.sg1"]);
        assert_eq!(listed(&dir, "t.sg1"), kept, "{n} BOMs");
    }
    for n in [1usize, 2, 3] {
        let dir = common::scratch("tome-excl-cli-bom");
        tree(&dir);
        let a = format!("{}*.tmp", bom.repeat(n));
        let b = format!("{}./target/", bom.repeat(n));
        let c = format!("{}node_modules/", bom.repeat(n));
        let d = format!("{}sub/a.log", bom.repeat(n));
        ok(
            &dir,
            &[
                "inscribe",
                "src",
                "-o",
                "t.sg1",
                "--exclude",
                &a,
                "--exclude",
                &b,
                "--exclude",
                &c,
                "--exclude",
                &d,
            ],
        );
        assert_eq!(listed(&dir, "t.sg1"), kept, "{n} BOMs");
    }
    // A BOM-only --exclude, or BOMs then ./, is refused as empty and writes nothing.
    let dir = common::scratch("tome-excl-cli-bom-empty");
    tree(&dir);
    for p in [bom.to_string(), bom.repeat(2), format!("{bom}{bom}./")] {
        let (_, err) = fails(&dir, &["inscribe", "src", "-o", "t.sg1", "--exclude", &p]);
        assert!(err.contains("empty pattern"), "{err}");
        assert!(!dir.join("t.sg1").exists());
    }
    let bang = format!("{bom}!x");
    let (_, err) = fails(
        &dir,
        &["inscribe", "src", "-o", "t.sg1", "--exclude", &bang],
    );
    assert!(
        err.contains("re-include") || err.contains("not supported"),
        "{err}"
    );
    assert!(!dir.join("t.sg1").exists());
}
