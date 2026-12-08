//! CLI: `sigil seal DIR --exclude PATTERN` / `--exclude-from FILE` leave paths out of a
//! Tome. Left-out paths are listed with their own reason, `--fail-on-skip` does not count
//! them, the restored folder holds exactly the other files byte for byte, the left-out
//! files are not in the archive, and bad patterns or pattern files refuse before writing.
#![cfg(unix)]
mod common;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::{Command, Output};

fn sigil(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .args(common::pass_via_file(args))
        .output()
        .expect("run sigil")
}

fn text(o: &Output) -> (String, String) {
    (
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

/// Contents of the file meant to be left out.
const SECRET: &[u8] = b"LEFT-OUT-7f3c9a1e-do-not-store-this";
/// Contents of a kept file.
const KEPT: &[u8] = b"KEPT-0b52d6e4-stored-in-the-tome";

fn tree(dir: &Path) {
    let src = dir.join("src");
    std::fs::create_dir_all(src.join("build/deep")).unwrap();
    std::fs::create_dir_all(src.join("photos/raw")).unwrap();
    std::fs::write(src.join("notes.txt"), KEPT).unwrap();
    std::fs::write(src.join("scratch.tmp"), SECRET).unwrap();
    std::fs::write(src.join("build/app.o"), b"object").unwrap();
    std::fs::write(src.join("build/deep/x.o"), b"deeper").unwrap();
    std::fs::write(src.join("photos/a.jpg"), vec![7u8; 5000]).unwrap();
    std::fs::write(src.join("photos/raw/a.dng"), vec![9u8; 3000]).unwrap();
}

/// Relative path -> SHA-256 of every regular file under `root`.
fn digests(root: &Path) -> BTreeMap<String, [u8; 32]> {
    fn go(root: &Path, dir: &Path, out: &mut BTreeMap<String, [u8; 32]>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                go(root, &p, out);
            } else {
                let rel = p.strip_prefix(root).unwrap().to_string_lossy().into_owned();
                out.insert(rel, Sha256::digest(std::fs::read(&p).unwrap()).into());
            }
        }
    }
    let mut out = BTreeMap::new();
    go(root, root, &mut out);
    out
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn excluded_paths_round_trip_exactly_and_are_not_stored() {
    let dir = common::scratch("tome-exclude");
    tree(&dir);
    let o = sigil(
        &dir,
        &[
            "seal",
            "src",
            "-o",
            "t.sg1",
            "--exclude",
            "build/",
            "--exclude",
            "*.tmp",
            "--exclude",
            "photos/raw/*.dng",
            "--fail-on-skip",
        ],
    );
    let (out, err) = text(&o);
    assert!(o.status.success(), "{out}\n{err}");
    assert!(
        err.contains("note: 3 paths in src are not packed into the Tome (3 excluded):"),
        "{err}"
    );
    for line in [
        "excluded       build/",
        "excluded       photos/raw/a.dng",
        "excluded       scratch.tmp",
    ] {
        assert!(err.contains(line), "missing {line:?} in:\n{err}");
    }
    assert!(
        !err.contains("WARNING") && !err.contains("--fail-on-skip"),
        "{err}"
    );
    // Only the kept files' bytes are counted in.
    let kept_bytes = KEPT.len() + 5000;
    assert!(
        out.contains(&format!("folder 2 files, {kept_bytes} bytes")),
        "{out}"
    );

    let o = sigil(&dir, &["unseal", "t.sg1", "-o", "out"]);
    let (out, err) = text(&o);
    assert!(o.status.success(), "{out}\n{err}");
    let src = digests(&dir.join("src"));
    let want: BTreeMap<_, _> = src
        .into_iter()
        .filter(|(k, _)| k == "notes.txt" || k == "photos/a.jpg")
        .collect();
    assert_eq!(want.len(), 2);
    assert_eq!(digests(&dir.join("out")), want);
    // The folder whose files were all left out by a file pattern stays as an empty folder.
    assert!(dir.join("out/photos/raw").is_dir());
    assert!(!dir.join("out/build").exists());

    // The older layout keeps member names in the clear: the left-out names are not in
    // the archive bytes at all, while a kept name is (the control).
    let o = sigil(
        &dir,
        &[
            "seal",
            "src",
            "-o",
            "v1.sg1",
            "--old-tome-layout",
            "--exclude",
            "build/",
            "--exclude",
            "*.tmp",
        ],
    );
    assert!(o.status.success(), "{:?}", text(&o));
    let bytes = std::fs::read(dir.join("v1.sg1")).unwrap();
    assert!(
        contains(&bytes, b"notes.txt"),
        "control: a kept name is visible"
    );
    for gone in [&b"scratch.tmp"[..], b"app.o", b"x.o", b"build/"] {
        assert!(
            !contains(&bytes, gone),
            "{:?} is stored",
            String::from_utf8_lossy(gone)
        );
    }

    // JSON carries the count only when patterns were given.
    let o = sigil(
        &dir,
        &["seal", "src", "-o", "j.sg1", "--json", "--exclude", "*.tmp"],
    );
    let (out, err) = text(&o);
    assert!(o.status.success(), "{out}\n{err}");
    assert!(out.contains("\"not_packed\":1,\"excluded\":1"), "{out}");
    let o = sigil(&dir, &["seal", "src", "-o", "k.sg1", "--json"]);
    let (out, _) = text(&o);
    assert!(!out.contains("\"excluded\""), "{out}");
}

#[test]
fn exclude_from_file_and_fail_on_skip_counts_only_unasked_paths() {
    let dir = common::scratch("tome-exclude-from");
    tree(&dir);
    std::fs::write(dir.join("src/.env"), b"TOKEN=1").unwrap();
    std::fs::write(dir.join("leave-out"), "# outputs\nbuild/\n\n*.tmp\n").unwrap();
    // A dotfile is still a skip the person did not ask for: refused, nothing written.
    let o = sigil(
        &dir,
        &[
            "seal",
            "src",
            "-o",
            "t.sg1",
            "--exclude-from",
            "leave-out",
            "--fail-on-skip",
        ],
    );
    let (out, err) = text(&o);
    assert_eq!(o.status.code(), Some(1), "{out}\n{err}");
    assert!(
        err.contains(
            "WARNING: 3 paths in src are not packed into the Tome (1 hidden file, 2 excluded):"
        ),
        "{err}"
    );
    assert!(
        err.contains("--fail-on-skip: 1 path in src would be left out"),
        "{err}"
    );
    assert!(!dir.join("t.sg1").exists());
    // With the dotfile packed too, only the asked-for paths are left out: written.
    let o = sigil(
        &dir,
        &[
            "seal",
            "src",
            "-o",
            "t.sg1",
            "--exclude-from",
            "leave-out",
            "--exclude",
            "raw/",
            "--dotfiles",
            "--fail-on-skip",
        ],
    );
    let (out, err) = text(&o);
    assert!(o.status.success(), "{out}\n{err}");
    assert!(out.contains("folder 3 files"), "{out}");
    let o = sigil(&dir, &["unseal", "t.sg1", "-o", "out"]);
    assert!(o.status.success());
    let names: Vec<String> = digests(&dir.join("out")).into_keys().collect();
    assert_eq!(names, [".env", "notes.txt", "photos/a.jpg"]);
}

#[test]
fn bad_patterns_and_pattern_files_refuse_before_writing() {
    let dir = common::scratch("tome-exclude-bad");
    tree(&dir);
    let cases: [(&[&str], &str); 4] = [
        (&["--exclude", "[a-"], "not closed"),
        (&["--exclude", "!keep"], "leading `!`"),
        (&["--exclude", ""], "empty pattern"),
        (&["--exclude-from", "absent.txt"], "absent.txt"),
    ];
    for (extra, want) in cases {
        let mut args = vec!["seal", "src", "-o", "t.sg1"];
        args.extend_from_slice(extra);
        let o = sigil(&dir, &args);
        let (out, err) = text(&o);
        assert!(!o.status.success(), "{extra:?}: {out}\n{err}");
        assert!(err.contains(want), "{extra:?}: {err}");
        assert!(!dir.join("t.sg1").exists(), "{extra:?}");
    }
    // An oversize pattern file is refused, not read in full.
    std::fs::write(dir.join("huge"), vec![b'#'; 256 * 1024 + 1]).unwrap();
    let o = sigil(
        &dir,
        &["seal", "src", "-o", "t.sg1", "--exclude-from", "huge"],
    );
    let (_, err) = text(&o);
    assert!(!o.status.success() && err.contains("over 256 KiB"), "{err}");
    // Every file excluded: refused.
    let o = sigil(&dir, &["seal", "src", "-o", "t.sg1", "--exclude", "*"]);
    let (_, err) = text(&o);
    assert!(
        !o.status.success() && err.contains("folder is empty"),
        "{err}"
    );
    assert!(!dir.join("t.sg1").exists());
    // Folder only.
    let o = sigil(
        &dir,
        &["seal", "src/notes.txt", "-o", "f.sg1", "--exclude", "*.tmp"],
    );
    let (_, err) = text(&o);
    assert!(
        !o.status.success() && err.contains("folder Inscribe only"),
        "{err}"
    );
    assert!(!dir.join("f.sg1").exists());
}

#[test]
fn a_tome_with_exclusions_still_fails_closed_on_damage_and_wrong_key() {
    let dir = common::scratch("tome-exclude-neg");
    tree(&dir);
    let o = sigil(
        &dir,
        &[
            "seal",
            "src",
            "-o",
            "w.sg1",
            "--pass",
            "pw-one",
            "--exclude",
            "*.tmp",
        ],
    );
    let (out, err) = text(&o);
    assert!(o.status.success(), "{out}\n{err}");
    let o = sigil(&dir, &["unseal", "w.sg1", "-o", "bad", "--pass", "pw-two"]);
    assert!(!o.status.success(), "wrong passphrase must fail");
    assert!(!dir.join("bad/notes.txt").exists());
    // Cut off: refused, nothing restored.
    let bytes = std::fs::read(dir.join("w.sg1")).unwrap();
    std::fs::write(dir.join("cut.sg1"), &bytes[..bytes.len() / 2]).unwrap();
    let o = sigil(
        &dir,
        &["unseal", "cut.sg1", "-o", "cut", "--pass", "pw-one"],
    );
    assert!(!o.status.success(), "a cut-off Tome must fail");
    assert!(!dir.join("cut/notes.txt").exists());
    // The intact one opens with exactly the kept files.
    let o = sigil(&dir, &["unseal", "w.sg1", "-o", "ok", "--pass", "pw-one"]);
    let (out, err) = text(&o);
    assert!(o.status.success(), "{out}\n{err}");
    assert!(!dir.join("ok/scratch.tmp").exists());
    assert_eq!(std::fs::read(dir.join("ok/notes.txt")).unwrap(), KEPT);
}
