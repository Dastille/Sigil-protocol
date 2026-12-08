//! Roadmap step 11, last access pieces: `mount --mine` (a key that opens only some files
//! sees only those), read scopes in a single-file vault, and a shortened `CHART`.
//!
//! Every refusal must exit non-zero, say why, and leave the Codex, the live files and
//! the output folder as they were. No case may ever produce wrong bytes.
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
    if root.exists() {
        walk(root, root, &mut m);
    }
    m
}

fn keys(d: &Path, names: &[&str]) {
    for k in names {
        ok(d, &["keygen", "-o", &format!("{k}.sgk")]);
    }
}

/// A folder `team`: photos/a.jpg, photos/trip/b.jpg, docs/plan.md, notes.txt.
fn team(d: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let t = d.join("team");
    fs::create_dir_all(t.join("photos/trip")).expect("mkdir");
    fs::create_dir_all(t.join("docs")).expect("mkdir");
    fs::write(t.join("photos/a.jpg"), vec![7u8; 3000]).expect("w");
    fs::write(t.join("photos/trip/b.jpg"), vec![8u8; 5000]).expect("w");
    fs::write(t.join("docs/plan.md"), b"plan\n").expect("w");
    fs::write(t.join("notes.txt"), b"notes\n").expect("w");
    snap(&t)
}

fn only(m: &BTreeMap<PathBuf, Vec<u8>>, under: &str) -> BTreeMap<PathBuf, Vec<u8>> {
    m.iter()
        .filter(|(p, _)| p.starts_with(under))
        .map(|(p, b)| (p.clone(), b.clone()))
        .collect()
}

/// A Tome `t.sg1` of `team`, sealed to alice (every file) with sam reading photos/ only.
fn for_tome(tag: &str) -> (common::Scratch, BTreeMap<PathBuf, Vec<u8>>) {
    let d = common::scratch(tag);
    keys(&d, &["alice", "sam", "eve"]);
    let live = team(&d);
    ok(
        &d,
        &[
            "seal",
            "team",
            "-o",
            "t.sg1",
            "--to",
            "alice.sgk.pub",
            "--for",
            "photos=sam.sgk.pub",
        ],
    );
    (d, live)
}

fn mine_export(d: &Path, input: &str, out: &str, key: &str, vault: bool) -> Output {
    let mut a = vec![
        "mount",
        input,
        "view",
        "--export-dir",
        out,
        "--mine",
        "--identity",
        key,
    ];
    if vault {
        a.push("--vault");
    }
    run(d, &a)
}

#[test]
fn mount_mine_shows_only_the_files_the_key_opens() {
    let (d, live) = for_tome("scopes-mine");
    let tome = fs::read(d.join("t.sg1")).expect("r");
    let o = mine_export(&d, "t.sg1", "m", "sam.sgk", false);
    let t = text(&o);
    assert_eq!(o.status.code(), Some(7), "{t}");
    assert!(
        t.contains("locked: docs/plan.md (no key for this file)"),
        "{t}"
    );
    assert!(
        t.contains("locked: notes.txt (no key for this file)"),
        "{t}"
    );
    assert!(t.contains("exported 2 files"), "{t}");
    assert!(t.contains("(2 locked)"), "{t}");
    assert_eq!(snap(&d.join("m")), only(&live, "photos"));
    assert!(
        !d.join("m/docs").exists(),
        "a folder holding only locked files is left out"
    );
    // the owner opens every file: no locked line, exit 0
    let o = mine_export(&d, "t.sg1", "own", "alice.sgk", false);
    let t = text(&o);
    assert!(o.status.success(), "{t}");
    assert!(!t.contains("locked"), "{t}");
    assert_eq!(snap(&d.join("own")), live);
    // the Tome itself is never changed
    assert_eq!(fs::read(d.join("t.sg1")).expect("r"), tome);
}

#[test]
fn mount_without_mine_still_needs_every_file_and_says_how() {
    let (d, _live) = for_tome("scopes-default");
    let t = fails(
        &d,
        &[
            "mount",
            "t.sg1",
            "view",
            "--export-dir",
            "m",
            "--identity",
            "sam.sgk",
        ],
        "Wrong passphrase or key",
    );
    assert!(
        !t.contains("hint:") && !t.contains("--mine"),
        "no how-to line: {t}"
    );
    assert!(snap(&d.join("m")).is_empty(), "nothing exported");
}

#[test]
fn mount_mine_refusals_write_nothing() {
    let (d, _live) = for_tome("scopes-mine-refuse");
    // a key outside every scope: the folder list does not open
    let o = mine_export(&d, "t.sg1", "e", "eve.sgk", false);
    assert!(!o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("Wrong passphrase or key"), "{}", text(&o));
    assert!(snap(&d.join("e")).is_empty());
    // no key at all
    fails(
        &d,
        &["mount", "t.sg1", "view", "--export-dir", "n", "--mine"],
        "--mine needs --identity",
    );
    assert!(!d.join("n").exists());
    // a writable export of part of a Tome must never become a version; no JSON form
    for extra in ["--writable", "--json"] {
        let o = run(
            &d,
            &[
                "mount",
                "t.sg1",
                "view",
                "--export-dir",
                "w",
                "--mine",
                "--identity",
                "sam.sgk",
                extra,
            ],
        );
        assert!(!o.status.success(), "{extra}: {}", text(&o));
        assert!(!d.join("w").exists(), "{extra}");
    }
    // not a Tome
    fs::write(d.join("one.txt"), b"one\n").expect("w");
    ok(
        &d,
        &["seal", "one.txt", "-o", "one.sg1", "--to", "sam.sgk.pub"],
    );
    fails(
        &d,
        &[
            "mount",
            "one.sg1",
            "view",
            "--export-dir",
            "s",
            "--mine",
            "--identity",
            "sam.sgk",
        ],
        "--mine is for a Tome or a folder vault",
    );
    assert!(!d.join("s").exists());
}

#[test]
fn mount_mine_on_damaged_or_cut_tomes_fails_closed() {
    let (d, live) = for_tome("scopes-mine-tamper");
    let good = fs::read(d.join("t.sg1")).expect("r");
    let want = only(&live, "photos");
    // cut short: refused, nothing written
    fs::write(d.join("t.sg1"), &good[..good.len() / 2]).expect("w");
    let o = mine_export(&d, "t.sg1", "cut", "sam.sgk", false);
    assert!(!o.status.success(), "{}", text(&o));
    assert!(snap(&d.join("cut")).is_empty());
    // bit flips anywhere: either refused with nothing written, or exactly sam's files
    // (repaired); never other bytes, never a locked file
    let step = (good.len() / 23).max(1);
    for (i, at) in (0..good.len()).step_by(step).enumerate() {
        let mut bad = good.clone();
        bad[at] ^= 0x40;
        fs::write(d.join("t.sg1"), &bad).expect("w");
        let out = format!("flip{i}");
        let o = mine_export(&d, "t.sg1", &out, "sam.sgk", false);
        let got = snap(&d.join(&out));
        match o.status.code() {
            Some(7) => assert_eq!(got, want, "flip at {at}: {}", text(&o)),
            _ => {
                assert!(!o.status.success(), "flip at {at}: {}", text(&o));
                assert!(got.is_empty(), "flip at {at}: wrote {:?}", got.keys());
            }
        }
    }
    fs::write(d.join("t.sg1"), &good).expect("w");
}

/// A folder vault `team` sealed to alice, write rights on, sam may read photos/, v2.
fn scoped_vault(tag: &str) -> (common::Scratch, BTreeMap<PathBuf, Vec<u8>>) {
    let d = common::scratch(tag);
    keys(&d, &["alice", "sam", "eve"]);
    team(&d);
    ok(&d, &["vault", "track", "team", "--to", "alice.sgk.pub"]);
    ok(
        &d,
        &[
            "vault",
            "access",
            "team",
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
            "team",
            "--add-reader",
            "photos=sam.sgk.pub",
            "--identity",
            "alice.sgk",
        ],
    );
    fs::write(d.join("team/notes.txt"), b"notes v2\n").expect("w");
    ok(&d, &["vault", "commit", "team", "--identity", "alice.sgk"]);
    let live = snap(&d.join("team"));
    (d, live)
}

#[test]
fn vault_mount_mine_with_a_scoped_key() {
    let (d, live) = scoped_vault("scopes-vault-mine");
    let codex = snap(&d.join("team.sigil"));
    let o = mine_export(&d, "team", "m", "sam.sgk", true);
    let t = text(&o);
    assert_eq!(o.status.code(), Some(7), "{t}");
    assert!(t.contains("locked: notes.txt"), "{t}");
    assert_eq!(snap(&d.join("m")), only(&live, "photos"));
    assert_eq!(snap(&d.join("team.sigil")), codex, "Codex unchanged");
    assert_eq!(snap(&d.join("team")), live, "live folder unchanged");
    // a forged reader entry: every reader refuses, mount included
    let acc = d.join("team.sigil/ACCESS");
    let orig = fs::read_to_string(&acc).expect("r");
    let edited = orig
        .lines()
        .map(|l| {
            if l.contains("op=add-reader") {
                let at = l.find(" path=").expect("p") + 6;
                let mut s = l.to_string();
                let c = s.as_bytes()[at];
                s.replace_range(at..at + 1, if c == b'6' { "7" } else { "6" });
                s
            } else {
                l.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(&acc, edited).expect("w");
    let t = fails(
        &d,
        &[
            "mount",
            "team",
            "view",
            "--vault",
            "--export-dir",
            "f",
            "--mine",
            "--identity",
            "sam.sgk",
        ],
        "signature does not verify",
    );
    assert!(!t.contains("exported"), "{t}");
    assert!(snap(&d.join("f")).is_empty());
}

/// A single-file vault `f.txt` sealed to alice, write rights on.
fn single(tag: &str) -> common::Scratch {
    let d = common::scratch(tag);
    keys(&d, &["alice", "sam", "eve"]);
    fs::write(d.join("f.txt"), b"one\n").expect("w");
    ok(&d, &["vault", "track", "f.txt", "--to", "alice.sgk.pub"]);
    ok(
        &d,
        &[
            "vault",
            "access",
            "f.txt",
            "--start",
            "--identity",
            "alice.sgk",
        ],
    );
    d
}

fn add_reader(d: &Path, spec: &str, who: &str) -> Output {
    run(
        d,
        &[
            "vault",
            "access",
            "f.txt",
            "--add-reader",
            spec,
            "--identity",
            who,
        ],
    )
}

fn restore(d: &Path, key: &str, version: Option<&str>) -> Output {
    let mut a = vec!["vault", "restore", "f.txt", "--identity", key, "--force"];
    if let Some(v) = version {
        a.extend(["--version", v]);
    }
    run(d, &a)
}

#[test]
fn single_file_vault_reader_round_trip() {
    let d = single("scopes-single");
    let o = add_reader(&d, "f.txt=sam.sgk.pub", "alice.sgk");
    assert!(o.status.success(), "{}", text(&o));
    let v = ok(&d, &["vault", "access", "f.txt"]);
    assert!(v.contains("reader") && v.contains("f.txt"), "{v}");
    fs::write(d.join("f.txt"), b"two\n").expect("w");
    ok(&d, &["vault", "commit", "f.txt", "--identity", "alice.sgk"]);
    // sam reads versions saved from the scope on, not before
    fs::write(d.join("f.txt"), b"scratch\n").expect("w");
    let o = restore(&d, "sam.sgk", None);
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(fs::read(d.join("f.txt")).expect("r"), b"two\n");
    let codex = snap(&d.join("f.txt.sigil"));
    for (key, v) in [("sam.sgk", Some("1")), ("eve.sgk", None)] {
        let o = restore(&d, key, v);
        assert!(!o.status.success(), "{key}: {}", text(&o));
        assert!(text(&o).contains("Wrong passphrase or key"), "{}", text(&o));
        assert_eq!(
            fs::read(d.join("f.txt")).expect("r"),
            b"two\n",
            "live unchanged"
        );
    }
    assert_eq!(
        snap(&d.join("f.txt.sigil")),
        codex,
        "Codex unchanged by reads"
    );
    // a reader cannot write
    fs::write(d.join("f.txt"), b"by sam\n").expect("w");
    fails(
        &d,
        &["vault", "commit", "f.txt", "--identity", "sam.sgk"],
        "is not a writer",
    );
    assert_eq!(snap(&d.join("f.txt.sigil")), codex);
    // removing the scope stops new versions only
    fs::write(d.join("f.txt"), b"two\n").expect("w");
    ok(
        &d,
        &[
            "vault",
            "access",
            "f.txt",
            "--remove-reader",
            "f.txt=sam.sgk.pub",
            "--identity",
            "alice.sgk",
        ],
    );
    fs::write(d.join("f.txt"), b"three\n").expect("w");
    ok(&d, &["vault", "commit", "f.txt", "--identity", "alice.sgk"]);
    let o = restore(&d, "sam.sgk", None);
    assert!(!o.status.success(), "{}", text(&o));
    assert_eq!(fs::read(d.join("f.txt")).expect("r"), b"three\n");
    let o = restore(&d, "sam.sgk", Some("2"));
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(fs::read(d.join("f.txt")).expect("r"), b"two\n");
}

#[test]
fn single_file_scope_changes_are_refused_before_anything_is_written() {
    let d = single("scopes-single-refuse");
    let codex = snap(&d.join("f.txt.sigil"));
    for (spec, who, want) in [
        (
            "other.txt=sam.sgk.pub",
            "alice.sgk",
            "a single-file vault has one path, f.txt",
        ),
        ("../f.txt=sam.sgk.pub", "alice.sgk", "not a plain path"),
        ("f.txt=sam.sgk.pub", "sam.sgk", "not an admin"),
    ] {
        let o = add_reader(&d, spec, who);
        let t = text(&o);
        assert!(!o.status.success(), "{spec}: {t}");
        assert!(t.contains(want), "{spec}: want {want:?} in {t}");
    }
    assert_eq!(snap(&d.join("f.txt.sigil")), codex, "Codex unchanged");
    // a single-file vault without owner keys cannot hold read scopes
    let e = common::scratch("scopes-single-plain");
    keys(&e, &["a", "k"]);
    fs::write(e.join("g.txt"), b"g").expect("w");
    ok(&e, &["vault", "track", "g.txt"]);
    ok(
        &e,
        &["vault", "access", "g.txt", "--start", "--identity", "a.sgk"],
    );
    fails(
        &e,
        &[
            "vault",
            "access",
            "g.txt",
            "--add-reader",
            "g.txt=k.sgk.pub",
            "--identity",
            "a.sgk",
        ],
        "sealed to its owners",
    );
}

#[test]
fn single_file_tampered_scope_is_refused() {
    let d = single("scopes-single-tamper");
    let o = add_reader(&d, "f.txt=sam.sgk.pub", "alice.sgk");
    assert!(o.status.success(), "{}", text(&o));
    fs::write(d.join("f.txt"), b"two\n").expect("w");
    ok(&d, &["vault", "commit", "f.txt", "--identity", "alice.sgk"]);
    let acc = d.join("f.txt.sigil/ACCESS");
    let orig = fs::read_to_string(&acc).expect("r");
    for field in [" key=", " path=", " sig="] {
        let edited = orig
            .lines()
            .map(|l| {
                if l.contains("op=add-reader") {
                    let at = l.find(field).expect("field") + field.len();
                    let mut s = l.to_string();
                    let c = s.as_bytes()[at];
                    s.replace_range(at..at + 1, if c == b'6' { "7" } else { "6" });
                    s
                } else {
                    l.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        fs::write(&acc, edited).expect("w");
        for a in [
            vec!["vault", "access", "f.txt"],
            vec!["vault", "status", "f.txt"],
            vec!["vault", "versions", "f.txt"],
            vec!["vault", "export", "f.txt", "-o", "x.sg1"],
            vec![
                "vault",
                "restore",
                "f.txt",
                "--identity",
                "sam.sgk",
                "--force",
            ],
        ] {
            fails(&d, &a, "ACCESS entry");
        }
        assert!(!d.join("x.sg1").exists());
        assert_eq!(fs::read(d.join("f.txt")).expect("r"), b"two\n");
    }
    // the list cut inside the scope line
    let cut = &orig[..orig.find("op=add-reader").expect("line") + 20];
    fs::write(&acc, cut).expect("w");
    fails(&d, &["vault", "access", "f.txt"], "ACCESS");
    fs::write(&acc, &orig).expect("w");
    ok(&d, &["vault", "access", "f.txt"]);
}

/// Every command that reads the vault, plus a commit, as one list.
fn readers_and_commit(name: &str) -> Vec<Vec<String>> {
    let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    vec![
        v(&["vault", "access", name]),
        v(&["vault", "status", name, "--identity", "alice.sgk"]),
        v(&["vault", "versions", name, "--identity", "alice.sgk"]),
        v(&[
            "vault",
            "export",
            name,
            "-o",
            "x.sg1",
            "--identity",
            "alice.sgk",
        ]),
        v(&[
            "vault",
            "restore",
            name,
            "--identity",
            "alice.sgk",
            "--force",
        ]),
        v(&[
            "mount",
            name,
            "view",
            "--vault",
            "--export-dir",
            "x",
            "--identity",
            "alice.sgk",
        ]),
        v(&[
            "vault",
            "commit",
            name,
            "--identity",
            "alice.sgk",
            "--force",
        ]),
    ]
}

fn without_line(t: &str, starts: &str) -> String {
    t.lines()
        .filter(|l| !l.starts_with(starts))
        .map(|l| format!("{l}\n"))
        .collect()
}

fn set_tip(t: &str, n: u32) -> String {
    t.lines()
        .map(|l| {
            if l.starts_with("tip=") {
                format!("tip={n}\n")
            } else {
                format!("{l}\n")
            }
        })
        .collect()
}

/// Commit v2 and v3, then shorten the CHART three ways; each must be refused by every
/// reader and by commit, with the Codex, the live path and the outputs unchanged.
fn shortened_chart_refused(d: &Path, name: &str, live: &Path, edit: impl Fn(&[u8])) {
    for (i, body) in ["two\n", "three\n"].iter().enumerate() {
        edit(body.as_bytes());
        let o = run(d, &["vault", "commit", name, "--identity", "alice.sgk"]);
        assert!(o.status.success(), "commit {i}: {}", text(&o));
    }
    let chart = d.join(format!("{name}.sigil/CHART"));
    let good = fs::read_to_string(&chart).expect("r");
    let tip: u32 = good
        .lines()
        .find_map(|l| l.strip_prefix("tip="))
        .and_then(|n| n.parse().ok())
        .expect("tip");
    let (top, prev) = (format!("version={tip} "), format!("version={} ", tip - 1));
    let cases = [
        (
            set_tip(&without_line(&good, &top), tip - 1),
            format!("v{tip} is signed but missing from the CHART"),
        ),
        (
            without_line(&good, &top),
            format!("v{tip} is signed but missing from the CHART"),
        ),
        (
            set_tip(&good, tip - 1),
            format!(
                "CHART tip is v{} but the newest signed version is v{tip}",
                tip - 1
            ),
        ),
        (
            without_line(&good, &prev),
            format!("v{} is signed but missing from the CHART", tip - 1),
        ),
    ];
    for (short, want) in cases {
        fs::write(&chart, &short).expect("w");
        let codex = snap(&d.join(format!("{name}.sigil")));
        let before = if live.is_dir() {
            snap(live)
        } else {
            BTreeMap::from([(PathBuf::new(), fs::read(live).expect("r"))])
        };
        for a in readers_and_commit(name) {
            let a: Vec<&str> = a.iter().map(String::as_str).collect();
            fails(d, &a, &want);
        }
        assert!(!d.join("x.sg1").exists() && snap(&d.join("x")).is_empty());
        assert_eq!(snap(&d.join(format!("{name}.sigil"))), codex, "{want}");
        let after = if live.is_dir() {
            snap(live)
        } else {
            BTreeMap::from([(PathBuf::new(), fs::read(live).expect("r"))])
        };
        assert_eq!(after, before, "live unchanged: {want}");
    }
    fs::write(&chart, &good).expect("w");
    ok(d, &["vault", "access", name]);
}

#[test]
fn shortened_chart_is_refused_folder_vault() {
    let (d, _live) = scoped_vault("scopes-short-folder");
    let p = d.join("team/notes.txt");
    shortened_chart_refused(&d, "team", &d.join("team"), |b| {
        fs::write(&p, b).expect("w")
    });
}

#[test]
fn shortened_chart_is_refused_single_file_vault() {
    let d = single("scopes-short-single");
    let p = d.join("f.txt");
    shortened_chart_refused(&d, "f.txt", &d.join("f.txt"), |b| {
        fs::write(&p, b).expect("w")
    });
}
