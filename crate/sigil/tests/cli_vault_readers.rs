//! Per-file readers in a folder vault (roadmap step 11, Tier B, piece 2):
//! `sigil vault access --add-reader PATH=KEY` (read scopes in the signed list) and
//! `sigil vault restore --mine -o DIR`.
//!
//! A scoped key opens exactly the files its scopes cover in versions saved after the
//! scope was added; the rest is listed locked and never written. Every refusal leaves the
//! Codex, the live folder and the output folder as they were.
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

/// `restore --mine` that must exit 7 (some files locked).
fn partial(dir: &Path, args: &[&str]) -> String {
    let o = run(dir, args);
    assert_eq!(o.status.code(), Some(7), "{args:?}: {}", text(&o));
    text(&o)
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

fn keep(m: &BTreeMap<PathBuf, Vec<u8>>, under: &[&str]) -> BTreeMap<PathBuf, Vec<u8>> {
    m.iter()
        .filter(|(p, _)| {
            let s = p.to_string_lossy();
            under
                .iter()
                .any(|u| s == *u || s.starts_with(&format!("{u}/")))
        })
        .map(|(p, b)| (p.clone(), b.clone()))
        .collect()
}

fn codex(d: &Path) -> PathBuf {
    d.join("team.sigil")
}

/// alice: owner (sealed --to), admin and writer. bob: writer. sam, kim: readers to be
/// scoped. eve: unrelated. Folder vault `team` (v1), write rights on, then sam may read
/// photos/ and v2 is committed with that scope.
fn setup(tag: &str) -> common::Scratch {
    let d = common::scratch(tag);
    for k in ["alice", "bob", "sam", "kim", "eve"] {
        ok(&d, &["keygen", "-o", &format!("{k}.sgk")]);
    }
    let t = d.join("team");
    fs::create_dir_all(t.join("photos/trip")).expect("mkdir");
    fs::create_dir_all(t.join("docs")).expect("mkdir");
    fs::write(t.join("photos/a.jpg"), vec![7u8; 3000]).expect("w");
    fs::write(t.join("photos/trip/b.jpg"), vec![8u8; 3000]).expect("w");
    fs::write(t.join("docs/plan.md"), b"plan\n").expect("w");
    fs::write(t.join("notes.txt"), b"notes\n").expect("w");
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
            "--add-writer",
            "bob.sgk.pub",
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
            "photos/=sam.sgk.pub",
            "--identity",
            "alice.sgk",
        ],
    );
    fs::write(t.join("notes.txt"), b"notes v2\n").expect("w");
    ok(&d, &["vault", "commit", "team", "--identity", "alice.sgk"]);
    d
}

fn mine(d: &Path, key: &str, out: &str, version: Option<&str>) -> Output {
    let mut a = vec![
        "vault",
        "restore",
        "team",
        "--mine",
        "-o",
        out,
        "--identity",
        key,
    ];
    if let Some(v) = version {
        a.extend(["--version", v]);
    }
    run(d, &a)
}

#[test]
fn scoped_reader_gets_exactly_its_files() {
    let d = setup("vr-scoped");
    let live = snap(&d.join("team"));
    let before = snap(&codex(&d));
    let o = mine(&d, "sam.sgk", "sam", None);
    let t = text(&o);
    assert_eq!(o.status.code(), Some(7), "{t}");
    assert!(t.contains("locked: docs/plan.md"), "{t}");
    assert!(t.contains("locked: notes.txt"), "{t}");
    assert!(t.contains("(2 locked)"), "{t}");
    assert!(
        !t.contains("cannot be taken back"),
        "no how-it-behaves note: {t}"
    );
    assert_eq!(snap(&d.join("sam")), keep(&live, &["photos"]));
    assert!(!d.join("sam/docs").exists());
    // v1 was saved before the scope: sam reads nothing of it.
    let o = mine(&d, "sam.sgk", "sam1", Some("1"));
    assert!(!o.status.success(), "{}", text(&o));
    assert!(!d.join("sam1").exists());
    // the owner: everything, exit 0; plain restore unchanged.
    let o = mine(&d, "alice.sgk", "own", None);
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(snap(&d.join("own")), live);
    ok(&d, &["vault", "restore", "team", "--identity", "alice.sgk"]);
    assert_eq!(snap(&d.join("team")), live, "live folder unchanged");
    assert_eq!(snap(&codex(&d)), before, "Codex unchanged by reads");
    // plain restore with sam's key: refused, live untouched.
    fails(
        &d,
        &["vault", "restore", "team", "--identity", "sam.sgk"],
        "Wrong passphrase or key",
    );
    assert_eq!(snap(&d.join("team")), live);
    // the view lists the scope.
    let v = ok(&d, &["vault", "access", "team"]);
    assert!(v.contains("reader") && v.contains("photos"), "{v}");
    let j = ok(&d, &["vault", "access", "team", "--json"]);
    assert!(j.contains("\"readers\":[{\"path\":\"photos\""), "{j}");
}

#[test]
fn role_as_named_group_in_a_vault() {
    let d = setup("vr-role");
    let live_before = snap(&d.join("team"));
    ok(&d, &["keygen", "-o", "editors.sgk"]);
    ok(
        &d,
        &[
            "seal",
            "editors.sgk",
            "-o",
            "editors.sgk.sg1",
            "--to",
            "kim.sgk.pub",
            "--to",
            "sam.sgk.pub",
        ],
    );
    ok(
        &d,
        &[
            "vault",
            "access",
            "team",
            "--add-reader",
            "docs=editors.sgk.pub",
            "--identity",
            "alice.sgk",
        ],
    );
    fs::remove_file(d.join("editors.sgk")).expect("rm");
    fs::write(d.join("team/docs/plan.md"), b"plan v3\n").expect("w");
    ok(&d, &["vault", "commit", "team", "--identity", "bob.sgk"]);
    let live = snap(&d.join("team"));
    assert_ne!(live, live_before);
    ok(
        &d,
        &[
            "unseal",
            "editors.sgk.sg1",
            "-o",
            "role.sgk",
            "--identity",
            "kim.sgk",
        ],
    );
    partial(
        &d,
        &[
            "vault",
            "restore",
            "team",
            "--mine",
            "-o",
            "k",
            "--identity",
            "role.sgk",
        ],
    );
    assert_eq!(snap(&d.join("k")), keep(&live, &["docs"]));
    // sam holds both its own key and the role key: photos and docs.
    partial(
        &d,
        &[
            "vault",
            "restore",
            "team",
            "--mine",
            "-o",
            "s",
            "--identity",
            "sam.sgk",
            "--identity",
            "role.sgk",
        ],
    );
    assert_eq!(snap(&d.join("s")), keep(&live, &["photos", "docs"]));
}

#[test]
fn removed_scope_stops_new_versions_only() {
    let d = setup("vr-remove");
    ok(
        &d,
        &[
            "vault",
            "access",
            "team",
            "--remove-reader",
            "photos=sam.sgk.pub",
            "--identity",
            "alice.sgk",
        ],
    );
    fs::write(d.join("team/notes.txt"), b"notes v3\n").expect("w");
    ok(&d, &["vault", "commit", "team", "--identity", "alice.sgk"]);
    let o = mine(&d, "sam.sgk", "s3", None);
    assert!(!o.status.success(), "{}", text(&o));
    assert!(!d.join("s3").exists());
    // v2, saved while the scope was in force, still opens for sam (it may have a copy).
    let o = mine(&d, "sam.sgk", "s2", Some("2"));
    assert_eq!(o.status.code(), Some(7), "{}", text(&o));
    assert!(d.join("s2/photos/a.jpg").is_file());
    // removing a scope that is not there is refused.
    fails(
        &d,
        &[
            "vault",
            "access",
            "team",
            "--remove-reader",
            "photos=sam.sgk.pub",
            "--identity",
            "alice.sgk",
        ],
        "does not read that path",
    );
}

#[test]
fn scope_changes_are_refused_before_anything_is_written() {
    let d = setup("vr-refuse");
    let before = snap(&codex(&d));
    let add = |who: &str, spec: &str| {
        vec![
            "vault".to_string(),
            "access".into(),
            "team".into(),
            "--add-reader".into(),
            spec.into(),
            "--identity".into(),
            who.into(),
        ]
    };
    let run_s = |a: Vec<String>, want: &str| {
        let v: Vec<&str> = a.iter().map(String::as_str).collect();
        fails(&d, &v, want);
    };
    // a reader adding itself, or a writer that is not an admin.
    run_s(add("sam.sgk", "docs=sam.sgk.pub"), "not an admin");
    run_s(add("bob.sgk", "docs=bob.sgk.pub"), "not an admin");
    // a scope for a path that matches no file, or not a plain path.
    run_s(
        add("alice.sgk", "doc=kim.sgk.pub"),
        "no file in the folder is under that path",
    );
    run_s(
        add("alice.sgk", "../team/docs=kim.sgk.pub"),
        "not a plain path",
    );
    run_s(add("alice.sgk", "docs"), "--for needs PATH=KEY");
    // the same scope twice.
    run_s(
        add("alice.sgk", "photos=sam.sgk.pub"),
        "already reads that path",
    );
    assert_eq!(snap(&codex(&d)), before, "Codex unchanged");
    // a vault without write rights, a vault without owner keys, a single-file vault.
    let e = common::scratch("vr-refuse-2");
    ok(&e, &["keygen", "-o", "a.sgk"]);
    ok(&e, &["keygen", "-o", "k.sgk"]);
    fs::create_dir_all(e.join("p")).expect("mk");
    fs::write(e.join("p/x.txt"), b"x").expect("w");
    ok(&e, &["vault", "track", "p"]);
    let a = [
        "vault",
        "access",
        "p",
        "--add-reader",
        "x.txt=k.sgk.pub",
        "--identity",
        "a.sgk",
    ];
    fails(&e, &a, "no write rights yet");
    ok(
        &e,
        &["vault", "access", "p", "--start", "--identity", "a.sgk"],
    );
    fails(&e, &a, "sealed to its owners");
    fs::write(e.join("f.txt"), b"f").expect("w");
    ok(&e, &["vault", "track", "f.txt", "--to", "a.sgk.pub"]);
    ok(
        &e,
        &["vault", "access", "f.txt", "--start", "--identity", "a.sgk"],
    );
    // a single-file vault takes a scope on its own name only (see cli_access_scopes.rs)
    fails(
        &e,
        &[
            "vault",
            "access",
            "f.txt",
            "--add-reader",
            "g.txt=k.sgk.pub",
            "--identity",
            "a.sgk",
        ],
        "a single-file vault has one path",
    );
    fails(
        &e,
        &[
            "vault",
            "restore",
            "f.txt",
            "--mine",
            "-o",
            "o",
            "--identity",
            "a.sgk",
        ],
        "folder vault",
    );
    assert!(!e.join("o").exists());
}

#[test]
fn a_scoped_file_deleted_later_gives_nothing() {
    let d = setup("vr-deleted");
    ok(
        &d,
        &[
            "vault",
            "access",
            "team",
            "--add-reader",
            "notes.txt=kim.sgk.pub",
            "--identity",
            "alice.sgk",
        ],
    );
    fs::remove_file(d.join("team/notes.txt")).expect("rm");
    ok(&d, &["vault", "commit", "team", "--identity", "alice.sgk"]);
    let o = mine(&d, "kim.sgk", "k", None);
    assert!(!o.status.success(), "{}", text(&o));
    assert!(!d.join("k").exists());
}

fn rewrite(p: &Path, f: impl Fn(String) -> String) {
    let t = fs::read_to_string(p).expect("read");
    fs::write(p, f(t)).expect("write");
}

/// Every read and write of the vault refuses; nothing is written.
fn all_refuse(d: &Path, want: &str) {
    fails(d, &["vault", "access", "team"], want);
    let o = mine(d, "sam.sgk", "x", None);
    assert!(
        !o.status.success() && text(&o).contains(want),
        "{}",
        text(&o)
    );
    assert!(!d.join("x").exists());
    fails(
        d,
        &[
            "vault",
            "restore",
            "team",
            "--identity",
            "alice.sgk",
            "--force",
        ],
        want,
    );
    fs::write(d.join("team/notes.txt"), b"edit\n").expect("w");
    fails(
        d,
        &["vault", "commit", "team", "--identity", "alice.sgk"],
        want,
    );
}

#[test]
fn edited_scope_entry_is_refused() {
    let d = setup("vr-edit");
    let acc = codex(&d).join("ACCESS");
    // change one digit of the scope's key, then of its path.
    for field in ["key", "path"] {
        let orig = fs::read_to_string(&acc).expect("r");
        rewrite(&acc, |t| {
            let mut lines: Vec<String> = t.lines().map(str::to_string).collect();
            let i = lines
                .iter()
                .position(|l| l.contains("op=add-reader"))
                .expect("line");
            let l = &mut lines[i];
            let at = l.find(&format!(" {field}=")).expect("f") + field.len() + 2;
            let c = l.as_bytes()[at];
            l.replace_range(at..at + 1, if c == b'6' { "7" } else { "6" });
            lines.join("\n") + "\n"
        });
        all_refuse(&d, "signature does not verify");
        fs::write(&acc, orig).expect("restore");
        fs::write(d.join("team/notes.txt"), b"notes v2\n").expect("w");
    }
}

#[test]
fn a_reader_cannot_add_itself_by_editing_the_list() {
    let d = setup("vr-self");
    // sam copies the scope line, puts its own key on docs and signs with its own key:
    // the signer is not an admin; an unsigned copy does not verify.
    let acc = codex(&d).join("ACCESS");
    let t = fs::read_to_string(&acc).expect("r");
    let line = t
        .lines()
        .find(|l| l.contains("op=add-reader"))
        .expect("line");
    let docs_hex = "646f6373"; // "docs"
    let photos_hex = "70686f746f73";
    let forged = line.replace(photos_hex, docs_hex);
    let n = t.lines().filter(|l| l.contains("entry=")).count();
    let num = |l: &str| {
        let at = l.find("entry=").expect("entry") + 6;
        let end = l[at..].find(' ').map_or(l.len(), |e| at + e);
        l[at..end].to_string()
    };
    let forged = forged.replacen(
        &format!("entry={}", num(line)),
        &format!("entry={}", n + 1),
        1,
    );
    fs::write(&acc, format!("{t}{forged}\n")).expect("w");
    all_refuse(&d, "does not follow the entry before it");
}

#[test]
fn older_sigil_commit_is_refused_by_restore_mine() {
    let d = setup("vr-older");
    // An older sigil leaves ACCESS alone and writes an unsigned version and CHART.
    let side = d.join("side");
    fs::create_dir_all(&side).expect("mk");
    for e in walkdir(&codex(&d)) {
        let rel = e.strip_prefix(codex(&d)).expect("rel");
        let to = side.join("team.sigil").join(rel);
        fs::create_dir_all(to.parent().expect("p")).expect("mk");
        fs::copy(&e, &to).expect("cp");
    }
    fs::remove_file(side.join("team.sigil/ACCESS")).expect("rm");
    fs::create_dir_all(side.join("team")).expect("mk");
    fs::write(side.join("team/notes.txt"), b"older\n").expect("w");
    ok(&side, &["vault", "commit", "team"]);
    fs::copy(side.join("team.sigil/CHART"), codex(&d).join("CHART")).expect("cp");
    fs::copy(
        side.join("team.sigil/versions/v3.sg1"),
        codex(&d).join("versions/v3.sg1"),
    )
    .expect("cp");
    let o = mine(&d, "alice.sgk", "x", None);
    assert!(
        !o.status.success() && text(&o).contains("older sigil"),
        "{}",
        text(&o)
    );
    assert!(!d.join("x").exists());
    let o = mine(&d, "sam.sgk", "y", Some("2"));
    assert!(
        !o.status.success() && text(&o).contains("older sigil"),
        "{}",
        text(&o)
    );
}

fn walkdir(d: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in fs::read_dir(d).expect("rd") {
        let p = e.expect("e").path();
        if p.is_dir() {
            out.extend(walkdir(&p));
        } else {
            out.push(p);
        }
    }
    out
}

/// Swapped files: the version seal replaced by a Tome of the same folder with two files'
/// contents exchanged (sealed to the same keys). Signed vault: the seal file is not the one
/// signed. Vault without write rights: plain restore checks the tree against the CHART.
#[test]
fn swapped_files_are_refused() {
    let d = setup("vr-swap");
    let live = snap(&d.join("team"));
    let sw = d.join("sw");
    fs::create_dir_all(sw.join("photos/trip")).expect("mk");
    fs::create_dir_all(sw.join("docs")).expect("mk");
    fs::copy(d.join("team/photos/a.jpg"), sw.join("docs/plan.md")).expect("cp");
    fs::copy(d.join("team/docs/plan.md"), sw.join("photos/a.jpg")).expect("cp");
    fs::copy(
        d.join("team/photos/trip/b.jpg"),
        sw.join("photos/trip/b.jpg"),
    )
    .expect("cp");
    fs::copy(d.join("team/notes.txt"), sw.join("notes.txt")).expect("cp");
    ok(
        &d,
        &[
            "seal",
            "sw",
            "-o",
            "sw.sg1",
            "--to",
            "alice.sgk.pub",
            "--for",
            "photos=sam.sgk.pub",
        ],
    );
    fs::copy(d.join("sw.sg1"), codex(&d).join("versions/v2.sg1")).expect("cp");
    for key in ["sam.sgk", "alice.sgk"] {
        let o = mine(&d, key, "x", None);
        assert!(
            !o.status.success() && text(&o).contains("not the one its writer signed"),
            "{}",
            text(&o)
        );
        assert!(!d.join("x").exists());
    }
    fails(
        &d,
        &[
            "vault",
            "restore",
            "team",
            "--identity",
            "alice.sgk",
            "--force",
        ],
        "does not match",
    );
    assert_eq!(snap(&d.join("team")), live);
    // Without write rights: plain vault restore compares the tree with the CHART.
    let e = common::scratch("vr-swap-2");
    ok(&e, &["keygen", "-o", "a.sgk"]);
    fs::create_dir_all(e.join("p")).expect("mk");
    fs::write(e.join("p/x.txt"), b"xx").expect("w");
    fs::write(e.join("p/y.txt"), b"yy").expect("w");
    ok(&e, &["vault", "track", "p", "--to", "a.sgk.pub"]);
    fs::create_dir_all(e.join("q")).expect("mk");
    fs::write(e.join("q/x.txt"), b"yy").expect("w");
    fs::write(e.join("q/y.txt"), b"xx").expect("w");
    ok(&e, &["seal", "q", "-o", "q.sg1", "--to", "a.sgk.pub"]);
    fs::copy(e.join("q.sg1"), e.join("p.sigil/versions/v1.sg1")).expect("cp");
    fs::write(e.join("p/x.txt"), b"edited").expect("w");
    fails(
        &e,
        &["vault", "restore", "p", "--identity", "a.sgk", "--force"],
        "does not match",
    );
    assert_eq!(fs::read(e.join("p/x.txt")).expect("r"), b"edited");
}

#[test]
fn wrong_key_and_truncation_write_nothing() {
    let d = setup("vr-trunc");
    let live = snap(&d.join("team"));
    let o = mine(&d, "eve.sgk", "e", None);
    assert!(
        !o.status.success() && text(&o).contains("Wrong passphrase or key"),
        "{}",
        text(&o)
    );
    assert!(!d.join("e").exists());
    let seal = codex(&d).join("versions/v2.sg1");
    let full = fs::read(&seal).expect("r");
    for (i, cut) in [full.len() / 2, 50, full.len() - 3].into_iter().enumerate() {
        fs::write(&seal, &full[..cut]).expect("w");
        let out = format!("t{i}");
        let o = mine(&d, "sam.sgk", &out, None);
        let got = snap(&d.join(&out));
        if o.status.code() == Some(7) {
            assert_eq!(got, keep(&live, &["photos"]), "{}", text(&o));
        } else {
            assert!(!o.status.success());
            assert!(got.is_empty(), "cut {cut}: wrote {:?}", got.keys());
        }
    }
    fs::write(&seal, &full).expect("w");
}
