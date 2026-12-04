//! Per-file write rights in a folder vault (roadmap step 11, piece 3):
//! `sigil vault access --limit-writer PATH=KEY` / `--unlimit-writer PATH=KEY`.
//!
//! A writer with limits may commit only when nothing outside its paths was added,
//! deleted, renamed, changed or given other permissions. Every refusal leaves the Codex as
//! it was.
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

fn codex(d: &Path) -> PathBuf {
    d.join("team.sigil")
}

/// alice: owner, admin, writer. bob: writer limited to photos/ (sealed --to bob too, so
/// it reads every file). rita: unlimited writer. eve: unrelated.
fn setup(tag: &str) -> common::Scratch {
    let d = common::scratch(tag);
    for k in ["alice", "bob", "rita", "eve", "kim"] {
        ok(&d, &["keygen", "-o", &format!("{k}.sgk")]);
    }
    let t = d.join("team");
    fs::create_dir_all(t.join("photos/trip")).expect("mkdir");
    fs::create_dir_all(t.join("docs")).expect("mkdir");
    fs::create_dir_all(t.join("café")).expect("mkdir");
    fs::write(t.join("photos/a.jpg"), vec![7u8; 3000]).expect("w");
    fs::write(t.join("photos/trip/b.jpg"), vec![8u8; 3000]).expect("w");
    fs::write(t.join("docs/plan.md"), b"plan\n").expect("w");
    fs::write(t.join("notes.txt"), b"notes\n").expect("w");
    fs::write(t.join("café/menu.txt"), b"menu\n").expect("w");
    ok(
        &d,
        &[
            "vault",
            "track",
            "team",
            "--to",
            "alice.sgk.pub",
            "--to",
            "bob.sgk.pub",
            "--to",
            "rita.sgk.pub",
        ],
    );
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
            "--limit-writer",
            "photos/=bob.sgk.pub",
            "--add-writer",
            "rita.sgk.pub",
            "--identity",
            "alice.sgk",
        ],
    );
    d
}

fn bob_commit(d: &Path) -> Output {
    run(d, &["vault", "commit", "team", "--identity", "bob.sgk"])
}

/// bob's commit is refused with `want`, and nothing in the Codex changes.
fn bob_refused(d: &Path, want: &str) {
    let before = snap(&codex(d));
    let o = bob_commit(d);
    let t = text(&o);
    assert!(!o.status.success(), "should fail: {t}");
    assert!(
        t.contains(want) && t.contains("nothing was written"),
        "want {want:?}: {t}"
    );
    assert_eq!(snap(&codex(d)), before, "Codex unchanged");
}

fn reset(d: &Path) {
    ok(
        d,
        &[
            "vault",
            "restore",
            "team",
            "--identity",
            "alice.sgk",
            "--force",
        ],
    );
}

#[test]
fn limited_writer_changes_only_its_paths() {
    let d = setup("vw-inside");
    let v = ok(&d, &["vault", "access", "team"]);
    assert!(v.contains("writer only") && v.contains("photos"), "{v}");
    let j = ok(&d, &["vault", "access", "team", "--json"]);
    assert!(j.contains("\"write_limits\":[{\"path\":\"photos\""), "{j}");
    // inside: change, add, delete, rename within photos/
    fs::write(d.join("team/photos/a.jpg"), b"new").expect("w");
    fs::write(d.join("team/photos/c.jpg"), b"c").expect("w");
    fs::rename(
        d.join("team/photos/trip/b.jpg"),
        d.join("team/photos/b.jpg"),
    )
    .expect("mv");
    let o = bob_commit(&d);
    assert!(
        o.status.success() && text(&o).contains("v2"),
        "{}",
        text(&o)
    );
    // every reader still opens it
    let o = run(
        &d,
        &[
            "vault",
            "restore",
            "team",
            "--mine",
            "-o",
            "r",
            "--identity",
            "rita.sgk",
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(fs::read(d.join("r/photos/a.jpg")).expect("r"), b"new");
    reset(&d);
    // outside: modify, add, delete, rename, permissions
    fs::write(d.join("team/docs/plan.md"), b"evil\n").expect("w");
    bob_refused(&d, "docs/plan.md changed: outside your paths (photos)");
    reset(&d);
    fs::write(d.join("team/docs/new.md"), b"x").expect("w");
    bob_refused(&d, "docs/new.md added");
    reset(&d);
    fs::remove_file(d.join("team/notes.txt")).expect("rm");
    bob_refused(&d, "notes.txt deleted");
    reset(&d);
    fs::rename(d.join("team/notes.txt"), d.join("team/photos/notes.txt")).expect("mv");
    bob_refused(&d, "notes.txt deleted");
    reset(&d);
    fs::rename(d.join("team/photos/a.jpg"), d.join("team/docs/a.jpg")).expect("mv");
    bob_refused(&d, "docs/a.jpg added");
    reset(&d);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(d.join("team/notes.txt"), fs::Permissions::from_mode(0o755))
            .expect("chmod");
        bob_refused(&d, "notes.txt given other permissions");
        reset(&d);
    }
    // admins and unlimited writers are unchanged
    fs::write(d.join("team/docs/plan.md"), b"rita\n").expect("w");
    ok(&d, &["vault", "commit", "team", "--identity", "rita.sgk"]);
    fs::write(d.join("team/notes.txt"), b"alice\n").expect("w");
    ok(&d, &["vault", "commit", "team", "--identity", "alice.sgk"]);
    ok(
        &d,
        &[
            "vault",
            "restore",
            "team",
            "--version",
            "2",
            "--identity",
            "alice.sgk",
            "--force",
        ],
    );
    ok(
        &d,
        &[
            "vault",
            "restore",
            "team",
            "--identity",
            "alice.sgk",
            "--force",
        ],
    );
    assert_eq!(fs::read(d.join("team/notes.txt")).expect("r"), b"alice\n");
}

#[test]
fn path_name_tricks_are_outside() {
    let d = setup("vw-tricks");
    // a longer name with the same start, another case, a trailing slash
    fs::create_dir_all(d.join("team/photos2")).expect("mk");
    fs::write(d.join("team/photos2/x.jpg"), b"x").expect("w");
    bob_refused(&d, "photos2/x.jpg added");
    reset(&d);
    fs::create_dir_all(d.join("team/Photos")).expect("mk");
    fs::write(d.join("team/Photos/x.jpg"), b"x").expect("w");
    bob_refused(&d, "Photos/x.jpg added");
    reset(&d);
    // the same name in another Unicode form is another name
    ok(
        &d,
        &[
            "vault",
            "access",
            "team",
            "--limit-writer",
            "café=bob.sgk.pub",
            "--identity",
            "alice.sgk",
        ],
    );
    let nfd = "cafe\u{301}";
    fs::create_dir_all(d.join("team").join(nfd)).expect("mk");
    fs::write(d.join("team").join(nfd).join("menu.txt"), b"x").expect("w");
    bob_refused(&d, "menu.txt added");
    reset(&d);
    fs::write(d.join("team/café/menu.txt"), b"new menu\n").expect("w");
    let o = bob_commit(&d);
    assert!(o.status.success(), "{}", text(&o));
    // paths with .. or absolute paths are refused as limits
    for bad in ["../team/docs", "/docs", "photos/../docs"] {
        fails(
            &d,
            &[
                "vault",
                "access",
                "team",
                "--limit-writer",
                &format!("{bad}=bob.sgk.pub"),
                "--identity",
                "alice.sgk",
            ],
            "not a plain path",
        );
    }
    // links are followed: a link outside pointing into photos changes a file outside
    #[cfg(unix)]
    {
        fs::remove_file(d.join("team/docs/plan.md")).expect("rm");
        std::os::unix::fs::symlink("../photos/a.jpg", d.join("team/docs/plan.md")).expect("ln");
        bob_refused(&d, "docs/plan.md changed");
        fs::remove_file(d.join("team/docs/plan.md")).expect("rm");
        reset(&d);
        // a link inside photos to a file outside stores a copy inside photos: allowed,
        // and the file outside is untouched
        std::os::unix::fs::symlink("../docs/plan.md", d.join("team/photos/plan-link.md"))
            .expect("ln");
        let o = bob_commit(&d);
        assert!(o.status.success(), "{}", text(&o));
        fs::remove_file(d.join("team/photos/plan-link.md")).expect("rm");
        reset(&d);
    }
}

#[test]
fn widening_and_rights_changes_are_refused() {
    let d = setup("vw-widen");
    let before = snap(&codex(&d));
    let ch = |who: &str, flag: &str, spec: &str, want: &str| {
        fails(
            &d,
            &["vault", "access", "team", flag, spec, "--identity", who],
            want,
        );
    };
    // the limited writer widening itself, or another writer setting limits
    ch(
        "bob.sgk",
        "--limit-writer",
        "docs=bob.sgk.pub",
        "not an admin",
    );
    ch(
        "bob.sgk",
        "--unlimit-writer",
        "photos=bob.sgk.pub",
        "not an admin",
    );
    ch(
        "rita.sgk",
        "--limit-writer",
        "docs=bob.sgk.pub",
        "not an admin",
    );
    ch(
        "rita.sgk",
        "--limit-writer",
        "docs=rita.sgk.pub",
        "not an admin",
    );
    fails(
        &d,
        &[
            "vault",
            "access",
            "team",
            "--add-admin",
            "bob.sgk.pub",
            "--identity",
            "bob.sgk",
        ],
        "not an admin",
    );
    // the last path cannot be taken away; a path matching no file; odd keys
    ch(
        "alice.sgk",
        "--unlimit-writer",
        "photos=bob.sgk.pub",
        "last path",
    );
    ch(
        "alice.sgk",
        "--limit-writer",
        "photo=bob.sgk.pub",
        "no file in the folder is under that path",
    );
    ch(
        "alice.sgk",
        "--limit-writer",
        "docs=alice.sgk.pub",
        "an admin cannot be limited",
    );
    ch(
        "alice.sgk",
        "--limit-writer",
        "photos=bob.sgk.pub",
        "already limited to that path",
    );
    fails(
        &d,
        &[
            "vault",
            "access",
            "team",
            "--add-admin",
            "bob.sgk.pub",
            "--identity",
            "alice.sgk",
        ],
        "an admin cannot be limited",
    );
    assert_eq!(snap(&codex(&d)), before, "Codex unchanged");
    // an admin adds a second path, then takes it away again
    ok(
        &d,
        &[
            "vault",
            "access",
            "team",
            "--limit-writer",
            "docs=bob.sgk.pub",
            "--identity",
            "alice.sgk",
        ],
    );
    fs::write(d.join("team/docs/plan.md"), b"bob docs\n").expect("w");
    assert!(bob_commit(&d).status.success());
    ok(
        &d,
        &[
            "vault",
            "access",
            "team",
            "--unlimit-writer",
            "docs=bob.sgk.pub",
            "--identity",
            "alice.sgk",
        ],
    );
    fs::write(d.join("team/docs/plan.md"), b"bob again\n").expect("w");
    bob_refused(&d, "docs/plan.md changed");
    reset(&d);
    // removing the writer ends its limits with it; adding it again gives an unlimited writer
    ok(
        &d,
        &[
            "vault",
            "access",
            "team",
            "--remove",
            "bob.sgk.pub",
            "--identity",
            "alice.sgk",
        ],
    );
    fs::write(d.join("team/docs/plan.md"), b"x\n").expect("w");
    fails(
        &d,
        &["vault", "commit", "team", "--identity", "bob.sgk"],
        "not a writer",
    );
}

#[test]
fn a_limited_writer_that_cannot_read_a_file_outside_cannot_commit() {
    let d = common::scratch("vw-noread");
    for k in ["alice", "sam"] {
        ok(&d, &["keygen", "-o", &format!("{k}.sgk")]);
    }
    fs::create_dir_all(d.join("team/photos")).expect("mk");
    fs::write(d.join("team/photos/a.jpg"), b"a").expect("w");
    fs::write(d.join("team/notes.txt"), b"n").expect("w");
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
            "--add-writer",
            "sam.sgk.pub",
            "--limit-writer",
            "photos=sam.sgk.pub",
            "--identity",
            "alice.sgk",
        ],
    );
    fs::write(d.join("team/notes.txt"), b"n2").expect("w");
    ok(&d, &["vault", "commit", "team", "--identity", "alice.sgk"]);
    fs::write(d.join("team/photos/a.jpg"), b"sam").expect("w");
    let before = snap(&codex(&d));
    fails(
        &d,
        &["vault", "commit", "team", "--identity", "sam.sgk"],
        "your key cannot open it",
    );
    assert_eq!(snap(&codex(&d)), before);
}

#[test]
fn a_role_can_be_a_limited_writer() {
    let d = common::scratch("vw-role");
    for k in ["alice", "kim", "editors"] {
        ok(&d, &["keygen", "-o", &format!("{k}.sgk")]);
    }
    fs::create_dir_all(d.join("team/docs")).expect("mk");
    fs::write(d.join("team/docs/plan.md"), b"plan\n").expect("w");
    fs::write(d.join("team/notes.txt"), b"n\n").expect("w");
    ok(
        &d,
        &[
            "vault",
            "track",
            "team",
            "--to",
            "alice.sgk.pub",
            "--to",
            "editors.sgk.pub",
        ],
    );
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
            "editors.sgk.pub",
            "--limit-writer",
            "docs=editors.sgk.pub",
            "--identity",
            "alice.sgk",
        ],
    );
    // the role's secret half goes to its members only
    ok(
        &d,
        &[
            "seal",
            "editors.sgk",
            "-o",
            "editors.sgk.sg1",
            "--to",
            "kim.sgk.pub",
        ],
    );
    fs::remove_file(d.join("editors.sgk")).expect("rm");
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
    fs::write(d.join("team/docs/plan.md"), b"editors\n").expect("w");
    ok(&d, &["vault", "commit", "team", "--identity", "role.sgk"]);
    fs::write(d.join("team/notes.txt"), b"editors\n").expect("w");
    let before = snap(&codex(&d));
    fails(
        &d,
        &["vault", "commit", "team", "--identity", "role.sgk"],
        "notes.txt changed: outside your paths (docs)",
    );
    assert_eq!(snap(&codex(&d)), before);
}

fn rewrite(p: &Path, f: impl Fn(String) -> String) {
    let t = fs::read_to_string(p).expect("read");
    fs::write(p, f(t)).expect("write");
}

#[test]
fn edited_or_removed_limit_entry_is_refused() {
    let d = setup("vw-edit");
    let acc = codex(&d).join("ACCESS");
    let orig = fs::read_to_string(&acc).expect("r");
    for field in ["key", "path"] {
        rewrite(&acc, |t| {
            let mut lines: Vec<String> = t.lines().map(str::to_string).collect();
            let i = lines
                .iter()
                .position(|l| l.contains("op=limit-writer"))
                .expect("line");
            let l = &mut lines[i];
            let at = l.find(&format!(" {field}=")).expect("f") + field.len() + 2;
            let c = l.as_bytes()[at];
            l.replace_range(at..at + 1, if c == b'6' { "7" } else { "6" });
            lines.join("\n") + "\n"
        });
        for a in [
            vec!["vault", "access", "team"],
            vec![
                "vault",
                "commit",
                "team",
                "--identity",
                "bob.sgk",
                "--force",
            ],
            vec![
                "vault",
                "restore",
                "team",
                "--identity",
                "alice.sgk",
                "--force",
            ],
        ] {
            fails(&d, &a, "signature does not verify");
        }
        fs::write(&acc, &orig).expect("restore");
    }
    // bob was added by the limit entry itself: cutting the list back before it (which
    // only a pin detects) leaves bob no write right at all, never an unlimited one
    rewrite(&acc, |t| {
        t.lines()
            .filter(|l| !l.contains("op=limit-writer"))
            .map(|l| format!("{l}\n"))
            .collect()
    });
    fs::write(d.join("team/docs/plan.md"), b"evil\n").expect("w");
    fails(
        &d,
        &["vault", "commit", "team", "--identity", "bob.sgk"],
        "not a writer",
    );
    fs::write(&acc, &orig).expect("restore");
    // --add-writer with --limit-writer for the same new key: one entry for it
    let t = fs::read_to_string(&acc).expect("r");
    assert_eq!(t.matches("op=add-writer").count(), 1, "rita only: {t}");
    assert_eq!(t.matches("op=limit-writer").count(), 1, "{t}");
}

#[test]
fn truncation_wrong_key_and_older_build() {
    let d = setup("vw-trunc");
    fs::write(d.join("team/photos/a.jpg"), b"bob\n").expect("w");
    assert!(bob_commit(&d).status.success());
    let live = snap(&d.join("team"));
    // wrong key: not a writer; and it reads nothing
    fs::write(d.join("team/photos/a.jpg"), b"eve\n").expect("w");
    fails(
        &d,
        &["vault", "commit", "team", "--identity", "eve.sgk"],
        "not a writer",
    );
    reset(&d);
    let o = run(
        &d,
        &[
            "vault",
            "restore",
            "team",
            "--mine",
            "-o",
            "e",
            "--identity",
            "eve.sgk",
        ],
    );
    assert!(!o.status.success() && !d.join("e").exists(), "{}", text(&o));
    // truncated version seal: refused, live untouched
    let seal = codex(&d).join("versions/v2.sg1");
    let full = fs::read(&seal).expect("r");
    for cut in [full.len() / 2, 40] {
        fs::write(&seal, &full[..cut]).expect("w");
        let o = run(
            &d,
            &[
                "vault",
                "restore",
                "team",
                "--identity",
                "alice.sgk",
                "--force",
            ],
        );
        assert!(!o.status.success(), "{}", text(&o));
        assert_eq!(snap(&d.join("team")), live);
        let o = run(
            &d,
            &[
                "vault",
                "restore",
                "team",
                "--mine",
                "-o",
                "t",
                "--identity",
                "alice.sgk",
            ],
        );
        assert!(!o.status.success() && !d.join("t").exists(), "{}", text(&o));
    }
    fs::write(&seal, &full).expect("w");
    // An older sigil leaves ACCESS alone and writes an unsigned version and CHART: refused.
    let side = d.join("side");
    fs::create_dir_all(&side).expect("mk");
    for e in walkdir(&codex(&d)) {
        let rel = e.strip_prefix(codex(&d)).expect("rel");
        let to = side.join("team.sigil").join(rel);
        fs::create_dir_all(to.parent().expect("p")).expect("mk");
        fs::copy(&e, &to).expect("cp");
    }
    fs::remove_file(side.join("team.sigil/ACCESS")).expect("rm");
    fs::create_dir_all(side.join("team/docs")).expect("mk");
    fs::write(side.join("team/docs/plan.md"), b"older\n").expect("w");
    ok(&side, &["vault", "commit", "team"]);
    fs::copy(side.join("team.sigil/CHART"), codex(&d).join("CHART")).expect("cp");
    fs::copy(
        side.join("team.sigil/versions/v3.sg1"),
        codex(&d).join("versions/v3.sg1"),
    )
    .expect("cp");
    fails(&d, &["vault", "access", "team"], "older sigil");
    fails(
        &d,
        &[
            "vault",
            "commit",
            "team",
            "--identity",
            "bob.sgk",
            "--force",
        ],
        "older sigil",
    );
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
        "older sigil",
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

#[test]
fn single_file_vault_has_no_write_limits() {
    let d = common::scratch("vw-single");
    ok(&d, &["keygen", "-o", "a.sgk"]);
    ok(&d, &["keygen", "-o", "b.sgk"]);
    fs::write(d.join("f.txt"), b"f").expect("w");
    ok(&d, &["vault", "track", "f.txt"]);
    ok(
        &d,
        &["vault", "access", "f.txt", "--start", "--identity", "a.sgk"],
    );
    let before = fs::read(d.join("f.txt.sigil/ACCESS")).expect("r");
    fails(
        &d,
        &[
            "vault",
            "access",
            "f.txt",
            "--limit-writer",
            "f.txt=b.sgk.pub",
            "--identity",
            "a.sgk",
        ],
        "write limits are for a folder vault",
    );
    assert_eq!(fs::read(d.join("f.txt.sigil/ACCESS")).expect("r"), before);
}
