//! Access gaps closed (roadmap step 11, piece 4): `vault export`, `mount --vault`,
//! `vault status` and `vault versions` run the write-limit check of `vault restore`
//! (keys with `--identity`), and commands that would drop signed versions stay refused in
//! a vault with write rights, before anything is written.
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

/// alice: owner and admin. bob: writer limited to photos/ (an owner key too). sam: reads
/// photos/ only. v2 by alice (after the scopes), v3 by bob (photos only).
fn setup(tag: &str) -> common::Scratch {
    let d = common::scratch(tag);
    for k in ["alice", "bob", "sam", "eve"] {
        ok(&d, &["keygen", "-o", &format!("{k}.sgk")]);
    }
    let t = d.join("team");
    fs::create_dir_all(t.join("photos")).expect("mkdir");
    fs::create_dir_all(t.join("docs")).expect("mkdir");
    fs::write(t.join("photos/a.jpg"), vec![7u8; 3000]).expect("w");
    fs::write(t.join("docs/plan.md"), b"plan\n").expect("w");
    fs::write(t.join("notes.txt"), b"notes\n").expect("w");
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
            "--limit-writer",
            "photos=bob.sgk.pub",
            "--add-reader",
            "photos=sam.sgk.pub",
            "--identity",
            "alice.sgk",
        ],
    );
    fs::write(t.join("notes.txt"), b"notes v2\n").expect("w");
    ok(&d, &["vault", "commit", "team", "--identity", "alice.sgk"]);
    fs::write(t.join("photos/a.jpg"), b"bob\n").expect("w");
    ok(&d, &["vault", "commit", "team", "--identity", "bob.sgk"]);
    d
}

#[test]
fn checks_need_a_key_and_refuse_without_one() {
    let d = setup("vg-nokey");
    let before = snap(&codex(&d));
    for a in [
        vec!["vault", "status", "team"],
        vec!["vault", "versions", "team"],
        vec!["vault", "export", "team", "-o", "x.sg1"],
        vec!["mount", "team", "view", "--vault", "--export-dir", "x"],
    ] {
        fails(&d, &a, "add --identity");
    }
    fails(
        &d,
        &["vault", "export", "team", "-o", "x.sg1"],
        "nothing was written",
    );
    fails(
        &d,
        &["mount", "team", "view", "--vault", "--export-dir", "x"],
        "nothing was mounted",
    );
    assert!(!d.join("x.sg1").exists() && !d.join("x").exists());
    // a key that reads nothing of the vault cannot check it either
    fails(
        &d,
        &[
            "vault",
            "export",
            "team",
            "-o",
            "x.sg1",
            "--identity",
            "eve.sgk",
        ],
        "cannot be checked with the keys given",
    );
    assert!(!d.join("x.sg1").exists());
    assert_eq!(snap(&codex(&d)), before);
}

#[test]
fn checks_pass_with_a_key() {
    let d = setup("vg-key");
    let st = ok(&d, &["vault", "status", "team", "--identity", "alice.sgk"]);
    assert!(st.contains("v3"), "{st}");
    let v = ok(
        &d,
        &["vault", "versions", "team", "--identity", "alice.sgk"],
    );
    assert!(v.contains("v3"), "{v}");
    ok(
        &d,
        &[
            "vault",
            "export",
            "team",
            "-o",
            "v3.sg1",
            "--identity",
            "alice.sgk",
        ],
    );
    ok(
        &d,
        &["vault", "export", "team", "--version", "1", "-o", "v1.sg1"],
    );
    ok(
        &d,
        &[
            "mount",
            "team",
            "view",
            "--vault",
            "--export-dir",
            "m",
            "--identity",
            "alice.sgk",
        ],
    );
    assert_eq!(fs::read(d.join("m/photos/a.jpg")).expect("r"), b"bob\n");
    // the exported copy opens without the vault
    ok(
        &d,
        &["unseal", "v3.sg1", "-o", "u", "--identity", "alice.sgk"],
    );
    assert_eq!(fs::read(d.join("u/docs/plan.md")).expect("r"), b"plan\n");
}

#[test]
fn a_key_for_some_files_checks_and_exports_them() {
    let d = setup("vg-mine");
    // sam opens photos/ only: the files outside bob's paths are locked for it on both
    // sides, so they do not stop it; the export is the sealed version as it is
    ok(&d, &["vault", "status", "team", "--identity", "sam.sgk"]);
    ok(
        &d,
        &[
            "vault",
            "export",
            "team",
            "-o",
            "s.sg1",
            "--identity",
            "sam.sgk",
        ],
    );
    let o = run(
        &d,
        &[
            "unseal",
            "s.sg1",
            "--mine",
            "-o",
            "s",
            "--identity",
            "sam.sgk",
        ],
    );
    assert_eq!(o.status.code(), Some(7), "{}", text(&o));
    assert_eq!(fs::read(d.join("s/photos/a.jpg")).expect("r"), b"bob\n");
    assert!(!d.join("s/docs").exists());
    // mount without --mine needs a key that opens every file (--mine: cli_access_scopes.rs)
    let o = run(
        &d,
        &[
            "mount",
            "team",
            "view",
            "--vault",
            "--export-dir",
            "m",
            "--identity",
            "sam.sgk",
        ],
    );
    assert!(!o.status.success(), "{}", text(&o));
    assert!(snap(&d.join("m")).is_empty(), "nothing exported");
}

#[test]
fn vaults_without_limits_need_no_key() {
    let d = common::scratch("vg-plain");
    ok(&d, &["keygen", "-o", "a.sgk"]);
    fs::create_dir_all(d.join("p")).expect("mk");
    fs::write(d.join("p/x.txt"), b"x").expect("w");
    ok(&d, &["vault", "track", "p", "--to", "a.sgk.pub"]);
    ok(
        &d,
        &["vault", "access", "p", "--start", "--identity", "a.sgk"],
    );
    fs::write(d.join("p/x.txt"), b"y").expect("w");
    ok(&d, &["vault", "commit", "p", "--identity", "a.sgk"]);
    ok(&d, &["vault", "status", "p"]);
    ok(&d, &["vault", "versions", "p"]);
    ok(&d, &["vault", "export", "p", "-o", "p.sg1"]);
}

#[test]
fn tampered_list_or_seal_is_refused_by_the_new_checks() {
    let d = setup("vg-tamper");
    let acc = codex(&d).join("ACCESS");
    let orig = fs::read_to_string(&acc).expect("r");
    let edited = {
        let mut lines: Vec<String> = orig.lines().map(str::to_string).collect();
        let i = lines
            .iter()
            .position(|l| l.contains("op=limit-writer"))
            .expect("line");
        let l = &mut lines[i];
        let at = l.find(" path=").expect("p") + 6;
        let c = l.as_bytes()[at];
        l.replace_range(at..at + 1, if c == b'6' { "7" } else { "6" });
        lines.join("\n") + "\n"
    };
    fs::write(&acc, edited).expect("w");
    for a in [
        vec!["vault", "status", "team", "--identity", "alice.sgk"],
        vec!["vault", "versions", "team", "--identity", "alice.sgk"],
        vec![
            "vault",
            "export",
            "team",
            "-o",
            "x.sg1",
            "--identity",
            "alice.sgk",
        ],
        vec![
            "mount",
            "team",
            "view",
            "--vault",
            "--export-dir",
            "x",
            "--identity",
            "alice.sgk",
        ],
    ] {
        fails(&d, &a, "signature does not verify");
    }
    fs::write(&acc, &orig).expect("w");
    // bob's version cut short: the check cannot open it
    let seal = codex(&d).join("versions/v3.sg1");
    let full = fs::read(&seal).expect("r");
    fs::write(&seal, &full[..full.len() / 2]).expect("w");
    for a in [
        vec![
            "vault",
            "export",
            "team",
            "-o",
            "x.sg1",
            "--identity",
            "alice.sgk",
        ],
        vec![
            "mount",
            "team",
            "view",
            "--vault",
            "--export-dir",
            "x",
            "--identity",
            "alice.sgk",
        ],
    ] {
        let o = run(&d, &a);
        assert!(!o.status.success(), "{a:?}: {}", text(&o));
    }
    assert!(!d.join("x.sg1").exists() && snap(&d.join("x")).is_empty());
}

#[test]
fn dropping_signed_versions_stays_refused() {
    let d = setup("vg-drop");
    let before = snap(&codex(&d));
    let want = "readers check every signed version, so none can be dropped";
    fails(
        &d,
        &["vault", "prune", "team", "--keep", "1", "--force-drop"],
        want,
    );
    fails(
        &d,
        &["vault", "remove", "team", "--version", "1", "--force-drop"],
        want,
    );
    fails(
        &d,
        &["vault", "retention", "team", "--light", "--keep", "1"],
        want,
    );
    fs::write(d.join("team/notes.txt"), b"keep\n").expect("w");
    fails(
        &d,
        &[
            "vault",
            "commit",
            "team",
            "--keep",
            "1",
            "--force-drop",
            "--identity",
            "alice.sgk",
        ],
        want,
    );
    // the same through a writable export
    ok(
        &d,
        &[
            "mount",
            "team",
            "view",
            "--vault",
            "--export-dir",
            "dirty",
            "--writable",
            "--identity",
            "alice.sgk",
        ],
    );
    fs::write(d.join("dirty/notes.txt"), b"dirty\n").expect("w");
    fails(
        &d,
        &[
            "vault",
            "commit",
            "--from-export",
            "dirty",
            "--keep",
            "1",
            "--force-drop",
            "--identity",
            "alice.sgk",
        ],
        want,
    );
    assert_eq!(snap(&codex(&d)), before, "Codex unchanged");
}

#[cfg(unix)]
#[test]
fn a_passphrase_vault_is_checked_with_pass_file() {
    use std::os::unix::fs::PermissionsExt;
    let d = common::scratch("vg-pass");
    ok(&d, &["keygen", "-o", "a.sgk"]);
    ok(&d, &["keygen", "-o", "b.sgk"]);
    fs::write(d.join("pw"), b"correct horse battery\n").expect("w");
    fs::set_permissions(d.join("pw"), fs::Permissions::from_mode(0o600)).expect("chmod");
    fs::create_dir_all(d.join("p/photos")).expect("mk");
    fs::write(d.join("p/photos/a.jpg"), b"a").expect("w");
    fs::write(d.join("p/notes.txt"), b"n").expect("w");
    ok(&d, &["vault", "track", "p", "--pass-file", "pw"]);
    ok(
        &d,
        &["vault", "access", "p", "--start", "--identity", "a.sgk"],
    );
    ok(
        &d,
        &[
            "vault",
            "access",
            "p",
            "--limit-writer",
            "photos=b.sgk.pub",
            "--identity",
            "a.sgk",
        ],
    );
    fs::write(d.join("p/photos/a.jpg"), b"b").expect("w");
    ok(
        &d,
        &[
            "vault",
            "commit",
            "p",
            "--pass-file",
            "pw",
            "--identity",
            "b.sgk",
        ],
    );
    fails(&d, &["vault", "status", "p"], "add --identity");
    ok(&d, &["vault", "status", "p", "--pass-file", "pw"]);
    ok(&d, &["vault", "versions", "p", "--pass-file", "pw"]);
}

#[test]
fn a_refused_export_removes_the_files_it_wrote() {
    // sam reads docs/ and photos/, not notes.txt. In path order docs/plan.md comes before notes.txt, so the
    // export opens one file before it meets a locked one; that file must not be left behind.
    let d = setup("vg-partial");
    ok(
        &d,
        &[
            "vault",
            "access",
            "team",
            "--add-reader",
            "docs=sam.sgk.pub",
            "--identity",
            "alice.sgk",
        ],
    );
    fs::write(d.join("team/docs/plan.md"), b"plan v2\n").expect("w");
    ok(&d, &["vault", "commit", "team", "--identity", "alice.sgk"]);
    let o = run(
        &d,
        &[
            "mount",
            "team",
            "view",
            "--vault",
            "--export-dir",
            "m",
            "--identity",
            "sam.sgk",
        ],
    );
    assert!(!o.status.success(), "{}", text(&o));
    assert!(snap(&d.join("m")).is_empty(), "files left behind");
}
