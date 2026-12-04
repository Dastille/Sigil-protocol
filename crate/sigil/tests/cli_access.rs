//! `sigil vault access`: write rights by signature (roadmap step 11, Tier A).
//!
//! Every refusal must exit non-zero, name the version or key, and leave the Codex and the
//! live files byte for byte as they were.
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

/// Every file under `root` (relative path -> bytes).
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
    walk(root, root, &mut m);
    m
}

/// alice (admin + writer), bob (writer), rita (reader only), eve (unrelated).
/// A folder vault `notes` sealed to alice, bob and rita, with write rights on.
fn setup(tag: &str) -> common::Scratch {
    let d = common::scratch(tag);
    for k in ["alice", "bob", "rita", "eve"] {
        ok(&d, &["keygen", "-o", &format!("{k}.sgk")]);
    }
    fs::create_dir(d.join("notes")).expect("mkdir");
    fs::write(d.join("notes/a.txt"), b"one\n").expect("w");
    ok(
        &d,
        &[
            "vault",
            "track",
            "notes",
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
            "notes",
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
            "notes",
            "--add-writer",
            "bob.sgk.pub",
            "--identity",
            "alice.sgk",
        ],
    );
    d
}

fn edit(d: &Path, name: &str, body: &[u8]) {
    fs::write(d.join("notes").join(name), body).expect("w");
}

fn head(d: &Path) -> String {
    let j = ok(d, &["vault", "access", "notes", "--json"]);
    let at = j.find("\"head\":\"").expect("head") + 8;
    j[at..at + 64].to_string()
}

fn codex(d: &Path) -> PathBuf {
    d.join("notes.sigil")
}

#[test]
fn round_trip_two_writers_one_reader() {
    let d = setup("access-round-trip");
    edit(&d, "a.txt", b"two\n");
    let out = ok(&d, &["vault", "commit", "notes", "--identity", "bob.sgk"]);
    assert!(out.contains("signed by") && out.contains("v2"), "{out}");
    edit(&d, "a.txt", b"three\n");
    ok(&d, &["vault", "commit", "notes", "--identity", "alice.sgk"]);
    let v = ok(&d, &["vault", "access", "notes"]);
    assert!(v.contains("SIGIL · Codex"), "{v}");
    assert!(v.contains("write rights  on"), "{v}");
    assert!(v.contains("writers       2"), "{v}");
    assert!(v.contains("versions      3 signed by writers"), "{v}");
    assert!(v.contains("not checkable"), "{v}");
    // the reader opens both writers' versions
    ok(
        &d,
        &[
            "vault",
            "restore",
            "notes",
            "--version",
            "2",
            "--identity",
            "rita.sgk",
            "--force",
        ],
    );
    assert_eq!(fs::read(d.join("notes/a.txt")).expect("r"), b"two\n");
    ok(
        &d,
        &[
            "vault",
            "restore",
            "notes",
            "--version",
            "3",
            "--identity",
            "rita.sgk",
            "--force",
        ],
    );
    assert_eq!(fs::read(d.join("notes/a.txt")).expect("r"), b"three\n");
    ok(&d, &["vault", "status", "notes"]);
    ok(&d, &["vault", "versions", "notes"]);
    ok(
        &d,
        &["vault", "export", "notes", "--version", "2", "-o", "v2.sg1"],
    );
    // the pinned head checks
    let h = head(&d);
    let p = ok(&d, &["vault", "access", "notes", "--pin", &h]);
    assert!(p.contains("holds the pinned head"), "{p}");
}

#[test]
fn single_file_vault_round_trip_and_forged_seal() {
    let d = common::scratch("access-single");
    ok(&d, &["keygen", "-o", "w.sgk"]);
    fs::write(d.join("f.txt"), b"first\n").expect("w");
    ok(&d, &["vault", "track", "f.txt"]);
    ok(
        &d,
        &["vault", "access", "f.txt", "--start", "--identity", "w.sgk"],
    );
    fs::write(d.join("f.txt"), b"second\n").expect("w");
    ok(&d, &["vault", "commit", "f.txt", "--identity", "w.sgk"]);
    ok(
        &d,
        &["vault", "restore", "f.txt", "--version", "1", "--force"],
    );
    assert_eq!(fs::read(d.join("f.txt")).expect("r"), b"first\n");
    // replace v2's seal with a seal of other bytes (a valid file, not the signed one)
    fs::write(d.join("other.txt"), b"forged\n").expect("w");
    ok(&d, &["seal", "other.txt", "-o", "forged.sg1"]);
    fs::copy(d.join("forged.sg1"), d.join("f.txt.sigil/versions/v2.sg1")).expect("cp");
    let before = fs::read(d.join("f.txt")).expect("r");
    fails(
        &d,
        &["vault", "restore", "f.txt", "--version", "2", "--force"],
        "v2",
    );
    assert_eq!(
        fs::read(d.join("f.txt")).expect("r"),
        before,
        "live untouched"
    );
    fails(
        &d,
        &["vault", "export", "f.txt", "--version", "2", "-o", "x.sg1"],
        "v2",
    );
    assert!(!d.join("x.sg1").exists());
}

#[test]
fn read_only_wrong_and_missing_keys_write_nothing() {
    let d = setup("access-read-only");
    edit(&d, "a.txt", b"rita was here\n");
    let before = snap(&codex(&d));
    let live = snap(&d.join("notes"));
    let t = fails(
        &d,
        &["vault", "commit", "notes", "--identity", "rita.sgk"],
        "not a writer",
    );
    assert!(t.contains("nothing was written"), "{t}");
    fails(
        &d,
        &["vault", "commit", "notes", "--identity", "eve.sgk"],
        "not a writer",
    );
    fails(&d, &["vault", "commit", "notes"], "only its writers");
    // a bare X25519 recipient (no signing half) can never be given a right
    let chart = fs::read_to_string(codex(&d).join("CHART")).expect("chart");
    let rita_x = chart
        .lines()
        .filter_map(|l| l.strip_prefix("to="))
        .nth(2)
        .and_then(|t| t.split('.').next())
        .expect("rita's encryption key")
        .to_string();
    fails(
        &d,
        &[
            "vault",
            "access",
            "notes",
            "--add-writer",
            &rita_x,
            "--identity",
            "alice.sgk",
        ],
        "no signing half",
    );
    fails(
        &d,
        &[
            "vault",
            "access",
            "notes",
            "--add-writer",
            "0101010101010101010101010101010101010101010101010101010101010101",
            "--identity",
            "alice.sgk",
        ],
        "no signing half",
    );
    // the save-first path of restore cannot be used to slip a version in either
    fails(
        &d,
        &[
            "vault",
            "restore",
            "notes",
            "--version",
            "1",
            "--identity",
            "rita.sgk",
        ],
        "unsaved edits",
    );
    assert_eq!(snap(&codex(&d)), before, "Codex byte-identical");
    assert_eq!(snap(&d.join("notes")), live, "live folder untouched");
}

/// A Codex copy without the signed list behaves like an older sigil: it adds a version
/// sealed to the public recipients without signing it.
fn unsigned_commit_into(d: &Path, content: &[u8]) {
    let side = d.join("side");
    fs::create_dir_all(&side).expect("mkdir");
    let _ = fs::remove_dir_all(side.join("notes.sigil"));
    let _ = fs::remove_dir_all(side.join("notes"));
    for f in walk_files(&codex(d)) {
        let rel = f.strip_prefix(codex(d)).expect("rel");
        let to = side.join("notes.sigil").join(rel);
        fs::create_dir_all(to.parent().expect("p")).expect("mk");
        fs::copy(&f, &to).expect("cp");
    }
    fs::remove_file(side.join("notes.sigil/ACCESS")).expect("rm ACCESS");
    fs::create_dir_all(side.join("notes")).expect("mk");
    fs::write(side.join("notes/a.txt"), content).expect("w");
    ok(&side, &["vault", "commit", "notes"]);
    // copy back what an older sigil would have written: the new seal and its CHART
    let chart = fs::read(side.join("notes.sigil/CHART")).expect("chart");
    fs::write(codex(d).join("CHART"), chart).expect("w");
    for f in walk_files(&side.join("notes.sigil/versions")) {
        let name = f.file_name().expect("n");
        let to = codex(d).join("versions").join(name);
        if !to.exists() {
            fs::copy(&f, &to).expect("cp");
        }
    }
}

fn walk_files(d: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    for e in fs::read_dir(d).expect("rd") {
        let p = e.expect("e").path();
        if p.is_dir() {
            v.extend(walk_files(&p));
        } else {
            v.push(p);
        }
    }
    v
}

#[test]
fn forged_version_by_a_non_writer_is_refused_by_every_reader() {
    let d = setup("access-forged");
    unsigned_commit_into(&d, b"forged by a reader\n");
    let want = "v2 is not signed by a writer";
    fails(&d, &["vault", "access", "notes"], want);
    fails(&d, &["vault", "status", "notes"], want);
    fails(&d, &["vault", "versions", "notes"], want);
    let live = snap(&d.join("notes"));
    fails(
        &d,
        &[
            "vault",
            "restore",
            "notes",
            "--identity",
            "rita.sgk",
            "--force",
        ],
        want,
    );
    assert_eq!(snap(&d.join("notes")), live, "nothing restored");
    fails(&d, &["vault", "export", "notes", "-o", "out.sg1"], want);
    assert!(!d.join("out.sg1").exists());
    fails(
        &d,
        &[
            "mount",
            "notes",
            "mnt",
            "--vault",
            "--export-dir",
            "exp",
            "--identity",
            "rita.sgk",
        ],
        want,
    );
    assert!(!d.join("exp").join("a.txt").exists());
    // and a writer cannot commit on top of it
    edit(&d, "a.txt", b"bob\n");
    fails(
        &d,
        &["vault", "commit", "notes", "--identity", "bob.sgk"],
        want,
    );
}

#[test]
fn older_build_rewriting_the_chart_makes_current_readers_refuse() {
    // Same as a forged version: an older sigil keeps ACCESS but writes an unsigned
    // version line. The current build must refuse, not accept.
    let d = setup("access-older-build");
    unsigned_commit_into(&d, b"older build\n");
    fails(&d, &["vault", "access", "notes"], "older sigil");
}

fn rewrite(p: &Path, f: impl Fn(String) -> String) {
    let t = fs::read_to_string(p).expect("read");
    fs::write(p, f(t)).expect("write");
}

/// Change one hex digit in the value of `field=` on the last line containing `op`.
fn flip_field(t: &str, op: &str, field: &str) -> String {
    let mut lines: Vec<String> = t.lines().map(str::to_string).collect();
    let i = lines.iter().rposition(|l| l.contains(op)).expect("op line");
    let l = &mut lines[i];
    let at = l.find(&format!(" {field}=")).expect("field") + field.len() + 2;
    let c = l.as_bytes()[at];
    let n = if c == b'0' { "1" } else { "0" };
    l.replace_range(at..at + 1, n);
    lines.join("\n") + "\n"
}

#[test]
fn tampered_list_or_chart_is_refused() {
    let d = setup("access-tamper");
    edit(&d, "a.txt", b"two\n");
    ok(&d, &["vault", "commit", "notes", "--identity", "bob.sgk"]);
    let acc = codex(&d).join("ACCESS");
    let good = fs::read_to_string(&acc).expect("r");
    for field in [
        "sig", "by", "digest", "version", "prev", "size", "time", "file", "to",
    ] {
        fs::write(&acc, flip_field(&good, "op=version version=2", field)).expect("w");
        let t = fails(&d, &["vault", "access", "notes"], "notes.sigil");
        assert!(t.contains("ACCESS") || t.contains("v2"), "{field}: {t}");
        fails(
            &d,
            &[
                "vault",
                "restore",
                "notes",
                "--identity",
                "rita.sgk",
                "--force",
            ],
            "notes",
        );
    }
    // the vault id
    let mut lines: Vec<String> = good.lines().map(str::to_string).collect();
    let b = lines[1].pop().expect("c");
    lines[1].push(if b == '0' { '1' } else { '0' });
    fs::write(&acc, lines.join("\n") + "\n").expect("w");
    fails(
        &d,
        &["vault", "access", "notes"],
        "signature does not verify",
    );
    fs::write(&acc, &good).expect("restore ACCESS");
    ok(&d, &["vault", "access", "notes"]);
    // the CHART side: digest, size and tip edits
    let chart = codex(&d).join("CHART");
    let good_chart = fs::read_to_string(&chart).expect("r");
    rewrite(&chart, |t| flip_field(&t, "version=2", "digest"));
    fails(
        &d,
        &["vault", "access", "notes"],
        "v2: CHART details differ",
    );
    fs::write(&chart, &good_chart).expect("w");
    rewrite(&chart, |t| t.replace("tip=2", "tip=1"));
    fails(&d, &["vault", "access", "notes"], "tip");
    fs::write(&chart, &good_chart).expect("w");
    ok(&d, &["vault", "access", "notes"]);
}

#[test]
fn splices_are_refused() {
    let d = setup("access-splice");
    for (i, body) in ["two\n", "three\n"].iter().enumerate() {
        edit(&d, "a.txt", body.as_bytes());
        let who = if i == 0 { "bob.sgk" } else { "alice.sgk" };
        ok(&d, &["vault", "commit", "notes", "--identity", who]);
    }
    let acc = codex(&d).join("ACCESS");
    let chart = codex(&d).join("CHART");
    let good = fs::read_to_string(&acc).expect("r");
    let good_chart = fs::read_to_string(&chart).expect("r");
    // remove the middle version from both files
    let no_v2 = |t: &str, pat: &str| -> String {
        t.lines()
            .filter(|l| !l.contains(pat))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n"
    };
    fs::write(&acc, no_v2(&good, "op=version version=2 ")).expect("w");
    fs::write(&chart, no_v2(&good_chart, "version=2 ")).expect("w");
    fails(&d, &["vault", "access", "notes"], "ACCESS entry");
    fs::write(&acc, &good).expect("w");
    fails(
        &d,
        &["vault", "access", "notes"],
        "v2 is signed but missing",
    );
    fs::write(&chart, &good_chart).expect("w");
    // swap two entries
    let mut l: Vec<&str> = good.lines().collect();
    let n = l.len();
    l.swap(n - 1, n - 2);
    fs::write(&acc, l.join("\n") + "\n").expect("w");
    fails(&d, &["vault", "access", "notes"], "ACCESS entry");
    fs::write(&acc, &good).expect("w");
    // swap two seal files: the list is fine, the seal is not the signed one
    let v = codex(&d).join("versions");
    let (s2, s3) = (
        fs::read(v.join("v2.sg1")).expect("r"),
        fs::read(v.join("v3.sg1")).expect("r"),
    );
    fs::write(v.join("v2.sg1"), &s3).expect("w");
    fs::write(v.join("v3.sg1"), &s2).expect("w");
    fails(
        &d,
        &["vault", "export", "notes", "-o", "x.sg1"],
        "v3: the seal file is not the one",
    );
    fails(
        &d,
        &[
            "vault",
            "restore",
            "notes",
            "--version",
            "2",
            "--identity",
            "rita.sgk",
            "--force",
        ],
        "v2",
    );
    fs::write(v.join("v2.sg1"), &s2).expect("w");
    fs::write(v.join("v3.sg1"), &s3).expect("w");
    // copy a signed version entry from another vault
    let other = setup("access-splice-other");
    edit(&other, "a.txt", b"other\n");
    ok(
        &other,
        &["vault", "commit", "notes", "--identity", "bob.sgk"],
    );
    let theirs = fs::read_to_string(codex(&other).join("ACCESS")).expect("r");
    let their_v2 = theirs
        .lines()
        .find(|l| l.contains("op=version version=2 "))
        .expect("v2");
    let mixed: Vec<&str> = good
        .lines()
        .map(|l| {
            if l.contains("op=version version=2 ") {
                their_v2
            } else {
                l
            }
        })
        .collect();
    fs::write(&acc, mixed.join("\n") + "\n").expect("w");
    fails(&d, &["vault", "access", "notes"], "ACCESS entry 4");
    fs::write(&acc, &good).expect("w");
    ok(&d, &["vault", "access", "notes"]);
}

#[test]
fn cut_short_is_caught_only_with_a_pin() {
    let d = setup("access-truncate");
    edit(&d, "a.txt", b"two\n");
    ok(&d, &["vault", "commit", "notes", "--identity", "bob.sgk"]);
    let old_acc = fs::read(codex(&d).join("ACCESS")).expect("r");
    let old_chart = fs::read(codex(&d).join("CHART")).expect("r");
    edit(&d, "a.txt", b"three\n");
    ok(&d, &["vault", "commit", "notes", "--identity", "bob.sgk"]);
    let pin = head(&d);
    // roll the list and CHART back to v2 (drop the last version)
    fs::write(codex(&d).join("ACCESS"), &old_acc).expect("w");
    fs::write(codex(&d).join("CHART"), &old_chart).expect("w");
    let v = ok(&d, &["vault", "access", "notes"]);
    assert!(v.contains("not checkable"), "without a pin: {v}");
    assert!(!v.contains("cut short     no ("), "{v}");
    fails(
        &d,
        &["vault", "access", "notes", "--pin", &pin],
        "pinned head is not in",
    );
    // deleting the whole list is caught by the pin too
    fs::remove_file(codex(&d).join("ACCESS")).expect("rm");
    fails(
        &d,
        &["vault", "access", "notes", "--pin", &pin],
        "no signed list",
    );
}

#[test]
fn privilege_escalation_is_refused() {
    let d = setup("access-escalation");
    let before = snap(&codex(&d));
    // a reader gives itself rights
    fails(
        &d,
        &[
            "vault",
            "access",
            "notes",
            "--add-writer",
            "rita.sgk.pub",
            "--identity",
            "rita.sgk",
        ],
        "not an admin",
    );
    fails(
        &d,
        &[
            "vault",
            "access",
            "notes",
            "--add-admin",
            "rita.sgk.pub",
            "--identity",
            "rita.sgk",
        ],
        "not an admin",
    );
    // a writer is not an admin
    fails(
        &d,
        &[
            "vault",
            "access",
            "notes",
            "--add-writer",
            "rita.sgk.pub",
            "--identity",
            "bob.sgk",
        ],
        "not an admin",
    );
    // editing the CHART gives nobody anything
    let chart = codex(&d).join("CHART");
    let pk = fs::read_to_string(d.join("rita.sgk.pub")).unwrap_or_default();
    rewrite(&chart, |t| {
        format!("{t}writer={}\nadmin={}\n", pk.trim(), pk.trim())
    });
    edit(&d, "a.txt", b"rita\n");
    fails(
        &d,
        &["vault", "commit", "notes", "--identity", "rita.sgk"],
        "not a writer",
    );
    fs::write(&chart, &before[Path::new("CHART")]).expect("w");
    assert_eq!(snap(&codex(&d)), before);
    // an old writer after removal
    ok(
        &d,
        &[
            "vault",
            "access",
            "notes",
            "--remove",
            "bob.sgk.pub",
            "--identity",
            "alice.sgk",
        ],
    );
    fails(
        &d,
        &["vault", "commit", "notes", "--identity", "bob.sgk"],
        "not a writer",
    );
    // the last admin cannot remove itself
    fails(
        &d,
        &[
            "vault",
            "access",
            "notes",
            "--remove",
            "alice.sgk.pub",
            "--identity",
            "alice.sgk",
        ],
        "last admin",
    );
    // removing a key that holds nothing
    fails(
        &d,
        &[
            "vault",
            "access",
            "notes",
            "--remove",
            "eve.sgk.pub",
            "--identity",
            "alice.sgk",
        ],
        "holds no right",
    );
}

#[test]
fn recipient_edits_and_history_changes_are_refused() {
    let d = setup("access-policy");
    let chart = codex(&d).join("CHART");
    let good_chart = fs::read_to_string(&chart).expect("r");
    // a reader adds a key to the remembered recipients by hand
    let eve = ok(&d, &["vault", "recipients", "notes"]);
    let _ = eve;
    let line = good_chart
        .lines()
        .find(|l| l.starts_with("to="))
        .expect("to");
    let eve_tok = {
        // a recipient token from a scratch vault sealed to eve
        let side = common::scratch("access-policy-eve");
        for k in ["eve"] {
            fs::copy(
                d.join(format!("{k}.sgk.pub")),
                side.join(format!("{k}.sgk.pub")),
            )
            .expect("cp");
        }
        fs::write(side.join("x.txt"), b"x").expect("w");
        ok(&side, &["vault", "track", "x.txt", "--to", "eve.sgk.pub"]);
        let c = fs::read_to_string(side.join("x.txt.sigil/CHART")).expect("r");
        c.lines()
            .find(|l| l.starts_with("to="))
            .expect("to")
            .to_string()
    };
    rewrite(&chart, |t| {
        t.replacen(line, &format!("{line}\n{eve_tok}"), 1)
    });
    edit(&d, "a.txt", b"two\n");
    let before = snap(&codex(&d));
    fails(
        &d,
        &["vault", "commit", "notes", "--identity", "bob.sgk"],
        "remembered recipients",
    );
    assert_eq!(snap(&codex(&d)), before);
    // naming them again on a signed commit is fine
    ok(
        &d,
        &[
            "vault",
            "commit",
            "notes",
            "--identity",
            "bob.sgk",
            "--to",
            "alice.sgk.pub",
            "--to",
            "bob.sgk.pub",
            "--to",
            "rita.sgk.pub",
        ],
    );
    // commands that would drop signed versions or change recipients unsigned
    edit(&d, "a.txt", b"three\n");
    ok(&d, &["vault", "commit", "notes", "--identity", "bob.sgk"]);
    let before = snap(&codex(&d));
    fails(
        &d,
        &["vault", "prune", "notes", "--keep", "1", "--force-drop"],
        "write rights",
    );
    fails(
        &d,
        &["vault", "remove", "notes", "--version", "1", "--force-drop"],
        "write rights",
    );
    fails(
        &d,
        &["vault", "retention", "notes", "--light", "--keep", "1"],
        "write rights",
    );
    fails(
        &d,
        &["vault", "recipients", "notes", "--clear"],
        "write rights",
    );
    fails(
        &d,
        &[
            "vault",
            "access",
            "notes",
            "--start",
            "--identity",
            "alice.sgk",
        ],
        "already on",
    );
    assert_eq!(snap(&codex(&d)), before);
}

#[test]
fn vault_without_write_rights_is_unchanged() {
    let d = common::scratch("access-off");
    fs::create_dir(d.join("plain")).expect("mk");
    fs::write(d.join("plain/a.txt"), b"1").expect("w");
    ok(&d, &["vault", "track", "plain"]);
    fs::write(d.join("plain/a.txt"), b"2").expect("w");
    ok(&d, &["vault", "commit", "plain"]);
    ok(
        &d,
        &["vault", "restore", "plain", "--version", "1", "--force"],
    );
    let c = d.join("plain.sigil");
    assert!(!c.join("ACCESS").exists(), "no list unless asked for");
    let chart = fs::read_to_string(c.join("CHART")).expect("r");
    for word in ["vault-id", "writer", "admin", "sig=", "by=", "access"] {
        assert!(!chart.contains(word), "{word} in {chart}");
    }
    let v = ok(&d, &["vault", "access", "plain"]);
    assert!(v.contains("write rights  off"), "{v}");
    // an --identity on commit is harmless here
    ok(&d, &["keygen", "-o", "k.sgk"]);
    fs::write(d.join("plain/a.txt"), b"3").expect("w");
    ok(&d, &["vault", "commit", "plain", "--identity", "k.sgk"]);
    assert!(!c.join("ACCESS").exists());
    let j = ok(&d, &["vault", "access", "plain", "--json"]);
    assert!(j.contains("\"write_rights\":false"), "{j}");
}

#[test]
fn damaged_signed_seal_still_repairs() {
    let d = setup("access-damage");
    edit(&d, "a.txt", &vec![b'x'; 200_000]);
    ok(&d, &["vault", "commit", "notes", "--identity", "bob.sgk"]);
    let p = codex(&d).join("versions/v2.sg1");
    let mut b = fs::read(&p).expect("r");
    let mid = b.len() / 2;
    for x in &mut b[mid..mid + 64] {
        *x ^= 0x5a;
    }
    fs::write(&p, &b).expect("w");
    ok(
        &d,
        &[
            "vault",
            "restore",
            "notes",
            "--identity",
            "rita.sgk",
            "--force",
        ],
    );
    assert_eq!(fs::read(d.join("notes/a.txt")).expect("r").len(), 200_000);
    ok(&d, &["vault", "access", "notes"]);
    ok(&d, &["vault", "export", "notes", "-o", "ok.sg1"]);
}
