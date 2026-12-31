//! CLI: the encrypt-to recipient list (SGTO key-wrap block) is protected by a CRC32 only.
//! Removing recipient B and recomputing the CRC32 (and the tail spare copy) needs no key.
//! Before the caveat, `verify` reported the stripped file ok with no word about the list.
//! Now `verify` says the recipient list is not authenticated. A still opens the file, and
//! B no longer does.
mod common;
use std::path::Path;
use std::process::{Command, Output};

fn sigil(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run sigil")
}

fn ok(dir: &Path, args: &[&str]) -> String {
    let o = sigil(dir, args);
    let t = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(o.status.success(), "{args:?}: {t}");
    t
}

/// Size of one X25519 recipient record: kind + hint + ephemeral key + nonce + tag + wrapped key.
const REC: usize = 1 + 8 + 32 + 12 + 16 + 32;

/// Removes the second recipient record from every SGTO copy (front block and tail spare),
/// sets the record count to 1 and recomputes each block CRC32.
fn strip_second_recipient(data: &[u8]) -> Vec<u8> {
    let mut d = data.to_vec();
    let mut positions = Vec::new();
    let mut i = 0;
    while let Some(off) = d[i..].windows(4).position(|w| w == b"SGTO") {
        positions.push(i + off);
        i += off + 1;
    }
    assert_eq!(positions.len(), 2, "front SGTO block and tail spare");
    for &p in positions.iter().rev() {
        assert_eq!(d[p + 4], 3, "SGTO v3");
        assert_eq!(d[p + 5], 2, "two recipients");
        let block_len = 8 + 2 * REC + 4;
        let mut body = d[p..p + 8 + REC].to_vec();
        body[5] = 1;
        let crc = crc32fast::hash(&body);
        let mut new = body;
        new.extend_from_slice(&crc.to_le_bytes());
        d.splice(p..p + block_len, new);
    }
    d
}

#[test]
fn verify_reports_ok_after_a_recipient_is_removed_without_a_key() {
    let d = common::scratch("recipient-strip");
    let dir = d.path();
    ok(dir, &["keygen", "-o", "a.sgk", "--pub-out", "a.pub"]);
    ok(dir, &["keygen", "-o", "b.sgk", "--pub-out", "b.pub"]);
    std::fs::write(dir.join("f.txt"), b"hello recipients").unwrap();
    ok(
        dir,
        &[
            "seal", "f.txt", "-o", "f.sg1", "--to", "a.pub", "--to", "b.pub",
        ],
    );
    let stripped = strip_second_recipient(&std::fs::read(dir.join("f.sg1")).unwrap());
    std::fs::write(dir.join("s.sg1"), stripped).unwrap();

    let v = sigil(dir, &["verify", "s.sg1"]);
    let vt = format!(
        "{}{}",
        String::from_utf8_lossy(&v.stdout),
        String::from_utf8_lossy(&v.stderr)
    );
    assert_eq!(v.status.code(), Some(0), "{vt}");
    assert!(vt.starts_with("ok"), "{vt}");
    assert!(
        vt.contains("recipient list: not authenticated"),
        "verify must say the recipient list is not authenticated: {vt}"
    );

    ok(
        dir,
        &["unseal", "s.sg1", "--identity", "a.sgk", "-o", "a.out"],
    );
    assert_eq!(
        std::fs::read(dir.join("a.out")).unwrap(),
        b"hello recipients"
    );
    let b = sigil(
        dir,
        &["unseal", "s.sg1", "--identity", "b.sgk", "-o", "b.out"],
    );
    assert!(!b.status.success(), "B was removed, so B cannot open it");
}

/// The strip-B fixture: seal to A and B, remove B, recompute the CRC32 and tail spare.
fn stripped_fixture(tag: &str) -> common::Scratch {
    let d = common::scratch(tag);
    let dir = d.path();
    ok(dir, &["keygen", "-o", "a.sgk", "--pub-out", "a.pub"]);
    ok(dir, &["keygen", "-o", "b.sgk", "--pub-out", "b.pub"]);
    std::fs::write(dir.join("f.txt"), b"hello recipients").unwrap();
    ok(
        dir,
        &[
            "seal", "f.txt", "-o", "f.sg1", "--to", "a.pub", "--to", "b.pub",
        ],
    );
    let stripped = strip_second_recipient(&std::fs::read(dir.join("f.sg1")).unwrap());
    std::fs::write(dir.join("s.sg1"), stripped).unwrap();
    std::fs::write(dir.join("plain.txt"), b"no recipients").unwrap();
    ok(dir, &["seal", "plain.txt", "-o", "plain.sg1"]);
    d
}

fn out_text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

#[test]
fn path_pretty_shows_the_recipient_list_caveat() {
    let d = stripped_fixture("recipient-pretty");
    let dir = d.path();
    for f in ["f.sg1", "s.sg1"] {
        let t = out_text(&sigil(dir, &["path", f, "--pretty"]));
        assert!(
            t.contains("recipient list: not authenticated"),
            "path --pretty on {f} must show the caveat: {t}"
        );
        for line in t.lines().filter(|l| l.contains("STATUS")) {
            assert!(
                !line.trim_end().ends_with("healthy"),
                "path --pretty on {f} shows a plain healthy badge: {t}"
            );
        }
    }
    let t = out_text(&sigil(dir, &["path", "plain.sg1", "--pretty"]));
    assert!(
        !t.contains("recipient list"),
        "a file without recipients must not show the caveat: {t}"
    );
    assert!(t.contains("healthy"), "{t}");
}

#[test]
fn verify_json_reports_recipients_authenticated_false() {
    let d = stripped_fixture("recipient-json");
    let dir = d.path();
    for f in ["f.sg1", "s.sg1"] {
        for cmd in ["verify", "scry"] {
            let o = sigil(dir, &[cmd, f, "--json"]);
            let t = String::from_utf8_lossy(&o.stdout).into_owned();
            assert!(
                t.contains("\"recipients_authenticated\":false"),
                "{cmd} --json on {f} must carry recipients_authenticated false: {t}"
            );
        }
    }
    let o = sigil(dir, &["verify", "plain.sg1", "--json"]);
    let t = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(
        !t.contains("recipients_authenticated"),
        "a file without recipients omits the field: {t}"
    );
}

#[cfg(unix)]
#[test]
fn unreadable_recipient_check_shows_the_caveat() {
    use std::os::unix::fs::PermissionsExt;
    let d = stripped_fixture("recipient-io");
    let dir = d.path();
    let p = dir.join("f.sg1");
    assert!(sigil::recipient_list_caveat(&p));
    assert!(!sigil::recipient_list_caveat(&dir.join("plain.sg1")));
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
    let readable = std::fs::File::open(&p).is_ok();
    let caveat = sigil::recipient_list_caveat(&p);
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    if readable {
        // Running as a user that can read mode 000 files; the case cannot be made here.
        return;
    }
    assert!(
        caveat,
        "when the recipient-list check cannot read the file, the caveat must still be shown"
    );
    // A missing file is also a check that could not run.
    assert!(sigil::recipient_list_caveat(&dir.join("missing.sg1")));
}
