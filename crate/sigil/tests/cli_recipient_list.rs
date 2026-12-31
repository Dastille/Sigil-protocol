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
