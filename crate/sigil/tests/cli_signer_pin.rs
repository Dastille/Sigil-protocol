//! CLI: a detached `.sig` carries the signer's public key, so a signature that checks out
//! only proves the file matches the key written beside it. Without a trusted key
//! (`--signer`) an intact signature is reported as NOT trusted and exits 8. With
//! `--signer`, the signer must be that key.
mod common;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn sigil(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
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

fn ok(dir: &Path, args: &[&str]) -> String {
    let o = sigil(dir, args);
    assert!(o.status.success(), "{args:?}: {}", text(&o));
    text(&o)
}

/// Ed25519 public key hex of an identity, from `identity info --json`.
fn pubkey(dir: &Path, id: &str) -> String {
    let info = ok(dir, &["identity", "info", id, "--json"]);
    info.split("\"ed25519\":\"").nth(1).expect("ed25519 field")[..64].to_string()
}

/// `a.sg1` signed by `alice.sgk`, plus a second identity `mallory.sgk`.
fn fixture(tag: &str) -> common::Scratch {
    let d = common::scratch(tag);
    let dir = d.path();
    ok(dir, &["keygen", "-o", "alice.sgk"]);
    ok(dir, &["keygen", "-o", "mallory.sgk"]);
    fs::write(dir.join("a.txt"), b"alice's file").unwrap();
    ok(dir, &["seal", "a.txt", "-o", "a.sg1"]);
    ok(dir, &["sign", "a.sg1", "--key", "alice.sgk"]);
    d
}

#[test]
fn attacker_resign_without_pin_is_not_trusted() {
    let d = fixture("pin-attacker");
    let dir = d.path();
    // The attacker replaces the file and signs the replacement with their own key.
    fs::write(dir.join("a.txt"), b"mallory's file").unwrap();
    ok(dir, &["seal", "a.txt", "-o", "a.sg1", "--force"]);
    ok(dir, &["sign", "a.sg1", "--key", "mallory.sgk", "--force"]);
    for cmd in ["verify", "scry"] {
        let o = sigil(dir, &[cmd, "a.sg1"]);
        let t = text(&o);
        assert_eq!(o.status.code(), Some(8), "{cmd}: {t}");
        assert!(t.contains("NOT trusted"), "{cmd}: {t}");
        assert!(t.contains("anyone could have made it"), "{cmd}: {t}");
        assert!(!t.contains("attestation: good"), "{cmd}: {t}");
    }
}

#[test]
fn correct_pin_passes_as_trusted() {
    let d = fixture("pin-correct");
    let dir = d.path();
    let alice = pubkey(dir, "alice.sgk");
    let o = sigil(dir, &["verify", "a.sg1", "--signer", alice.as_str()]);
    let t = text(&o);
    assert_eq!(o.status.code(), Some(0), "{t}");
    assert!(t.contains("signature valid, signer"), "{t}");
    assert!(t.contains("trusted"), "{t}");
    assert!(!t.contains("NOT trusted"), "{t}");
}

#[test]
fn wrong_pin_fails() {
    let d = fixture("pin-wrong");
    let dir = d.path();
    let mallory = pubkey(dir, "mallory.sgk");
    let o = sigil(dir, &["verify", "a.sg1", "--signer", &mallory]);
    let t = text(&o);
    assert!(!o.status.success(), "{t}");
    assert_ne!(o.status.code(), Some(8), "{t}");
    assert!(t.contains("FAILED"), "{t}");
}

#[test]
fn tampered_body_fails_with_and_without_pin() {
    let d = fixture("pin-tamper");
    let dir = d.path();
    let alice = pubkey(dir, "alice.sgk");
    let mut b = fs::read(dir.join("a.sg1")).unwrap();
    let n = b.len();
    b[n / 2] ^= 0x01;
    fs::write(dir.join("a.sg1"), b).unwrap();
    let o = sigil(dir, &["verify", "a.sg1", "--signer", alice.as_str()]);
    assert!(!o.status.success(), "{}", text(&o));
    let o = sigil(dir, &["verify", "a.sg1"]);
    assert!(!o.status.success(), "{}", text(&o));
}

#[test]
fn verify_json_has_signer_and_signer_trusted() {
    let d = fixture("pin-json");
    let dir = d.path();
    let alice = pubkey(dir, "alice.sgk");
    let o = sigil(dir, &["verify", "a.sg1", "--json"]);
    let t = String::from_utf8_lossy(&o.stdout).into_owned();
    assert_eq!(o.status.code(), Some(8), "{t}");
    assert!(t.contains(&format!("\"signer\":\"{alice}\"")), "{t}");
    assert!(t.contains("\"signer_trusted\":false"), "{t}");
    let o = sigil(
        dir,
        &["verify", "a.sg1", "--json", "--signer", alice.as_str()],
    );
    let t = String::from_utf8_lossy(&o.stdout).into_owned();
    assert_eq!(o.status.code(), Some(0), "{t}");
    assert!(t.contains("\"signer_trusted\":true"), "{t}");
}

#[test]
fn boot_refuses_an_untrusted_signer() {
    let d = fixture("pin-boot");
    let dir = d.path();
    let alice = pubkey(dir, "alice.sgk");
    fs::create_dir(dir.join("usb")).unwrap();
    fs::create_dir(dir.join("usb/live")).unwrap();
    fs::copy(
        dir.join("a.sg1"),
        dir.join("usb/live/filesystem.squashfs.sg1"),
    )
    .unwrap();
    fs::copy(
        dir.join("a.sg1.sig"),
        dir.join("usb/live/filesystem.squashfs.sg1.sig"),
    )
    .unwrap();
    let o = sigil(dir, &["boot", "mend", "usb", "--stage", "stage"]);
    let t = text(&o);
    assert!(
        !o.status.success(),
        "boot must refuse an untrusted signer: {t}"
    );
    assert!(t.contains("NOT trusted"), "{t}");
    let o = sigil(
        dir,
        &[
            "boot",
            "mend",
            "usb",
            "--signer",
            alice.as_str(),
            "--stage",
            "stage",
        ],
    );
    let t = text(&o);
    assert!(!t.contains("NOT trusted"), "matching --signer: {t}");
    assert!(!t.contains("Attest refused"), "matching --signer: {t}");
}

#[test]
fn signed_log_verify_json_is_unchanged() {
    let d = common::scratch("pin-log");
    let dir = d.path();
    ok(dir, &["keygen", "-o", "log.sgk"]);
    ok(dir, &["log", "init", "ev", "--identity", "log.sgk"]);
    fs::write(dir.join("f.txt"), b"daily add").unwrap();
    ok(
        dir,
        &["log", "append", "ev", "f.txt", "--identity", "log.sgk"],
    );
    let o = sigil(dir, &["log", "verify", "ev", "--json"]);
    let t = String::from_utf8_lossy(&o.stdout).into_owned();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(t.contains("\"status\":\"healthy\""), "{t}");
    assert!(!t.contains("signer_trusted"), "{t}");
}
