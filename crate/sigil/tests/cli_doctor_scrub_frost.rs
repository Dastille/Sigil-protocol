//! CLI: `sigil doctor --scrub` checks Frost Rune / scatter pieces (`.sgp`) with the
//! same piece verification as `sigil scry`. A folder of good pieces exits 0; a
//! damaged piece is UNCORRECTABLE (exit 2) and left as it was.
mod common;
use std::path::Path;
use std::process::{Command, Output};

fn sigil(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .args(common::pass_via_file(args))
        .output()
        .expect("run sigil")
}

fn place_kit(dir: &Path) {
    std::fs::write(dir.join("cold.bin"), vec![7u8; 20_000]).unwrap();
    assert!(sigil(dir, &["seal", "-o", "cold.sg1", "cold.bin"])
        .status
        .success());
    let out = sigil(dir, &["frost", "place", "-o", "kit", "cold.sg1"]);
    assert!(out.status.success(), "{out:?}");
    assert!(dir.join("kit/KIT").is_file());
}

#[test]
fn scrub_on_frost_kit_root_checks_pieces_and_exits_0() {
    let dir = common::scratch("cli-scrub-frost");
    place_kit(&dir);
    let out = sigil(&dir, &["doctor", "--scrub", "kit"]);
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(!text.contains("NOT CHECKED"), "{text}");
    assert!(text.contains("piece-000.sgp: ok"), "{text}");
    assert!(text.contains("pieces"), "{text}");
    assert!(text.contains("0 uncorrectable"), "{text}");
}

#[test]
fn scrub_on_one_frost_drive_folder_checks_pieces_and_exits_0() {
    let dir = common::scratch("cli-scrub-frost-usb");
    place_kit(&dir);
    let out = sigil(&dir, &["doctor", "--scrub", "kit/usb-0"]);
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(!text.contains("NOT CHECKED"), "{text}");
    assert!(text.contains(": ok"), "{text}");
}

#[test]
fn scrub_mixed_folder_checks_sg1_and_pieces_and_exits_0() {
    let dir = common::scratch("cli-scrub-frost-mixed");
    place_kit(&dir);
    std::fs::create_dir_all(dir.join("kit/plain")).unwrap();
    std::fs::copy(dir.join("cold.sg1"), dir.join("kit/plain/cold.sg1")).unwrap();
    let out = sigil(&dir, &["doctor", "--scrub", "kit"]);
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(text.contains("cold.sg1: ok"), "{text}");
    assert!(text.contains("piece-000.sgp: ok"), "{text}");
    assert!(!text.contains("NOT CHECKED"), "{text}");
}

#[test]
fn scrub_with_json_is_refused_not_ignored() {
    let dir = common::scratch("cli-scrub-json");
    std::fs::create_dir_all(dir.join("v")).unwrap();
    let out = sigil(&dir, &["doctor", "--scrub", "--json", "v"]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("cannot be used with"), "{err}");
}

#[test]
fn scrub_plain_sg1_folder_still_exits_0() {
    let dir = common::scratch("cli-scrub-plain");
    std::fs::create_dir_all(dir.join("v")).unwrap();
    std::fs::write(dir.join("a.bin"), b"plain").unwrap();
    assert!(sigil(&dir, &["seal", "-o", "v/a.sg1", "a.bin"])
        .status
        .success());
    let out = sigil(&dir, &["doctor", "--scrub", "v"]);
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(!text.contains("NOT CHECKED"), "{text}");
}
