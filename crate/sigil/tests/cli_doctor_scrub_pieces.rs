//! CLI: `sigil doctor --scrub` verifies `.sgp` pieces (valid, bit-flipped,
//! truncated, wrong-size, and a huge hostile file that cannot be fully checked).
mod common;
use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn sigil(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .args(common::pass_via_file(args))
        .output()
        .expect("run sigil")
}

fn scatter_plain(dir: &Path) -> PathBuf {
    fs::write(dir.join("f.bin"), vec![7u8; 20_000]).unwrap();
    assert!(
        sigil(dir, &["seal", "--mode", "seal", "-o", "f.sg1", "f.bin"])
            .status
            .success()
    );
    let out = sigil(dir, &["scatter", "f.sg1", "-o", "pieces"]);
    assert!(out.status.success(), "{out:?}");
    dir.join("pieces")
}

fn first_piece(dir: &Path) -> PathBuf {
    let mut v: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "sgp"))
        .collect();
    v.sort();
    v.into_iter().next().expect("piece")
}

#[test]
fn valid_pieces_are_ok_and_exit_0() {
    let dir = common::scratch("cli-scrub-sgp-ok");
    scatter_plain(&dir);
    let out = sigil(&dir, &["doctor", "--scrub", "pieces"]);
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(text.contains("piece-000.sgp: ok"), "{text}");
    assert!(text.contains("0 uncorrectable"), "{text}");
    assert!(!text.contains("NOT CHECKED"), "{text}");
}

#[test]
fn bit_flipped_piece_is_uncorrectable_exit_2_and_left_as_is() {
    let dir = common::scratch("cli-scrub-sgp-flip");
    let pieces = scatter_plain(&dir);
    let p = first_piece(&pieces);
    let mut b = fs::read(&p).unwrap();
    let orig = b.clone();
    // Flip the last byte (the shard checksum lives at the end of the body).
    let i = b.len() - 1;
    b[i] ^= 0x01;
    fs::write(&p, &b).unwrap();
    let out = sigil(&dir, &["doctor", "--scrub", "pieces"]);
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    assert_eq!(out.status.code(), Some(2), "{text}");
    assert!(
        text.contains("UNCORRECTABLE, left as is: this piece is damaged"),
        "{text}"
    );
    assert_eq!(fs::read(&p).unwrap(), b);
    assert_ne!(b, orig);
}

#[test]
fn truncated_piece_is_uncorrectable_exit_2() {
    let dir = common::scratch("cli-scrub-sgp-trunc");
    let pieces = scatter_plain(&dir);
    let p = first_piece(&pieces);
    let b = fs::read(&p).unwrap();
    fs::write(&p, &b[..b.len().saturating_sub(10)]).unwrap();
    let out = sigil(&dir, &["doctor", "--scrub", "pieces"]);
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    assert_eq!(out.status.code(), Some(2), "{text}");
    assert!(text.contains("UNCORRECTABLE, left as is:"), "{text}");
    assert_eq!(fs::read(&p).unwrap().len(), b.len() - 10);
}

#[test]
fn wrong_size_piece_is_uncorrectable_exit_2() {
    let dir = common::scratch("cli-scrub-sgp-size");
    let pieces = scatter_plain(&dir);
    let p = first_piece(&pieces);
    let mut b = fs::read(&p).unwrap();
    b.extend_from_slice(&[0u8; 16]);
    fs::write(&p, &b).unwrap();
    let out = sigil(&dir, &["doctor", "--scrub", "pieces"]);
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    assert_eq!(out.status.code(), Some(2), "{text}");
    assert!(text.contains("UNCORRECTABLE, left as is:"), "{text}");
    assert_eq!(fs::read(&p).unwrap().len(), b.len());
}

#[test]
fn huge_hostile_piece_is_not_checked_exit_3() {
    let dir = common::scratch("cli-scrub-sgp-huge");
    let pieces = scatter_plain(&dir);
    let src = first_piece(&pieces);
    let raw = fs::read(&src).unwrap();
    assert!(raw.len() >= 16 && raw[0..4] == *b"SGPC");
    let map_len = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
    let head = 12 + map_len + 4;
    assert!(raw.len() >= head);
    // Same map (so the header parses) and a body larger than the 64 MiB peek cap,
    // with a matching file size. The file is sparse so the test stays small.
    let body_len: u32 = (65 << 20) as u32;
    let mut prefix = raw[..12 + map_len].to_vec();
    prefix.extend_from_slice(&body_len.to_le_bytes());
    let huge = pieces.join("huge.sgp");
    {
        let mut f = fs::File::create(&huge).unwrap();
        f.write_all(&prefix).unwrap();
        let end = prefix.len() as u64 + u64::from(body_len);
        f.seek(SeekFrom::Start(end.saturating_sub(1))).unwrap();
        f.write_all(&[0]).unwrap();
    }
    let meta = fs::metadata(&huge).unwrap();
    assert_eq!(meta.len(), prefix.len() as u64 + u64::from(body_len));
    let out = sigil(&dir, &["doctor", "--scrub", "pieces"]);
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    assert_eq!(out.status.code(), Some(3), "{text}");
    assert!(
        text.contains("huge.sgp: not checked: this piece could not be checked"),
        "{text}"
    );
    // The other real pieces were still checked; this one was not treated as clean.
    assert!(text.contains("piece-000.sgp: ok"), "{text}");
}
