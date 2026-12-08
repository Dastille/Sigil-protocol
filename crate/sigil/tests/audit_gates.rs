//! Regression tests for the repair gates: Glyph mend, gather, Geas, and vow damage.
//! Bit flips, truncation, and a wrong key must still fail closed.
mod common;

use sigil::{
    gather_piece_dirs, locate_header, mend_bytes, repair_scan, scatter_pieces, seal, seal_ex,
    sha256, unseal, unseal_ex, verify, Mode, HEADER_SIZE,
};
use std::path::Path;
use std::process::{Command, Stdio};

fn msg(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i.wrapping_mul(17) & 255) as u8).collect()
}

fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xffff_ffffu32;
    for &b in data {
        c ^= u32::from(b);
        for _ in 0..8 {
            let mask = (c & 1).wrapping_neg();
            c = (c >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !c
}

/// Flip one payload byte of shard `index` and recompute that shard's CRC-32.
fn retouch_shard(file: &mut [u8], index: usize) {
    let (h, prefix, _) = locate_header(file).expect("header");
    let lead = if h.ember() { HEADER_SIZE } else { 0 } + if h.vow() { 128 } else { 0 };
    let sl = h.shard_len as usize;
    let stride = lead + sl + 4;
    let start = prefix + index * stride + lead;
    file[start] ^= 0x01;
    let sum = crc32(&file[start..start + sl]);
    file[start + sl..start + sl + 4].copy_from_slice(&sum.to_le_bytes());
}

fn flip_header_digest(file: &mut [u8]) {
    file[24] ^= 0x5a;
    file[108..112].fill(0);
    let sum = crc32(&file[..HEADER_SIZE]);
    file[108..112].copy_from_slice(&sum.to_le_bytes());
}

/// Zero every shard payload and leave the vow copies where they are.
fn wipe_shard_bodies(file: &mut [u8]) {
    let (h, prefix, _) = locate_header(file).expect("header");
    let lead = if h.ember() { HEADER_SIZE } else { 0 } + if h.vow() { 128 } else { 0 };
    let sl = h.shard_len as usize;
    let stride = lead + sl + 4;
    for i in 0..h.n as usize {
        let start = prefix + i * stride + lead;
        if start + sl <= file.len() {
            file[start..start + sl].fill(0);
        }
    }
}

/// Damage the first `n` vow blocks (front, then each Ember) by one bit.
fn damage_vows(file: &mut [u8], n: usize) {
    let (h, prefix, _) = locate_header(file).expect("header");
    assert!(h.vow());
    let mut slots = Vec::new();
    if prefix >= 128 {
        slots.push(prefix - 128);
    }
    if h.ember() {
        let lead = HEADER_SIZE + 128;
        let stride = lead + h.shard_len as usize + 4;
        for i in 0..h.n as usize {
            slots.push(prefix + i * stride + HEADER_SIZE);
        }
    }
    for at in slots.into_iter().take(n) {
        file[at + 60] ^= 0xff;
    }
}

fn cli(dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("run sigil")
}

#[test]
fn glyph_mend_refuses_a_crc_valid_shard_edit() {
    let plain = msg(4000);
    let mut glyph = seal(&plain, Mode::Glyph, None, "g.bin", false).unwrap();
    retouch_shard(&mut glyph, 0);
    assert!(
        mend_bytes(&glyph).is_err(),
        "glyph mend must not return bytes that fail the true-name check"
    );
    let mut seal_mode = seal(&plain, Mode::Seal, None, "s.bin", false).unwrap();
    retouch_shard(&mut seal_mode, 0);
    assert!(mend_bytes(&seal_mode).is_err());
}

#[test]
fn glyph_mend_refuses_a_rewritten_digest() {
    let plain = b"glyph true-name gate";
    let mut file = seal(plain, Mode::Glyph, None, "g.bin", false).unwrap();
    assert_eq!(locate_header(&file).unwrap().0.digest, sha256(plain));
    flip_header_digest(&mut file);
    assert!(mend_bytes(&file).is_err());
}

#[test]
fn cli_glyph_mend_exits_nonzero_and_writes_nothing() {
    let d = common::scratch("glyph-mend-exit");
    std::fs::write(d.join("in.bin"), msg(4000)).unwrap();
    let made = cli(&d, &["seal", "--mode", "glyph", "-o", "g.sg1", "in.bin"]);
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
    let mut raw = std::fs::read(d.join("g.sg1")).unwrap();
    retouch_shard(&mut raw, 3);
    std::fs::write(d.join("g.sg1"), &raw).unwrap();
    let o = cli(&d, &["mend", "-o", "m.sg1", "g.sg1"]);
    assert!(
        !o.status.success(),
        "stdout {}",
        String::from_utf8_lossy(&o.stdout)
    );
    assert!(
        !d.join("m.sg1").exists(),
        "a failed mend must not leave the output"
    );
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(
        o.status.code(),
        Some(2),
        "a glyph that fails its own check is too damaged: {text}"
    );
    assert!(
        !text.contains("piece list incomplete"),
        "the refusal must name the failed check, not an incomplete piece list: {text}"
    );
}

#[test]
fn gather_refuses_a_crc_valid_wrong_data_shard() {
    let plain = msg(8000);
    let file = seal(&plain, Mode::Seal, None, "scan.bin", false).unwrap();
    let d = common::scratch("gather-gate");
    scatter_pieces(&file, &d).unwrap();
    let path = d.join("piece-003.sgp");
    let mut raw = std::fs::read(&path).unwrap();
    retouch_piece(&mut raw);
    std::fs::write(&path, &raw).unwrap();
    assert!(
        gather_piece_dirs(&[d.path()]).is_err(),
        "gather must not return an archive that fails the hash tree"
    );
}

fn retouch_piece(raw: &mut [u8]) {
    assert_eq!(&raw[0..4], b"SGPC");
    let map_len = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
    let map_end = 12 + map_len;
    let h = locate_header(&raw[12..map_end]).unwrap().0;
    let lead = if h.ember() { HEADER_SIZE } else { 0 } + if h.vow() { 128 } else { 0 };
    let sl = h.shard_len as usize;
    let start = map_end + 4 + lead;
    raw[start] ^= 0x01;
    let sum = crc32(&raw[start..start + sl]);
    raw[start + sl..start + sl + 4].copy_from_slice(&sum.to_le_bytes());
}

#[test]
fn damaged_vow_copies_keep_the_geas_and_mend_stays_openable() {
    let plain = msg(4000);
    let companion = b"required-companion";
    let file = seal_ex(
        &plain,
        Mode::Reflection,
        None,
        "n.bin",
        false,
        "covenant",
        &[sha256(companion)],
    )
    .unwrap();
    let mut damaged = file.clone();
    damage_vows(&mut damaged, 2);
    assert!(
        unseal(&damaged, None).is_err(),
        "a surviving vow copy must still require the companion"
    );
    assert_eq!(
        unseal_ex(&damaged, None, &[companion.to_vec()]).unwrap(),
        plain
    );
    let healed = mend_bytes(&damaged).expect("mend from a surviving vow copy");
    assert_eq!(
        unseal_ex(&healed, None, &[companion.to_vec()]).unwrap(),
        plain
    );
    let (_, merkle_ok, live, k, _) = verify(&healed).unwrap();
    assert!(merkle_ok);
    assert!(live >= k, "mended file live={live} need={k}");
    let scan = repair_scan::scan_bytes(&damaged).unwrap().describe();
    assert!(
        !scan.contains("no damage found"),
        "scan and verify must agree the vow damage is visible: {scan}"
    );
}

#[test]
fn every_vow_copy_damaged_fails_closed() {
    let plain = b"geas payload";
    let companion = b"required-companion";
    let mut file = seal_ex(
        plain,
        Mode::Seal,
        None,
        "n.bin",
        false,
        "covenant",
        &[sha256(companion)],
    )
    .unwrap();
    let n = locate_header(&file).unwrap().0.n as usize;
    damage_vows(&mut file, 1 + n);
    assert!(unseal_ex(&file, None, &[companion.to_vec()]).is_err());
    assert!(mend_bytes(&file).is_err());
    assert!(
        verify(&file).is_err(),
        "verify must not report a file whose every vow copy is gone"
    );
    let scan = repair_scan::scan_bytes(&file).unwrap();
    assert_eq!(scan.path, repair_scan::RepairPath::NotEnough);
    let words = scan.describe();
    assert!(!words.contains("no damage found"), "{words}");
    assert!(!words.contains("quick repair should be enough"), "{words}");
}

#[test]
fn bitflip_truncation_and_wrong_key_fail_closed() {
    let plain = msg(3000);
    let file = seal(&plain, Mode::Seal, Some("correct horse"), "t.bin", false).unwrap();
    assert!(unseal(&file, Some("wrong horse")).is_err());
    assert!(unseal(&file, None).is_err());
    assert_eq!(unseal(&file, Some("correct horse")).unwrap(), plain);

    let mut flipped = file.clone();
    let (h, prefix, _) = locate_header(&flipped).unwrap();
    let lead = if h.ember() { HEADER_SIZE } else { 0 };
    // One bit in a shard body, CRC left stale: ordinary damage, not a forged checksum.
    flipped[prefix + lead + 8] ^= 0x01;
    if let Ok(out) = unseal(&flipped, Some("correct horse")) {
        assert_eq!(out, plain, "a bit flip must not change the plaintext");
    }
    let cut = &file[..file.len() / 2];
    if let Ok(out) = unseal(cut, Some("correct horse")) {
        assert_eq!(out, plain, "a short file must not return other bytes");
    }
}

/// Rewrite the CRC of one vow block so it still parses, but no longer matches the others.
fn disagree_vow(file: &mut [u8], index: usize) {
    let (h, prefix, _) = locate_header(file).expect("header");
    assert!(h.vow() && h.ember());
    let lead = HEADER_SIZE + 128;
    let stride = lead + h.shard_len as usize + 4;
    let at = if index == 0 {
        prefix - 128
    } else {
        prefix + (index - 1) * stride + HEADER_SIZE
    };
    // Byte 50 is inside the companion hash. Flipping the name byte is a no-op
    // when the vow stores no purpose text, and the copy would still agree.
    file[at + 50] ^= 0x01;
    let sum = crc32(&file[at..at + 124]);
    file[at + 124..at + 128].copy_from_slice(&sum.to_le_bytes());
}

fn bound(n: usize) -> (Vec<u8>, Vec<u8>) {
    let plain = msg(n);
    let companion = b"required-companion".to_vec();
    let file = seal_ex(
        &plain,
        Mode::Seal,
        None,
        "n.bin",
        false,
        "covenant",
        &[sha256(&companion)],
    )
    .unwrap();
    (file, companion)
}

fn out_text(o: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// Offsets where a real star header starts (a pack head is SGWK, not SGIL).
fn star_offsets(file: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 4 < file.len() {
        if file[i..].starts_with(b"SGIL") {
            if let Ok((h, _, recovered)) = locate_header(&file[i..]) {
                // Keystone copies repeat the same header every 160 bytes. Keep the
                // first of each run so one star is not counted four times.
                let new_star = out.last().is_none_or(|prev| i - prev > 2048);
                if !recovered && h.n > 0 && new_star {
                    out.push(i);
                    i += HEADER_SIZE;
                    continue;
                }
            }
        }
        i += 1;
    }
    out
}

#[test]
fn disagreeing_vow_copies_are_not_recoverable() {
    let (mut file, companion) = bound(4000);
    disagree_vow(&mut file, 1);
    assert!(
        unseal_ex(&file, None, &[companion]).is_err(),
        "unseal refuses copies that do not agree"
    );
    assert!(verify(&file).is_err(), "verify must refuse too");
    let scan = repair_scan::scan_bytes(&file).unwrap();
    let words = scan.describe();
    assert_eq!(scan.path, repair_scan::RepairPath::NotEnough, "{words}");
    assert!(!words.contains("no damage found"), "{words}");
    assert!(!words.contains("quick repair should be enough"), "{words}");
    assert!(
        mend_bytes(&file).is_err(),
        "mend must not pick the front copy"
    );

    let d = common::scratch("vow-disagree");
    std::fs::write(d.join("bad.sg1"), &file).unwrap();
    for args in [
        &["verify", "bad.sg1"][..],
        &["mend", "--scan", "bad.sg1"][..],
        &["unseal", "-o", "out.bin", "bad.sg1"][..],
        &["mend", "-o", "m.sg1", "bad.sg1"][..],
    ] {
        let o = cli(&d, args);
        assert_eq!(o.status.code(), Some(2), "{}: {}", args[0], out_text(&o));
    }
    assert!(!d.join("m.sg1").exists());
    assert!(!d.join("out.bin").exists());
}

#[test]
fn lost_vow_copies_exit_2() {
    let (mut file, _) = bound(4000);
    let n = locate_header(&file).unwrap().0.n as usize;
    damage_vows(&mut file, 1 + n);
    assert!(verify(&file).is_err());
    let d = common::scratch("vow-gone");
    std::fs::write(d.join("bad.sg1"), &file).unwrap();
    for args in [
        &["verify", "bad.sg1"][..],
        &["mend", "--scan", "bad.sg1"][..],
        &["mend", "-o", "m.sg1", "bad.sg1"][..],
    ] {
        let o = cli(&d, args);
        assert_eq!(o.status.code(), Some(2), "{}: {}", args[0], out_text(&o));
    }
    assert!(!d.join("m.sg1").exists());
}

#[test]
fn pack_mend_rebuilds_a_damaged_vow() {
    let d = common::scratch("pack-vow");
    let plain = msg(200_000);
    std::fs::write(d.join("in.bin"), &plain).unwrap();
    std::fs::write(d.join("c.bin"), b"required-companion").unwrap();
    let made = cli(
        &d,
        &[
            "seal", "--chunk", "65536", "--bind", "c.bin", "-o", "p.sg1", "in.bin",
        ],
    );
    assert!(made.status.success(), "{}", out_text(&made));
    let mut raw = std::fs::read(d.join("p.sg1")).unwrap();
    let stars = star_offsets(&raw);
    assert!(
        stars.len() >= 2,
        "expected a multi-part pack, got {stars:?}"
    );
    damage_vows(&mut raw[stars[0]..], 1);
    std::fs::write(d.join("p.sg1"), &raw).unwrap();
    let before = repair_scan::scan_path(d.join("p.sg1").as_path()).unwrap();
    assert_ne!(before.path, repair_scan::RepairPath::NotNeeded);

    let o = cli(&d, &["mend", "-o", "m.sg1", "p.sg1"]);
    assert_eq!(o.status.code(), Some(0), "{}", out_text(&o));
    let after = repair_scan::scan_path(d.join("m.sg1").as_path()).unwrap();
    let words = after.describe();
    assert_eq!(after.path, repair_scan::RepairPath::NotNeeded, "{words}");
    assert!(
        !words.contains("quick repair should be enough"),
        "mending must not leave a file that still asks for repair: {words}"
    );
    let opened = cli(
        &d,
        &["unseal", "--bind", "c.bin", "-o", "back.bin", "m.sg1"],
    );
    assert!(opened.status.success(), "{}", out_text(&opened));
    assert_eq!(std::fs::read(d.join("back.bin")).unwrap(), plain);
}

#[test]
fn pack_mend_refuses_a_disagreeing_vow() {
    let d = common::scratch("pack-disagree");
    std::fs::write(d.join("in.bin"), msg(200_000)).unwrap();
    std::fs::write(d.join("c.bin"), b"required-companion").unwrap();
    let made = cli(
        &d,
        &[
            "seal", "--chunk", "65536", "--bind", "c.bin", "-o", "p.sg1", "in.bin",
        ],
    );
    assert!(made.status.success(), "{}", out_text(&made));
    let mut raw = std::fs::read(d.join("p.sg1")).unwrap();
    let stars = star_offsets(&raw);
    assert!(stars.len() >= 2, "expected a multi-part pack");
    disagree_vow(&mut raw[stars[0]..], 1);
    std::fs::write(d.join("p.sg1"), &raw).unwrap();
    let o = cli(&d, &["mend", "-o", "m.sg1", "p.sg1"]);
    assert_eq!(o.status.code(), Some(2), "{}", out_text(&o));
    assert!(
        !d.join("m.sg1").exists(),
        "a refused pack mend must not write"
    );
    let scan = cli(&d, &["mend", "--scan", "p.sg1"]);
    assert_eq!(scan.status.code(), Some(2), "{}", out_text(&scan));
    let words = out_text(&scan);
    assert!(!words.contains("no damage found"), "{words}");
    assert!(!words.contains("quick repair should be enough"), "{words}");
}

#[test]
fn glyph_gather_missing_one_piece_exits_2() {
    let d = common::scratch("glyph-gather-short");
    std::fs::write(d.join("in.bin"), msg(4000)).unwrap();
    let made = cli(&d, &["seal", "--mode", "glyph", "-o", "g.sg1", "in.bin"]);
    assert!(made.status.success(), "{}", out_text(&made));
    let scattered = cli(&d, &["scatter", "-o", "pieces", "g.sg1"]);
    assert!(scattered.status.success(), "{}", out_text(&scattered));
    std::fs::remove_file(d.join("pieces").join("piece-000.sgp")).unwrap();
    let o = cli(&d, &["gather", "-o", "out.sg1", "pieces"]);
    let text = out_text(&o);
    assert_eq!(o.status.code(), Some(2), "{text}");
    assert!(
        text.contains("have 15"),
        "a short Glyph gather must say how many pieces it has: {text}"
    );
    assert!(!d.join("out.sg1").exists());
    let partial = cli(&d, &["gather", "--partial", "-o", "out.sg1", "pieces"]);
    let partial_text = out_text(&partial);
    assert_eq!(partial.status.code(), Some(2), "{partial_text}");
    assert!(partial_text.contains("have 15"), "{partial_text}");
}

#[test]
fn scan_exits_2_only_when_the_vow_cannot_be_recovered() {
    let d = common::scratch("scan-exit");
    let (file, _) = bound(4000);
    let mut gone = file.clone();
    let n = locate_header(&gone).unwrap().0.n as usize;
    damage_vows(&mut gone, 1 + n);
    std::fs::write(d.join("vow.sg1"), &gone).unwrap();
    let vow = cli(&d, &["mend", "--scan", "vow.sg1"]);
    assert_eq!(vow.status.code(), Some(2), "{}", out_text(&vow));

    std::fs::write(d.join("in.bin"), msg(200_000)).unwrap();
    let made = cli(&d, &["seal", "-o", "a.sg1", "in.bin"]);
    assert!(made.status.success(), "{}", out_text(&made));
    let raw = std::fs::read(d.join("a.sg1")).unwrap();

    let mut wiped = raw.clone();
    // The body, not the magic: every shard fails and looks wiped.
    let body = HEADER_SIZE.min(wiped.len());
    wiped[body..].fill(0);
    std::fs::write(d.join("wiped.sg1"), &wiped).unwrap();
    let w = cli(&d, &["mend", "--scan", "wiped.sg1"]);
    let wtext = out_text(&w);
    assert_eq!(w.status.code(), Some(0), "{wtext}");
    assert!(
        wtext.contains("probably too damaged"),
        "a wiped body is still reported: {wtext}"
    );
    assert!(
        wtext.contains("Estimated time"),
        "a wiped body still prints the estimate: {wtext}"
    );

    let mut cut = raw;
    cut.truncate(cut.len() * 3 / 4);
    std::fs::write(d.join("cut.sg1"), &cut).unwrap();
    let c = cli(&d, &["mend", "--scan", "cut.sg1"]);
    let ctext = out_text(&c);
    assert_eq!(c.status.code(), Some(0), "{ctext}");
    assert!(
        ctext.contains("Estimated time"),
        "a truncation that is not a lost vow still prints the estimate: {ctext}"
    );
}

fn bound_seal(dir: &Path, bytes: usize) -> Vec<u8> {
    std::fs::write(dir.join("in.bin"), msg(bytes)).unwrap();
    std::fs::write(dir.join("c.bin"), b"required-companion").unwrap();
    let made = cli(dir, &["seal", "--bind", "c.bin", "-o", "a.sg1", "in.bin"]);
    assert!(made.status.success(), "{}", out_text(&made));
    std::fs::read(dir.join("a.sg1")).unwrap()
}

#[test]
fn scan_exits_0_when_one_vow_copy_survives_a_damaged_body() {
    let d = common::scratch("scan-vow-body");
    let raw = bound_seal(&d, 200_000);
    let n = locate_header(&raw).unwrap().0.n as usize;
    assert_eq!(
        n, 16,
        "a bound seal keeps a front vow and one after each shard"
    );

    let mut one = raw.clone();
    damage_vows(&mut one, 1);
    let mut wiped = one.clone();
    wipe_shard_bodies(&mut wiped);
    std::fs::write(d.join("wiped.sg1"), &wiped).unwrap();
    let w = cli(&d, &["mend", "--scan", "wiped.sg1"]);
    let wtext = out_text(&w);
    assert_eq!(w.status.code(), Some(0), "{wtext}");
    assert!(
        !wtext.contains("NOT recoverable"),
        "16 good vow copies are still a repair: {wtext}"
    );
    assert!(wtext.contains("Estimated time"), "{wtext}");

    let mut cut = one;
    cut.truncate(cut.len() / 2);
    std::fs::write(d.join("cut.sg1"), &cut).unwrap();
    let c = cli(&d, &["mend", "--scan", "cut.sg1"]);
    let ctext = out_text(&c);
    assert_eq!(c.status.code(), Some(0), "{ctext}");
    assert!(!ctext.contains("NOT recoverable"), "{ctext}");

    let mut gone = raw;
    damage_vows(&mut gone, 1 + n);
    std::fs::write(d.join("gone.sg1"), &gone).unwrap();
    let g = cli(&d, &["mend", "--scan", "--json", "gone.sg1"]);
    let gtext = out_text(&g);
    assert_eq!(g.status.code(), Some(2), "{gtext}");
    assert!(gtext.contains("\"vow_lost\":true"), "{gtext}");
    assert!(
        !gtext.contains("Estimated time"),
        "a lost vow must not quote a repair time and then say it is not recoverable: {gtext}"
    );
}

#[test]
fn gather_refusal_exits_2() {
    let d = common::scratch("gather-exit");
    std::fs::write(d.join("in.bin"), msg(8000)).unwrap();
    let made = cli(&d, &["seal", "-o", "in.sg1", "in.bin"]);
    assert!(made.status.success(), "{}", out_text(&made));
    let scattered = cli(&d, &["scatter", "-o", "pieces", "in.sg1"]);
    assert!(scattered.status.success(), "{}", out_text(&scattered));
    let path = d.join("pieces").join("piece-003.sgp");
    let mut raw = std::fs::read(&path).unwrap();
    retouch_piece(&mut raw);
    std::fs::write(&path, &raw).unwrap();
    let o = cli(&d, &["gather", "-o", "out.sg1", "pieces"]);
    assert_eq!(o.status.code(), Some(2), "{}", out_text(&o));
    assert!(!d.join("out.sg1").exists());
}
