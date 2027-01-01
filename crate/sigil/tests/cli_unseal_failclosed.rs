//! CLI regression: a damaged large-file pack must never unseal (or mend) to a
//! silently truncated file. Either the whole file comes back byte-exact, or the
//! command exits nonzero with a clear error and leaves no output behind.
//! Wrong-recipient and reordered-block copies fail closed the same way.
mod common;
use sigil::{locate_header, HEADER_SIZE};
use std::path::Path;
use std::process::Command;

fn sigil(dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .args(common::pass_via_file(args))
        .output()
        .expect("run sigil")
}

fn setup(tag: &str) -> (common::Scratch, Vec<u8>) {
    let dir = common::scratch(&format!("cli-fc-{tag}"));
    let mut x = 0x2545f4914f6cdd1du64;
    // 6 MB: two 4 MiB chunk stars, the shape from the original bug report.
    let data: Vec<u8> = (0..6_000_000)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect();
    std::fs::write(dir.join("a.bin"), &data).unwrap();
    let o = sigil(
        &dir,
        &[
            "seal", "--mode", "seal", "--shards", "254", "-o", "a.sg1", "a.bin",
        ],
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    (dir, data)
}

fn no_leftovers(dir: &Path, name: &str) {
    assert!(!dir.join(name).exists(), "{name} must not be written");
    assert!(
        !dir.join(format!("{name}.sigil-part")).exists(),
        "part file must be removed"
    );
}

#[test]
fn damaged_pack_head_fails_closed_not_truncated() {
    let (dir, data) = setup("head");
    let o = sigil(&dir, &["unseal", "a.sg1", "-o", "ok.bin"]);
    assert!(o.status.success());
    assert_eq!(std::fs::read(dir.join("ok.bin")).unwrap(), data);

    let original = std::fs::read(dir.join("a.sg1")).unwrap();
    let mut pack = original.clone();
    pack[..50].fill(0); // pack head (magic, sizes) gone; first chunk star mostly intact
    std::fs::write(dir.join("torn.sg1"), &pack).unwrap();

    // Guards carry a checksummed copy of the head, and SGFC names both chunk
    // stars. layout() restores the head and framing only after that
    // confirmation, so unseal must return the original 6 MB — not the first
    // star alone (the old truncated-success bug this test was written to
    // catch). The fail-closed contract is unchanged: never a short file.
    let o = sigil(&dir, &["unseal", "torn.sg1", "-o", "out.bin"]);
    assert!(
        o.status.success(),
        "guard-restored head must unseal, stderr: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(
        std::fs::read(dir.join("out.bin")).unwrap(),
        data,
        "must be the original 6 MB, not a truncated first star"
    );
    std::fs::remove_file(dir.join("out.bin")).unwrap();

    // mend must not collapse it into a healthy-looking single-chunk seal.
    // With an intact guard it restores the original two-star work pack.
    let o = sigil(&dir, &["mend", "torn.sg1", "-o", "m.sg1"]);
    assert!(
        o.status.success(),
        "mend should restore from the guard: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    let mended = std::fs::read(dir.join("m.sg1")).unwrap();
    assert!(
        mended.starts_with(b"SGWK"),
        "mend must write a work pack, not a lone star"
    );
    let nlen = mended[17] as usize;
    let nstars = u32::from_le_bytes(mended[18 + nlen..18 + nlen + 4].try_into().unwrap());
    assert!(
        nstars >= 2,
        "must not collapse to a single-chunk seal, got {nstars}"
    );
    let o = sigil(&dir, &["unseal", "m.sg1", "-o", "mended.bin"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(std::fs::read(dir.join("mended.bin")).unwrap(), data);

    // Head and SGFC both gone: confirmation is impossible, so unseal and mend
    // must refuse and write nothing (the original fail-closed path).
    let mut no_confirm = original.clone();
    no_confirm[..50].fill(0);
    let n = no_confirm.len();
    no_confirm[n - 4096..].fill(0);
    std::fs::write(dir.join("gone.sg1"), &no_confirm).unwrap();
    let o = sigil(&dir, &["unseal", "gone.sg1", "-o", "gone.bin"]);
    assert!(
        !o.status.success(),
        "must exit nonzero when confirmation is impossible, stdout: {}",
        String::from_utf8_lossy(&o.stdout)
    );
    no_leftovers(&dir, "gone.bin");
    std::fs::write(dir.join("keep.bin"), b"previous").unwrap();
    let o = sigil(&dir, &["unseal", "gone.sg1", "-o", "keep.bin"]);
    assert!(!o.status.success());
    assert_eq!(std::fs::read(dir.join("keep.bin")).unwrap(), b"previous");
    let o = sigil(&dir, &["mend", "gone.sg1", "-o", "m2.sg1"]);
    assert!(
        !o.status.success(),
        "mend must refuse when confirmation is impossible: {}",
        String::from_utf8_lossy(&o.stdout)
    );
    assert!(!dir.join("m2.sg1").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn truncated_pack_fails_closed_and_leaves_nothing() {
    let (dir, data) = setup("trunc");
    let pack = std::fs::read(dir.join("a.sg1")).unwrap();
    for (i, cut) in [pack.len() / 2, pack.len() - 10, pack.len() * 3 / 4, 100]
        .into_iter()
        .enumerate()
    {
        let name = format!("cut{i}.sg1");
        std::fs::write(dir.join(&name), &pack[..cut]).unwrap();
        let o = sigil(&dir, &["unseal", &name, "-o", "out.bin"]);
        if o.status.success() {
            // Only the unprotected facet trailer was cut: every chunk is still
            // there and verified, so the whole file must come back exactly.
            assert_eq!(
                std::fs::read(dir.join("out.bin")).unwrap(),
                data,
                "cut at {cut}"
            );
            std::fs::remove_file(dir.join("out.bin")).unwrap();
        } else {
            no_leftovers(&dir, "out.bin");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

fn text(o: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn ok(dir: &Path, args: &[&str]) {
    let o = sigil(dir, args);
    assert!(o.status.success(), "{args:?}: {}", text(&o));
}

fn fails_closed(dir: &Path, args: &[&str], out_name: &str) {
    let o = sigil(dir, args);
    assert!(
        !o.status.success(),
        "{args:?} must fail closed, stdout: {}",
        text(&o)
    );
    no_leftovers(dir, out_name);
    no_part_files(dir);
}

fn no_part_files(dir: &Path) {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).expect("read_dir") {
            let p = e.expect("entry").path();
            if p.is_dir() {
                stack.push(p);
            } else {
                let name = p.file_name().unwrap().to_string_lossy();
                assert!(
                    !name.contains("sigil-part"),
                    "leftover part file {}",
                    p.display()
                );
            }
        }
    }
}

fn fill(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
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

/// Reverse every shard body (and its CRC) of a classic seal. CRCs stay valid, so
/// the copy looks intact until the Merkle / SHA-256 check; repair cannot put the
/// original order back.
fn reverse_shard_bodies(sg: &mut [u8]) {
    let (h, prefix, _) = locate_header(sg).expect("header");
    let lead = if h.ember() { HEADER_SIZE } else { 0 } + if h.vow() { 128 } else { 0 };
    let sl = h.shard_len as usize;
    let stride = lead + sl + 4;
    let n = h.n as usize;
    assert!(n >= 2, "need at least two shards");
    let mut bodies: Vec<Vec<u8>> = (0..n)
        .map(|i| {
            let start = prefix + i * stride + lead;
            sg[start..start + sl + 4].to_vec()
        })
        .collect();
    bodies.reverse();
    for (i, body) in bodies.iter().enumerate() {
        let start = prefix + i * stride + lead;
        sg[start..start + sl + 4].copy_from_slice(body);
    }
}

/// (start, end) of each chunk star in an SGWK pack.
fn pack_star_spans(pack: &[u8]) -> Vec<(usize, usize)> {
    assert_eq!(&pack[0..4], b"SGWK", "work pack");
    let nlen = pack[17] as usize;
    let mut off = 18 + nlen;
    let stars = u32::from_le_bytes(pack[off..off + 4].try_into().unwrap()) as usize;
    off += 4;
    if pack[4] == 2 {
        off += 4;
    }
    let mut v = Vec::new();
    for _ in 0..stars {
        let len = u64::from_le_bytes(pack[off..off + 8].try_into().unwrap()) as usize;
        off += 8;
        v.push((off, off + len));
        off += len;
    }
    v
}

/// Swap two chunk stars and rewrite the length prefixes so the pack still frames.
fn swap_pack_stars(pack: &[u8], a: usize, b: usize) -> Vec<u8> {
    let spans = pack_star_spans(pack);
    assert!(
        spans.len() >= 2,
        "need two chunk stars, got {}",
        spans.len()
    );
    let head_end = spans[0].0 - 8;
    let mut stars: Vec<&[u8]> = spans.iter().map(|&(x, y)| &pack[x..y]).collect();
    stars.swap(a, b);
    let mut out = pack[..head_end].to_vec();
    for st in stars {
        out.extend_from_slice(&(st.len() as u64).to_le_bytes());
        out.extend_from_slice(st);
    }
    out.extend_from_slice(&pack[spans.last().unwrap().1..]);
    out
}

const SGTO_HEADER: usize = 8;
const RECIPIENT_REC: usize = 8 + 32 + 12 + 16 + 32;

fn sgto_len_at(file: &[u8], off: usize) -> Option<usize> {
    if off + SGTO_HEADER > file.len() || file[off..off + 4] != *b"SGTO" {
        return None;
    }
    let count = file[off + 5] as usize;
    let mut i = off + SGTO_HEADER;
    for _ in 0..count {
        if i >= file.len() {
            return None;
        }
        let kind = file[i];
        i += 1;
        let rec = match kind {
            1 => RECIPIENT_REC,
            2 => 12 + 16 + 32,
            3 => 16 + 4 + 4 + 4 + 12 + 16 + 32,
            _ => return None,
        };
        if i + rec > file.len() {
            return None;
        }
        i += rec;
    }
    if i + 4 > file.len() {
        return None;
    }
    Some(i + 4 - off)
}

fn crc_good_sgto(file: &[u8], off: usize) -> Option<usize> {
    let len = sgto_len_at(file, off)?;
    let got = u32::from_le_bytes(file[off + len - 4..off + len].try_into().ok()?);
    (crc32(&file[off..off + len - 4]) == got).then_some(len)
}

fn sgto_offsets(file: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + SGTO_HEADER <= file.len() {
        if crc_good_sgto(file, i).is_some() {
            out.push(i);
            i += 4;
        } else {
            i += 1;
        }
    }
    out
}

fn rewrite_sgto_crc(file: &mut [u8], off: usize) {
    let len = sgto_len_at(file, off).expect("sgto");
    let crc = crc32(&file[off..off + len - 4]);
    file[off + len - 4..off + len].copy_from_slice(&crc.to_le_bytes());
}

/// Flip one ciphertext byte of every X25519 wrap, then refresh the block CRC so
/// the spare copy cannot silently restore a CRC-failed front block.
fn tamper_recipient_wraps(file: &mut [u8]) {
    let offs = sgto_offsets(file);
    assert!(
        offs.len() >= 2,
        "front SGTO and tail spare, got {}",
        offs.len()
    );
    for off in offs {
        let len = sgto_len_at(file, off).unwrap();
        let count = file[off + 5] as usize;
        let mut i = off + SGTO_HEADER;
        for _ in 0..count {
            let kind = file[i];
            i += 1;
            if kind == 1 {
                file[i + 68] ^= 0x5a;
                i += RECIPIENT_REC;
            } else if kind == 2 {
                i += 12 + 16 + 32;
            } else {
                i += 16 + 4 + 4 + 4 + 12 + 16 + 32;
            }
        }
        assert_eq!(i + 4, off + len);
        rewrite_sgto_crc(file, off);
    }
}

/// Copy every CRC-good SGTO block from `donor` onto the matching blocks of `dst`.
fn swap_wrap_blocks(dst: &mut [u8], donor: &[u8]) {
    let d_offs = sgto_offsets(dst);
    let s_offs = sgto_offsets(donor);
    assert_eq!(d_offs.len(), s_offs.len(), "same wrap copies");
    assert!(!d_offs.is_empty());
    for (d, s) in d_offs.iter().zip(s_offs.iter()) {
        let dl = sgto_len_at(dst, *d).unwrap();
        let sl = sgto_len_at(donor, *s).unwrap();
        assert_eq!(dl, sl, "wrap blocks must be the same length");
        dst[*d..*d + dl].copy_from_slice(&donor[*s..*s + sl]);
    }
}

fn keygen(dir: &Path, name: &str) {
    ok(dir, &["keygen", "-o", &format!("{name}.sgk")]);
}

#[test]
fn single_file_wrong_recipient_fails_closed() {
    let dir = common::scratch("cli-fc-wrong-recip");
    keygen(&dir, "a");
    keygen(&dir, "b");
    let data = fill(257, 11);
    std::fs::write(dir.join("a.bin"), &data).unwrap();
    ok(&dir, &["seal", "--to", "a.sgk.pub", "-o", "a.sg1", "a.bin"]);
    ok(
        &dir,
        &["unseal", "a.sg1", "-o", "ok.bin", "--identity", "a.sgk"],
    );
    assert_eq!(std::fs::read(dir.join("ok.bin")).unwrap(), data);
    fails_closed(
        &dir,
        &["unseal", "a.sg1", "-o", "wrong.bin", "--identity", "b.sgk"],
        "wrong.bin",
    );
}

#[test]
fn multi_recipient_opens_for_listed_keys_and_fails_closed_for_others() {
    let dir = common::scratch("cli-fc-multi-recip");
    keygen(&dir, "a");
    keygen(&dir, "b");
    keygen(&dir, "c");
    let data = fill(300, 13);
    std::fs::write(dir.join("m.bin"), &data).unwrap();
    ok(
        &dir,
        &[
            "seal",
            "--to",
            "a.sgk.pub",
            "--to",
            "b.sgk.pub",
            "-o",
            "m.sg1",
            "m.bin",
        ],
    );
    for (id, out) in [("a.sgk", "from-a.bin"), ("b.sgk", "from-b.bin")] {
        ok(&dir, &["unseal", "m.sg1", "-o", out, "--identity", id]);
        assert_eq!(std::fs::read(dir.join(out)).unwrap(), data);
    }
    fails_closed(
        &dir,
        &["unseal", "m.sg1", "-o", "from-c.bin", "--identity", "c.sgk"],
        "from-c.bin",
    );

    let original = std::fs::read(dir.join("m.sg1")).unwrap();
    let mut tampered = original.clone();
    tamper_recipient_wraps(&mut tampered);
    std::fs::write(dir.join("tampered.sg1"), &tampered).unwrap();
    for (id, out) in [
        ("a.sgk", "tamp-a.bin"),
        ("b.sgk", "tamp-b.bin"),
        ("c.sgk", "tamp-c.bin"),
    ] {
        fails_closed(
            &dir,
            &["unseal", "tampered.sg1", "-o", out, "--identity", id],
            out,
        );
    }

    std::fs::write(dir.join("other.bin"), fill(300, 99)).unwrap();
    ok(
        &dir,
        &[
            "seal",
            "--to",
            "a.sgk.pub",
            "--to",
            "b.sgk.pub",
            "-o",
            "other.sg1",
            "other.bin",
        ],
    );
    let donor = std::fs::read(dir.join("other.sg1")).unwrap();
    let mut swapped = original;
    swap_wrap_blocks(&mut swapped, &donor);
    std::fs::write(dir.join("swapped-wrap.sg1"), &swapped).unwrap();
    fails_closed(
        &dir,
        &[
            "unseal",
            "swapped-wrap.sg1",
            "-o",
            "swap-a.bin",
            "--identity",
            "a.sgk",
        ],
        "swap-a.bin",
    );
    fails_closed(
        &dir,
        &[
            "unseal",
            "swapped-wrap.sg1",
            "-o",
            "swap-b.bin",
            "--identity",
            "b.sgk",
        ],
        "swap-b.bin",
    );
}

#[test]
fn reversed_shards_fail_closed_on_unseal_and_verify() {
    let dir = common::scratch("cli-fc-shard-rev");
    let data = fill(4096, 17);
    std::fs::write(dir.join("s.bin"), &data).unwrap();
    for (tag, extra) in [("plain", &[][..]), ("pass", &["--pass", "shard-pass"][..])] {
        let sealed = format!("{tag}.sg1");
        let mut seal_args = vec!["seal", "--mode", "glyph", "-o", &sealed, "s.bin"];
        seal_args.extend_from_slice(extra);
        ok(&dir, &seal_args);
        let mut sg = std::fs::read(dir.join(&sealed)).unwrap();
        reverse_shard_bodies(&mut sg);
        let torn = format!("{tag}-rev.sg1");
        std::fs::write(dir.join(&torn), &sg).unwrap();
        let out = format!("{tag}-out.bin");
        let mut unseal_args = vec!["unseal", &torn, "-o", &out];
        unseal_args.extend_from_slice(extra);
        fails_closed(&dir, &unseal_args, &out);
        let mut verify_args = vec!["verify", &torn];
        verify_args.extend_from_slice(extra);
        let v = sigil(&dir, &verify_args);
        assert!(
            !v.status.success(),
            "{tag} verify reversed shards: {}",
            text(&v)
        );
        no_part_files(&dir);
    }
}

#[test]
fn swapped_pack_chunks_fail_closed_on_unseal_and_verify() {
    let dir = common::scratch("cli-fc-chunk-swap");
    // Just over 4 MiB: two chunk stars, modest memory.
    let data = fill(4 * 1024 * 1024 + 4096, 19);
    std::fs::write(dir.join("p.bin"), &data).unwrap();
    for (tag, extra) in [("plain", &[][..]), ("pass", &["--pass", "chunk-pass"][..])] {
        let sealed = format!("{tag}.sg1");
        // Combined repair is the default above 1 MiB and wraps the pack; --standard-repair
        // writes the SGWK pack whose chunk stars can be swapped in place.
        let mut seal_args = vec!["seal", "--standard-repair", "-o", &sealed, "p.bin"];
        seal_args.extend_from_slice(extra);
        ok(&dir, &seal_args);
        let pack = std::fs::read(dir.join(&sealed)).unwrap();
        assert_eq!(&pack[0..4], b"SGWK", "{tag}: expected a two-chunk pack");
        assert!(
            pack_star_spans(&pack).len() >= 2,
            "{tag}: need at least two chunk stars"
        );
        let swapped = swap_pack_stars(&pack, 0, 1);
        let torn = format!("{tag}-swap.sg1");
        std::fs::write(dir.join(&torn), &swapped).unwrap();
        let out = format!("{tag}-out.bin");
        let mut unseal_args = vec!["unseal", &torn, "-o", &out];
        unseal_args.extend_from_slice(extra);
        fails_closed(&dir, &unseal_args, &out);
        let mut verify_args = vec!["verify", &torn];
        verify_args.extend_from_slice(extra);
        let v = sigil(&dir, &verify_args);
        assert!(
            !v.status.success(),
            "{tag} verify swapped chunks: {}",
            text(&v)
        );
        no_part_files(&dir);
        // A successful unseal of the intact pack still returns the original bytes.
        let good = format!("{tag}-ok.bin");
        let mut good_args = vec!["unseal", &sealed, "-o", &good];
        good_args.extend_from_slice(extra);
        ok(&dir, &good_args);
        assert_eq!(std::fs::read(dir.join(&good)).unwrap(), data);
    }
}
