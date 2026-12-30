//! Round-trip, damage and tamper tests for combined repair. Every damaged read must either
//! return the original bytes or be reported as lost / not matching its checksum; none may
//! pass as a clean, wrong result.

use super::head::{Head, REC_LEN, VERSION};
use super::inner::{BlockState, Inner};
use super::shape::{self, Shape, BLOCK, END, SLOT};
use super::*;
use sha2::{Digest, Sha256};
use std::path::PathBuf;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

/// Seal `payload` with about `extra` (fraction) of the payload as repair budget.
fn sealed(d: &Path, payload: &[u8], extra: f64) -> (PathBuf, Shape) {
    let input = d.join("payload.bin");
    std::fs::write(&input, payload).unwrap();
    let out = d.join("wrapped.sgcb");
    let _ = std::fs::remove_file(&out);
    let target = (payload.len() as f64 * (1.0 + extra)) as u64;
    let shape = wrap_file(&input, &out, DEFAULT_T, target, None).unwrap();
    assert_eq!(std::fs::metadata(&out).unwrap().len(), shape.stored());
    (out, shape)
}

fn read_all(path: &Path) -> (Vec<u8>, CombinedView) {
    let mut v = CombinedView::open(path).unwrap().expect("a combined file");
    let mut out = vec![0u8; v.payload_len() as usize];
    v.read_at(0, &mut out).unwrap();
    (out, v)
}

/// Read in small odd-sized pieces, as the pack readers do.
fn read_pieces(path: &Path) -> Vec<u8> {
    let mut v = CombinedView::open(path).unwrap().expect("a combined file");
    let len = v.payload_len() as usize;
    let mut out = vec![0u8; len];
    let mut off = 0;
    while off < len {
        let n = 777.min(len - off);
        v.read_at(off as u64, &mut out[off..off + n]).unwrap();
        off += n;
    }
    out
}

fn edit(path: &Path, f: impl FnOnce(&mut Vec<u8>)) {
    let mut b = std::fs::read(path).unwrap();
    f(&mut b);
    std::fs::write(path, b).unwrap();
}

/// Result of a full check: `Ok(true)` when the payload came back and matches the head.
fn verdict(path: &Path, payload: &[u8]) -> bool {
    let mut v = CombinedView::open(path).unwrap().expect("a combined file");
    let _ = v.findings().unwrap();
    let ok = v.report.blocks_lost == 0 && v.payload_sha().unwrap() == v.recorded_sha();
    if ok {
        let (got, _) = read_all(path);
        assert_eq!(
            got, payload,
            "a payload that matches its checksum must be the original"
        );
    }
    ok
}

#[test]
fn round_trips_at_many_sizes() {
    let d = crate::test_tmp::scratch("cmb-sizes");
    let mut r = Rng(0x5eed_0001);
    let sh = shape::shard_len(DEFAULT_T);
    for n in [
        0,
        1,
        100,
        sh - 1,
        sh,
        sh + 1,
        3 * sh + 7,
        65_537,
        (1 << 20) + 13,
    ] {
        let p = r.bytes(n);
        let (out, s) = sealed(d.path(), &p, 0.33);
        let (got, v) = read_all(&out);
        assert_eq!(got, p, "size {n}");
        assert_eq!(read_pieces(&out), p, "size {n}, small reads");
        assert_eq!(v.recorded_sha(), <[u8; 32]>::from(Sha256::digest(&p)));
        assert_eq!(
            v.report,
            CombinedReport {
                head: v.report.head,
                words_total: u64::from(s.groups),
                ..Default::default()
            }
        );
        assert_eq!(v.report.head.copies_damaged, 0);
        assert!(s.rec >= 1);
        let mut v = CombinedView::open(&out).unwrap().unwrap();
        assert_eq!(
            v.findings().unwrap(),
            None,
            "size {n}: a clean file has no findings"
        );
        std::fs::remove_file(&out).unwrap();
    }
}

#[test]
fn fit_spends_the_budget_and_never_more() {
    for (len, extra) in [
        (1u64 << 20, 0.33),
        (64 << 20, 0.33),
        (64 << 20, 1.0),
        (3 << 30, 0.33),
    ] {
        let target = (len as f64 * (1.0 + extra)) as u64;
        let s = shape::fit(len, DEFAULT_T, target).unwrap();
        assert!(s.stored() <= target, "{len} {extra}");
        let more = Shape {
            rec: s.rec + 1,
            ..s
        };
        assert!(more.stored() > target || !shape::supported(s.orig, s.rec + 1));
        // Every body block maps to one slot and back.
        for b in [
            0,
            1,
            s.data_blocks() - 1,
            s.data_blocks(),
            s.body_blocks() - 1,
        ] {
            let sl = s.slot_of(b);
            assert_eq!(s.block_of(sl.word, sl.index), b);
        }
    }
}

#[test]
fn bit_rot_is_fixed_in_place_and_sector_loss_rebuilt() {
    let d = crate::test_tmp::scratch("cmb-damage");
    let mut r = Rng(0x5eed_0002);
    let p = r.bytes(3 << 20);
    let (out, _) = sealed(d.path(), &p, 0.33);
    // Bit rot at 1e-3 per bit over the body.
    edit(&out, |b| {
        for i in END as usize..b.len() - END as usize {
            for bit in 0..8 {
                if r.below(1000) == 0 {
                    b[i] ^= 1 << bit;
                }
            }
        }
    });
    assert!(verdict(&out, &p));
    let (_, v) = read_all(&out);
    assert!(v.report.blocks_corrected > 0);
    // 15% of 512-byte sectors wiped on a fresh copy.
    let (out, s) = sealed(d.path(), &p, 0.33);
    edit(&out, |b| {
        let sectors = b.len() / BLOCK;
        for i in 0..sectors {
            if r.below(100) < 15 {
                b[i * BLOCK..(i + 1) * BLOCK].fill(0);
            }
        }
    });
    assert!(verdict(&out, &p));
    let (got, v) = read_all(&out);
    assert_eq!(got, p);
    assert!(v.report.blocks_rebuilt > 0);
    assert!(s.rec > 0);
}

#[test]
fn bursts_and_a_cut_off_end_are_rebuilt() {
    let d = crate::test_tmp::scratch("cmb-burst");
    let mut r = Rng(0x5eed_0003);
    let p = r.bytes(2 << 20);
    let (out, _) = sealed(d.path(), &p, 0.33);
    let len = std::fs::metadata(&out).unwrap().len() as usize;
    // One contiguous burst of 15% of the file in the middle.
    edit(&out, |b| {
        let n = len * 15 / 100;
        let at = len / 3;
        b[at..at + n].fill(0xA5);
    });
    assert!(verdict(&out, &p));
    // The last 10% of a fresh copy cut off (tail head copies gone with it).
    let (out, _) = sealed(d.path(), &p, 0.33);
    edit(&out, |b| b.truncate(len * 90 / 100));
    assert!(verdict(&out, &p));
}

#[test]
fn too_much_damage_is_reported_never_passed() {
    let d = crate::test_tmp::scratch("cmb-toomuch");
    let mut r = Rng(0x5eed_0004);
    let p = r.bytes(1 << 20);
    let (out, _) = sealed(d.path(), &p, 0.10);
    edit(&out, |b| {
        let sectors = b.len() / BLOCK;
        for i in 0..sectors {
            if r.below(100) < 40 {
                b[i * BLOCK..(i + 1) * BLOCK].fill(0);
            }
        }
    });
    assert!(!verdict(&out, &p));
    let mut v = CombinedView::open(&out).unwrap().unwrap();
    let f = v.findings().unwrap().expect("findings");
    assert!(f.contains("could not be rebuilt"), "{f}");
    assert!(v.report.blocks_lost > 0 && v.report.words_failed > 0);
    assert_eq!(
        v.report.words_deep_tried, 0,
        "far past the repair data, no deep retry runs"
    );
    assert!(!v.report.lost_ranges.is_empty());
}

#[test]
fn wrong_place_and_forged_repair_data_never_give_a_clean_wrong_payload() {
    let d = crate::test_tmp::scratch("cmb-forge");
    let mut r = Rng(0x5eed_0005);
    let p = r.bytes(1 << 20);
    let (out, s) = sealed(d.path(), &p, 0.33);
    // Two payload blocks swapped: each fails its block-number-bound CRC and is rebuilt.
    edit(&out, |b| {
        let (x, y) = (Shape::block_pos(3) as usize, Shape::block_pos(9) as usize);
        let tmp = b[x..x + BLOCK].to_vec();
        b.copy_within(y..y + BLOCK, x);
        b[y..y + BLOCK].copy_from_slice(&tmp);
    });
    assert!(verdict(&out, &p));
    // Forged parity: every parity block replaced by a well-formed block (right file id and
    // block number, so its inner code and CRC pass) holding random bytes, and a payload
    // block wiped so the outer code must use the parity.
    let (_, v) = read_all(&out);
    let id = v.head_file_id();
    let inner = Inner::new(s.t, id).unwrap();
    edit(&out, |b| {
        for blk in s.data_blocks()..s.body_blocks() {
            let shard = r.bytes(s.shard());
            let at = Shape::block_pos(blk) as usize;
            inner.encode(blk, &shard, &mut b[at..at + BLOCK]);
        }
        let at = Shape::block_pos(5) as usize;
        b[at..at + BLOCK].fill(0);
    });
    assert!(
        !verdict(&out, &p),
        "forged parity must not pass the payload checksum"
    );
    let mut v = CombinedView::open(&out).unwrap().unwrap();
    let f = v.findings().unwrap().expect("findings");
    assert!(f.contains("does not match its checksum"), "{f}");
}

#[test]
fn head_copies_vote_and_refuse() {
    let d = crate::test_tmp::scratch("cmb-head");
    let mut r = Rng(0x5eed_0006);
    let p = r.bytes(200_000);
    let (out, s) = sealed(d.path(), &p, 0.33);
    let slots: Vec<usize> = (0..4)
        .flat_map(|i| [i * SLOT, s.tail_pos() as usize + i * SLOT])
        .collect();
    // A different flipped byte in every copy: no copy passes, the vote rebuilds the head.
    let clean = std::fs::read(&out).unwrap();
    edit(&out, |b| {
        let mut n = 0;
        for &sl in &slots {
            for c in 0..SLOT / REC_LEN {
                b[sl + c * REC_LEN + n % REC_LEN] ^= 0x40;
                n += 1;
            }
        }
    });
    let v = CombinedView::open(&out).unwrap().expect("vote");
    assert!(v.report.head.by_vote);
    assert!(verdict(&out, &p));
    // The first slot wiped (file magic gone): still found from the other copies.
    std::fs::write(&out, &clean).unwrap();
    edit(&out, |b| b[..SLOT].fill(0));
    let v = CombinedView::open(&out).unwrap().expect("found");
    assert_eq!(v.report.head.copies_damaged, 32);
    // Two valid but different heads: refuse.
    std::fs::write(&out, &clean).unwrap();
    let (_, v) = read_all(&out);
    let mut other = Head {
        shape: s,
        file_id: v.head_file_id(),
        payload_sha: [7u8; 32],
        mode: None,
    }
    .to_slot();
    edit(&out, |b| b[SLOT..2 * SLOT].swap_with_slice(&mut other));
    let e = CombinedView::open(&out)
        .err()
        .expect("disagreeing heads refused");
    assert!(e.to_string().contains("disagree"), "{e}");
    // A newer layout version (valid checksum): refused with an update message.
    std::fs::write(&out, &clean).unwrap();
    edit(&out, |b| {
        for &sl in &slots {
            for c in 0..SLOT / REC_LEN {
                let at = sl + c * REC_LEN;
                b[at + 8] = VERSION + 1;
                let dg = Sha256::digest(&b[at..at + 96]);
                b[at + 96..at + REC_LEN].copy_from_slice(&dg);
            }
        }
    });
    let e = CombinedView::open(&out)
        .err()
        .expect("newer version refused");
    assert!(e.to_string().contains("update Sigil"), "{e}");
    // Not a combined file at all.
    std::fs::write(&out, &p).unwrap();
    assert!(CombinedView::open(&out).unwrap().is_none());
}

#[test]
fn deep_retry_recovers_a_word_one_byte_past_the_inner_radius() {
    let mut r = Rng(0x5eed_0007);
    let id = [9u8; 16];
    let inner = Inner::new(DEFAULT_T, id).unwrap();
    let shard = r.bytes(inner.shard());
    let mut blk = vec![0u8; BLOCK];
    inner.encode(77, &shard, &mut blk);
    // t + 1 = 5 wrong bytes in word 0, 2 in word 1.
    for &i in &[3usize, 40, 99, 180, 250, 255 + 7, 255 + 100] {
        blk[i] ^= 0x5A;
    }
    let mut out = vec![0u8; inner.shard()];
    let mut st = [BlockState::Clean];
    inner.decode(|_| 77, &blk, &mut out, &mut st);
    assert_eq!(st[0], BlockState::Lost);
    assert_eq!(inner.rescue(77, &blk).as_deref(), Some(&shard[..]));
    // The same block claimed at another number: the CRC refuses every guess.
    assert_eq!(inner.rescue(78, &blk), None);
    // A wiped block has nothing to guess from.
    assert_eq!(inner.rescue(77, &[0u8; BLOCK]), None);
}

/// Write `head` into every head slot of a file of its own stored length.
fn file_of(dir: &std::path::Path, name: &str, head: Head) -> PathBuf {
    let len = head.shape.stored() as usize;
    let mut buf = vec![0u8; len];
    let slot = head.to_slot();
    for i in 0..super::shape::SLOTS_PER_END {
        let at = i * SLOT;
        buf[at..at + SLOT].copy_from_slice(&slot);
        let tail = head.shape.tail_pos() as usize + i * SLOT;
        buf[tail..tail + SLOT].copy_from_slice(&slot);
    }
    let path = dir.join(name);
    std::fs::write(&path, buf).unwrap();
    path
}

fn retouch(rec: &mut [u8]) {
    let d = Sha256::digest(&rec[..96]);
    rec[96..REC_LEN].copy_from_slice(&d);
}

/// Unknown seal mode and a higher layout version are a newer sigil, not damage.
#[test]
fn unknown_mode_and_higher_version_say_newer_sigil() {
    let d = crate::test_tmp::scratch("cmb-newer-kind");
    let base = Head {
        shape: Shape::new(4, 100_000, 7).expect("shape"),
        file_id: [3; 16],
        payload_sha: [4; 32],
        mode: None,
    };
    let path = file_of(&d, "mode.sg1", base);
    edit(&path, |b| {
        for rec in b.chunks_mut(REC_LEN) {
            if rec.len() == REC_LEN && &rec[..8] == super::head::MAGIC.as_slice() {
                rec[10] = 4;
                retouch(rec);
            }
        }
    });
    let e = match CombinedView::open(&path) {
        Err(e) => e,
        Ok(v) => panic!("unknown seal mode was not refused: {}", v.is_some()),
    };
    let t = e.to_string();
    assert!(t.contains("made by a newer sigil"), "{t}");
    assert!(t.contains("update Sigil"), "{t}");

    let path = file_of(&d, "ver.sg1", base);
    edit(&path, |b| {
        for rec in b.chunks_mut(REC_LEN) {
            if rec.len() == REC_LEN && &rec[..8] == super::head::MAGIC.as_slice() {
                rec[8] = VERSION + 1;
                retouch(rec);
            }
        }
    });
    let e = match CombinedView::open(&path) {
        Err(e) => e,
        Ok(_) => panic!("higher layout version was not refused"),
    };
    let t = e.to_string();
    assert!(t.contains("made by a newer sigil"), "{t}");
    assert!(t.contains("update Sigil"), "{t}");
    // One flipped marker bit, checksum left stale: the other copies still open the file.
    // Checksum damage is not reported as a newer sigil.
    let path = file_of(&d, "bad.sg1", base);
    edit(&path, |b| b[0] ^= 0x01);
    let v = CombinedView::open(&path).expect("one bad copy is not a refusal");
    assert!(v.is_some(), "other head copies still name the file");
}

/// A combined prefix is not a Tome, and every real Tome version is not combined.
#[test]
fn combined_prefix_is_not_a_tome() {
    use super::head::is_combined_prefix;
    let d = crate::test_tmp::scratch("cmb-not-tome");
    for v in 1u8..=5 {
        let p = d.join(format!("v{v}"));
        let mut b = b"SGDR\x00xxxx".to_vec();
        b[4] = v;
        std::fs::write(&p, &b).unwrap();
        assert!(crate::is_dir_pack(&p), "Tome version {v}");
        assert_eq!(crate::tome_version(&p), Some(v));
        assert!(!is_combined_prefix(&b), "version {v}");
    }
    // Version 6 is still a Tome this build does not know, not a combined file.
    let future = d.join("v6");
    std::fs::write(&future, b"SGDR\x06xxxx").unwrap();
    assert!(crate::is_dir_pack(&future));
    assert_eq!(crate::tome_version(&future), Some(6));
    assert!(!is_combined_prefix(b"SGDR\x06"));
    let cmb = d.join("cmb");
    std::fs::write(&cmb, b"SGDRWRAP").unwrap();
    assert!(!crate::is_dir_pack(&cmb), "reserved version is not a Tome");
    assert_eq!(crate::tome_version(&cmb), None);
    assert!(is_combined_prefix(b"SGDRWRAP"));
    // One byte, all zeros, all one other byte: not a Tome and not combined.
    for (name, bytes) in [
        ("empty", &[][..]),
        ("one", &[0x00][..]),
        ("ff", &[0xff; 8][..]),
    ] {
        let p = d.join(name);
        std::fs::write(&p, bytes).unwrap();
        assert!(!crate::is_dir_pack(&p), "{name}");
        assert!(crate::tome_version(&p).is_none(), "{name}");
        assert!(!is_combined_prefix(bytes), "{name}");
    }
}

#[test]
fn bounded_folder_writer_matches_normal_writer() {
    let d = crate::test_tmp::scratch("bounded-wrap");
    let mut rng = Rng(0x158);
    for (n, t) in [(1usize, 4u8), (490, 16), (3_000_001, 4), (3_100_000, 1)] {
        let payload = rng.bytes(n);
        let input = d.join("input");
        std::fs::write(&input, &payload).unwrap();
        let shape = Shape::new(t, n as u64, if n > 1_000_000 { 64 } else { 2 }).unwrap();
        let sh = shape.shard();
        let mut decoded = Vec::new();
        for bounded in [false, true] {
            let out = d.join(if bounded { "bounded" } else { "normal" });
            let mut src = File::open(&input).unwrap();
            let mut dst = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&out)
                .unwrap();
            let head = if bounded {
                wrap::wrap_bounded(&mut src, &mut dst, shape, None).unwrap()
            } else {
                wrap::wrap(&mut src, &mut dst, shape, None).unwrap()
            };
            drop(dst);
            let bytes = std::fs::read(&out).unwrap();
            assert_eq!(bytes.len() as u64, shape.stored());
            let count = shape.body_blocks() as usize;
            let from = END as usize;
            let inner = inner::Inner::new(t, head.file_id).unwrap();
            let mut shards = vec![0u8; count * sh];
            let mut states = vec![BlockState::Lost; count];
            inner.decode(
                |i| i as u64,
                &bytes[from..from + count * BLOCK],
                &mut shards,
                &mut states,
            );
            assert!(states.iter().all(|s| *s == BlockState::Clean));
            decoded.push(shards);

            // The damaged bodies must also rebuild through the bounded reader.
            edit(&out, |b| {
                for block in [0, shape.data_blocks() - 1] {
                    let at = Shape::block_pos(block) as usize;
                    b[at..at + BLOCK].fill(0xff);
                }
            });
            let mut v = CombinedView::open(&out).unwrap().unwrap();
            v.limit_memory();
            let mut got = vec![0u8; n];
            v.read_at(0, &mut got).unwrap();
            assert!(got == payload, "n={n}, t={t}, bounded={bounded}");
        }
        assert!(decoded[0] == decoded[1], "parity differs: n={n}, t={t}");
    }
}
