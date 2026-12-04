//! "Any k of n" proof for Sigil's repair code (roadmap step 16): every possible set of k
//! shards rebuilds the payload byte for byte, for both coding backends, in systematic (v2) and
//! evaluation (v1) form. Exhaustive for the default shapes (all 1,820 sets of 12 of 16 and all
//! 12,870 sets of 8 of 16); sampled for the larger shapes `choose_kn` can pick. A singular
//! subset (the flaw in the original PAR2 matrix, see the PAR3 specification) would show up as
//! an error or as different bytes.

use crate::mds::{CauchyRs, MdsBackend, VandermondeRs};
use crate::{rs, Mode};

fn payload(len: usize, seed: u64) -> Vec<u8> {
    // splitmix64: deterministic, non-compressible test bytes.
    let mut s = seed;
    (0..len)
        .map(|_| {
            s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = s;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            (z ^ (z >> 31)) as u8
        })
        .collect()
}

/// Calls `f` with every k-subset of `0..n` (as a bit mask), n <= 32.
fn each_subset(n: usize, k: usize, f: &mut dyn FnMut(u32)) -> usize {
    let mut count = 0;
    for mask in 0u64..(1u64 << n) {
        if mask.count_ones() as usize == k {
            f(mask as u32);
            count += 1;
        }
    }
    count
}

fn keep(shards: &[Vec<u8>], mask: u32) -> Vec<Option<Vec<u8>>> {
    shards
        .iter()
        .enumerate()
        .map(|(i, s)| (mask & (1 << i) != 0).then(|| s.clone()))
        .collect()
}

#[test]
fn every_k_subset_rebuilds_default_shapes() {
    let data = payload(12 * 16 * 3 + 5, 1); // several columns per shard, ragged tail
    let backends: [Box<dyn MdsBackend>; 2] = [Box::new(VandermondeRs), Box::new(CauchyRs::new())];
    for (mode, expect) in [(Mode::Reflection, 1_820usize), (Mode::Seal, 12_870)] {
        let (k, n) = mode.kn();
        for be in &backends {
            let shards = be.encode(&data, k, n).unwrap();
            let mut bad = Vec::new();
            let count = each_subset(
                n,
                k,
                &mut |m| match be.decode(&keep(&shards, m), k, data.len()) {
                    Ok(out) if out == data => {}
                    _ => bad.push(m),
                },
            );
            assert_eq!(count, expect);
            assert!(
                bad.is_empty(),
                "{} {mode:?}: {} bad subsets, first {:#x}",
                be.name(),
                bad.len(),
                bad[0]
            );
            // k - 1 shards never "decode": every (k-1)-subset is refused.
            let mut wrongly_ok = 0;
            each_subset(n, k - 1, &mut |m| {
                if be.decode(&keep(&shards, m), k, data.len()).is_ok() {
                    wrongly_ok += 1;
                }
            });
            assert_eq!(wrongly_ok, 0, "{} {mode:?}", be.name());
        }
        // v1 (evaluation code, older files): every k-subset through the shared decoder.
        let v1 = rs::encode_shards_v1(&data, k, n).unwrap();
        let mut bad = 0;
        each_subset(n, k, &mut |m| {
            if rs::decode_shards(&keep(&v1, m), k, data.len(), false)
                .ok()
                .as_deref()
                != Some(&data[..])
            {
                bad += 1;
            }
        });
        assert_eq!(bad, 0, "v1 {mode:?}");
    }
}

#[test]
fn glyph_needs_all_sixteen() {
    let data = payload(1000, 2);
    let (k, n) = Mode::Glyph.kn();
    assert_eq!((k, n), (16, 16));
    let shards = rs::stripe(&data, n);
    let all: Vec<Option<Vec<u8>>> = shards.iter().cloned().map(Some).collect();
    assert_eq!(rs::unstripe(&all, data.len()).unwrap(), data);
    for gone in 0..n {
        let mut s = all.clone();
        s[gone] = None;
        assert!(
            rs::unstripe(&s, data.len()).is_err(),
            "glyph opened without shard {gone}"
        );
    }
}

#[test]
fn sampled_k_subsets_rebuild_large_shapes() {
    // Shapes choose_kn picks for bigger files (Reflection n % 4 == 0 up to 252, Seal even up to
    // 254). 2,000 random k-subsets each, plus the first-k, last-k and every-other sets.
    let mut rng = 0x0051_6711_u64;
    let mut next = move || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    for (k, n) in [(48usize, 64usize), (64, 128), (127, 254), (189, 252)] {
        let data = payload(k * 3 + 1, k as u64);
        let shards = rs::encode_shards(&data, k, n).unwrap();
        let mut sets: Vec<Vec<usize>> = vec![(0..k).collect(), (n - k..n).collect()];
        sets.push(
            (0..n)
                .step_by(2)
                .take(k)
                .chain((1..n).step_by(2))
                .take(k)
                .collect(),
        );
        for _ in 0..2_000 {
            let mut idx: Vec<usize> = (0..n).collect();
            for i in (1..n).rev() {
                idx.swap(i, (next() % (i as u64 + 1)) as usize);
            }
            idx.truncate(k);
            sets.push(idx);
        }
        for idx in sets {
            let parts: Vec<(usize, Vec<u8>)> =
                idx.iter().map(|&i| (i, shards[i].clone())).collect();
            let out = rs::decode_indexed(&parts, k, data.len(), true).unwrap();
            assert_eq!(out, data, "k={k} n={n}");
        }
    }
}

#[test]
fn whole_seal_opens_from_any_sampled_k_shards() {
    // Through the real file: seal, then make every shard outside the chosen set fail its CRC.
    let data = payload(3000, 3);
    for (mode, step) in [(Mode::Reflection, 7usize), (Mode::Seal, 41)] {
        let (k, n) = mode.kn();
        let file = crate::seal(&data, mode, None, "f.bin", false).unwrap();
        let (h, prefix, _) = crate::header::locate_header(&file).unwrap();
        assert_eq!((h.k as usize, h.n as usize), (k, n));
        let offs: Vec<usize> = crate::header::gather_live_shard_refs(&file, &h, prefix)
            .iter()
            .map(|s| s.unwrap().as_ptr() as usize - file.as_ptr() as usize)
            .collect();
        let mut tried = 0;
        let mut i = 0usize;
        each_subset(n, k, &mut |m| {
            i += 1;
            if !i.is_multiple_of(step) {
                return;
            }
            let mut f = file.clone();
            for (s, &o) in offs.iter().enumerate() {
                if m & (1 << s) == 0 {
                    f[o] ^= 0xff;
                }
            }
            assert_eq!(
                crate::unseal(&f, None).unwrap(),
                data,
                "{mode:?} mask {m:#x}"
            );
            tried += 1;
        });
        assert!(tried > 250, "{tried}");
    }
}
