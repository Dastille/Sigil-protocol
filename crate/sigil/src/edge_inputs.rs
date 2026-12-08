//! Shared edge-input corpus and damage helpers for tests of data-handling code.
//!
//! Test code that seals, repairs, or parses bytes should run over [`corpus`] instead of
//! picking a few convenient inputs, so a rule that only fails on a tiny, constant, or
//! boundary-sized input is met by a test before it is met by a user. The sizes sit on the
//! places where layout changes: one byte either side of the cipher block (16), of the shard
//! counts `k` (8, 12, 16) times a small shard length, of the 64 KiB piece floor, and of
//! 1 MiB and 4 MiB ([`DEFAULT_PIECE`]).
//!
//! Limits: this is the in-memory seal. The multi-chunk work pack and streaming readers
//! need file-based tests.

use crate::{header, Header};

/// How an input's bytes are filled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fill {
    /// Every byte 0x00.
    Zeros,
    /// Every byte 0xFF (any single repeated non-zero byte).
    Same,
    /// Two bytes alternating (`0xAA`, `0x55`).
    Alternating,
    /// `0, 1, 2, ... 255, 0, ...`
    Counting,
    /// Incompressible pseudo-random bytes, fixed by the seed.
    Random,
}

impl Fill {
    pub(crate) const ALL: [Fill; 5] = [
        Fill::Zeros,
        Fill::Same,
        Fill::Alternating,
        Fill::Counting,
        Fill::Random,
    ];
}

/// `len` bytes of the given fill. `seed` only matters for [`Fill::Random`].
pub(crate) fn bytes(fill: Fill, len: usize, seed: u64) -> Vec<u8> {
    match fill {
        Fill::Zeros => vec![0; len],
        Fill::Same => vec![0xFF; len],
        Fill::Alternating => (0..len)
            .map(|i| if i % 2 == 0 { 0xAA } else { 0x55 })
            .collect(),
        Fill::Counting => (0..len).map(|i| (i % 256) as u8).collect(),
        Fill::Random => {
            let mut x = seed | 1;
            (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    (x >> 24) as u8
                })
                .collect()
        }
    }
}

/// Sizes up to a few KiB where layout changes: empty, 1 byte, tiny, and one byte either
/// side of the cipher block, `k` times a small shard length, and the powers of two.
pub(crate) fn small_sizes() -> Vec<usize> {
    let mut v: Vec<usize> = vec![
        0, 1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 257,
        1023, 1024, 1025, 4095, 4096, 4097,
    ];
    for k in [8usize, 12, 16] {
        for m in [1usize, 2, 3, 5, 8, 16] {
            v.extend([k * m - 1, k * m, k * m + 1]);
        }
    }
    v.sort_unstable();
    v.dedup();
    v
}

/// Sizes at the piece floor (64 KiB), 1 MiB, and [`crate::DEFAULT_PIECE`] (4 MiB), each
/// with one byte either side.
pub(crate) fn large_sizes() -> Vec<usize> {
    let mut v = Vec::new();
    for edge in [64 * 1024, 1 << 20, crate::DEFAULT_PIECE as usize] {
        v.extend([edge - 1, edge, edge + 1]);
    }
    v
}

/// One named input.
#[derive(Clone, Debug)]
pub(crate) struct Edge {
    pub(crate) label: String,
    pub(crate) data: Vec<u8>,
}

fn edges(sizes: &[usize], fills: &[Fill]) -> Vec<Edge> {
    sizes
        .iter()
        .flat_map(|&len| {
            fills.iter().map(move |&fill| Edge {
                label: format!("{fill:?}-{len}"),
                data: bytes(fill, len, 0x5EED ^ len as u64),
            })
        })
        .collect()
}

/// Every [`small_sizes`] length in every [`Fill`].
pub(crate) fn corpus() -> Vec<Edge> {
    edges(&small_sizes(), &Fill::ALL)
}

/// Every [`large_sizes`] length, zeros and random only (the two extremes of compression).
pub(crate) fn large_corpus() -> Vec<Edge> {
    edges(&large_sizes(), &[Fill::Zeros, Fill::Random])
}

/// Where the shards of a classic seal sit: the header and the file offset of
/// each present shard body. A shard's 4-byte CRC trailer follows its body.
pub(crate) fn shard_offsets(seal: &[u8]) -> Option<(Header, Vec<usize>)> {
    let (h, prefix, _) = crate::locate_header(seal).ok()?;
    let offs = header::gather_graded_shards_at(seal, &h, prefix).1;
    Some((h, offs.into_iter().flatten().collect()))
}

/// Flip every bit of each shard's 4-byte CRC trailer, leaving every body intact. Every
/// shard then fails its checksum although all of the data is still there.
pub(crate) fn flip_crc_trailers(seal: &[u8]) -> Vec<u8> {
    let all: Vec<usize> = shard_offsets(seal)
        .map(|(_, offs)| (0..offs.len()).collect())
        .unwrap_or_default();
    flip_crc_of(seal, &all)
}

/// Flip the CRC trailer of each listed shard (by position among the present shards),
/// leaving the bodies intact.
pub(crate) fn flip_crc_of(seal: &[u8], which: &[usize]) -> Vec<u8> {
    let mut out = seal.to_vec();
    if let Some((h, offs)) = shard_offsets(seal) {
        let sl = h.shard_len as usize;
        for &i in which {
            if let Some(&off) = offs.get(i) {
                if let Some(crc) = out.get_mut(off + sl..off + sl + 4) {
                    crc.iter_mut().for_each(|b| *b ^= 0xFF);
                }
            }
        }
    }
    out
}

/// Zero the body and CRC of each listed shard (by position among the present shards).
pub(crate) fn wipe_shards(seal: &[u8], which: &[usize]) -> Vec<u8> {
    let mut out = seal.to_vec();
    if let Some((h, offs)) = shard_offsets(seal) {
        let sl = h.shard_len as usize;
        for &i in which {
            if let Some(&off) = offs.get(i) {
                let end = (off + sl + 4).min(out.len());
                out[off..end].fill(0);
            }
        }
    }
    out
}

/// Flip one bit in the body of each listed shard.
pub(crate) fn flip_body_bits(seal: &[u8], which: &[usize], seed: u64) -> Vec<u8> {
    let mut out = seal.to_vec();
    if let Some((h, offs)) = shard_offsets(seal) {
        let sl = h.shard_len as usize;
        let mut x = seed | 1;
        for &i in which {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            if let (Some(&off), true) = (offs.get(i), sl > 0) {
                let bit = (x % (sl as u64 * 8)) as usize;
                out[off + bit / 8] ^= 1 << (bit % 8);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn corpus_covers_the_required_shapes() {
        let c = corpus();
        let has = |len: usize, fill: Fill| c.iter().any(|e| e.label == format!("{fill:?}-{len}"));
        assert!(has(0, Fill::Zeros), "empty");
        assert!(has(1, Fill::Same), "one byte");
        for fill in Fill::ALL {
            assert!(
                has(15, fill) && has(16, fill) && has(17, fill),
                "block {fill:?}"
            );
        }
        // k * 3 for each default k, one either side.
        for k in [8usize, 12, 16] {
            assert!(has(3 * k - 1, Fill::Random) && has(3 * k + 1, Fill::Random));
        }
        let large = large_sizes();
        for edge in [1usize << 20, 4 << 20] {
            assert!(large.contains(&(edge - 1)) && large.contains(&(edge + 1)));
        }
    }

    #[test]
    fn fills_are_what_they_say() {
        assert!(bytes(Fill::Zeros, 9, 1).iter().all(|&b| b == 0));
        assert!(bytes(Fill::Same, 9, 1).iter().all(|&b| b == 0xFF));
        assert_eq!(bytes(Fill::Counting, 3, 1), vec![0, 1, 2]);
        assert_eq!(bytes(Fill::Random, 64, 7), bytes(Fill::Random, 64, 7));
        assert_ne!(bytes(Fill::Random, 64, 7), bytes(Fill::Random, 64, 8));
    }

    #[test]
    fn damage_helpers_change_only_what_they_name() {
        let data = bytes(Fill::Random, 500, 3);
        let sg = crate::seal(&data, crate::Mode::Reflection, None, "e.bin", false).unwrap();
        for hurt in [
            flip_crc_trailers(&sg),
            wipe_shards(&sg, &[0, 1]),
            flip_body_bits(&sg, &[2], 9),
        ] {
            assert_eq!(hurt.len(), sg.len());
            assert_ne!(hurt, sg);
        }
    }
}
