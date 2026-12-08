//! Geometry of a combined-repair file: block and slot sizes, how payload shards map to
//! stored blocks and outer code words, and the parity count that fits a size budget.

use crate::{Error, Result};

/// Stored block size: the unit of inner correction and of outer erasure.
pub(crate) const BLOCK: usize = 512;
/// Size of one head slot (one 4 KiB sector can hold at most one slot).
pub(crate) const SLOT: usize = 4096;
/// Head slots at each end of the file.
pub(crate) const SLOTS_PER_END: usize = 4;
/// Bytes of head slots at each end.
pub(crate) const END: u64 = (SLOT * SLOTS_PER_END) as u64;
/// Inner code word length (bytes): RS(255, 255 − 2t) over GF(2^8).
pub(crate) const INNER_N: usize = 255;
/// Inner code words per stored block (2 · 255 bytes, then 2 pad bytes).
pub(crate) const WORDS_PER_BLOCK: usize = 2;
/// Inner strength new files are written with: up to 4 wrong bytes per inner word.
pub(crate) const DEFAULT_T: u8 = 4;
/// Inner strengths a reader accepts.
pub(crate) const T_RANGE: std::ops::RangeInclusive<u8> = 1..=16;
/// Most data shards in one outer code word (the outer code's limit for this shape).
pub(crate) const MAX_ORIG: u32 = 32_768;
/// Largest payload accepted (1 PiB): bounds every count derived from a head.
pub(crate) const MAX_PAYLOAD: u64 = 1 << 50;

fn msg(s: impl Into<String>) -> Error {
    Error::Msg(s.into())
}

/// Where a stored body block sits in the outer code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Slot {
    /// Outer code word.
    pub(crate) word: u32,
    /// Index inside the word: `0..orig` data shards, then `orig..orig + rec` parity.
    pub(crate) index: u32,
}

/// The checked geometry of one combined-repair file.
///
/// Body block `b < groups · orig` is payload shard `b` (so the payload is stored in order),
/// and belongs to word `b mod groups`. Parity shard `j` of word `g` is body block
/// `groups · orig + j · groups + g`. Every word is therefore spread evenly across the whole
/// body, and a contiguous burst of `m` blocks costs each word at most `ceil(m / groups)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Shape {
    /// Inner strength (wrong bytes each inner word can correct).
    pub(crate) t: u8,
    /// Payload length in bytes.
    pub(crate) payload_len: u64,
    /// Outer code words.
    pub(crate) groups: u32,
    /// Data shards per outer word.
    pub(crate) orig: u32,
    /// Parity shards per outer word.
    pub(crate) rec: u32,
}

impl Shape {
    /// The shape for `payload_len` bytes at inner strength `t` with `rec` parity shards per
    /// word; refuses shapes the outer code cannot encode.
    pub(crate) fn new(t: u8, payload_len: u64, rec: u32) -> Result<Self> {
        if !T_RANGE.contains(&t) {
            return Err(msg("combined repair: inner strength out of range"));
        }
        if payload_len > MAX_PAYLOAD {
            return Err(msg("combined repair: payload too large"));
        }
        let sh = shard_len(t) as u64;
        let shards = payload_len.div_ceil(sh).max(1);
        let groups = shards.div_ceil(u64::from(MAX_ORIG));
        let orig = shards.div_ceil(groups);
        let groups =
            u32::try_from(groups).map_err(|_| msg("combined repair: too many code words"))?;
        let orig = u32::try_from(orig).map_err(|_| msg("combined repair: word too long"))?;
        if rec == 0 || !supported(orig, rec) {
            return Err(msg("combined repair: unsupported parity count"));
        }
        Ok(Shape {
            t,
            payload_len,
            groups,
            orig,
            rec,
        })
    }

    /// Payload bytes carried by one stored block.
    pub(crate) fn shard(&self) -> usize {
        shard_len(self.t)
    }

    /// Body blocks holding payload shards.
    pub(crate) fn data_blocks(&self) -> u64 {
        u64::from(self.groups) * u64::from(self.orig)
    }

    /// All body blocks (payload and parity).
    pub(crate) fn body_blocks(&self) -> u64 {
        u64::from(self.groups) * (u64::from(self.orig) + u64::from(self.rec))
    }

    /// Total stored bytes: head slots at both ends plus the body.
    pub(crate) fn stored(&self) -> u64 {
        2 * END + self.body_blocks() * BLOCK as u64
    }

    /// File offset of body block `b`.
    pub(crate) fn block_pos(b: u64) -> u64 {
        END + b * BLOCK as u64
    }

    /// File offset of the tail head slots (as written).
    pub(crate) fn tail_pos(&self) -> u64 {
        END + self.body_blocks() * BLOCK as u64
    }

    /// Where body block `b` sits in the outer code (`b < body_blocks()`).
    pub(crate) fn slot_of(&self, b: u64) -> Slot {
        let g = u64::from(self.groups);
        let d = self.data_blocks();
        // Both quotients are below `orig + rec <= 65536` and remainders below `groups`.
        if b < d {
            Slot {
                word: (b % g) as u32,
                index: (b / g) as u32,
            }
        } else {
            let p = b - d;
            Slot {
                word: (p % g) as u32,
                index: self.orig + (p / g) as u32,
            }
        }
    }

    /// Body block of index `i` in word `w` (inverse of [`Shape::slot_of`]).
    pub(crate) fn block_of(&self, w: u32, i: u32) -> u64 {
        let g = u64::from(self.groups);
        if i < self.orig {
            u64::from(i) * g + u64::from(w)
        } else {
            self.data_blocks() + u64::from(i - self.orig) * g + u64::from(w)
        }
    }
}

/// Payload bytes per block at inner strength `t`: two inner words of `255 − 2t` message
/// bytes, less the 4-byte CRC.
pub(crate) fn shard_len(t: u8) -> usize {
    WORDS_PER_BLOCK * (INNER_N - 2 * usize::from(t)) - 4
}

/// True when the outer code can encode `orig` data and `rec` parity shards.
pub(crate) fn supported(orig: u32, rec: u32) -> bool {
    orig > 0
        && rec > 0
        && orig <= MAX_ORIG
        && reed_solomon_simd::ReedSolomonEncoder::supports(orig as usize, rec as usize)
}

/// The shape with the most parity whose stored size is at most `target` bytes (at least one
/// parity shard per word, so a tiny payload may store more than `target`).
pub(crate) fn fit(payload_len: u64, t: u8, target: u64) -> Result<Shape> {
    let first = Shape::new(t, payload_len, 1)?;
    if first.stored() >= target {
        return Ok(first);
    }
    // Largest `rec` the outer code allows for this word length.
    let (mut lo, mut hi) = (1u32, 65_536u32.saturating_sub(first.orig));
    while hi > lo && !supported(first.orig, hi) {
        hi -= 1;
    }
    // Stored size grows with `rec`: binary search for the last `rec` that fits.
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        let s = Shape { rec: mid, ..first };
        if supported(first.orig, mid) && s.stored() <= target {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    Shape::new(t, payload_len, lo)
}
