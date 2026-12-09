//! The inner code: every stored 512-byte block is two RS(255, 255 − 2t) code words over
//! GF(2^8) (systematic, the crate's own code) and two zero pad bytes. The words carry one
//! payload shard and a CRC-32 of that shard bound to the file id and the block number.
//!
//! Decoding a block fixes up to `t` wrong bytes in each word ([`crate::grs::Grs`]); a block
//! whose words cannot be fixed, or whose CRC still fails afterwards, is *lost* and becomes an
//! erasure for the outer code. The CRC stays after correction because a decoder pushed past
//! its radius can land on a wrong code word, and because an all-zero sector is a valid code
//! word; binding the block number also makes a block read from the wrong place lost.

use super::shape::{shard_len, BLOCK, INNER_N, WORDS_PER_BLOCK};
use crate::grs::Grs;
use crate::{gf, rs, Result};
use crc32fast::Hasher;

/// What decoding one block found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BlockState {
    /// Read as written.
    Clean,
    /// Wrong bytes were corrected by the inner code.
    Corrected,
    /// Not trustworthy: an erasure for the outer code.
    Lost,
}

/// Inner code constants for one file.
pub(crate) struct Inner {
    k: usize,
    sh: usize,
    r: usize,
    grs: Grs,
    /// Systematic parity rows, `r × k`.
    pm: Vec<u8>,
    file_id: [u8; 16],
}

/// Blocks handled per matrix pass (bounded scratch).
const BATCH: usize = 1024;

impl Inner {
    /// The inner code at strength `t` for the file `file_id`.
    pub(crate) fn new(t: u8, file_id: [u8; 16]) -> Result<Self> {
        let r = 2 * usize::from(t);
        let k = INNER_N - r;
        Ok(Inner {
            k,
            sh: shard_len(t),
            r,
            grs: Grs::new(k, INNER_N)?,
            pm: rs::parity_matrix(k, INNER_N)?,
            file_id,
        })
    }

    /// Payload bytes per block.
    pub(crate) fn shard(&self) -> usize {
        self.sh
    }

    fn crc(&self, index: u64, shard: &[u8]) -> u32 {
        let mut h = Hasher::new();
        h.update(&self.file_id);
        h.update(&index.to_le_bytes());
        h.update(shard);
        h.finalize()
    }

    /// Parity of `words` messages of `k` bytes each (`msgs[w * k..]`), written to
    /// `par[w * r..]`.
    fn parity(&self, msgs: &[u8], words: usize, par: &mut [u8]) {
        // Column c of the batch holds byte c of every message, so one matrix pass codes
        // every word at once with the SIMD multiply-accumulate.
        let mut cols = vec![0u8; self.k * words];
        for w in 0..words {
            for c in 0..self.k {
                cols[c * words + w] = msgs[w * self.k + c];
            }
        }
        let mut rows = vec![0u8; self.r * words];
        {
            let ins: Vec<&[u8]> = cols.chunks(words).collect();
            let mut outs: Vec<&mut [u8]> = rows.chunks_mut(words).collect();
            gf::matrix_apply(&self.pm, &ins, &mut outs);
        }
        for w in 0..words {
            for j in 0..self.r {
                par[w * self.r + j] = rows[j * words + w];
            }
        }
    }

    /// Encode shards (`shards.len()` a multiple of [`Inner::shard`]) that become body blocks
    /// `first, first + 1, …`; writes one 512-byte block per shard to `out`.
    pub(crate) fn encode(&self, first: u64, shards: &[u8], out: &mut [u8]) {
        let sh = self.shard();
        let msg_len = WORDS_PER_BLOCK * self.k;
        for (bi, (sch, och)) in shards
            .chunks(BATCH * sh)
            .zip(out.chunks_mut(BATCH * BLOCK))
            .enumerate()
        {
            let blocks = sch.len() / sh;
            let mut msgs = vec![0u8; blocks * msg_len];
            for (j, (s, m)) in sch.chunks(sh).zip(msgs.chunks_mut(msg_len)).enumerate() {
                let index = first + (bi * BATCH + j) as u64;
                m[..sh].copy_from_slice(s);
                m[sh..].copy_from_slice(&self.crc(index, s).to_le_bytes());
            }
            let words = blocks * WORDS_PER_BLOCK;
            let mut par = vec![0u8; words * self.r];
            self.parity(&msgs, words, &mut par);
            for (j, o) in och.chunks_mut(BLOCK).enumerate().take(blocks) {
                for w in 0..WORDS_PER_BLOCK {
                    let wi = j * WORDS_PER_BLOCK + w;
                    let at = w * INNER_N;
                    o[at..at + self.k].copy_from_slice(&msgs[wi * self.k..(wi + 1) * self.k]);
                    o[at + self.k..at + INNER_N]
                        .copy_from_slice(&par[wi * self.r..(wi + 1) * self.r]);
                }
                o[WORDS_PER_BLOCK * INNER_N..].fill(0);
            }
        }
    }

    /// Decode stored blocks (`blocks.len()` a multiple of 512); block `i` is body block
    /// `index(i)`. The shards go to `shards` (one [`Inner::shard`] each; a lost block gets
    /// its raw message bytes, never trusted) and one state per block to `states`.
    pub(crate) fn decode(
        &self,
        index: impl Fn(usize) -> u64,
        blocks: &[u8],
        shards: &mut [u8],
        states: &mut [BlockState],
    ) {
        let sh = self.shard();
        let n = blocks.len() / BLOCK;
        let mut start = 0;
        while start < n {
            let m = (n - start).min(BATCH);
            let words = m * WORDS_PER_BLOCK;
            // Re-encode the received messages: a word is clean when its parity matches.
            let mut msgs = vec![0u8; words * self.k];
            for j in 0..m {
                let blk = &blocks[(start + j) * BLOCK..(start + j + 1) * BLOCK];
                for w in 0..WORDS_PER_BLOCK {
                    let wi = j * WORDS_PER_BLOCK + w;
                    msgs[wi * self.k..(wi + 1) * self.k]
                        .copy_from_slice(&blk[w * INNER_N..w * INNER_N + self.k]);
                }
            }
            let mut par = vec![0u8; words * self.r];
            self.parity(&msgs, words, &mut par);
            for j in 0..m {
                let b = start + j;
                let blk = &blocks[b * BLOCK..(b + 1) * BLOCK];
                let mut state = BlockState::Clean;
                let mut msg = [0u8; WORDS_PER_BLOCK * INNER_N];
                for w in 0..WORDS_PER_BLOCK {
                    let wi = j * WORDS_PER_BLOCK + w;
                    let word = &blk[w * INNER_N..(w + 1) * INNER_N];
                    let dst = &mut msg[w * self.k..(w + 1) * self.k];
                    if word[self.k..] == par[wi * self.r..(wi + 1) * self.r] {
                        dst.copy_from_slice(&word[..self.k]);
                        continue;
                    }
                    let mut y = [0u8; INNER_N];
                    y.copy_from_slice(word);
                    if state != BlockState::Lost && self.grs.decode(&mut y, &[]) {
                        state = BlockState::Corrected;
                        dst.copy_from_slice(&y[..self.k]);
                    } else {
                        state = BlockState::Lost;
                        dst.copy_from_slice(&word[..self.k]);
                    }
                }
                let index = index(b);
                let crc_at = &msg[sh..sh + 4];
                if state != BlockState::Lost
                    && u32::from_le_bytes([crc_at[0], crc_at[1], crc_at[2], crc_at[3]])
                        != self.crc(index, &msg[..sh])
                {
                    state = BlockState::Lost;
                    // Raw bytes, not the miscorrected ones.
                    for w in 0..WORDS_PER_BLOCK {
                        msg[w * self.k..(w + 1) * self.k]
                            .copy_from_slice(&blk[w * INNER_N..w * INNER_N + self.k]);
                    }
                }
                shards[b * sh..(b + 1) * sh].copy_from_slice(&msg[..sh]);
                states[b] = state;
            }
            start += m;
        }
    }

    /// Deep retry for one lost block whose other inner word decodes: guess-and-check
    /// (Chase-style) decoding that erases every pair of positions in the suspect word, so a
    /// word with `t + 1` wrong bytes decodes when the guess hits two of them
    /// (`2·(t − 1) + 2 ≤ 2t`). Each guess is kept only when the whole block passes its CRC;
    /// two different passing blocks make it refuse. A 255-symbol code uses every nonzero
    /// field element as a position, so many wrong guesses decode to *some* code word: the
    /// CRC (bound to the file id and block number) is what rejects them, about 2^-32 each.
    /// Blocks where neither word decodes, and wiped or filled sectors, are not tried.
    pub(crate) fn rescue(&self, index: u64, blk: &[u8]) -> Option<Vec<u8>> {
        let words: Vec<&[u8]> = (0..WORDS_PER_BLOCK)
            .map(|w| blk.get(w * INNER_N..(w + 1) * INNER_N))
            .collect::<Option<_>>()?;
        if words.iter().any(|w| w.iter().all(|&b| b == w[0])) {
            return None;
        }
        let decoded: Vec<Option<[u8; INNER_N]>> = words
            .iter()
            .map(|w| {
                let mut y = [0u8; INNER_N];
                y.copy_from_slice(w);
                self.grs.decode(&mut y, &[]).then_some(y)
            })
            .collect();
        let sh = self.sh;
        let mut found: Option<Vec<u8>> = None;
        let mut msg = vec![0u8; WORDS_PER_BLOCK * self.k];
        for suspect in 0..WORDS_PER_BLOCK {
            // Every other word must have decoded; it stays as decoded.
            if (0..WORDS_PER_BLOCK).any(|o| o != suspect && decoded[o].is_none()) {
                continue;
            }
            for (o, d) in decoded.iter().enumerate() {
                if let (true, Some(y)) = (o != suspect, d) {
                    msg[o * self.k..(o + 1) * self.k].copy_from_slice(&y[..self.k]);
                }
            }
            for i in 0..INNER_N {
                for j in i + 1..INNER_N {
                    let mut y = [0u8; INNER_N];
                    y.copy_from_slice(words[suspect]);
                    if !self.grs.decode(&mut y, &[i, j]) {
                        continue;
                    }
                    msg[suspect * self.k..(suspect + 1) * self.k].copy_from_slice(&y[..self.k]);
                    let c = &msg[sh..sh + 4];
                    if u32::from_le_bytes([c[0], c[1], c[2], c[3]]) == self.crc(index, &msg[..sh]) {
                        if found.as_deref().is_some_and(|f| f != &msg[..sh]) {
                            return None;
                        }
                        found = Some(msg[..sh].to_vec());
                    }
                }
            }
        }
        found
    }
}
