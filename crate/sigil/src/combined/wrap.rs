//! Writing a combined-repair file: payload blocks in order, then the parity of every outer
//! word, then the head slots at both ends. Memory is bounded by a batch of outer words,
//! whatever the payload size.

use super::head::Head;
use super::inner::Inner;
use super::outer;
use super::shape::{Shape, BLOCK, END, SLOTS_PER_END};
use crate::{Error, Result};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};

/// Memory budget for one batch of outer words (data, parity and encoder work space).
const BATCH_BYTES: usize = 256 << 20;
/// Shards per sequential read of the payload pass.
const READ_SHARDS: usize = 2048;

fn io(e: std::io::Error) -> Error {
    Error::Msg(e.to_string())
}

pub(crate) fn write_at(f: &mut File, off: u64, b: &[u8]) -> Result<()> {
    f.seek(SeekFrom::Start(off)).map_err(io)?;
    f.write_all(b).map_err(io)
}

/// Fill `buf` from `src` at `off`; bytes past the end of `src` (length `len`) read as zero.
fn read_padded(src: &mut File, len: u64, off: u64, buf: &mut [u8]) -> Result<()> {
    buf.fill(0);
    if off >= len {
        return Ok(());
    }
    let n = usize::try_from(len - off).map_or(buf.len(), |r| r.min(buf.len()));
    src.seek(SeekFrom::Start(off)).map_err(io)?;
    src.read_exact(&mut buf[..n]).map_err(io)
}

fn threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 32)
}

/// Write the combined-repair image of `src` to `out` (an empty file opened for writing)
/// with the geometry `shape` (whose payload length must be the length of `src`).
pub(crate) fn wrap(
    src: &mut File,
    out: &mut File,
    shape: Shape,
    mode: Option<crate::Mode>,
) -> Result<Head> {
    let len = src.metadata().map_err(io)?.len();
    if len != shape.payload_len {
        return Err(Error::Msg(
            "combined repair: the payload changed while it was being sealed".into(),
        ));
    }
    let mut file_id = [0u8; 16];
    getrandom::getrandom(&mut file_id)
        .map_err(|e| Error::Msg(format!("combined repair: random source: {e}")))?;
    let inner = Inner::new(shape.t, file_id)?;
    let sh = shape.shard();

    // Pass 1: payload shards in order, hashed as they go.
    let mut hasher = Sha256::new();
    let mut shards = vec![0u8; READ_SHARDS * sh];
    let mut blocks = vec![0u8; READ_SHARDS * BLOCK];
    out.seek(SeekFrom::Start(END)).map_err(io)?;
    let mut w = std::io::BufWriter::with_capacity(1 << 20, &mut *out);
    let mut b = 0u64;
    while b < shape.data_blocks() {
        crate::repair_ctl::check()?;
        let n =
            usize::try_from(shape.data_blocks() - b).map_or(READ_SHARDS, |r| r.min(READ_SHARDS));
        let off = b * sh as u64;
        read_padded(src, len, off, &mut shards[..n * sh])?;
        let real = usize::try_from(len.saturating_sub(off)).map_or(n * sh, |r| r.min(n * sh));
        hasher.update(&shards[..real]);
        encode_parallel(&inner, b, &shards[..n * sh], &mut blocks[..n * BLOCK]);
        w.write_all(&blocks[..n * BLOCK]).map_err(io)?;
        b += n as u64;
    }
    w.flush().map_err(io)?;
    drop(w);

    // Pass 2: parity, a batch of words at a time. Row `i` of the payload holds shard `i`
    // of every word, so a batch reads one contiguous run per row.
    let word_bytes = shape.orig as usize * sh;
    let batch = (BATCH_BYTES / (3 * word_bytes + 1)).clamp(1, shape.groups as usize);
    let mut g0 = 0u32;
    while g0 < shape.groups {
        crate::repair_ctl::check()?;
        let g1 = (g0 as usize + batch).min(shape.groups as usize) as u32;
        let bw = (g1 - g0) as usize;
        let mut data = vec![vec![0u8; word_bytes]; bw];
        let mut row = vec![0u8; bw * sh];
        for i in 0..shape.orig {
            let first = shape.block_of(g0, i);
            read_padded(src, len, first * sh as u64, &mut row)?;
            for (k, d) in data.iter_mut().enumerate() {
                let at = i as usize * sh;
                d[at..at + sh].copy_from_slice(&row[k * sh..(k + 1) * sh]);
            }
        }
        let parity = parity_parallel(&data, shape.rec as usize, sh)?;
        drop(data);
        // Parity shard j of words g0..g1 are consecutive body blocks.
        let mut run = vec![0u8; bw * sh];
        let mut enc = vec![0u8; bw * BLOCK];
        for j in 0..shape.rec {
            for (k, p) in parity.iter().enumerate() {
                let at = j as usize * sh;
                run[k * sh..(k + 1) * sh].copy_from_slice(&p[at..at + sh]);
            }
            let first = shape.block_of(g0, shape.orig + j);
            inner.encode(first, &run, &mut enc);
            write_at(out, Shape::block_pos(first), &enc)?;
        }
        g0 = g1;
    }

    let head = Head {
        shape,
        file_id,
        payload_sha: hasher.finalize().into(),
        mode,
    };
    let slot = head.to_slot();
    for i in 0..SLOTS_PER_END as u64 {
        write_at(out, i * slot.len() as u64, &slot)?;
        write_at(out, shape.tail_pos() + i * slot.len() as u64, &slot)?;
    }
    out.flush().map_err(io)?;
    out.sync_all().map_err(io)?;
    Ok(head)
}

/// Inner-encode `shards` (body blocks from `first`) on all cores.
fn encode_parallel(inner: &Inner, first: u64, shards: &[u8], out: &mut [u8]) {
    let sh = inner.shard();
    let n = shards.len() / sh;
    let per = n.div_ceil(threads()).max(1);
    std::thread::scope(|s| {
        for (i, (sc, oc)) in shards
            .chunks(per * sh)
            .zip(out.chunks_mut(per * BLOCK))
            .enumerate()
        {
            s.spawn(move || inner.encode(first + (i * per) as u64, sc, oc));
        }
    });
}

/// Outer parity of every word in `data`, words coded in parallel.
fn parity_parallel(data: &[Vec<u8>], rec: usize, sh: usize) -> Result<Vec<Vec<u8>>> {
    let mut out: Vec<Result<Vec<u8>>> = Vec::with_capacity(data.len());
    for chunk in data.chunks(threads()) {
        let res: Vec<Result<Vec<u8>>> = std::thread::scope(|s| {
            let hs: Vec<_> = chunk
                .iter()
                .map(|d| {
                    s.spawn(move || {
                        let shards: Vec<&[u8]> = d.chunks(sh).collect();
                        outer::encode(&shards, rec, sh)
                    })
                })
                .collect();
            hs.into_iter()
                .map(|h| {
                    h.join().unwrap_or_else(|_| {
                        Err(Error::Msg("combined repair: encoder thread failed".into()))
                    })
                })
                .collect()
        });
        out.extend(res);
    }
    out.into_iter().collect()
}
