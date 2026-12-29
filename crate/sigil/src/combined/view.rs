//! Reading a combined-repair file: the payload as it was written, repaired on demand.
//!
//! Repair runs easy-first, per outer word, and only where a read needs it:
//!
//! 1. **Inner fix.** Every block read is checked by its inner code; up to `t` wrong bytes per
//!    inner word are corrected in place. A clean or corrected block is returned at once.
//! 2. **Outer rebuild.** When a block is lost, its whole outer word is read and inner-decoded,
//!    and the lost data blocks are rebuilt from the word's parity (erasure decoding).
//! 3. **Deep retry.** When a word has lost more blocks than it has parity (by at most
//!    `MAX_RESCUE_SHORTFALL`), its lost blocks are retried with guess-and-check decoding
//!    ([`Inner::rescue`]; wiped sectors are skipped at once) until the word fits its parity
//!    or the retry budget is spent; then the outer rebuild runs again.
//! 4. **Head vote** happens when the view opens (see [`super::head`]).
//!
//! A word that still cannot be rebuilt gives its readers the raw bytes of the lost blocks,
//! which the pack's own checks (part headers, digests, AEAD, part list) then refuse, so a
//! failed repair is reported, never written. The view keeps one word in memory at a time;
//! rebuilt words go to an unnamed scratch file.

use super::head::{read_some_at, Head, HeadFound};
use super::inner::{BlockState, Inner};
use super::outer;
use super::shape::{Shape, BLOCK};
use crate::{Error, Result};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use zeroize::Zeroizing;

fn msg(s: impl Into<String>) -> Error {
    Error::Msg(s.into())
}

fn io(e: std::io::Error) -> Error {
    msg(e.to_string())
}

/// Most lost blocks one word may be over its parity and still get a deep retry.
const MAX_RESCUE_SHORTFALL: usize = 64;
/// Most blocks a deep retry tries in one word (time bound).
const MAX_RESCUE_TRIES: usize = 128;

/// What combined repair did, for reports.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CombinedReport {
    /// Blocks whose wrong bytes the inner code corrected.
    pub blocks_corrected: u64,
    /// Lost payload blocks rebuilt from outer parity.
    pub blocks_rebuilt: u64,
    /// Lost blocks recovered by the deep retry (guess-and-check).
    pub blocks_rescued: u64,
    /// Outer words where the deep retry actually ran. It only runs on a word a few blocks
    /// short of its repair data (`MAX_RESCUE_SHORTFALL`), so heavy damage leaves it at zero.
    pub words_deep_tried: u64,
    /// Payload blocks that could not be rebuilt.
    pub blocks_lost: u64,
    /// Outer words that could not be rebuilt.
    pub words_failed: u64,
    /// Outer words in the file.
    pub words_total: u64,
    /// Damaged repair (parity) blocks found by a full check.
    pub repair_blocks_damaged: u64,
    /// A full check found the file shorter or longer than written.
    pub length_changed: bool,
    /// Payload byte ranges `[start, end)` that could not be rebuilt.
    pub lost_ranges: Vec<(u64, u64)>,
    /// How the head was found.
    pub head: HeadFound,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WordState {
    /// Not looked at as a whole; blocks are inner-decoded as they are read.
    Unchecked,
    /// Looked at: no payload block lost.
    Clean,
    /// Rebuilt (or, when `failed`, rebuilt as far as possible) into the scratch file.
    Scratch { failed: bool },
}

/// Status of one word after inner decoding all of its blocks.
struct WordScan {
    data: Vec<Vec<u8>>,
    lost_data: Vec<bool>,
    parity: Vec<Vec<u8>>,
    lost_parity: Vec<bool>,
    raw: Vec<Vec<u8>>,
    corrected: u64,
}

/// Input or repair scratch: a file, or memory for a nested archive that must not be written
/// to disk.
enum Storage {
    Disk(File),
    Memory(std::io::Cursor<Zeroizing<Vec<u8>>>),
}

impl Read for Storage {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Disk(f) => f.read(buf),
            Self::Memory(m) => m.read(buf),
        }
    }
}

impl Write for Storage {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Disk(f) => f.write(buf),
            Self::Memory(m) => {
                let bad = || {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid memory offset")
                };
                let start = usize::try_from(m.position()).map_err(|_| bad())?;
                let end = start.checked_add(buf.len()).ok_or_else(bad)?;
                let data = m.get_mut();
                if data.len() < end {
                    data.resize(end, 0);
                }
                data.get_mut(start..end)
                    .ok_or_else(bad)?
                    .copy_from_slice(buf);
                m.set_position(end as u64);
                Ok(buf.len())
            }
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Disk(f) => f.flush(),
            Self::Memory(_) => Ok(()),
        }
    }
}

impl Seek for Storage {
    fn seek(&mut self, p: SeekFrom) -> std::io::Result<u64> {
        match self {
            Self::Disk(f) => f.seek(p),
            Self::Memory(m) => m.seek(p),
        }
    }
}

/// The payload of a combined-repair file, repaired on demand.
pub(crate) struct CombinedView {
    f: Storage,
    /// File offset of the combined head: 0, or 17 inside a Tome.
    base: u64,
    len: u64,
    head: Head,
    inner: Inner,
    words: Vec<WordState>,
    corrected: Vec<u64>,
    scratch: Option<Storage>,
    /// Keeps the scratch file's name alive where an open file cannot be unlinked.
    _scratch_name: Option<crate::staging::TempFile>,
    pub(crate) report: CombinedReport,
    /// Result of the full payload check of a Tome body, kept so one command checks once.
    folder_checked: Option<bool>,
    /// Decode and repair in bounded windows (folder bodies and their extracted wrappers).
    bounded: bool,
}

fn bit(set: &mut [u64], i: u64) -> bool {
    let (w, b) = ((i / 64) as usize, i % 64);
    let was = set.get(w).is_some_and(|v| v >> b & 1 == 1);
    if let Some(v) = set.get_mut(w) {
        *v |= 1 << b;
    }
    !was
}

impl CombinedView {
    /// A view of `path` when it is a combined-repair file (`Ok(None)` when it is not).
    pub(crate) fn open(path: &Path) -> Result<Option<Self>> {
        Self::open_at(path, 0)
    }

    /// A view of the combined-repair bytes from base to the end of path.
    pub(crate) fn open_at(path: &Path, base: u64) -> Result<Option<Self>> {
        let mut f = File::open(path).map_err(io)?;
        if base == 0 {
            // A Tome's combined-repair body has its own head copies at the end of the file.
            // Those belong to the body, not to the whole file.
            let mut first = [0u8; 5];
            let got = read_some_at(&mut f, 0, &mut first);
            if got == first.len()
                && first[..4] == crate::folder::DIR_MAGIC
                && (1..=5).contains(&first[4])
            {
                return Ok(None);
            }
        }
        let len = f.metadata().map_err(io)?.len().saturating_sub(base);
        Self::from_storage(Storage::Disk(f), base, len)
    }

    /// A combined-repair Tome body held in memory (the bytes of the whole Tome).
    fn memory(data: Vec<u8>) -> Result<Option<Self>> {
        let base = crate::folder::SEALED_HEAD_LEN as u64;
        let len = (data.len() as u64).saturating_sub(base);
        Self::from_storage(
            Storage::Memory(std::io::Cursor::new(Zeroizing::new(data))),
            base,
            len,
        )
    }

    fn from_storage(mut f: Storage, base: u64, len: u64) -> Result<Option<Self>> {
        let Some((head, found)) = super::head::locate_at(&mut f, base, len)? else {
            return Ok(None);
        };
        let s = head.shape;
        // A file cannot lose most of itself and still be repairable; this also bounds every
        // count below by the real file size.
        if s.stored() > len.saturating_mul(4).saturating_add(1 << 20) {
            return Ok(None);
        }
        let inner = Inner::new(s.t, head.file_id)?;
        Ok(Some(CombinedView {
            f,
            base,
            len,
            head,
            inner,
            words: vec![WordState::Unchecked; s.groups as usize],
            corrected: vec![0u64; s.body_blocks().div_ceil(64) as usize],
            scratch: None,
            _scratch_name: None,
            folder_checked: None,
            bounded: base != 0,
            report: CombinedReport {
                head: found,
                words_total: u64::from(s.groups),
                ..CombinedReport::default()
            },
        }))
    }

    /// Decode a combined-repair Tome body from bytes without writing them to disk.
    /// Ok(None) when the bytes are a Tome with an older body.
    pub(crate) fn decode_memory_folder(data: &[u8]) -> Result<Option<Vec<u8>>> {
        let body = data
            .get(crate::folder::SEALED_HEAD_LEN..)
            .unwrap_or_default();
        let marked = super::head::is_combined_prefix(body);
        let Some(mut view) = Self::memory(data.to_vec())? else {
            if marked {
                return Err(msg(
                    "combined repair head of this Tome cannot be read (damaged); refusing",
                ));
            }
            return Ok(None);
        };
        let lb: [u8; 8] = data
            .get(9..17)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| {
                msg("truncated Tome (its body is cut off; incomplete copy or transfer)")
            })?;
        let stored = u64::from_le_bytes(lb);
        let avail = body.len() as u64;
        if stored < avail || avail > view.shape().stored() {
            return Err(msg(
                "Tome has extra bytes after its body (edited or damaged)",
            ));
        }
        if stored != view.shape().stored() {
            return Err(msg(
                "Tome body length does not match its combined-repair body (edited or damaged)",
            ));
        }
        if !view.payload_matches()? {
            return Err(msg(
                "combined repair: the Tome body does not match its checksum; refusing",
            ));
        }
        let n = usize::try_from(view.payload_len())
            .map_err(|_| msg("Tome body is too large to read into memory"))?;
        let mut out = Vec::new();
        out.try_reserve_exact(n)
            .map_err(|_| msg("Tome body is too large to read into memory"))?;
        out.resize(n, 0);
        view.read_at(0, &mut out)?;
        Ok(Some(out))
    }

    pub(crate) fn limit_memory(&mut self) {
        self.bounded = true;
    }

    /// Payload length.
    pub(crate) fn payload_len(&self) -> u64 {
        self.head.shape.payload_len
    }

    /// The checked geometry.
    pub(crate) fn shape(&self) -> Shape {
        self.head.shape
    }

    /// The seal mode recorded in the head (`None` when not recorded).
    pub(crate) fn mode(&self) -> Option<crate::Mode> {
        self.head.mode
    }

    fn read_blocks(&mut self, first: u64, n: usize) -> Vec<u8> {
        let mut b = vec![0u8; n * BLOCK];
        let pos = Shape::block_pos(first);
        if pos < self.len {
            read_some_at(&mut self.f, self.base.saturating_add(pos), &mut b);
        }
        b
    }

    /// Fill `buf` with payload bytes from `off`.
    pub(crate) fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<()> {
        // A caller may ask for a whole part; a folder body decodes it in bounded windows.
        const FOLDER_READ: usize = 512 * 1024;
        if self.bounded && buf.len() > FOLDER_READ {
            off.checked_add(buf.len() as u64)
                .filter(|e| *e <= self.payload_len())
                .ok_or_else(|| msg("read past the end of the pack"))?;
            for (i, part) in buf.chunks_mut(FOLDER_READ).enumerate() {
                self.read_window(off + (i * FOLDER_READ) as u64, part)?;
            }
            return Ok(());
        }
        self.read_window(off, buf)
    }

    fn read_window(&mut self, off: u64, buf: &mut [u8]) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let end = off
            .checked_add(buf.len() as u64)
            .filter(|e| *e <= self.payload_len())
            .ok_or_else(|| msg("read past the end of the pack"))?;
        let sh = self.inner.shard() as u64;
        let (b0, b1) = (off / sh, (end - 1) / sh);
        let n = usize::try_from(b1 - b0 + 1).map_err(|_| msg("read too large"))?;
        let blocks = self.read_blocks(b0, n);
        let mut shards = vec![0u8; n * sh as usize];
        let mut states = vec![BlockState::Lost; n];
        self.inner
            .decode(|i| b0 + i as u64, &blocks, &mut shards, &mut states);
        for (i, st) in states.iter().enumerate() {
            let b = b0 + i as u64;
            let w = self.head.shape.slot_of(b).word as usize;
            let from_scratch = match (self.words[w], st) {
                (WordState::Scratch { .. }, _) => true,
                (_, BlockState::Lost) => {
                    self.repair_word(w as u32)?;
                    matches!(self.words[w], WordState::Scratch { .. })
                }
                (_, BlockState::Corrected) => {
                    if bit(&mut self.corrected, b) {
                        self.report.blocks_corrected += 1;
                    }
                    false
                }
                _ => false,
            };
            if from_scratch {
                let at = i * sh as usize;
                self.scratch_read(b * sh, &mut shards[at..at + sh as usize])?;
            }
        }
        let skip = (off - b0 * sh) as usize;
        buf.copy_from_slice(&shards[skip..skip + buf.len()]);
        Ok(())
    }

    fn scratch_read(&mut self, off: u64, buf: &mut [u8]) -> Result<()> {
        let f = self
            .scratch
            .as_mut()
            .ok_or_else(|| msg("combined repair: scratch copy missing"))?;
        buf.fill(0);
        read_some_at(f, off, buf);
        Ok(())
    }

    fn scratch_file(&mut self) -> Result<&mut Storage> {
        if self.scratch.is_none() && matches!(self.f, Storage::Memory(_)) {
            self.scratch = Some(Storage::Memory(std::io::Cursor::new(Zeroizing::new(
                Vec::new(),
            ))));
        } else if self.scratch.is_none() {
            let t = crate::staging::TempFile::reserve("combined-repair")?;
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(t.path())
                .map_err(io)?;
            // On Unix the name goes now (the open handle keeps the data); elsewhere it goes
            // when the view drops.
            #[cfg(unix)]
            drop(t);
            #[cfg(not(unix))]
            {
                self._scratch_name = Some(t);
            }
            self.scratch = Some(Storage::Disk(f));
        }
        self.scratch
            .as_mut()
            .ok_or_else(|| msg("combined repair: scratch copy missing"))
    }

    /// Read and inner-decode every block of word `w`.
    fn scan_word(&mut self, w: u32) -> WordScan {
        let s = self.head.shape;
        let sh = s.shard();
        let n = (s.orig + s.rec) as usize;
        let idx: Vec<u64> = (0..n as u32).map(|i| s.block_of(w, i)).collect();
        let mut blocks = vec![0u8; n * BLOCK];
        for (i, &b) in idx.iter().enumerate() {
            let pos = Shape::block_pos(b);
            if pos < self.len {
                read_some_at(
                    &mut self.f,
                    self.base.saturating_add(pos),
                    &mut blocks[i * BLOCK..(i + 1) * BLOCK],
                );
            }
        }
        let mut shards = vec![0u8; n * sh];
        let mut states = vec![BlockState::Lost; n];
        decode_parallel(&self.inner, &idx, &blocks, &mut shards, &mut states);
        let mut scan = WordScan {
            data: Vec::with_capacity(s.orig as usize),
            lost_data: Vec::with_capacity(s.orig as usize),
            parity: Vec::with_capacity(s.rec as usize),
            lost_parity: Vec::with_capacity(s.rec as usize),
            raw: blocks.chunks(BLOCK).map(<[u8]>::to_vec).collect(),
            corrected: 0,
        };
        for (i, st) in states.iter().enumerate() {
            if *st == BlockState::Corrected && bit(&mut self.corrected, idx[i]) {
                scan.corrected += 1;
            }
            let shard = shards[i * sh..(i + 1) * sh].to_vec();
            let lost = *st == BlockState::Lost;
            if i < s.orig as usize {
                scan.data.push(shard);
                scan.lost_data.push(lost);
            } else {
                scan.parity.push(shard);
                scan.lost_parity.push(lost);
            }
        }
        scan
    }

    /// Deep retry on the lost blocks of `scan` until the word fits its parity. Returns the
    /// number of blocks recovered.
    fn rescue(&mut self, w: u32, scan: &mut WordScan) -> Result<u64> {
        let s = self.head.shape;
        let lost: usize = scan
            .lost_data
            .iter()
            .chain(&scan.lost_parity)
            .filter(|l| **l)
            .count();
        let need = lost.saturating_sub(s.rec as usize);
        // Measurement switch: compare single-pass repair against the deep retry.
        if std::env::var_os("SIGIL_COMBINED_NO_DEEP_RETRY").is_some() {
            return Ok(0);
        }
        if need == 0 || need > MAX_RESCUE_SHORTFALL {
            return Ok(0);
        }
        self.report.words_deep_tried += 1;
        let mut cands: Vec<usize> = scan
            .lost_data
            .iter()
            .chain(&scan.lost_parity)
            .enumerate()
            .filter(|(_, l)| **l)
            .map(|(i, _)| i)
            .collect();
        cands.truncate(MAX_RESCUE_TRIES);
        let mut got = 0u64;
        let mut still = need;
        for i in cands {
            if still == 0 {
                break;
            }
            crate::repair_ctl::check()?;
            let b = s.block_of(w, i as u32);
            if let Some(shard) = self.inner.rescue(b, &scan.raw[i]) {
                if i < s.orig as usize {
                    scan.data[i] = shard;
                    scan.lost_data[i] = false;
                } else {
                    let j = i - s.orig as usize;
                    scan.parity[j] = shard;
                    scan.lost_parity[j] = false;
                }
                got += 1;
                still -= 1;
            }
        }
        Ok(got)
    }

    /// Rebuild a large folder word in 64-byte column stripes, keeping decoded shards in
    /// scratch. False asks the caller to run the ordinary repair (including deep retry).
    fn repair_folder_word(&mut self, w: u32) -> Result<bool> {
        const WINDOW: usize = 512;
        let s = self.head.shape;
        let sh = s.shard();
        let orig = s.orig as usize;
        let n = (s.orig + s.rec) as usize;
        let mut lost = vec![false; n];
        let mut blocks = vec![0u8; WINDOW * BLOCK];
        let mut shards = vec![0u8; WINDOW * sh];
        let mut states = vec![BlockState::Lost; WINDOW];
        self.scratch_file()?;

        let mut first = 0usize;
        while first < n {
            crate::repair_ctl::check()?;
            let count = (n - first).min(WINDOW);
            blocks.fill(0);
            let idx: Vec<u64> = (first..first + count)
                .map(|i| s.block_of(w, i as u32))
                .collect();
            for (j, &b) in idx.iter().enumerate() {
                let pos = Shape::block_pos(b);
                if pos < self.len {
                    read_some_at(
                        &mut self.f,
                        self.base.saturating_add(pos),
                        &mut blocks[j * BLOCK..(j + 1) * BLOCK],
                    );
                }
            }
            decode_parallel(
                &self.inner,
                &idx,
                &blocks[..count * BLOCK],
                &mut shards[..count * sh],
                &mut states[..count],
            );
            for j in 0..count {
                let b = idx[j];
                lost[first + j] = states[j] == BlockState::Lost;
                if states[j] == BlockState::Corrected && bit(&mut self.corrected, b) {
                    self.report.blocks_corrected += 1;
                }
                let f = self.scratch_file()?;
                f.seek(SeekFrom::Start(b * sh as u64)).map_err(io)?;
                f.write_all(&shards[j * sh..(j + 1) * sh]).map_err(io)?;
            }
            first += count;
        }
        drop((blocks, shards, states));
        let lost_count = lost[..orig].iter().filter(|l| **l).count() as u64;
        if lost_count == 0 {
            self.words[w as usize] = WordState::Clean;
            return Ok(true);
        }
        let parity_available = lost.iter().filter(|l| !**l).count();
        if parity_available < orig {
            return Ok(false);
        }

        let width = ((2 << 20) / n / 64).max(1) * 64;
        let full = sh / 64 * 64;
        let mut col = 0usize;
        while col < sh {
            crate::repair_ctl::check()?;
            let len = if col < full {
                width.min(full - col)
            } else {
                sh - col
            };
            let mut data: Vec<Vec<u8>> = Vec::with_capacity(orig);
            let mut parity: Vec<Vec<u8>> = Vec::with_capacity(n - orig);
            let f = self.scratch_file()?;
            for i in 0..n {
                let b = s.block_of(w, i as u32);
                let mut part = vec![0u8; len];
                f.seek(SeekFrom::Start(b * sh as u64 + col as u64))
                    .map_err(io)?;
                f.read_exact(&mut part).map_err(io)?;
                if i < orig {
                    data.push(part);
                } else {
                    parity.push(part);
                }
            }
            if outer::restore(&mut data, &lost[..orig], &parity, &lost[orig..], len).is_err() {
                return Ok(false);
            }
            let f = self.scratch_file()?;
            for (i, part) in data.iter().enumerate() {
                if lost[i] {
                    let b = s.block_of(w, i as u32);
                    f.seek(SeekFrom::Start(b * sh as u64 + col as u64))
                        .map_err(io)?;
                    f.write_all(part).map_err(io)?;
                }
            }
            col += len;
        }
        self.report.blocks_rebuilt += lost_count;
        self.words[w as usize] = WordState::Scratch { failed: false };
        Ok(true)
    }

    /// Rebuild word `w` into the scratch file (as far as its parity allows).
    fn repair_word(&mut self, w: u32) -> Result<()> {
        if self.words[w as usize] != WordState::Unchecked {
            return Ok(());
        }
        crate::repair_ctl::check()?;
        if self.bounded
            && matches!(self.f, Storage::Disk(_))
            && (self.head.shape.orig as usize + self.head.shape.rec as usize) > 2048
            && self.repair_folder_word(w)?
        {
            return Ok(());
        }
        let s = self.head.shape;
        let sh = s.shard();
        let mut scan = self.scan_word(w);
        self.report.blocks_corrected += scan.corrected;
        let lost_before = scan.lost_data.iter().filter(|l| **l).count() as u64;
        if lost_before == 0 {
            self.words[w as usize] = WordState::Clean;
            return Ok(());
        }
        let mut ok = outer::restore(
            &mut scan.data,
            &scan.lost_data,
            &scan.parity,
            &scan.lost_parity,
            sh,
        )
        .is_ok();
        if !ok {
            let rescued = self.rescue(w, &mut scan)?;
            self.report.blocks_rescued += rescued;
            ok = rescued > 0
                && outer::restore(
                    &mut scan.data,
                    &scan.lost_data,
                    &scan.parity,
                    &scan.lost_parity,
                    sh,
                )
                .is_ok();
        }
        let lost_now = scan.lost_data.iter().filter(|l| **l).count() as u64;
        if ok {
            self.report.blocks_rebuilt += lost_now;
        } else {
            self.report.words_failed += 1;
            self.report.blocks_lost += lost_now;
            for (i, l) in scan.lost_data.iter().enumerate() {
                if *l {
                    let b = s.block_of(w, i as u32);
                    let start = b * sh as u64;
                    let end = (start + sh as u64).min(s.payload_len);
                    if start < end {
                        self.report.lost_ranges.push((start, end));
                    }
                }
            }
            self.report.lost_ranges.sort_unstable();
        }
        let f = self.scratch_file()?;
        for (i, d) in scan.data.iter().enumerate() {
            let b = s.block_of(w, i as u32);
            f.seek(SeekFrom::Start(b * sh as u64)).map_err(io)?;
            f.write_all(d).map_err(io)?;
        }
        self.words[w as usize] = WordState::Scratch { failed: !ok };
        Ok(())
    }

    /// Check a folder body in sequential windows, without holding a whole outer word.
    fn stream_folder_findings(&mut self) -> Result<u64> {
        const WINDOW_BLOCKS: usize = 512;
        let s = self.head.shape;
        let sh = s.shard();
        let unchecked: Vec<bool> = self
            .words
            .iter()
            .map(|w| *w == WordState::Unchecked)
            .collect();
        let mut lost = vec![false; self.words.len()];
        let mut parity_lost = 0u64;
        let mut blocks = vec![0u8; WINDOW_BLOCKS * BLOCK];
        let mut shards = vec![0u8; WINDOW_BLOCKS * sh];
        let mut states = vec![BlockState::Lost; WINDOW_BLOCKS];
        let mut idx: Vec<u64> = Vec::with_capacity(WINDOW_BLOCKS);

        let end = s.body_blocks();
        let mut first = 0u64;
        while first < end {
            crate::repair_ctl::check()?;
            let n = usize::try_from(end - first).map_or(WINDOW_BLOCKS, |r| r.min(WINDOW_BLOCKS));
            blocks.fill(0);
            let pos = Shape::block_pos(first);
            if pos < self.len {
                let avail = usize::try_from(self.len - pos).map_or(n * BLOCK, |r| r.min(n * BLOCK));
                read_some_at(
                    &mut self.f,
                    self.base.saturating_add(pos),
                    &mut blocks[..avail],
                );
            }
            idx.clear();
            idx.extend(first..first + n as u64);
            decode_parallel(
                &self.inner,
                &idx,
                &blocks[..n * BLOCK],
                &mut shards[..n * sh],
                &mut states[..n],
            );
            for (i, st) in states[..n].iter().enumerate() {
                let b = first + i as u64;
                let slot = s.slot_of(b);
                let w = slot.word as usize;
                if !unchecked[w] {
                    continue;
                }
                match st {
                    BlockState::Corrected => {
                        if bit(&mut self.corrected, b) {
                            self.report.blocks_corrected += 1;
                        }
                    }
                    BlockState::Lost => {
                        if b < s.data_blocks() {
                            lost[w] = true;
                        } else {
                            parity_lost += 1;
                        }
                    }
                    BlockState::Clean => {}
                }
            }
            first += n as u64;
        }
        drop((blocks, shards, states, idx));
        for w in 0..s.groups {
            if unchecked[w as usize] {
                if lost[w as usize] {
                    self.repair_word(w)?;
                } else {
                    self.words[w as usize] = WordState::Clean;
                }
            }
        }
        Ok(parity_lost)
    }

    /// Check the whole file and say what is damaged, or `None` when nothing is. Repairs every
    /// damaged word, then confirms the payload against the SHA-256 in the head.
    pub(crate) fn findings(&mut self) -> Result<Option<String>> {
        let s = self.head.shape;
        let mut parity_lost = 0u64;
        if self.bounded {
            parity_lost = self.stream_folder_findings()?;
        } else {
            for w in 0..s.groups {
                if self.words[w as usize] == WordState::Unchecked {
                    let scan = self.scan_word(w);
                    self.report.blocks_corrected += scan.corrected;
                    parity_lost += scan.lost_parity.iter().filter(|l| **l).count() as u64;
                    if scan.lost_data.iter().any(|l| *l) {
                        self.repair_word(w)?;
                    } else {
                        self.words[w as usize] = WordState::Clean;
                    }
                }
            }
        }
        self.report.repair_blocks_damaged = parity_lost;
        self.report.length_changed = self.len != s.stored();
        let sha_ok = self.report.words_failed == 0 && self.payload_sha()? == self.head.payload_sha;
        let r = &self.report;
        let mut parts = Vec::new();
        let count = |n: u64, what: &str| {
            crate::pretty::count(
                n,
                &format!("{what} 512-byte block"),
                &format!("{what} 512-byte blocks"),
            )
        };
        if r.blocks_corrected > 0 {
            parts.push(format!(
                "{} fixed in place",
                count(r.blocks_corrected, "damaged")
            ));
        }
        if r.blocks_rebuilt > 0 {
            parts.push(format!(
                "{} rebuilt from repair data",
                count(r.blocks_rebuilt, "lost")
            ));
        }
        if r.blocks_rescued > 0 {
            parts.push(format!(
                "{} recovered by deep retry",
                count(r.blocks_rescued, "badly damaged")
            ));
        }
        if parity_lost > 0 {
            parts.push(format!("repair data has {}", count(parity_lost, "damaged")));
        }
        if r.head.copies_damaged > 0 || r.head.by_vote {
            parts.push(format!(
                "{} of {} head copies damaged{}",
                r.head.copies_damaged,
                r.head.copies_total,
                if r.head.by_vote {
                    " (head rebuilt by majority vote)"
                } else {
                    ""
                }
            ));
        }
        if r.blocks_lost > 0 {
            parts.push(format!(
                "{} could not be rebuilt",
                count(r.blocks_lost, "lost")
            ));
        } else if !sha_ok {
            parts.push("the repaired data does not match its checksum".into());
        }
        if parts.is_empty() && self.len == s.stored() {
            return Ok(None);
        }
        if self.len != s.stored() {
            parts.push(format!(
                "file is {} bytes, written as {}",
                self.len,
                s.stored()
            ));
        }
        Ok(Some(parts.join(", ")))
    }

    /// True when the payload as this view reads it matches the SHA-256 in the head.
    pub(crate) fn payload_matches(&mut self) -> Result<bool> {
        if let Some(ok) = self.folder_checked {
            return Ok(ok);
        }
        let same = self.payload_sha()? == self.head.payload_sha;
        // A failed word hands its raw bytes on. Even when those bytes happen to be right,
        // the lost blocks were not repaired.
        let ok = same && self.report.words_failed == 0;
        self.folder_checked = Some(ok);
        Ok(ok)
    }

    /// SHA-256 of the payload as this view reads it.
    pub(crate) fn payload_sha(&mut self) -> Result<[u8; 32]> {
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 1 << 20];
        let mut off = 0u64;
        while off < self.payload_len() {
            crate::repair_ctl::check()?;
            let n =
                usize::try_from(self.payload_len() - off).map_or(buf.len(), |r| r.min(buf.len()));
            self.read_at(off, &mut buf[..n])?;
            h.update(&buf[..n]);
            off += n as u64;
        }
        Ok(h.finalize().into())
    }

    /// The file id bound into every block checksum.
    #[cfg(test)]
    pub(crate) fn head_file_id(&self) -> [u8; 16] {
        self.head.file_id
    }

    /// The payload SHA-256 recorded in the head.
    #[cfg(test)]
    pub(crate) fn recorded_sha(&self) -> [u8; 32] {
        self.head.payload_sha
    }
}

/// Inner-decode blocks with body indexes `idx` on all cores.
fn decode_parallel(
    inner: &Inner,
    idx: &[u64],
    blocks: &[u8],
    shards: &mut [u8],
    states: &mut [BlockState],
) {
    let sh = inner.shard();
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 32);
    let per = idx.len().div_ceil(threads).max(1);
    std::thread::scope(|s| {
        for (((ic, bc), sc), stc) in idx
            .chunks(per)
            .zip(blocks.chunks(per * BLOCK))
            .zip(shards.chunks_mut(per * sh))
            .zip(states.chunks_mut(per))
        {
            s.spawn(move || inner.decode(|i| ic[i], bc, sc, stc));
        }
    });
}
