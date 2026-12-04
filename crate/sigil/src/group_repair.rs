//! Opt-in group repair for large-file packs (pack head version 3).
//!
//! A version-3 pack is a normal large-file pack (head, length-framed parts, part list)
//! whose parts carry no repair pieces of their own, followed by a **group repair
//! section**. The section holds Reed–Solomon parity computed across the pack bytes in
//! bounded groups, so damage that is too much for one part (a burst, a lost front, a
//! cut-off end, dense sector loss) is repaired from the rest of its group.
//!
//! * **Groups.** The pack bytes before the section (the *data region*) are cut into groups
//!   of at most `D · SLICE_FULL` bytes. Each group is split into `D` equal slices (a multiple
//!   of 512 bytes). Slice `t` belongs to code word `t mod W`; each code word has `KC` data
//!   slices and `PC` parity slices and is coded byte column by byte column with the crate's
//!   systematic Reed–Solomon code (`rs::parity_matrix`). A burst of `m` slices costs each
//!   code word at most `ceil(m / W)` symbols.
//! * **Cells.** Every 512-byte cell of every slice (data and parity) has a CRC-32 that also
//!   covers the pack id, group, slice and cell numbers, so a cell found in the wrong place,
//!   or parity from another pack, is never trusted. Cells are aligned to 512-byte file
//!   sectors.
//! * **Repair.** Per row of cells: if at most `PC` cells of a code word are bad, they are
//!   rebuilt as erasures; otherwise byte columns are corrected as errors (Berlekamp–Massey
//!   with erasures), cells are re-checked, and the rest are rebuilt as erasures. A repaired
//!   group is only ever *offered* to the normal readers: every part is still checked
//!   against its own header and the part list (SGFC) before a byte is written, so wrong
//!   parity can make repair fail but never makes wrong output.
//! * **Memory.** Encoding and repair hold one code word of one group at a time:
//!   `(KC + PC) · SLICE_FULL` bytes (about 17 MiB for Reflection, 25 MiB for Seal) plus
//!   one cell table, whatever the file size.
//! * **Limits.** Every loop is bounded by counts derived from the checked section head
//!   (groups, slices, cells) and calls [`crate::repair_ctl::check`].

use crate::packhead::Src;
use crate::{gf, rs, Error, Result};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

/// Magic at the start of every copy of the section head.
pub(crate) const SECTION_MAGIC: [u8; 16] = *b"SIGIL-GROUP-RPR1";
/// Section format version.
const SECTION_VERSION: u8 = 3;
/// Cell size: the unit of checking and of erasure.
pub(crate) const CELL: usize = 512;
/// Size of one copy of the section head on disk.
pub(crate) const HEAD_LEN: usize = 512;
/// One head record (fields and digest); a head copy holds it four times.
const HEAD_REC: usize = 128;
/// Slice size of a full group.
#[cfg(not(test))]
pub(crate) const SLICE_FULL: u32 = 256 * 1024;
/// Unit tests use small slices so a few-MB pack has several groups (the size is recorded
/// in the section head and checked, so such packs never open in a normal build).
#[cfg(test)]
pub(crate) const SLICE_FULL: u32 = 4 * 1024;
/// Largest data region accepted (1 PiB): bounds every count derived from it.
const MAX_DATA: u64 = 1 << 50;

/// Repair strength of a version-3 pack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupMode {
    /// About the stored size of Reflection (12 of 16 per part today).
    Reflection,
    /// About the stored size of Seal (8 of 16 per part today).
    Seal,
}

impl GroupMode {
    fn code(self) -> u8 {
        match self {
            GroupMode::Reflection => 1,
            GroupMode::Seal => 2,
        }
    }
    fn from_code(c: u8) -> Option<Self> {
        match c {
            1 => Some(GroupMode::Reflection),
            2 => Some(GroupMode::Seal),
            _ => None,
        }
    }
    /// `(data symbols, parity symbols, code words per column)`.
    fn shape(self) -> (usize, usize, usize) {
        match self {
            GroupMode::Reflection => (104, 32, 2),
            GroupMode::Seal => (50, 48, 4),
        }
    }
}

fn msg(s: impl Into<String>) -> Error {
    Error::Msg(s.into())
}

fn round_up(v: u64, m: u64) -> u64 {
    v.div_ceil(m).saturating_mul(m)
}

/// Geometry of a section, derived only from checked head fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Geo {
    pub(crate) mode: GroupMode,
    kc: usize,
    pc: usize,
    w: usize,
    pub(crate) data_len: u64,
    pub(crate) pack_id: [u8; 16],
}

impl Geo {
    /// Geometry for `pc` parity symbols per code word (`1..=` the mode's full strength).
    pub(crate) fn new(
        mode: GroupMode,
        pc: usize,
        data_len: u64,
        pack_id: [u8; 16],
    ) -> Result<Self> {
        if data_len == 0 || data_len > MAX_DATA {
            return Err(msg("cross-chunk repair: data size out of range"));
        }
        let (kc, max_pc, w) = mode.shape();
        if pc == 0 || pc > max_pc {
            return Err(msg("cross-chunk repair: parity count out of range"));
        }
        Ok(Geo {
            mode,
            kc,
            pc,
            w,
            data_len,
            pack_id,
        })
    }
    /// Data slices per group.
    fn d(&self) -> usize {
        self.kc * self.w
    }
    /// Parity slices per group.
    fn q(&self) -> usize {
        self.pc * self.w
    }
    fn group_data(&self) -> u64 {
        self.d() as u64 * u64::from(SLICE_FULL)
    }
    pub(crate) fn groups(&self) -> u64 {
        self.data_len.div_ceil(self.group_data())
    }
    /// Slice size, the same for every group (a multiple of [`CELL`], at most
    /// [`SLICE_FULL`]): the data region is cut into `groups() * d()` slices.
    fn slice(&self, _g: u64) -> u64 {
        let n = self.groups() * self.d() as u64;
        round_up(self.data_len.div_ceil(n).max(1), CELL as u64)
    }
    fn cells(&self, g: u64) -> u64 {
        self.slice(g) / CELL as u64
    }
    fn table_len(&self, g: u64) -> u64 {
        round_up(
            (self.d() + self.q()) as u64 * self.cells(g) * 4,
            CELL as u64,
        )
    }
    /// Record `g`: cell list, parity slices, second copy of the cell list.
    fn record_len(&self, g: u64) -> u64 {
        2 * self.table_len(g) + self.q() as u64 * self.slice(g)
    }
    /// Where the section starts (the data region rounded up to a cell).
    pub(crate) fn section_start(&self) -> u64 {
        round_up(self.data_len, CELL as u64)
    }
    /// Offset of record `g` from the section start.
    fn record_off(&self, g: u64) -> u64 {
        // Every record has the same size.
        HEAD_LEN as u64 + g * self.record_len(0)
    }
    pub(crate) fn section_len(&self) -> u64 {
        self.record_off(self.groups()) + 2 * HEAD_LEN as u64
    }
    /// Whole pack size with the section.
    pub(crate) fn total(&self) -> u64 {
        self.section_start() + self.section_len()
    }
    fn head_bytes(&self) -> Vec<u8> {
        let mut h = vec![0u8; HEAD_LEN];
        h[..16].copy_from_slice(&SECTION_MAGIC);
        h[16] = SECTION_VERSION;
        h[17] = self.mode.code();
        h[18] = self.kc as u8;
        h[19] = self.pc as u8;
        h[20] = self.w as u8;
        h[24..28].copy_from_slice(&(CELL as u32).to_le_bytes());
        h[28..32].copy_from_slice(&SLICE_FULL.to_le_bytes());
        h[32..40].copy_from_slice(&self.data_len.to_le_bytes());
        h[40..48].copy_from_slice(&self.section_len().to_le_bytes());
        h[48..64].copy_from_slice(&self.pack_id);
        h[64..72].copy_from_slice(&self.groups().to_le_bytes());
        let d = Sha256::digest(&h[..96]);
        h[96..128].copy_from_slice(&d);
        // The 128-byte record four times over, so heavy bit rot still leaves a readable
        // (or byte-wise majority) copy.
        for k in 1..HEAD_LEN / HEAD_REC {
            h.copy_within(..HEAD_REC, k * HEAD_REC);
        }
        h
    }
    /// Parse a run of head blocks: any intact record, else the byte-wise majority of all
    /// records (still checked by its digest and every field).
    pub(crate) fn parse_blocks(blocks: &[&[u8]]) -> Option<Geo> {
        let recs: Vec<&[u8]> = blocks
            .iter()
            .flat_map(|b| b.as_chunks::<HEAD_REC>().0.iter().map(|r| &r[..]))
            .collect();
        if let Some(g) = recs.iter().find_map(|r| Geo::parse_head(r)) {
            return Some(g);
        }
        if recs.len() < 3 {
            return None;
        }
        let mut maj = [0u8; HEAD_REC];
        for (i, m) in maj.iter_mut().enumerate() {
            let mut count = [0u16; 256];
            for r in &recs {
                count[usize::from(r[i])] += 1;
            }
            let (v, _) = count.iter().enumerate().max_by_key(|(_, c)| **c)?;
            *m = v as u8;
        }
        Geo::parse_head(&maj)
    }
    /// Parse one copy of the section head; every field is checked against the geometry
    /// this build would write, so nothing in it can make a count larger than the file.
    pub(crate) fn parse_head(h: &[u8]) -> Option<Geo> {
        if h.len() < 128 || h[..16] != SECTION_MAGIC || h[16] != SECTION_VERSION {
            return None;
        }
        if Sha256::digest(&h[..96])[..] != h[96..128] {
            return None;
        }
        let mode = GroupMode::from_code(h[17])?;
        let data_len = u64::from_le_bytes(h[32..40].try_into().ok()?);
        let mut id = [0u8; 16];
        id.copy_from_slice(&h[48..64]);
        let g = Geo::new(mode, h[19] as usize, data_len, id).ok()?;
        let ok = h[18] as usize == g.kc
            && h[20] as usize == g.w
            && h[24..28] == (CELL as u32).to_le_bytes()
            && h[28..32] == SLICE_FULL.to_le_bytes()
            && h[40..48] == g.section_len().to_le_bytes()
            && h[64..72] == g.groups().to_le_bytes();
        ok.then_some(g)
    }
    /// File offset (no shift) of slice `s` of group `g`, and whether it is data. Data
    /// slices are interleaved across the whole data region (slice `s` of group `g` is
    /// slice number `s * groups() + g`), so one burst, however long, takes about the same
    /// share of every group instead of all of one.
    fn slice_pos(&self, g: u64, s: usize) -> (u64, bool) {
        if s < self.d() {
            ((s as u64 * self.groups() + g) * self.slice(g), true)
        } else {
            let base = self.section_start() + self.record_off(g) + self.table_len(g);
            (base + (s - self.d()) as u64 * self.slice(g), false)
        }
    }
    fn table_pos(&self, g: u64) -> u64 {
        self.section_start() + self.record_off(g)
    }
    fn table_copy_pos(&self, g: u64) -> u64 {
        self.table_pos(g) + self.table_len(g) + self.q() as u64 * self.slice(g)
    }
    /// Slice numbers of code word `x`, in symbol order (data first).
    fn word(&self, x: usize) -> Vec<usize> {
        let mut v: Vec<usize> = (0..self.kc).map(|i| x + self.w * i).collect();
        v.extend((0..self.pc).map(|j| self.d() + x + self.w * j));
        v
    }
}

/// CRC of one cell, bound to the pack, group, slice and cell.
fn cell_crc(id: &[u8; 16], g: u64, s: usize, c: u64, bytes: &[u8]) -> u32 {
    let mut h = crc32fast::Hasher::new();
    h.update(id);
    h.update(&g.to_le_bytes());
    h.update(&(s as u64).to_le_bytes());
    h.update(&c.to_le_bytes());
    h.update(bytes);
    h.finalize()
}

fn io(e: std::io::Error) -> Error {
    msg(e.to_string())
}

/// Read `buf.len()` bytes at `off` of the data region; bytes past `data_len` read as zero.
fn read_data(f: &mut File, data_len: u64, off: u64, buf: &mut [u8]) -> Result<()> {
    buf.fill(0);
    if off >= data_len {
        return Ok(());
    }
    let n = ((data_len - off) as usize).min(buf.len());
    f.seek(SeekFrom::Start(off)).map_err(io)?;
    f.read_exact(&mut buf[..n]).map_err(io)
}

/// The strongest parity count (at most the mode's full strength) whose section, with the
/// padding before it, fits in `budget` bytes for a data region of `data_len` bytes.
/// `budget` is what per-part repair pieces would have cost, so a version-3 pack is never
/// larger than the same file sealed the default way.
pub(crate) fn fit_parity(mode: GroupMode, data_len: u64, budget: u64) -> Result<usize> {
    let (_, max_pc, _) = mode.shape();
    for pc in (1..=max_pc).rev() {
        let g = Geo::new(mode, pc, data_len, [0u8; 16])?;
        if g.total() - data_len <= budget {
            return Ok(pc);
        }
    }
    Err(msg(
        "cross-chunk repair: the file is too small for a cross-chunk repair section (seal it without --cross-chunk-repair)",
    ))
}

/// Append the group repair section to the pack at `path` (its whole current content is the
/// data region). Streams the file: holds one code word of one group at a time.
pub(crate) fn append_section(
    path: &Path,
    mode: GroupMode,
    pc: usize,
    pack_id: [u8; 16],
) -> Result<u64> {
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(io)?;
    let data_len = f.metadata().map_err(io)?.len();
    let geo = Geo::new(mode, pc, data_len, pack_id)?;
    let total = geo.total();
    f.set_len(total).map_err(io)?;
    let head = geo.head_bytes();
    let ss = geo.section_start();
    let write_at = |f: &mut File, off: u64, b: &[u8]| -> Result<()> {
        f.seek(SeekFrom::Start(off)).map_err(io)?;
        f.write_all(b).map_err(io)
    };
    write_at(&mut f, ss, &head)?;
    let n = geo.kc + geo.pc;
    let pm = rs::parity_matrix(geo.kc, n)?;
    for g in 0..geo.groups() {
        crate::repair_ctl::check()?;
        let sl = geo.slice(g) as usize;
        let cells = geo.cells(g);
        let mut table = vec![0u8; geo.table_len(g) as usize];
        let mut data = vec![vec![0u8; sl]; geo.kc];
        let mut par = vec![vec![0u8; sl]; geo.pc];
        for x in 0..geo.w {
            let word = geo.word(x);
            for (i, buf) in data.iter_mut().enumerate() {
                let (off, _) = geo.slice_pos(g, word[i]);
                read_data(&mut f, data_len, off, buf)?;
            }
            {
                let ins: Vec<&[u8]> = data.iter().map(|v| v.as_slice()).collect();
                let mut outs: Vec<&mut [u8]> = par.iter_mut().map(|v| v.as_mut_slice()).collect();
                gf::matrix_apply(&pm, &ins, &mut outs);
            }
            for (sym, &s) in word.iter().enumerate() {
                let bytes = if sym < geo.kc {
                    &data[sym]
                } else {
                    &par[sym - geo.kc]
                };
                for c in 0..cells {
                    let a = c as usize * CELL;
                    let crc = cell_crc(&geo.pack_id, g, s, c, &bytes[a..a + CELL]);
                    let t = (s as u64 * cells + c) as usize * 4;
                    table[t..t + 4].copy_from_slice(&crc.to_le_bytes());
                }
                if sym >= geo.kc {
                    let (off, _) = geo.slice_pos(g, s);
                    write_at(&mut f, off, bytes)?;
                }
            }
        }
        write_at(&mut f, geo.table_pos(g), &table)?;
        write_at(&mut f, geo.table_copy_pos(g), &table)?;
    }
    let tail = ss + geo.section_len() - 2 * HEAD_LEN as u64;
    write_at(&mut f, tail, &head)?;
    write_at(&mut f, tail + HEAD_LEN as u64, &head)?;
    f.sync_all().map_err(io)?;
    Ok(total)
}

// ---------------------------------------------------------------------------------------
// Reed–Solomon errors-and-erasures decoding of one column (generalised RS view of the
// crate's systematic code: symbol i is f(x_i), x_i = i + 1, deg f < k).

/// Per-length constants for column decoding.
struct Grs {
    n: usize,
    k: usize,
    xs: Vec<u8>,
    xinv: Vec<u8>,
    /// Column multipliers u_i = 1 / prod_{j != i} (x_i - x_j).
    u: Vec<u8>,
    uinv: Vec<u8>,
}

impl Grs {
    fn new(k: usize, n: usize) -> Result<Self> {
        if k == 0 || k >= n || n > 255 {
            return Err(msg("cross-chunk repair: bad code shape"));
        }
        let xs: Vec<u8> = (0..n).map(rs::x_of).collect();
        let mut u = Vec::with_capacity(n);
        for i in 0..n {
            let mut p = 1u8;
            for j in 0..n {
                if i != j {
                    p = gf::mul(p, xs[i] ^ xs[j]);
                }
            }
            if p == 0 {
                return Err(msg("cross-chunk repair: singular code"));
            }
            u.push(gf::inv(p));
        }
        let xinv = xs.iter().map(|&x| gf::inv(x)).collect();
        let uinv = u.iter().map(|&v| gf::inv(v)).collect();
        Ok(Grs {
            n,
            k,
            xs,
            xinv,
            u,
            uinv,
        })
    }

    /// Correct `y` in place: `erased` positions are unknown (their bytes are ignored), any
    /// other position may be wrong. Succeeds only when `2·errors + erasures <= n - k` and the
    /// corrected word passes every parity check.
    fn decode(&self, y: &mut [u8], erased: &[usize]) -> bool {
        let r = self.n - self.k;
        if y.len() != self.n || erased.len() > r {
            return false;
        }
        for &e in erased {
            if e >= self.n {
                return false;
            }
            y[e] = 0;
        }
        let mut s = vec![0u8; r];
        let mut any = false;
        for (i, &yi) in y.iter().enumerate() {
            if yi == 0 {
                continue;
            }
            let mut t = gf::mul(self.u[i], yi);
            for sl in s.iter_mut() {
                *sl ^= t;
                t = gf::mul(t, self.xs[i]);
            }
            any = true;
        }
        if !any || s.iter().all(|&v| v == 0) {
            // The word (with erasures as zero) is already a code word.
            return true;
        }
        // Errata locator, Berlekamp–Massey started from the erasure locator.
        let mut lam = vec![1u8];
        for &e in erased {
            lam = poly_mul(&lam, &[1, self.xs[e]]);
        }
        let rho = erased.len();
        let mut b = lam.clone();
        let mut l = rho;
        for kk in rho..r {
            let mut delta = 0u8;
            for (i, &li) in lam.iter().enumerate() {
                if i <= kk {
                    delta ^= gf::mul(li, s[kk - i]);
                }
            }
            if delta == 0 {
                b.insert(0, 0);
                continue;
            }
            let mut zb = vec![0u8];
            zb.extend_from_slice(&b);
            let t = poly_add(&lam, &poly_scale(&zb, delta));
            if 2 * l <= kk + rho {
                b = poly_scale(&lam, gf::inv(delta));
                l = kk + 1 + rho - l;
            } else {
                b = zb;
            }
            lam = t;
        }
        while lam.len() > 1 && lam.last() == Some(&0) {
            lam.pop();
        }
        let deg = lam.len() - 1;
        if deg != l || 2 * (l - rho) + rho > r {
            return false;
        }
        // Roots among the n positions.
        let mut pos = Vec::with_capacity(deg);
        for (i, &x) in self.xinv.iter().enumerate().take(self.n) {
            if poly_eval(&lam, x) == 0 {
                pos.push(i);
            }
        }
        if pos.len() != deg {
            return false;
        }
        // Forney: Y = X · Ω(X⁻¹) / Λ'(X⁻¹), e_i = Y / u_i.
        let mut omega = poly_mul(&s, &lam);
        omega.truncate(r);
        let dlam: Vec<u8> = (1..lam.len())
            .map(|i| if i % 2 == 1 { lam[i] } else { 0 })
            .collect();
        for &i in &pos {
            let xi = self.xinv[i];
            let den = poly_eval(&dlam, xi);
            if den == 0 {
                return false;
            }
            let yv = gf::mul(gf::mul(self.xs[i], poly_eval(&omega, xi)), gf::inv(den));
            y[i] ^= gf::mul(yv, self.uinv[i]);
        }
        self.is_codeword(y)
    }

    fn is_codeword(&self, y: &[u8]) -> bool {
        let r = self.n - self.k;
        let mut s = vec![0u8; r];
        for (i, &yi) in y.iter().enumerate() {
            let mut t = gf::mul(self.u[i], yi);
            for sl in s.iter_mut() {
                *sl ^= t;
                t = gf::mul(t, self.xs[i]);
            }
        }
        s.iter().all(|&v| v == 0)
    }
}

fn poly_mul(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; a.len() + b.len() - 1];
    for (i, &x) in a.iter().enumerate() {
        if x == 0 {
            continue;
        }
        for (j, &y) in b.iter().enumerate() {
            out[i + j] ^= gf::mul(x, y);
        }
    }
    out
}

fn poly_add(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; a.len().max(b.len())];
    for (i, &x) in a.iter().enumerate() {
        out[i] ^= x;
    }
    for (i, &x) in b.iter().enumerate() {
        out[i] ^= x;
    }
    out
}

fn poly_scale(a: &[u8], c: u8) -> Vec<u8> {
    a.iter().map(|&x| gf::mul(x, c)).collect()
}

/// Λ(x) with Λ[0] the constant term.
fn poly_eval(p: &[u8], x: u8) -> u8 {
    let mut y = 0u8;
    for &c in p.iter().rev() {
        y = gf::mul(y, x) ^ c;
    }
    y
}

// ---------------------------------------------------------------------------------------
// Finding the section in a (possibly damaged) file.

/// A located section: its geometry and how far the file is shifted from where it was
/// written (`shift` bytes; negative when bytes went missing in front).
#[derive(Clone, Debug)]
pub(crate) struct Located {
    pub(crate) geo: Geo,
    pub(crate) shift: i64,
}

fn read_exact_at(f: &mut File, off: u64, buf: &mut [u8]) -> bool {
    f.seek(SeekFrom::Start(off)).is_ok() && f.read_exact(buf).is_ok()
}

/// Bytes scanned when the section head copies at the end are gone (a cut-off end).
const SCAN_BLOCK: usize = 1 << 20;
/// Most section-magic matches the backward scan checks before refusing the copy.
const MAX_SCAN_HITS: u32 = 4096;

/// Find the section of the pack in `f` (length `len`). Tries the head copy at the end of
/// the file first, then (bounded by the file size, one pass) the first copy anywhere.
/// `head_v3` says the pack head at offset 0 announces version 3, which is the only time
/// the scan runs, so ordinary files never pay for it.
/// The section head from the two copies at the end of the file.
fn end_head(f: &mut File, len: u64) -> Option<Geo> {
    let two = 2 * HEAD_LEN as u64;
    if len >= two {
        let mut b = vec![0u8; 2 * HEAD_LEN];
        if read_exact_at(f, len - two, &mut b) {
            return Geo::parse_blocks(&[&b]);
        }
    }
    let mut b = vec![0u8; HEAD_LEN];
    (len >= HEAD_LEN as u64 && read_exact_at(f, len - HEAD_LEN as u64, &mut b))
        .then(|| Geo::parse_blocks(&[&b]))
        .flatten()
}

pub(crate) fn locate(f: &mut File, len: u64, head_v3: bool) -> Result<Option<Located>> {
    if let Some(geo) = end_head(f, len) {
        // Both end copies sit at a fixed distance from the end as written.
        let shift = len as i64 - geo.total() as i64;
        return Ok(Some(Located { geo, shift }));
    }
    if !head_v3 {
        return Ok(None);
    }
    // Scan backwards for the first head copy (the start of the section).
    let mut block = vec![0u8; SCAN_BLOCK + HEAD_LEN];
    let mut end = len;
    let mut rounds = 0u64;
    let mut hits = 0u32;
    // The section is never more than half of a pack as written; a copy that lost up to
    // three quarters of its bytes still has its section start in the last part scanned.
    let floor = len.saturating_sub((len / 4).saturating_mul(3).saturating_add(1 << 20));
    while end > floor {
        rounds += 1;
        if rounds.is_multiple_of(16) {
            crate::repair_ctl::check()?;
        }
        let start = end.saturating_sub(SCAN_BLOCK as u64);
        let take = ((end - start) as usize + HEAD_LEN).min((len - start) as usize);
        if !read_exact_at(f, start, &mut block[..take]) {
            break;
        }
        let mut i = take.saturating_sub(16);
        loop {
            if block[i..i + 16] == SECTION_MAGIC && i + HEAD_LEN <= take {
                hits += 1;
                if hits > MAX_SCAN_HITS {
                    return Err(msg(
                        "cross-chunk repair: too many look-alike section heads; refusing this copy",
                    ));
                }
                if let Some(geo) = Geo::parse_blocks(&[&block[i..i + HEAD_LEN]]) {
                    let at = start + i as u64;
                    let shift = at as i64 - geo.section_start() as i64;
                    return Ok(Some(Located { geo, shift }));
                }
            }
            if i == 0 {
                break;
            }
            i -= 1;
        }
        end = start;
    }
    Ok(None)
}

/// A repairing view shared by every open of the same unchanged file in this process, so
/// one command (which may open a pack several times) repairs each group once.
pub(crate) type SharedView = std::sync::Arc<std::sync::Mutex<GroupView>>;

/// Most views kept for reuse (oldest dropped first).
const VIEW_CACHE: usize = 4;

/// File identity used to reuse a view: path, size, change time and (on Unix) inode.
type ViewKey = (std::path::PathBuf, u64, Option<std::time::SystemTime>, u64);

static VIEWS: std::sync::Mutex<Vec<(ViewKey, SharedView)>> = std::sync::Mutex::new(Vec::new());

fn view_key(path: &Path, f: &File) -> Result<ViewKey> {
    let m = f.metadata().map_err(io)?;
    #[cfg(unix)]
    let ino = std::os::unix::fs::MetadataExt::ino(&m);
    #[cfg(not(unix))]
    let ino = 0u64;
    let p = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    Ok((p, m.len(), m.modified().ok(), ino))
}

/// The repairing view of `path` (opened as `f`), reused when this process already has one
/// for the same unchanged file; `None` for a pack without a group repair section.
pub(crate) fn shared_view(path: &Path, f: &File) -> Result<Option<SharedView>> {
    let key = view_key(path, f)?;
    if let Ok(cache) = VIEWS.lock() {
        if let Some((_, v)) = cache.iter().find(|(k, _)| *k == key) {
            return Ok(Some(v.clone()));
        }
    }
    let Some(v) = GroupView::open(path)? else {
        return Ok(None);
    };
    let v = std::sync::Arc::new(std::sync::Mutex::new(v));
    if let Ok(mut cache) = VIEWS.lock() {
        if cache.len() >= VIEW_CACHE {
            cache.remove(0);
        }
        cache.push((key, v.clone()));
    }
    Ok(Some(v))
}

/// A file whose own first bytes are not a pack head, but whose group repair section (found
/// at its end) rebuilds a version-3 pack head there.
pub(crate) fn repaired_is_pack(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let Ok(len) = f.metadata().map(|m| m.len()) else {
        return false;
    };
    if end_head(&mut f, len).is_none() {
        return false;
    }
    let Ok(Some(v)) = shared_view(path, &f) else {
        return false;
    };
    let Ok(mut v) = v.lock() else {
        return false;
    };
    let mut m = [0u8; 5];
    v.read_at(0, &mut m).is_ok() && m == *b"SGWK\x03"
}

/// The cross-chunk repair of the pack at `path`, read from the section head copies at its
/// end (no scan), for the summary card. `None` when the pack head is not version 3 or
/// neither end copy is readable.
pub(crate) fn peek(path: &Path) -> Option<crate::identify::CrossChunk> {
    let mut f = File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    let mut first = [0u8; 5];
    if !read_exact_at(&mut f, 0, &mut first) || first != *b"SGWK\x03" {
        return None;
    }
    let g = end_head(&mut f, len)?;
    Some(crate::identify::CrossChunk {
        mode: match g.mode {
            GroupMode::Reflection => crate::Mode::Reflection,
            GroupMode::Seal => crate::Mode::Seal,
        },
        data: g.kc as u32,
        parity: g.pc as u32,
    })
}

// ---------------------------------------------------------------------------------------
// The repairing view: the data region as it was written, rebuilt group by group on demand.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GState {
    Unknown,
    /// Every cell checked out where it was written (or no cell list survives to check).
    Clean,
    /// Rebuilt into the scratch file (fully or as far as the parity allowed).
    Repaired,
}

/// Cell status while repairing.
const GOOD: u8 = 0;
const BAD: u8 = 1;
const MISSING: u8 = 2;

/// What group repair did, for reports.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GroupRepairReport {
    /// Groups whose cells did not all check out.
    pub groups_damaged: u64,
    /// Cells rebuilt and confirmed by their checksum.
    pub cells_rebuilt: u64,
    /// Cells that could not be rebuilt (the parts holding them will fail their own checks).
    pub cells_lost: u64,
}

/// The data region of a version-3 pack, repaired on demand.
pub(crate) struct GroupView {
    f: File,
    len: u64,
    loc: Located,
    state: Vec<GState>,
    /// Repaired groups (sparse, at their data offsets). On Unix the name is removed as soon
    /// as the file is open, so nothing is left behind even when a cached view is never
    /// dropped.
    scratch: Option<(Option<crate::staging::TempFile>, File)>,
    cands: Vec<i64>,
    pub(crate) report: GroupRepairReport,
}

/// The two copies of a group's cell list. A cell is good when its checksum matches the
/// entry in either copy, so one damaged copy (or damaged entries in both, at different
/// places) never hides a good cell.
struct Table {
    a: Option<Vec<u32>>,
    b: Option<Vec<u32>>,
}

impl Table {
    fn matches(&self, i: usize, crc: u32) -> bool {
        let hit = |t: &Option<Vec<u32>>| t.as_ref().and_then(|v| v.get(i)) == Some(&crc);
        hit(&self.a) || hit(&self.b)
    }
}

/// Largest shift range searched cell by cell (several small insertions or deletions).
const MAX_SHIFT_SPAN: i64 = 64;
/// Most rows decoded as errors per code word before giving up (time bound on hostile input).
const MAX_ERROR_ROWS: usize = 1 << 16;

impl GroupView {
    /// A view of `path` when it carries a group repair section.
    pub(crate) fn open(path: &Path) -> Result<Option<Self>> {
        let mut f = File::open(path).map_err(io)?;
        let len = f.metadata().map_err(io)?.len();
        let mut first = [0u8; 5];
        let head_v3 = read_exact_at(&mut f, 0, &mut first) && first == *b"SGWK\x03";
        // A pack whose own head says an older version never has a group repair section:
        // bytes at its end that look like one are not trusted.
        if first[..4] == *b"SGWK" && first[4] != 3 {
            return Ok(None);
        }
        let Some(loc) = locate(&mut f, len, head_v3)? else {
            return Ok(None);
        };
        // A file cannot lose more than three quarters and still be repairable; this also
        // bounds every count below by the real file size.
        if loc.geo.total() > len.saturating_mul(4).saturating_add(1 << 20) {
            return Ok(None);
        }
        let groups = usize::try_from(loc.geo.groups())
            .map_err(|_| msg("cross-chunk repair: too many groups"))?;
        let mut cands = vec![0i64];
        if loc.shift != 0 {
            cands.push(loc.shift);
            if loc.shift.abs() <= MAX_SHIFT_SPAN {
                let (a, b) = if loc.shift < 0 {
                    (loc.shift, 0)
                } else {
                    (0, loc.shift)
                };
                cands.extend((a..=b).filter(|v| *v != 0 && *v != loc.shift));
            }
        }
        Ok(Some(GroupView {
            f,
            len,
            loc,
            state: vec![GState::Unknown; groups],
            scratch: None,
            cands,
            report: GroupRepairReport::default(),
        }))
    }

    /// Length of the data region (the pack as the normal readers see it).
    pub(crate) fn data_len(&self) -> u64 {
        self.loc.geo.data_len
    }

    /// Repair mode recorded in the section.
    pub(crate) fn mode(&self) -> GroupMode {
        self.loc.geo.mode
    }

    /// Parity symbols per code word recorded in the section.
    pub(crate) fn parity(&self) -> usize {
        self.loc.geo.pc
    }

    /// Pack id the section is bound to.
    pub(crate) fn pack_id(&self) -> [u8; 16] {
        self.loc.geo.pack_id
    }

    /// Check every group and the section itself (parity cells, both cell lists, the three
    /// head copies) and say what is damaged, or `None` when nothing is. Reads the whole
    /// pack once; bounded by the checked section geometry.
    pub(crate) fn findings(&mut self) -> Result<Option<String>> {
        let geo = self.loc.geo.clone();
        for g in 0..geo.groups() {
            self.ensure(g)?;
        }
        let mut section_bad = 0u64;
        // Head copies: one at the section start, two at its end.
        let ss = geo.section_start();
        let tail = ss + geo.section_len() - 2 * HEAD_LEN as u64;
        for pos in [ss, tail, tail + HEAD_LEN as u64] {
            let ok = self
                .phys(pos, self.loc.shift, HEAD_LEN)
                .and_then(|p| {
                    let mut h = vec![0u8; HEAD_LEN];
                    read_exact_at(&mut self.f, p, &mut h).then_some(h)
                })
                .is_some_and(|h| h == geo.head_bytes());
            section_bad += u64::from(!ok);
        }
        for g in 0..geo.groups() {
            crate::repair_ctl::check()?;
            let cells = geo.cells(g);
            let tl = geo.table_len(g) as usize;
            let read = |v: &mut Self, pos: u64| -> Option<Vec<u8>> {
                let p = v.phys(pos, v.loc.shift, tl)?;
                let mut b = vec![0u8; tl];
                read_exact_at(&mut v.f, p, &mut b).then_some(b)
            };
            let a = read(self, geo.table_pos(g));
            let b = read(self, geo.table_copy_pos(g));
            match (&a, &b) {
                (Some(a), Some(b)) => {
                    section_bad += a
                        .chunks(CELL)
                        .zip(b.chunks(CELL))
                        .filter(|(x, y)| x != y)
                        .count() as u64;
                }
                _ => section_bad += (tl / CELL) as u64,
            }
            let Some(table) = self.table(g) else {
                section_bad += geo.q() as u64 * cells;
                continue;
            };
            let mut out = [0u8; CELL];
            for s in geo.d()..geo.d() + geo.q() {
                let mut last = self.loc.shift;
                for c in 0..cells {
                    if self.load_cell(g, s, c, &table, &mut last, &mut out) != GOOD {
                        section_bad += 1;
                    }
                }
            }
        }
        let r = &self.report;
        let mut parts = Vec::new();
        if r.cells_rebuilt > 0 {
            parts.push(format!(
                "{} rebuilt from the cross-chunk repair data",
                crate::pretty::count(
                    r.cells_rebuilt,
                    "damaged 512-byte block",
                    "damaged 512-byte blocks"
                )
            ));
        }
        if r.cells_lost > 0 {
            parts.push(format!(
                "{} not match the cross-chunk repair data",
                crate::pretty::count(r.cells_lost, "512-byte block does", "512-byte blocks do")
            ));
        }
        if section_bad > 0 {
            parts.push(format!(
                "the cross-chunk repair data has {}",
                crate::pretty::count(
                    section_bad,
                    "damaged 512-byte block",
                    "damaged 512-byte blocks"
                )
            ));
        }
        if parts.is_empty() && r.groups_damaged == 0 {
            return Ok(None);
        }
        if parts.is_empty() {
            parts.push("the cross-chunk repair data does not match the pack".into());
        }
        Ok(Some(format!("{}; a mend rewrites it", parts.join(", "))))
    }

    fn phys(&self, logical: u64, delta: i64, n: usize) -> Option<u64> {
        let p = i64::try_from(logical).ok()?.checked_add(delta)?;
        let p = u64::try_from(p).ok()?;
        (p.checked_add(n as u64)? <= self.len).then_some(p)
    }

    fn table_at(&mut self, pos: u64, n: usize) -> Option<Vec<u32>> {
        let at = self.phys(pos, self.loc.shift, n)?;
        let mut b = vec![0u8; n];
        if !read_exact_at(&mut self.f, at, &mut b) {
            return None;
        }
        Some(
            b.as_chunks::<4>()
                .0
                .iter()
                .map(|c| u32::from_le_bytes(*c))
                .collect(),
        )
    }

    /// Both copies of the cell list of group `g` (a missing copy is `None`); `None` when
    /// neither can be read.
    fn table(&mut self, g: u64) -> Option<Table> {
        let geo = &self.loc.geo;
        let n = ((geo.d() + geo.q()) as u64 * geo.cells(g) * 4) as usize;
        let (p1, p2) = (geo.table_pos(g), geo.table_copy_pos(g));
        let a = self.table_at(p1, n);
        let b = self.table_at(p2, n);
        if a.is_none() && b.is_none() {
            return None;
        }
        Some(Table { a, b })
    }

    /// Check group `g` in place; repair it into the scratch file when needed.
    fn ensure(&mut self, g: u64) -> Result<()> {
        let gi = g as usize;
        if self.state.get(gi).copied() != Some(GState::Unknown) {
            return Ok(());
        }
        crate::repair_ctl::check()?;
        let Some(table) = self.table(g) else {
            // No cell list left (the end was cut off): nothing to check against, so the
            // bytes are served as they are and the parts' own checks decide.
            self.state[gi] = GState::Clean;
            return Ok(());
        };
        if self.clean_in_place(g, &table)? {
            self.state[gi] = GState::Clean;
            return Ok(());
        }
        self.report.groups_damaged += 1;
        self.repair(g, &table)?;
        self.state[gi] = GState::Repaired;
        Ok(())
    }

    fn clean_in_place(&mut self, g: u64, table: &Table) -> Result<bool> {
        let geo = self.loc.geo.clone();
        let sl = geo.slice(g) as usize;
        let cells = geo.cells(g);
        let end = geo.data_len;
        let mut buf = vec![0u8; sl];
        for s in 0..geo.d() {
            let (off, _) = geo.slice_pos(g, s);
            if off >= end {
                // Slices past the end of the data are virtual zeros: nothing to read.
                continue;
            }
            let n = ((end - off) as usize).min(sl);
            let Some(p) = self.phys(off, 0, n) else {
                return Ok(false);
            };
            buf.fill(0);
            if !read_exact_at(&mut self.f, p, &mut buf[..n]) {
                return Ok(false);
            }
            for c in 0..cells {
                let a = c as usize * CELL;
                let i = (s as u64 * cells + c) as usize;
                if !table.matches(i, cell_crc(&geo.pack_id, g, s, c, &buf[a..a + CELL])) {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    /// Read cell `c` of slice `s` (group `g`) into `out`; returns its status.
    fn load_cell(
        &mut self,
        g: u64,
        s: usize,
        c: u64,
        table: &Table,
        last: &mut i64,
        out: &mut [u8],
    ) -> u8 {
        let geo = &self.loc.geo;
        let (base, is_data) = geo.slice_pos(g, s);
        let lo = base + c * CELL as u64;
        out.fill(0);
        let valid = if is_data {
            let end = geo.data_len;
            if lo >= end {
                return GOOD; // virtual zeros
            }
            ((end - lo) as usize).min(CELL)
        } else {
            CELL
        };
        let id = geo.pack_id;
        let geo_cells = geo.cells(g);
        // Section cells were written after the data, so try the section's own shift first.
        let mut cands = self.cands.clone();
        if !is_data {
            cands.sort_by_key(|&d| d != self.loc.shift);
        }
        for &d in &cands {
            if let Some(p) = self.phys(lo, d, valid) {
                if read_exact_at(&mut self.f, p, &mut out[..valid]) {
                    out[valid..].fill(0);
                    let i = (s as u64 * geo_cells + c) as usize;
                    if table.matches(i, cell_crc(&id, g, s, c, out)) {
                        *last = d;
                        return GOOD;
                    }
                }
            }
        }
        out.fill(0);
        match self.phys(lo, *last, valid) {
            Some(p) if read_exact_at(&mut self.f, p, &mut out[..valid]) => BAD,
            _ => {
                out.fill(0);
                MISSING
            }
        }
    }

    fn repair(&mut self, g: u64, table: &Table) -> Result<()> {
        let geo = self.loc.geo.clone();
        let sl = geo.slice(g) as usize;
        let cells = geo.cells(g) as usize;
        let n = geo.kc + geo.pc;
        let grs = Grs::new(geo.kc, n)?;
        if self.scratch.is_none() {
            let t = crate::staging::TempFile::reserve("group-repair")?;
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(t.path())
                .map_err(io)?;
            #[cfg(unix)]
            let t = {
                drop(t);
                None
            };
            #[cfg(not(unix))]
            let t = Some(t);
            self.scratch = Some((t, f));
        }
        let mut sym = vec![vec![0u8; sl]; n];
        let mut st = vec![vec![GOOD; cells]; n];
        for x in 0..geo.w {
            crate::repair_ctl::check()?;
            let word = geo.word(x);
            for (i, &s) in word.iter().enumerate() {
                let mut last = if s < geo.d() { 0 } else { self.loc.shift };
                for (c, stc) in st[i].iter_mut().enumerate().take(cells) {
                    let a = c * CELL;
                    let mut cell = [0u8; CELL];
                    *stc = self.load_cell(g, s, c as u64, table, &mut last, &mut cell);
                    sym[i][a..a + CELL].copy_from_slice(&cell);
                }
            }
            let mut error_rows = 0usize;
            for c in 0..cells {
                let a = c * CELL;
                let mut bad: Vec<usize> = (0..n).filter(|&i| st[i][c] != GOOD).collect();
                if bad.is_empty() {
                    continue;
                }
                // The bytes as read, so a cell that cannot be rebuilt is served as it was
                // found (repair never makes a cell worse than the damage did).
                let raw: Vec<(usize, Vec<u8>)> = bad
                    .iter()
                    .filter(|&&i| i < geo.kc)
                    .map(|&i| (i, sym[i][a..a + CELL].to_vec()))
                    .collect();
                if bad.len() > geo.pc {
                    // Too many bad cells to treat as erasures: correct byte errors column by
                    // column, keeping only the truly missing cells as erasures.
                    error_rows += 1;
                    if error_rows > MAX_ERROR_ROWS {
                        break;
                    }
                    let miss: Vec<usize> = (0..n).filter(|&i| st[i][c] == MISSING).collect();
                    let mut y = vec![0u8; n];
                    // Every column decoded to a code word that keeps the checked cells as
                    // they are.
                    let mut all_columns = true;
                    for col in a..a + CELL {
                        for i in 0..n {
                            y[i] = sym[i][col];
                        }
                        let ok = grs.decode(&mut y, &miss)
                            && (0..n).all(|i| st[i][c] != GOOD || y[i] == sym[i][col]);
                        if ok {
                            for i in 0..n {
                                sym[i][col] = y[i];
                            }
                        } else {
                            all_columns = false;
                        }
                    }
                    for i in 0..n {
                        if st[i][c] != GOOD {
                            let crc =
                                cell_crc(&geo.pack_id, g, word[i], c as u64, &sym[i][a..a + CELL]);
                            // When every column of the row decoded to a code word that keeps
                            // the checked cells, the decoder's result stands even where the
                            // cell's own checksum entries are damaged in both lists (heavy bit
                            // rot hits the same bit of both copies now and then). Either way the
                            // parts' own checks (star headers, part list) decide the output.
                            if all_columns || table.matches(word[i] * cells + c, crc) {
                                st[i][c] = GOOD;
                                self.report.cells_rebuilt += u64::from(i < geo.kc);
                            }
                        }
                    }
                    bad = (0..n).filter(|&i| st[i][c] != GOOD).collect();
                    if bad.is_empty() {
                        continue;
                    }
                }
                let erased = bad.len() <= geo.pc && self.erase_row(&geo, &mut sym, &bad, a)?;
                for &i in &bad {
                    if i >= geo.kc {
                        continue;
                    }
                    let crc = cell_crc(&geo.pack_id, g, word[i], c as u64, &sym[i][a..a + CELL]);
                    // Rebuilt as an erasure from cells that checked out, the bytes are exact
                    // even where the cell's own checksum entries are damaged.
                    if erased || table.matches(word[i] * cells + c, crc) {
                        st[i][c] = GOOD;
                        self.report.cells_rebuilt += 1;
                    } else {
                        self.report.cells_lost += 1;
                    }
                }
                for (i, bytes) in &raw {
                    if st[*i][c] != GOOD {
                        sym[*i][a..a + CELL].copy_from_slice(bytes);
                    }
                }
            }
            // Write this code word's data slices into the scratch copy.
            let end = geo.data_len;
            for (i, &s) in word.iter().take(geo.kc).enumerate() {
                let (off, _) = geo.slice_pos(g, s);
                if off >= end {
                    continue;
                }
                let m = ((end - off) as usize).min(sl);
                if let Some((_, sf)) = self.scratch.as_mut() {
                    sf.seek(SeekFrom::Start(off)).map_err(io)?;
                    sf.write_all(&sym[i][..m]).map_err(io)?;
                }
            }
        }
        Ok(())
    }

    /// Rebuild the data symbols listed in `bad` for one row of cells at byte `a`, from the
    /// first `kc` good symbols.
    fn erase_row(&self, geo: &Geo, sym: &mut [Vec<u8>], bad: &[usize], a: usize) -> Result<bool> {
        let n = geo.kc + geo.pc;
        let known: Vec<usize> = (0..n).filter(|i| !bad.contains(i)).take(geo.kc).collect();
        if known.len() < geo.kc {
            return Ok(false);
        }
        let want: Vec<usize> = bad.iter().copied().filter(|&i| i < geo.kc).collect();
        if want.is_empty() {
            return Ok(false);
        }
        let xs: Vec<u8> = known.iter().map(|&i| rs::x_of(i)).collect();
        let m = rs::decode_matrix(&xs, true)?;
        let rows: Vec<u8> = want
            .iter()
            .flat_map(|&d| m[d * geo.kc..(d + 1) * geo.kc].iter().copied())
            .collect();
        let ins: Vec<Vec<u8>> = known
            .iter()
            .map(|&i| sym[i][a..a + CELL].to_vec())
            .collect();
        let ins_ref: Vec<&[u8]> = ins.iter().map(|v| v.as_slice()).collect();
        let mut outs = vec![vec![0u8; CELL]; want.len()];
        {
            let mut o: Vec<&mut [u8]> = outs.iter_mut().map(|v| v.as_mut_slice()).collect();
            gf::matrix_apply(&rows, &ins_ref, &mut o);
        }
        for (k, &d) in want.iter().enumerate() {
            sym[d][a..a + CELL].copy_from_slice(&outs[k]);
        }
        Ok(true)
    }
}

impl Src for GroupView {
    fn size(&self) -> u64 {
        self.loc.geo.data_len
    }
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<()> {
        let end = off
            .checked_add(buf.len() as u64)
            .filter(|&e| e <= self.loc.geo.data_len)
            .ok_or_else(|| msg("read past the end of the pack"))?;
        let sl = self.loc.geo.slice(0);
        let groups = self.loc.geo.groups();
        let mut pos = off;
        while pos < end {
            // Slice number `t` of the data region belongs to group `t mod groups`.
            let t = pos / sl;
            let g = t % groups;
            self.ensure(g)?;
            let gend = ((t + 1) * sl).min(end);
            let a = (pos - off) as usize;
            let b = (gend - off) as usize;
            match self.state[g as usize] {
                GState::Repaired => {
                    let (_, sf) = self
                        .scratch
                        .as_mut()
                        .ok_or_else(|| msg("cross-chunk repair: scratch copy missing"))?;
                    sf.seek(SeekFrom::Start(pos)).map_err(io)?;
                    sf.read_exact(&mut buf[a..b]).map_err(io)?;
                }
                _ => {
                    let p = self
                        .phys(pos, 0, b - a)
                        .ok_or_else(|| msg("read past the end of the pack"))?;
                    if !read_exact_at(&mut self.f, p, &mut buf[a..b]) {
                        return Err(msg("read past the end of the pack"));
                    }
                }
            }
            pos = gend;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct R(u64);
    impl R {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    fn encode_word(k: usize, n: usize, data: &[u8]) -> Vec<u8> {
        let pm = rs::parity_matrix(k, n).unwrap();
        let mut w = data.to_vec();
        for r in 0..n - k {
            let mut v = 0u8;
            for c in 0..k {
                v ^= gf::mul(pm[r * k + c], data[c]);
            }
            w.push(v);
        }
        w
    }

    #[test]
    fn column_decoder_corrects_errors_and_erasures_within_budget_only() {
        let mut r = R(0x1234_5678_9abc_def1);
        for &(k, n) in &[
            (52usize, 68usize),
            (50, 98),
            (52, 67),
            (50, 66),
            (49, 97),
            (12, 16),
            (2, 6),
        ] {
            let grs = Grs::new(k, n).unwrap();
            for _ in 0..3000 {
                let data: Vec<u8> = (0..k).map(|_| r.next() as u8).collect();
                let cw = encode_word(k, n, &data);
                assert!(grs.is_codeword(&cw));
                let budget = n - k;
                let rho = (r.next() as usize) % (budget + 1);
                let nu = (budget - rho) / 2;
                let mut pos: Vec<usize> = (0..n).collect();
                for i in 0..n {
                    let j = i + (r.next() as usize) % (n - i);
                    pos.swap(i, j);
                }
                let erased: Vec<usize> = pos[..rho].to_vec();
                let mut y = cw.clone();
                for &e in &erased {
                    y[e] = r.next() as u8;
                }
                for &e in &pos[rho..rho + nu] {
                    y[e] ^= (r.next() as u8) | 1;
                }
                assert!(grs.decode(&mut y, &erased), "k={k} n={n} rho={rho} nu={nu}");
                assert_eq!(y, cw);
                // Past the budget: the decoder may fail or land on another code word, but
                // never claims success with a word that is not a code word.
                let mut z = cw.clone();
                for &e in &pos[..(budget / 2 + 1).min(n)] {
                    z[e] ^= (r.next() as u8) | 1;
                }
                if grs.decode(&mut z, &[]) {
                    assert!(grs.is_codeword(&z));
                }
            }
        }
    }

    // ---- packs built with the test slice size (several groups in a few MB) ----

    use std::path::PathBuf;

    const PLAIN: usize = 3_000_000;
    const CHUNK: u32 = 512 * 1024;

    fn plain(seed: u64) -> Vec<u8> {
        let mut r = R(seed | 1);
        (0..PLAIN).map(|_| r.next() as u8).collect()
    }

    /// A version-3 pack of `plain(seed)` in `dir`; returns (pack path, plaintext).
    fn pack(
        dir: &Path,
        name: &str,
        mode: crate::Mode,
        pass: Option<&str>,
        seed: u64,
    ) -> (PathBuf, Vec<u8>) {
        let p = plain(seed);
        let src = dir.join(format!("{name}.bin"));
        std::fs::write(&src, &p).unwrap();
        let out = dir.join(format!("{name}.sg1"));
        crate::inscribe_path_group_to(&src, &out, mode, pass, "", &[], CHUNK, 0, &[]).unwrap();
        (out, p)
    }

    fn geo_of(bytes: &[u8]) -> Geo {
        Geo::parse_head(&bytes[bytes.len() - HEAD_LEN..]).unwrap()
    }

    /// Unseal `bytes` (written to `dir/x.sg1`): `Some(plain)` or `None` (refused). A refusal
    /// must leave no output behind.
    fn open_bytes(dir: &Path, bytes: &[u8], pass: Option<&str>) -> Option<Vec<u8>> {
        let x = dir.join("x.sg1");
        let o = dir.join("x.out");
        let _ = std::fs::remove_file(&o);
        std::fs::write(&x, bytes).unwrap();
        match crate::work::unseal_path(&x, &o, pass, &[]) {
            Ok(_) => Some(std::fs::read(&o).unwrap()),
            Err(_) => {
                assert!(!o.exists(), "a refused open left output behind");
                None
            }
        }
    }

    /// Never wrong output: either the original or a refusal.
    fn never_wrong(got: &Option<Vec<u8>>, want: &[u8], what: &str) {
        if let Some(g) = got {
            assert!(g.as_slice() == want, "{what}: WRONG output");
        }
    }

    fn rng_fill(b: &mut [u8], r: &mut R) {
        for x in b.iter_mut() {
            *x = r.next() as u8;
        }
    }

    #[test]
    fn several_groups_round_trip_and_repair_bursts_across_group_edges() {
        let d = crate::test_tmp::scratch("gr-groups");
        for mode in [crate::Mode::Reflection, crate::Mode::Seal] {
            let (p, want) = pack(d.path(), "a", mode, None, 7);
            let bytes = std::fs::read(&p).unwrap();
            let geo = geo_of(&bytes);
            assert!(geo.groups() >= 3, "groups {}", geo.groups());
            assert_eq!(bytes[..5], *b"SGWK\x03");
            assert_eq!(
                open_bytes(d.path(), &bytes, None).as_deref(),
                Some(&want[..])
            );
            // A burst of 10% of the pack straddling the end of the first group's worth of
            // bytes (groups are interleaved, so it lands in every group).
            let mut b = bytes.clone();
            let edge = geo.group_data() as usize;
            let n = bytes.len() / 10;
            let mut r = R(3);
            rng_fill(&mut b[edge - n / 2..edge + n / 2], &mut r);
            let got = open_bytes(d.path(), &b, None);
            assert_eq!(got.as_deref(), Some(&want[..]), "{mode:?}");
        }
    }

    #[test]
    fn a_burst_longer_than_several_groups_is_spread_over_all_of_them() {
        // Groups are interleaved across the data region: one burst of 15% of the pack,
        // longer than one group's worth of bytes, takes about 15% of each group and is
        // rebuilt (with contiguous groups it would wipe whole groups and be lost).
        let d = crate::test_tmp::scratch("gr-longburst");
        let mut r = R(11);
        let p: Vec<u8> = (0..8_000_000).map(|_| r.next() as u8).collect();
        let src = d.path().join("big.bin");
        std::fs::write(&src, &p).unwrap();
        for mode in [crate::Mode::Reflection, crate::Mode::Seal] {
            let out = d.path().join("big.sg1");
            let _ = std::fs::remove_file(&out);
            crate::inscribe_path_group_to(&src, &out, mode, None, "", &[], CHUNK, 0, &[]).unwrap();
            let bytes = std::fs::read(&out).unwrap();
            let geo = geo_of(&bytes);
            let n = bytes.len() * 15 / 100;
            assert!(n as u64 > geo.group_data(), "{mode:?}: burst {n} too short");
            let mut b = bytes.clone();
            let at = bytes.len() / 4;
            rng_fill(&mut b[at..at + n], &mut r);
            let got = open_bytes(d.path(), &b, None);
            assert_eq!(got.as_deref(), Some(&p[..]), "{mode:?}");
        }
    }

    #[test]
    fn parity_bit_flips_never_change_output_and_are_reported() {
        let d = crate::test_tmp::scratch("gr-parflip");
        let (p, want) = pack(d.path(), "a", crate::Mode::Reflection, None, 9);
        let mut b = std::fs::read(&p).unwrap();
        let geo = geo_of(&b);
        let ss = geo.section_start() as usize;
        let mut r = R(11);
        for _ in 0..2000 {
            let i = ss + (r.next() as usize) % (b.len() - ss);
            b[i] ^= 1 << (r.next() % 8);
        }
        assert_eq!(open_bytes(d.path(), &b, None).as_deref(), Some(&want[..]));
        let x = d.path().join("x.sg1");
        let src = crate::packhead::FileSrc::open(&x).unwrap();
        // Every part reads back clean, but the section is damaged: a mend is due.
        let f = src.group_findings().unwrap();
        assert!(f.is_some_and(|t| t.contains("cross-chunk repair data")));
    }

    #[test]
    fn heavy_data_bit_rot_is_repaired_or_refused_never_wrong() {
        let d = crate::test_tmp::scratch("gr-rot");
        let (p, want) = pack(d.path(), "a", crate::Mode::Reflection, None, 13);
        let bytes = std::fs::read(&p).unwrap();
        for (rate, must) in [(1000usize, true), (100, true), (20, false)] {
            let mut b = bytes.clone();
            let mut r = R(rate as u64);
            for _ in 0..b.len() / rate {
                let i = (r.next() as usize) % b.len();
                b[i] ^= 1 << (r.next() % 8);
            }
            let got = open_bytes(d.path(), &b, None);
            never_wrong(&got, &want, "bit rot");
            if must {
                assert!(got.is_some(), "1/{rate} bit rot not repaired");
            }
        }
    }

    /// Damage group 0's data so repair has to use the section.
    fn hurt_group0(b: &mut [u8], geo: &Geo) {
        let n = (geo.group_data().min(geo.data_len) / 20) as usize;
        let mut r = R(99);
        rng_fill(&mut b[4096..4096 + n], &mut r);
    }

    #[test]
    fn forged_parity_with_matching_checksums_never_makes_wrong_output() {
        let d = crate::test_tmp::scratch("gr-forge");
        let (p, want) = pack(d.path(), "a", crate::Mode::Reflection, None, 17);
        let mut b = std::fs::read(&p).unwrap();
        let geo = geo_of(&b);
        let g = 0u64;
        let sl = geo.slice(g) as usize;
        let cells = geo.cells(g);
        let mut r = R(5);
        let mut table = b[geo.table_pos(g) as usize..][..geo.table_len(g) as usize].to_vec();
        for s in geo.d()..geo.d() + geo.q() {
            let (off, _) = geo.slice_pos(g, s);
            let off = off as usize;
            rng_fill(&mut b[off..off + sl], &mut r);
            for c in 0..cells {
                let a = off + c as usize * CELL;
                let crc = cell_crc(&geo.pack_id, g, s, c, &b[a..a + CELL]);
                let t = (s as u64 * cells + c) as usize * 4;
                table[t..t + 4].copy_from_slice(&crc.to_le_bytes());
            }
        }
        let (t1, t2) = (geo.table_pos(g) as usize, geo.table_copy_pos(g) as usize);
        b[t1..t1 + table.len()].copy_from_slice(&table);
        b[t2..t2 + table.len()].copy_from_slice(&table);
        // Intact data: still opens (forged parity is never needed).
        assert_eq!(open_bytes(d.path(), &b, None).as_deref(), Some(&want[..]));
        // Damaged data: repair from forged parity must be refused, not believed.
        hurt_group0(&mut b, &geo);
        let got = open_bytes(d.path(), &b, None);
        never_wrong(&got, &want, "forged parity");
        assert!(got.is_none());
    }

    #[test]
    fn swapped_replayed_or_reordered_repair_data_is_refused_or_ignored() {
        let d = crate::test_tmp::scratch("gr-swap");
        let (p, want) = pack(d.path(), "a", crate::Mode::Reflection, None, 21);
        let (q, _) = pack(d.path(), "b", crate::Mode::Reflection, None, 21);
        let a = std::fs::read(&p).unwrap();
        let other = std::fs::read(&q).unwrap();
        let geo = geo_of(&a);
        assert_eq!(a.len(), other.len());
        let ss = geo.section_start() as usize;
        let r0 = geo.table_pos(0) as usize;
        let rl = geo.record_len(0) as usize;
        let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
        // The section of another pack of the same file (other pack id).
        let mut s1 = a.clone();
        s1[ss..].copy_from_slice(&other[ss..]);
        cases.push(("swapped section", s1));
        // Group 1's record replayed over group 0's.
        let mut s2 = a.clone();
        s2.copy_within(r0 + rl..r0 + 2 * rl, r0);
        cases.push(("replayed record", s2));
        // Records of groups 0 and 1 exchanged.
        let mut s3 = a.clone();
        let g0 = a[r0..r0 + rl].to_vec();
        s3.copy_within(r0 + rl..r0 + 2 * rl, r0);
        s3[r0 + rl..r0 + 2 * rl].copy_from_slice(&g0);
        cases.push(("reordered records", s3));
        for (what, b) in cases {
            // Intact data still opens: wrong repair data is not used.
            assert_eq!(
                open_bytes(d.path(), &b, None).as_deref(),
                Some(&want[..]),
                "{what}"
            );
            let mut h = b.clone();
            hurt_group0(&mut h, &geo);
            let got = open_bytes(d.path(), &h, None);
            never_wrong(&got, &want, what);
            assert!(got.is_none(), "{what}: repaired from someone else's parity");
        }
        // Mend binds a fresh section to the pack's own id: identical to the original.
        let mut s1 = a.clone();
        s1[ss..].copy_from_slice(&other[ss..]);
        let x = d.path().join("sw.sg1");
        std::fs::write(&x, &s1).unwrap();
        let m = d.path().join("sw-m.sg1");
        crate::work::mend_pack_path(&x, &m, false).unwrap();
        assert!(std::fs::read(&m).unwrap() == a);
    }

    #[test]
    fn forged_lengths_and_head_fields_never_make_wrong_output() {
        let d = crate::test_tmp::scratch("gr-len");
        let (p, want) = pack(d.path(), "a", crate::Mode::Reflection, None, 23);
        let a = std::fs::read(&p).unwrap();
        let geo = geo_of(&a);
        // A self-consistent head for a shorter data region, written over every copy.
        for cut in [512u64, 4096, 300_000] {
            let fake = Geo::new(geo.mode, geo.pc, geo.data_len - cut, geo.pack_id).unwrap();
            let h = fake.head_bytes();
            let mut b = a.clone();
            let ss = geo.section_start() as usize;
            b[ss..ss + HEAD_LEN].copy_from_slice(&h);
            let n = b.len();
            b[n - HEAD_LEN..].copy_from_slice(&h);
            b[n - 2 * HEAD_LEN..n - HEAD_LEN].copy_from_slice(&h);
            let got = open_bytes(d.path(), &b, None);
            never_wrong(&got, &want, "forged data length");
            let mut hb = b.clone();
            hurt_group0(&mut hb, &geo);
            never_wrong(
                &open_bytes(d.path(), &hb, None),
                &want,
                "forged data length + damage",
            );
        }
        // Single fields changed (digest recomputed): every one is refused by the parser.
        let h = geo.head_bytes();
        for (at, v) in [
            (18usize, 51u8),
            (19, 16),
            (19, 17),
            (19, 32),
            (20, 5),
            (17, 9),
            (24, 1),
            (29, 9),
            (40, 1),
            (64, 7),
        ] {
            let mut x = h.clone();
            x[at] ^= v;
            let dg = Sha256::digest(&x[..96]);
            x[96..128].copy_from_slice(&dg);
            assert!(Geo::parse_head(&x).is_none(), "field {at} accepted");
        }
        let mut x = h.clone();
        x[100] ^= 1;
        assert!(Geo::parse_head(&x).is_none(), "bad digest accepted");
    }

    #[test]
    fn hostile_heads_and_look_alikes_are_refused_quickly() {
        let d = crate::test_tmp::scratch("gr-hostile");
        let t = std::time::Instant::now();
        // A small file whose end claims a 1 PiB data region.
        let huge = Geo::new(GroupMode::Seal, 48, MAX_DATA, [7u8; 16]).unwrap();
        let mut b = b"SGWK\x03".to_vec();
        b.resize(8192, 0);
        b.extend_from_slice(&huge.head_bytes());
        let x = d.path().join("huge.sg1");
        std::fs::write(&x, &b).unwrap();
        assert!(GroupView::open(&x).unwrap().is_none());
        assert!(Geo::new(GroupMode::Seal, 48, MAX_DATA + 1, [0u8; 16]).is_err());
        // Thousands of magic look-alikes (bad digests) before the end: the scan refuses.
        let mut b = b"SGWK\x03".to_vec();
        for _ in 0..(MAX_SCAN_HITS as usize + 10) {
            let mut h = vec![0u8; HEAD_LEN];
            h[..16].copy_from_slice(&SECTION_MAGIC);
            b.extend_from_slice(&h);
        }
        let x = d.path().join("magic.sg1");
        std::fs::write(&x, &b).unwrap();
        assert!(GroupView::open(&x).is_err());
        // A section head on a version-2 pack is never trusted.
        let mut b = b"SGWK\x02".to_vec();
        b.resize(8192, 0);
        b.extend_from_slice(
            &Geo::new(GroupMode::Reflection, 16, 8192, [1u8; 16])
                .unwrap()
                .head_bytes(),
        );
        let x = d.path().join("v2.sg1");
        std::fs::write(&x, &b).unwrap();
        assert!(GroupView::open(&x).unwrap().is_none());
        assert!(t.elapsed() < std::time::Duration::from_secs(20));
    }

    #[test]
    fn truncation_and_wrong_ward_fail_closed() {
        let d = crate::test_tmp::scratch("gr-cut");
        let (p, want) = pack(
            d.path(),
            "a",
            crate::Mode::Reflection,
            Some("right horse"),
            29,
        );
        let a = std::fs::read(&p).unwrap();
        assert_eq!(
            open_bytes(d.path(), &a, Some("right horse")).as_deref(),
            Some(&want[..])
        );
        assert!(open_bytes(d.path(), &a, Some("wrong horse")).is_none());
        let mut h = a.clone();
        hurt_group0(&mut h, &geo_of(&a));
        assert_eq!(
            open_bytes(d.path(), &h, Some("right horse")).as_deref(),
            Some(&want[..])
        );
        assert!(open_bytes(d.path(), &h, Some("wrong horse")).is_none());
        // A tail cut of 10% is repaired; 40% is refused (the section is gone with it).
        let t = &a[..a.len() * 9 / 10];
        assert_eq!(
            open_bytes(d.path(), t, Some("right horse")).as_deref(),
            Some(&want[..])
        );
        let t = &a[..a.len() * 6 / 10];
        assert!(open_bytes(d.path(), t, Some("right horse")).is_none());
    }

    #[test]
    fn budget_fits_parity_to_the_default_bytes() {
        for (mode, max) in [(GroupMode::Reflection, 32usize), (GroupMode::Seal, 48)] {
            let len = 10_000_000u64;
            let full = Geo::new(mode, max, len, [0u8; 16]).unwrap();
            let need = full.total() - len;
            assert_eq!(fit_parity(mode, len, need).unwrap(), max);
            let pc = fit_parity(mode, len, need - 1).unwrap();
            assert!(pc < max);
            assert!(Geo::new(mode, pc, len, [0u8; 16]).unwrap().total() - len < need);
            assert!(fit_parity(mode, len, 100).is_err());
        }
    }
}
