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
const SECTION_VERSION: u8 = 1;
/// Cell size: the unit of checking and of erasure.
pub(crate) const CELL: usize = 512;
/// Size of one copy of the section head on disk.
pub(crate) const HEAD_LEN: usize = 512;
/// Slice size of a full group.
pub(crate) const SLICE_FULL: u32 = 256 * 1024;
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
            GroupMode::Reflection => (52, 16, 4),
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
    pub(crate) fn new(mode: GroupMode, pc: usize, data_len: u64, pack_id: [u8; 16]) -> Result<Self> {
        if data_len == 0 || data_len > MAX_DATA {
            return Err(msg("group repair: data size out of range"));
        }
        let (kc, max_pc, w) = mode.shape();
        if pc == 0 || pc > max_pc {
            return Err(msg("group repair: parity count out of range"));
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
    fn group_start(&self, g: u64) -> u64 {
        g * self.group_data()
    }
    fn group_len(&self, g: u64) -> u64 {
        (self.data_len - self.group_start(g)).min(self.group_data())
    }
    /// Slice size of group `g` (a multiple of [`CELL`]).
    fn slice(&self, g: u64) -> u64 {
        round_up(self.group_len(g).div_ceil(self.d() as u64).max(1), CELL as u64)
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
        let full = self.record_len(0);
        let last = self.groups().saturating_sub(1);
        // Every group but the last is full, so all records before `g` have the same size.
        HEAD_LEN as u64 + g.min(last) * full + if g > last { self.record_len(last) } else { 0 }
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
        h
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
    /// File offset (no shift) of slice `s` of group `g`, and whether it is data.
    fn slice_pos(&self, g: u64, s: usize) -> (u64, bool) {
        if s < self.d() {
            (self.group_start(g) + s as u64 * self.slice(g), true)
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
        "group repair: the file is too small for a group repair section (seal it without --cross-chunk-repair)",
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
                let end = geo.group_start(g) + geo.group_len(g);
                // Bytes of the next group never belong to this one.
                read_data(&mut f, end.min(data_len), off, buf)?;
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
            return Err(msg("group repair: bad code shape"));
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
                return Err(msg("group repair: singular code"));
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
        for i in 0..self.n {
            if poly_eval(&lam, self.xinv[i]) == 0 {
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

/// Find the section of the pack in `f` (length `len`). Tries the head copy at the end of
/// the file first, then (bounded by the file size, one pass) the first copy anywhere.
/// `head_v3` says the pack head at offset 0 announces version 3, which is the only time
/// the scan runs, so ordinary files never pay for it.
pub(crate) fn locate(f: &mut File, len: u64, head_v3: bool) -> Result<Option<Located>> {
    let mut h = vec![0u8; HEAD_LEN];
    for back in [HEAD_LEN as u64, 2 * HEAD_LEN as u64] {
        if len >= back && read_exact_at(f, len - back, &mut h) {
            if let Some(geo) = Geo::parse_head(&h) {
                // Both end copies sit at a fixed distance from the end as written.
                let shift = len as i64 - geo.total() as i64;
                return Ok(Some(Located { geo, shift }));
            }
        }
    }
    if !head_v3 {
        return Ok(None);
    }
    // Scan backwards for the first head copy (the start of the section).
    let mut block = vec![0u8; SCAN_BLOCK + HEAD_LEN];
    let mut end = len;
    let mut rounds = 0u64;
    // The section is never more than half of a pack as written; a copy that lost up to
    // three quarters of its bytes still has its section start in the last part scanned.
    let floor = len.saturating_sub((len / 4).saturating_mul(3).saturating_add(1 << 20));
    while end > floor {
        rounds += 1;
        if rounds % 16 == 0 {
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
                if let Some(geo) = Geo::parse_head(&block[i..i + HEAD_LEN]) {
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
    let mut h = vec![0u8; HEAD_LEN];
    for back in [HEAD_LEN as u64, 2 * HEAD_LEN as u64] {
        if len >= back && read_exact_at(&mut f, len - back, &mut h) {
            if let Some(g) = Geo::parse_head(&h) {
                return Some(crate::identify::CrossChunk {
                    mode: match g.mode {
                        GroupMode::Reflection => crate::Mode::Reflection,
                        GroupMode::Seal => crate::Mode::Seal,
                    },
                    data: g.kc as u32,
                    parity: g.pc as u32,
                });
            }
        }
    }
    None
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
    scratch: Option<(crate::staging::TempFile, File)>,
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
        let groups = usize::try_from(loc.geo.groups()).map_err(|_| msg("group repair: too many groups"))?;
        let mut cands = vec![0i64];
        if loc.shift != 0 {
            cands.push(loc.shift);
            if loc.shift.abs() <= MAX_SHIFT_SPAN {
                let (a, b) = if loc.shift < 0 { (loc.shift, 0) } else { (0, loc.shift) };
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
                .and_then(|h| Geo::parse_head(&h))
                .is_some_and(|h| h == geo);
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
                crate::pretty::count(r.cells_rebuilt, "damaged 512-byte block", "damaged 512-byte blocks")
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
                crate::pretty::count(section_bad, "damaged 512-byte block", "damaged 512-byte blocks")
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
            b.chunks_exact(4)
                .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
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
        let end = geo.group_start(g) + geo.group_len(g);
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
            let end = geo.group_start(g) + geo.group_len(g);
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
            self.scratch = Some((t, f));
        }
        let mut sym = vec![vec![0u8; sl]; n];
        let mut st = vec![vec![GOOD; cells]; n];
        for x in 0..geo.w {
            crate::repair_ctl::check()?;
            let word = geo.word(x);
            for (i, &s) in word.iter().enumerate() {
                let mut last = if s < geo.d() { 0 } else { self.loc.shift };
                for c in 0..cells {
                    let a = c * CELL;
                    let mut cell = [0u8; CELL];
                    st[i][c] = self.load_cell(g, s, c as u64, table, &mut last, &mut cell);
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
                            let crc = cell_crc(&geo.pack_id, g, word[i], c as u64, &sym[i][a..a + CELL]);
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
            let end = geo.group_start(g) + geo.group_len(g);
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
        let ins: Vec<Vec<u8>> = known.iter().map(|&i| sym[i][a..a + CELL].to_vec()).collect();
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
        let gd = self.loc.geo.group_data();
        let mut pos = off;
        while pos < end {
            let g = pos / gd;
            self.ensure(g)?;
            let gend = ((g + 1) * gd).min(end);
            let a = (pos - off) as usize;
            let b = (gend - off) as usize;
            match self.state[g as usize] {
                GState::Repaired => {
                    let (_, sf) = self
                        .scratch
                        .as_mut()
                        .ok_or_else(|| msg("group repair: scratch copy missing"))?;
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
        for &(k, n) in &[(52usize, 68usize), (50, 98), (52, 67), (50, 66), (49, 97), (12, 16), (2, 6)] {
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
}
