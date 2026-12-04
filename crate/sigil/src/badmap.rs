//! `sigil mend --bad-map MAPFILE`: byte ranges a disk could not read, as listed by the
//! disk-rescue tool GNU ddrescue in its mapfile, are treated as known-missing bytes
//! (erasures) when a damaged Sigil is repaired.
//!
//! In a Reed-Solomon byte column a known-missing symbol costs 1 of the `n - k` spare symbols
//! and an unknown wrong one costs 2 (`2 errors + erasures <= n - k`), so knowing where the
//! unreadable sectors are lets a column survive up to twice as many of them.
//!
//! The map is a hint, never trusted: a column is changed only when the remaining symbols
//! decode it with room to spare, CRC-good pieces are never changed, and the result must pass
//! the same Merkle and true-name check as any repair. Plain `mend` runs first and its result is
//! kept when it succeeds; the map-guided repair runs only when plain mend fails, so a wrong or
//! hostile map can only cost time on files plain mend cannot repair.
//!
//! Mapfile format (ddrescue manual, "Mapfile structure"): `#` comment lines, one status line
//! `current_pos current_status [current_pass]`, then lines `pos size status` (decimal, `0x`
//! hex or leading-`0` octal; a `#` after whitespace starts a comment). Status `+` means rescued; every other status (`?` `*` `/` `-`) is treated as not read.

use crate::header::GradedShard;
use crate::{gf, rs, Error, Result};
use std::cell::RefCell;
use std::rc::Rc;

/// Largest mapfile read, in bytes.
pub const MAX_MAP_BYTES: u64 = 64 * 1024 * 1024;
/// Most block lines in one mapfile.
pub const MAX_MAP_LINES: usize = 1_000_000;

fn err(s: impl Into<String>) -> Error {
    Error::Msg(format!("bad-sector map: {}; nothing was written", s.into()))
}

/// Not-read byte ranges `[start, end)` of one file, sorted and disjoint.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BadMap {
    bad: Vec<(u64, u64)>,
}

/// A number as the ddrescue manual allows ("the same syntax as integer constants in C++"):
/// `0x` hexadecimal, a leading `0` octal, otherwise decimal.
fn num(s: &str) -> Option<u64> {
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if h.is_empty() || h.len() > 16 {
            return None;
        }
        u64::from_str_radix(h, 16).ok()
    } else if s.len() > 1 && s.starts_with('0') {
        let o = &s[1..];
        if o.len() > 22 || !o.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
            return None;
        }
        u64::from_str_radix(o, 8).ok()
    } else {
        if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse().ok()
    }
}

impl BadMap {
    /// Parse a ddrescue mapfile for a file of `file_len` bytes.
    ///
    /// Refused: text over [`MAX_MAP_BYTES`] or [`MAX_MAP_LINES`] block lines, a malformed or
    /// unknown line, block lines out of order or overlapping (ddrescue never writes those), and
    /// a not-read range that reaches past the end of the file (a map for another file).
    pub fn parse(text: &str, file_len: u64) -> Result<BadMap> {
        if text.len() as u64 > MAX_MAP_BYTES {
            return Err(err("the map is over 64 MiB"));
        }
        let mut bad: Vec<(u64, u64)> = Vec::new();
        let mut status_seen = false;
        let mut blocks = 0usize;
        let mut next_pos = 0u64;
        for (no, raw) in text.lines().enumerate() {
            // '#' at the start of a line or after whitespace starts a comment.
            let line = match raw.find('#') {
                Some(0) => "",
                Some(i) if raw[..i].ends_with(char::is_whitespace) => &raw[..i],
                _ => raw,
            }
            .trim();
            if line.is_empty() {
                continue;
            }
            let f: Vec<&str> = line.split_whitespace().collect();
            if !status_seen {
                // current_pos current_status [current_pass]
                let status_ok = f.get(1).is_some_and(|c| {
                    c.len() == 1
                        && matches!(
                            c.as_bytes()[0],
                            b'?' | b'*' | b'%' | b'/' | b'-' | b'F' | b'G' | b'+'
                        )
                });
                if !(2..=3).contains(&f.len()) || num(f[0]).is_none() || !status_ok {
                    return Err(err(format!(
                        "line {} is not a ddrescue status line",
                        no + 1
                    )));
                }
                status_seen = true;
                continue;
            }
            if f.len() != 3 || f[2].len() != 1 {
                return Err(err(format!("line {} is not 'pos size status'", no + 1)));
            }
            let (Some(pos), Some(size)) = (num(f[0]), num(f[1])) else {
                return Err(err(format!("line {} has a bad number", no + 1)));
            };
            let st = f[2].as_bytes()[0];
            if !matches!(st, b'?' | b'*' | b'/' | b'-' | b'+') {
                return Err(err(format!("line {} has an unknown status", no + 1)));
            }
            blocks += 1;
            if blocks > MAX_MAP_LINES {
                return Err(err("the map has over 1,000,000 lines"));
            }
            if pos < next_pos {
                return Err(err(format!(
                    "line {} overlaps or is out of order (a ddrescue map never is)",
                    no + 1
                )));
            }
            let end = pos
                .checked_add(size)
                .ok_or_else(|| err(format!("line {} is too large", no + 1)))?;
            next_pos = end;
            if st == b'+' || size == 0 {
                continue;
            }
            if end > file_len {
                return Err(err(format!(
                    "line {} marks bytes past the end of the file ({end} > {file_len}); is the map for this file?",
                    no + 1
                )));
            }
            match bad.last_mut() {
                Some(last) if last.1 == pos => last.1 = end,
                _ => bad.push((pos, end)),
            }
        }
        if !status_seen {
            return Err(err("no ddrescue status line found"));
        }
        Ok(BadMap { bad })
    }

    /// Total not-read bytes.
    pub fn bad_bytes(&self) -> u64 {
        self.bad.iter().map(|(a, b)| b - a).sum()
    }

    /// Not-read runs inside `[at, at + len)`, relative to `at`.
    fn runs(&self, at: u64, len: u64) -> Vec<(usize, usize)> {
        let end = at.saturating_add(len);
        let first = self.bad.partition_point(|r| r.1 <= at);
        let mut out = Vec::new();
        for &(a, b) in &self.bad[first..] {
            if a >= end {
                break;
            }
            let s = a.max(at) - at;
            let e = b.min(end) - at;
            out.push((s as usize, e as usize));
        }
        out
    }
}

thread_local! {
    static ACTIVE: RefCell<Option<(Rc<BadMap>, u64)>> = const { RefCell::new(None) };
}

/// Run `f` with no map active (the plain-mend fallback), then restore the map.
pub(crate) fn without<T>(f: impl FnOnce() -> T) -> T {
    let _restore = Restore(ACTIVE.with(|a| a.replace(None)));
    f()
}

/// Run `f` with `map` active for mends on this thread. Seals passed to the mend code are taken
/// to start at file offset 0 unless [`set_base`] moves that (a large-file part at its offset).
pub fn with<T>(map: BadMap, f: impl FnOnce() -> T) -> T {
    let _restore = Restore(ACTIVE.with(|a| a.replace(Some((Rc::new(map), 0)))));
    f()
}

/// Puts back the previous map when dropped (also on a panic).
struct Restore(Option<(Rc<BadMap>, u64)>);

impl Drop for Restore {
    fn drop(&mut self) {
        let prev = self.0.take();
        ACTIVE.with(|a| *a.borrow_mut() = prev);
    }
}

/// Is a map active on this thread?
pub fn active() -> bool {
    ACTIVE.with(|a| a.borrow().is_some())
}

/// Offset in the mapped file of the seal now being mended.
pub(crate) fn set_base(base: u64) {
    ACTIVE.with(|a| {
        if let Some(m) = a.borrow_mut().as_mut() {
            m.1 = base;
        }
    });
}

/// Most work (marked columns x pieces^2) one map-guided pass may take; past it the pass is
/// skipped and plain mend runs (only a very large single piece with heavy marked damage).
pub const MAX_PASS_WORK: u64 = 1 << 32;

/// Does a sorted run list cover column `c`?
fn covers(runs: &[(usize, usize)], c: usize) -> bool {
    let i = runs.partition_point(|r| r.1 <= c);
    runs.get(i).is_some_and(|r| r.0 <= c)
}

/// What the map-guided pass changed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MapPass {
    /// Byte columns that had at least one mapped symbol in a CRC-failed piece.
    pub mapped_columns: usize,
    /// Of those, columns rebuilt with the mapped symbols as erasures.
    pub fixed_columns: usize,
    /// Pieces whose stored CRC matched after the pass (now trusted). Every other piece is
    /// left exactly as read.
    pub promoted: usize,
    /// The pass did not run: it was over [`MAX_PASS_WORK`], or a marked stretch had fewer
    /// than `k` unmarked pieces (the map cannot rebuild it, so the pass cannot finish).
    pub skipped: bool,
}

/// Map-guided column pass over the graded pieces of one seal (`offs` = where each body was
/// read, relative to the seal). Each column with mapped symbols is decoded with those symbols
/// as erasures (Berlekamp-Welch on the rest, correcting up to (rest - k) / 2 unknown errors);
/// it is changed only if every CRC-good piece agrees with the result. Returns `None` when no map
/// is active. Bounded: one decode per column of the shard.
pub(crate) fn guided_pass(
    graded: &mut [GradedShard],
    offs: &[Option<usize>],
    k: usize,
    shard_len: usize,
) -> Option<MapPass> {
    let (map, base) = ACTIVE.with(|a| a.borrow().as_ref().map(|(m, b)| (Rc::clone(m), *b)))?;
    let mut rep = MapPass::default();
    // Rows present, with their x and whether trusted.
    let rows: Vec<usize> = (0..graded.len().min(255))
        .filter(|&i| graded[i].body().is_some_and(|b| b.len() == shard_len))
        .collect();
    // Not-read runs (column ranges) per CRC-failed row. Memory is bounded by the map's line
    // count, not by the bytes it marks.
    let mut runs: Vec<(usize, Vec<(usize, usize)>)> = Vec::new();
    for &i in &rows {
        if graded[i].is_hard() {
            continue;
        }
        let Some(o) = offs.get(i).copied().flatten() else {
            continue;
        };
        let r = map.runs(base + o as u64, shard_len as u64);
        if !r.is_empty() {
            runs.push((i, r));
        }
    }
    if runs.is_empty() {
        return Some(rep);
    }
    // Sweep the columns in segments over which the set of not-read rows is constant.
    let mut cuts: Vec<usize> = runs
        .iter()
        .flat_map(|(_, r)| r.iter().flat_map(|&(a, b)| [a, b]))
        .collect();
    cuts.sort_unstable();
    cuts.dedup();
    // Work cap: one decode per marked column, each about rows^2 steps.
    let marked: u64 = cuts
        .windows(2)
        .filter(|w| runs.iter().any(|(_, r)| covers(r, w[0])))
        .map(|w| (w[1] - w[0]) as u64)
        .sum();
    let rows2 = (rows.len() as u64).pow(2);
    if marked.saturating_mul(rows2) > MAX_PASS_WORK {
        rep.skipped = true;
        return Some(rep);
    }
    // A marked stretch where fewer than k pieces are left unmarked cannot be rebuilt from the
    // map, so this pass cannot finish the repair: skip it (plain mend's result stands).
    let hopeless = cuts.windows(2).any(|w| {
        let erased = runs.iter().filter(|(_, r)| covers(r, w[0])).count();
        erased > 0 && rows.len() - erased < k
    });
    if hopeless {
        rep.skipped = true;
        return Some(rep);
    }
    // Keep the CRC-failed bodies as read: a row the pass does not make CRC-good is put back
    // exactly, so a wrong map cannot leave guessed bytes behind for the later repair steps.
    let originals: Vec<(usize, Vec<u8>)> = rows
        .iter()
        .filter_map(|&i| match &graded[i] {
            GradedShard::Soft(b, _) => Some((i, b.clone())),
            _ => None,
        })
        .collect();
    for w in cuts.windows(2) {
        let (from, to) = (w[0], w[1]);
        let erased: Vec<usize> = runs
            .iter()
            .filter(|(_, r)| covers(r, from))
            .map(|(i, _)| *i)
            .collect();
        if erased.is_empty() {
            continue;
        }
        if crate::repair_ctl::check().is_err() {
            break;
        }
        let keep: Vec<usize> = rows
            .iter()
            .copied()
            .filter(|i| !erased.contains(i))
            .collect();
        rep.mapped_columns += to - from;
        if keep.len() < k {
            continue;
        }
        let e = (keep.len() - k) / 2;
        let xs: Vec<u8> = keep.iter().map(|&i| rs::x_of(i)).collect();
        for col in from..to {
            let ys: Vec<u8> = keep
                .iter()
                .map(|&i| graded[i].body().map_or(0, |b| b[col]))
                .collect();
            let Some(poly) = rs::berlekamp_welch(&xs, &ys, k, e) else {
                continue;
            };
            let mut wrong = 0usize;
            let mut hard_ok = true;
            for (&i, &y) in keep.iter().zip(&ys) {
                if gf::eval_poly(&poly, rs::x_of(i)) != y {
                    hard_ok &= !graded[i].is_hard();
                    wrong += 1;
                }
            }
            if !hard_ok || wrong > e {
                continue;
            }
            for &i in &rows {
                if let GradedShard::Soft(b, _) = &mut graded[i] {
                    b[col] = gf::eval_poly(&poly, rs::x_of(i));
                }
            }
            rep.fixed_columns += 1;
        }
    }
    for (i, orig) in originals {
        if let Some(GradedShard::Soft(b, crc)) = graded.get_mut(i) {
            if crc32fast::hash(b) == *crc {
                let body = std::mem::take(b);
                graded[i] = GradedShard::Hard(body);
                rep.promoted += 1;
            } else {
                *b = orig;
            }
        }
    }
    Some(rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAP: &str = "# Mapfile. Created by GNU ddrescue version 1.27\n# current_pos  current_status  current_pass\n0x00000200     +               1\n#      pos        size  status\n0x00000000  0x00000200  +\n0x00000200  0x00000200  -\n0x00000400  0x00000400  +\n0x00000800  0x00000100  *\n0x00000900  0x00000100  /\n0x00000A00  0x00000600  +\n";

    #[test]
    fn parses_ddrescue_map() {
        let m = BadMap::parse(MAP, 0x1000).unwrap();
        assert_eq!(m.bad, vec![(0x200, 0x400), (0x800, 0xa00)]);
        assert_eq!(m.bad_bytes(), 0x400);
        assert_eq!(m.runs(0x300, 0x600), vec![(0, 0x100), (0x500, 0x600)]);
        assert_eq!(m.runs(0x400, 0x400), vec![]);
        // decimal numbers are accepted too
        let d = BadMap::parse("0 +\n0 512 +\n512 512 -\n", 1024).unwrap();
        assert_eq!(d.bad, vec![(512, 1024)]);
        // octal (leading 0) and a comment after whitespace, as the manual allows
        let o = BadMap::parse("0 + 1 # pass\n0 01000 + # good\n01000 01000 -\n", 1024).unwrap();
        assert_eq!(o.bad, vec![(512, 1024)]);
        // the manual's own example (sizes from the ddrescue manual, "Mapfile structure")
        let ex = "# Mapfile. Created by GNU ddrescue version 1.30\n# current_pos  current_status  current_pass\n0x00120000     ?               1\n#      pos        size  status\n0x00000000  0x00117000  +\n0x00117000  0x00000200  -\n0x00117200  0x00001000  /\n0x00118200  0x00007E00  *\n0x00120000  0x00048000  ?\n";
        let m = BadMap::parse(ex, 0x168000).unwrap();
        assert_eq!(m.bad, vec![(0x117000, 0x168000)]);
    }

    #[test]
    fn hostile_maps_are_refused() {
        let cases = [
            ("", "status line"),
            ("0x0 +\n0x0 0x200 -\n0x100 0x200 -\n", "overlaps"),
            ("0x0 +\n0x400 0x200 -\n0x0 0x200 -\n", "out of order"),
            ("0x0 +\n0x0 0x2000 -\n", "past the end"),
            ("0x0 +\n0x0 0x200 X\n", "unknown status"),
            ("0x0 +\n0x0 zz -\n", "bad number"),
            ("0x0 +\n0xffffffffffffffff 0x10 -\n", "too large"),
            ("0x0 +\n0x0 0x200\n", "pos size status"),
            ("hello world\n", "status line"),
            ("0x0 Q 1\n0x0 0x200 -\n", "status line"),
            ("0x0 +\n0x0 0x200 -\n0x200 0x2", "pos size status"),
            ("0x0 +\n089 0x200 -\n", "bad number"),
        ];
        for (t, want) in cases {
            let e = BadMap::parse(t, 0x1000).unwrap_err().to_string();
            assert!(
                e.contains(want) && e.contains("nothing was written"),
                "{t:?}: {e}"
            );
        }
        let big = "0 +\n".to_string() + &"0 0 +\n".repeat(MAX_MAP_LINES + 1);
        assert!(BadMap::parse(&big, 10)
            .unwrap_err()
            .to_string()
            .contains("1,000,000"));
        let huge = " ".repeat(MAX_MAP_BYTES as usize + 1);
        assert!(BadMap::parse(&huge, 10).is_err());
        // Rescued ranges past the end are fine (a map of a larger copy whose tail read well).
        assert!(BadMap::parse("0 +\n0 4096 +\n", 100).is_ok());
    }

    fn sealed() -> Vec<u8> {
        let mut x = 0x9e37_79b9u32;
        let data: Vec<u8> = (0..200_000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as u8
            })
            .collect();
        crate::seal(&data, crate::Mode::Reflection, None, "t.bin", false).unwrap()
    }

    /// Zero `len` bytes at column `col` of each listed shard; return the ddrescue map text.
    fn zero_sectors(file: &mut [u8], hits: &[(usize, usize)], len: usize) -> String {
        let (h, prefix, _) = crate::locate_header(file).unwrap();
        let (_, offs) = crate::header::gather_graded_shards_at(file, &h, prefix);
        let mut bad: Vec<(usize, usize)> = Vec::new();
        for &(shard, col) in hits {
            let at = offs[shard].unwrap() + col;
            file[at..at + len].fill(0);
            bad.push((at, len));
        }
        bad.sort_unstable();
        let mut t = String::from("# Mapfile. Created by GNU ddrescue\n0x0 +\n");
        let mut pos = 0usize;
        for (a, l) in bad {
            if a > pos {
                t += &format!("0x{pos:x} 0x{:x} +\n", a - pos);
            }
            t += &format!("0x{a:x} 0x{l:x} -\n");
            pos = a + l;
        }
        t += &format!("0x{pos:x} 0x{:x} +\n", file.len() - pos);
        t
    }

    fn mend(file: &[u8]) -> crate::Result<Vec<u8>> {
        crate::pieces::mend_bytes_ex(file, true).map(|r| r.0)
    }

    #[test]
    fn map_repairs_what_plain_mend_cannot() {
        let good = sealed();
        let mut torn = good.clone();
        // Four pieces lose the same 512 bytes, four others another 512: four unknown wrong
        // bytes per column are past Reflection's budget (n - k = 4 spare: 2 errors, or
        // erasures + 2 x errors <= 4); four known-missing bytes are not.
        let text = zero_sectors(
            &mut torn,
            &[
                (0, 1024),
                (1, 1024),
                (2, 1024),
                (3, 1024),
                (4, 4096),
                (5, 4096),
                (6, 4096),
                (7, 4096),
            ],
            512,
        );
        assert!(mend(&torn).is_err(), "plain mend should not manage this");
        let map = BadMap::parse(&text, torn.len() as u64).unwrap();
        let fixed = with(map, || mend(&torn)).expect("mend with map");
        assert!(crate::verify(&fixed).unwrap().1);
        assert_eq!(
            crate::unseal(&fixed, None).unwrap(),
            crate::unseal(&good, None).unwrap()
        );
    }

    #[test]
    fn wrong_maps_never_beat_plain_mend_wrongly() {
        let good = sealed();
        // Damage plain mend can repair (two errors per column).
        let mut torn = good.clone();
        zero_sectors(
            &mut torn,
            &[(0, 0), (1, 0), (2, 9000), (3, 9000), (4, 300)],
            512,
        );
        let plain = mend(&torn).expect("plain");
        let len = torn.len() as u64;
        let maps = [
            // marks the wrong bytes
            format!(
                "0 +\n0 {} +\n{} 4096 -\n{} {} +\n",
                100_000,
                100_000,
                104_096,
                len - 104_096
            ),
            // marks everything
            format!("0 +\n0 {len} -\n"),
            // marks nothing
            format!("0 +\n0 {len} +\n"),
        ];
        for m in maps {
            let map = BadMap::parse(&m, len).unwrap();
            let got = with(map, || mend(&torn)).expect("map mend must not lose a repair");
            assert_eq!(got, plain);
        }
        // Damage past every repair: the map cannot make up a result.
        let mut dead = good.clone();
        let hits: Vec<(usize, usize)> = (0..5).map(|s| (s, 0)).collect();
        let text = zero_sectors(&mut dead, &hits, 2048);
        assert!(mend(&dead).is_err());
        let map = BadMap::parse(&text, dead.len() as u64).unwrap();
        assert!(with(map, || mend(&dead)).is_err());
    }

    #[test]
    fn covers_finds_runs() {
        let r = [(2usize, 5usize), (9, 10)];
        let hit: Vec<usize> = (0..12).filter(|&c| covers(&r, c)).collect();
        assert_eq!(hit, vec![2, 3, 4, 9]);
        assert!(!covers(&[], 0));
    }

    #[test]
    fn context_is_scoped() {
        assert!(!active());
        with(BadMap::default(), || {
            assert!(active());
            set_base(5);
        });
        assert!(!active());
    }
}
