//! `sigil doctor --scrub DIR`: periodic repair of plain `.sg1` marks in a folder,
//! and a check of scatter / Frost Rune piece files (`.sgp`).
//!
//! Each mark is checked; a damaged one gets the same in-memory salvage as
//! `sigil mend --soft` (per-column Reed-Solomon error correction, then soft-RS /
//! GMD-lite). The file is rewritten (temp file + rename) only when that salvage
//! passes the Merkle binding and true-name checks and the result verifies fully
//! healthy. Anything else is reported as uncorrectable and left byte-identical.
//! Work packs and other files are skipped. Symlinks are not followed.
//!
//! `.sgp` pieces are checked with the same verification `sigil scry` uses on a
//! piece (`identify::piece_facts` / `pieces::stride_intact`): the piece header
//! and the shard checksum. A good piece is reported as ok; a damaged piece is
//! listed as UNCORRECTABLE and left byte-identical (a single piece is not
//! rewritten). A piece that cannot be checked (a body larger than the peek cap,
//! or an unreadable map) is listed as not checked. The walk itself is bounded
//! (piece count, total piece bytes, elapsed time); if a limit is hit, scrub
//! stops, reports what it already checked, and fails closed (exit 3, unless
//! damage was already found). A folder where nothing could be checked at all
//! (empty, or no `.sg1` or `.sgp` other than skipped work packs) says so and
//! exits 3. A path that does not exist or is not a folder is an error (the CLI
//! exits 3, "could not check").

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::Result;

fn limit_time(secs: u64) -> String {
    match secs {
        1 => "1 second".into(),
        s if s < 60 => format!("{s} seconds"),
        60 => "1 minute".into(),
        s if s % 60 == 0 => format!("{} minutes", s / 60),
        s => format!("{s} seconds"),
    }
}

fn io(e: std::io::Error) -> crate::Error {
    crate::Error::Msg(e.to_string())
}

/// Caps for one `--scrub` walk. Hitting one stops the walk; already-checked
/// files are still reported, and the run fails closed.
#[derive(Clone, Debug)]
pub struct ScrubLimits {
    /// Most `.sgp` files that will be checked. Default 100_000.
    pub max_pieces: usize,
    /// Most bytes of `.sgp` file size that will be considered. Default 64 GiB.
    pub max_bytes: u64,
    /// Most seconds the walk and checks may take. Default 15 minutes. `0` means
    /// no time is allowed (the walk refuses at once).
    pub max_secs: u64,
}

impl Default for ScrubLimits {
    fn default() -> Self {
        Self {
            max_pieces: 100_000,
            max_bytes: 64 << 30,
            max_secs: 15 * 60,
        }
    }
}

/// What scrub did to one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScrubOutcome {
    /// Healthy; not touched.
    Clean,
    /// Damaged, repaired and rewritten (Merkle + true name checked).
    Repaired,
    /// Damaged beyond repair (or failed the checks); left byte-identical. Reason given.
    Uncorrectable(String),
    /// Not a plain mark (work pack, unreadable header, ...); not touched. Reason given.
    Skipped(String),
}

/// What scrub found about one `.sgp` piece. Pieces are never rewritten.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PieceOutcome {
    /// The piece header and shard checksum are good.
    Clean,
    /// The piece is damaged or not a readable scatter piece; left as it was.
    Damaged(String),
    /// The piece could not be fully checked (too large, or the map could not be read).
    Unchecked(String),
}

/// Result of scrubbing a folder: `.sg1` marks and `.sgp` pieces, in path order.
#[derive(Debug, Default, Clone)]
pub struct ScrubReport {
    /// The folder that was scrubbed.
    pub dir: PathBuf,
    /// Each `.sg1` file and its outcome.
    pub files: Vec<(PathBuf, ScrubOutcome)>,
    /// Each `.sgp` piece and its outcome.
    pub pieces: Vec<(PathBuf, PieceOutcome)>,
    /// Set when a byte, count, or time limit was hit and the rest of the folder
    /// was not checked.
    pub stopped: Option<String>,
}

impl ScrubReport {
    /// Count of files with an outcome matching `f`.
    fn count(&self, f: impl Fn(&ScrubOutcome) -> bool) -> usize {
        self.files.iter().filter(|(_, o)| f(o)).count()
    }

    /// Files repaired this run.
    pub fn repaired(&self) -> usize {
        self.count(|o| *o == ScrubOutcome::Repaired)
    }

    /// Marks found damaged beyond repair, plus damaged pieces (left as they were).
    pub fn uncorrectable(&self) -> usize {
        self.count(|o| matches!(o, ScrubOutcome::Uncorrectable(_)))
            + self
                .pieces
                .iter()
                .filter(|(_, o)| matches!(o, PieceOutcome::Damaged(_)))
                .count()
    }

    /// Sigils actually checked (clean, repaired or uncorrectable; skipped files excluded).
    pub fn checked(&self) -> usize {
        self.count(|o| !matches!(o, ScrubOutcome::Skipped(_)))
    }

    /// Pieces that were fully checked (clean or damaged).
    pub fn pieces_checked(&self) -> usize {
        self.pieces
            .iter()
            .filter(|(_, o)| !matches!(o, PieceOutcome::Unchecked(_)))
            .count()
    }

    /// True when scrub checked nothing: an empty folder, a folder with no `.sg1`
    /// or `.sgp` files, or only skipped files and no pieces. Fails closed (exit 3).
    pub fn nothing_checked(&self) -> bool {
        self.checked() == 0 && self.pieces.is_empty()
    }

    /// CLI exit code: 0 all clean or repaired; 2 something uncorrectable (damage
    /// found wins over the rest); 3 a limit was hit, a piece could not be
    /// checked, or nothing was checked at all (see [`ScrubReport::nothing_checked`]).
    pub fn exit_code(&self) -> i32 {
        if self.uncorrectable() > 0 {
            2
        } else if self.stopped.is_some()
            || self
                .pieces
                .iter()
                .any(|(_, o)| matches!(o, PieceOutcome::Unchecked(_)))
            || self.nothing_checked()
        {
            3
        } else {
            0
        }
    }

    /// Plain-language log, one line per file plus a summary.
    pub fn render(&self) -> String {
        let mut s = String::new();
        let mut rows: Vec<(PathBuf, String)> = Vec::new();
        for (p, o) in &self.files {
            let line = match o {
                ScrubOutcome::Clean => "ok".to_string(),
                ScrubOutcome::Repaired => "REPAIRED (Merkle + true name checked)".to_string(),
                ScrubOutcome::Uncorrectable(w) => format!("UNCORRECTABLE, left as is: {w}"),
                ScrubOutcome::Skipped(w) => format!("skipped: {w}"),
            };
            rows.push((p.clone(), line));
        }
        for (p, o) in &self.pieces {
            let line = match o {
                PieceOutcome::Clean => "ok".to_string(),
                PieceOutcome::Damaged(w) => format!("UNCORRECTABLE, left as is: {w}"),
                PieceOutcome::Unchecked(w) => format!("not checked: {w}"),
            };
            rows.push((p.clone(), line));
        }
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        for (p, line) in rows {
            s.push_str(&format!("{}: {line}\n", p.display()));
        }
        let clean_marks = self.count(|o| *o == ScrubOutcome::Clean);
        let clean_pieces = self
            .pieces
            .iter()
            .filter(|(_, o)| *o == PieceOutcome::Clean)
            .count();
        if self.pieces.is_empty() {
            s.push_str(&format!(
                "scrub: {}, {} repaired, {} uncorrectable, {} clean\n",
                crate::pretty::count(self.files.len() as u64, "Sigil", "Sigils"),
                self.repaired(),
                self.uncorrectable(),
                clean_marks
            ));
        } else {
            s.push_str(&format!(
                "scrub: {}, {}, {} repaired, {} uncorrectable, {} clean\n",
                crate::pretty::count(self.files.len() as u64, "Sigil", "Sigils"),
                crate::pretty::count(self.pieces.len() as u64, "piece", "pieces"),
                self.repaired(),
                self.uncorrectable(),
                clean_marks + clean_pieces
            ));
        }
        if self.nothing_checked() {
            let d = self.dir.display();
            if self.files.is_empty() && self.pieces.is_empty() {
                s.push_str(&format!(
                    "no Sigil files found in {d}, nothing was checked \
                     (scrub checks .sg1 files and .sgp pieces in a folder and its subfolders)\n"
                ));
            } else if self.files.is_empty() {
                s.push_str(&format!(
                    "no Sigil files were checked in {d}, nothing was checked\n"
                ));
            } else {
                s.push_str(&format!(
                    "no Sigil files were checked in {d} ({} skipped), nothing was checked\n",
                    self.files.len()
                ));
            }
        }
        if let Some(why) = &self.stopped {
            s.push_str(&format!("STOPPED: {why}, the rest were not checked\n"));
        }
        s
    }
}

struct Budget {
    limits: ScrubLimits,
    started: Instant,
    pieces: usize,
    bytes: u64,
}

impl Budget {
    /// Time cap. Count and byte caps apply when walking (`would_add`), not when
    /// checking pieces already accepted.
    fn hit(&self) -> Option<String> {
        if Instant::now().saturating_duration_since(self.started)
            >= Duration::from_secs(self.limits.max_secs)
        {
            return Some(format!("time limit ({})", limit_time(self.limits.max_secs)));
        }
        None
    }

    fn would_add(&self, size: u64) -> Option<String> {
        if self.pieces + 1 > self.limits.max_pieces {
            return Some(format!("piece file limit ({})", self.limits.max_pieces));
        }
        if self.bytes.saturating_add(size) > self.limits.max_bytes {
            return Some(format!(
                "piece data limit ({})",
                crate::pretty::human_bytes(self.limits.max_bytes)
            ));
        }
        if Instant::now().saturating_duration_since(self.started)
            >= Duration::from_secs(self.limits.max_secs)
        {
            return Some(format!("time limit ({})", limit_time(self.limits.max_secs)));
        }
        None
    }
}

/// Walk `dir`: collect `.sg1` files into `out` and `.sgp` paths into `pieces`.
/// Stops when a limit would be passed; already-found paths are kept.
fn walk(
    dir: &Path,
    out: &mut Vec<PathBuf>,
    pieces: &mut Vec<PathBuf>,
    budget: &mut Budget,
) -> Result<Option<String>> {
    if let Some(why) = budget.hit() {
        return Ok(Some(why));
    }
    for e in fs::read_dir(dir).map_err(io)? {
        if let Some(why) = budget.hit() {
            return Ok(Some(why));
        }
        let e = e.map_err(io)?;
        let ft = e.file_type().map_err(io)?;
        let p = e.path();
        let ext = p.extension().and_then(|x| x.to_str());
        if ft.is_dir() {
            if let Some(why) = walk(&p, out, pieces, budget)? {
                return Ok(Some(why));
            }
        } else if ft.is_file() && ext == Some("sg1") {
            out.push(p);
        } else if ft.is_file() && ext == Some("sgp") {
            let size = e.metadata().map_err(io)?.len();
            if let Some(why) = budget.would_add(size) {
                return Ok(Some(why));
            }
            budget.pieces += 1;
            budget.bytes = budget.bytes.saturating_add(size);
            pieces.push(p);
        }
    }
    Ok(None)
}

/// Fully healthy: every shard present with a good CRC, Merkle root matches, header not
/// recovered from a backup copy.
fn healthy(bytes: &[u8]) -> bool {
    matches!(crate::verify(bytes), Ok((h, true, live, _, false)) if live == h.n as usize)
}

/// Scrub one mark. Never writes unless the repaired bytes pass every check.
pub fn scrub_file(path: &Path) -> Result<ScrubOutcome> {
    // A work pack is skipped on its magic alone, without reading the (large) file.
    if crate::work::is_work_pack(path) {
        return Ok(ScrubOutcome::Skipped("work pack (use `sigil mend`)".into()));
    }
    let data = fs::read(path).map_err(io)?;
    if crate::verify(&data).is_err() {
        // No header we can read: mend may still find one; otherwise uncorrectable.
        if crate::mend_bytes_ex(&data, true).is_err() {
            return Ok(ScrubOutcome::Uncorrectable("no readable header".into()));
        }
    } else if healthy(&data) {
        return Ok(ScrubOutcome::Clean);
    }
    let healed = match crate::mend_bytes_ex(&data, true) {
        Ok((h, _)) => h,
        Err(e) => return Ok(ScrubOutcome::Uncorrectable(e.to_string())),
    };
    if !healthy(&healed) {
        return Ok(ScrubOutcome::Uncorrectable(
            "repair did not verify fully healthy".into(),
        ));
    }
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(".scrub-part");
    let tmp = PathBuf::from(tmp);
    fs::write(&tmp, &healed).map_err(io)?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(io(e));
    }
    Ok(ScrubOutcome::Repaired)
}

/// Check one `.sgp` piece with the existing piece verification. Never writes.
pub fn scrub_piece(path: &Path) -> PieceOutcome {
    match crate::identify::piece_facts(path) {
        None => PieceOutcome::Damaged("not a readable scatter piece".into()),
        Some(f) => match f.intact {
            Some(true) => PieceOutcome::Clean,
            Some(false) => PieceOutcome::Damaged("this piece is damaged".into()),
            None => PieceOutcome::Unchecked("this piece could not be checked".into()),
        },
    }
}

/// Scrub every `.sg1` under `dir` (recursive, symlinks not followed) and check
/// every `.sgp` piece with [`scrub_piece`]. See [`ScrubLimits`] for the bounds.
///
/// Errors with a plain message when `dir` does not exist or is not a folder.
pub fn scrub_dir(dir: &Path) -> Result<ScrubReport> {
    scrub_dir_ex(dir, &ScrubLimits::default(), Instant::now())
}

/// [`scrub_dir`] with explicit limits. `started` is when the time cap begins.
pub fn scrub_dir_ex(dir: &Path, limits: &ScrubLimits, started: Instant) -> Result<ScrubReport> {
    let d = dir.display();
    match fs::metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(crate::Error::Msg(format!(
                "no such folder: {d} (check the path; scrub needs a folder of .sg1 Sigils), \
                 nothing was checked"
            )));
        }
        Err(e) => {
            return Err(crate::Error::Msg(format!(
                "cannot read {d}: {e}, nothing was checked"
            )));
        }
        Ok(m) if !m.is_dir() => {
            return Err(crate::Error::Msg(format!(
                "{d} is not a folder; scrub checks a folder of .sg1 Sigils \
                 (for one file use `sigil verify` or `sigil mend`), nothing was checked"
            )));
        }
        Ok(_) => {}
    }
    let mut files = Vec::new();
    let mut piece_paths = Vec::new();
    let mut budget = Budget {
        limits: limits.clone(),
        started,
        pieces: 0,
        bytes: 0,
    };
    let stopped = walk(dir, &mut files, &mut piece_paths, &mut budget)?;
    files.sort();
    piece_paths.sort();
    let mut rep = ScrubReport {
        dir: dir.to_path_buf(),
        stopped,
        ..ScrubReport::default()
    };
    for p in files {
        if let Some(why) = budget.hit() {
            rep.stopped = Some(why);
            break;
        }
        let o = scrub_file(&p)?;
        rep.files.push((p, o));
    }
    for p in piece_paths {
        if let Some(why) = budget.hit() {
            rep.stopped = Some(why);
            break;
        }
        let o = scrub_piece(&p);
        rep.pieces.push((p, o));
    }
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_skipped_files_means_nothing_checked_exit_3() {
        let rep = ScrubReport {
            dir: PathBuf::from("packs"),
            files: vec![(
                PathBuf::from("packs/w.sg1"),
                ScrubOutcome::Skipped("work pack (use `sigil mend`)".into()),
            )],
            pieces: Vec::new(),
            stopped: None,
        };
        assert!(rep.nothing_checked());
        assert_eq!(rep.exit_code(), 3);
        assert!(rep
            .render()
            .contains("no Sigil files were checked in packs (1 skipped), nothing was checked"));
    }

    #[test]
    fn one_clean_file_is_checked_exit_0() {
        let rep = ScrubReport {
            dir: PathBuf::from("d"),
            files: vec![(PathBuf::from("d/a.sg1"), ScrubOutcome::Clean)],
            pieces: Vec::new(),
            stopped: None,
        };
        assert!(!rep.nothing_checked());
        assert_eq!(rep.exit_code(), 0);
        assert!(!rep.render().contains("nothing was checked"));
        assert!(
            rep.render()
                .ends_with("scrub: 1 Sigil, 0 repaired, 0 uncorrectable, 1 clean\n"),
            "{}",
            rep.render()
        );
    }

    #[test]
    fn clean_pieces_exit_0_and_use_the_same_ok_line() {
        let rep = ScrubReport {
            dir: PathBuf::from("kit"),
            files: Vec::new(),
            pieces: vec![
                (PathBuf::from("kit/piece-000.sgp"), PieceOutcome::Clean),
                (PathBuf::from("kit/piece-001.sgp"), PieceOutcome::Clean),
            ],
            stopped: None,
        };
        assert!(!rep.nothing_checked());
        assert_eq!(rep.exit_code(), 0);
        let t = rep.render();
        assert!(t.contains("kit/piece-000.sgp: ok"), "{t}");
        assert!(
            t.contains("scrub: 0 Sigils, 2 pieces, 0 repaired, 0 uncorrectable, 2 clean"),
            "{t}"
        );
    }

    #[test]
    fn damaged_piece_wins_exit_2() {
        let rep = ScrubReport {
            dir: PathBuf::from("kit"),
            files: Vec::new(),
            pieces: vec![
                (PathBuf::from("kit/piece-000.sgp"), PieceOutcome::Clean),
                (
                    PathBuf::from("kit/piece-001.sgp"),
                    PieceOutcome::Damaged("this piece is damaged".into()),
                ),
            ],
            stopped: None,
        };
        assert_eq!(rep.exit_code(), 2);
        assert!(rep
            .render()
            .contains("kit/piece-001.sgp: UNCORRECTABLE, left as is: this piece is damaged"));
    }

    #[test]
    fn unchecked_piece_or_stopped_is_exit_3() {
        let mut rep = ScrubReport {
            dir: PathBuf::from("kit"),
            files: Vec::new(),
            pieces: vec![(
                PathBuf::from("kit/huge.sgp"),
                PieceOutcome::Unchecked("this piece could not be checked".into()),
            )],
            stopped: None,
        };
        assert_eq!(rep.exit_code(), 3);
        assert!(rep
            .render()
            .contains("kit/huge.sgp: not checked: this piece could not be checked"));
        rep.pieces.clear();
        rep.pieces
            .push((PathBuf::from("kit/a.sgp"), PieceOutcome::Clean));
        rep.stopped = Some("piece file limit (2)".into());
        assert_eq!(rep.exit_code(), 3);
        assert!(rep
            .render()
            .contains("STOPPED: piece file limit (2), the rest were not checked"));
    }

    #[test]
    fn count_and_byte_and_time_limits_stop_and_fail_closed() {
        let root = crate::staging::TempDir::create("scrub-limits").expect("temp dir");
        let dir = root.path();
        let sg1 = crate::seal(&[7u8; 8_000], crate::Mode::Seal, None, "f.bin", false).unwrap();
        crate::scatter_pieces(&sg1, dir).unwrap();
        let low = ScrubLimits {
            max_pieces: 2,
            max_bytes: 64 << 30,
            max_secs: 15 * 60,
        };
        let r = scrub_dir_ex(dir, &low, Instant::now()).unwrap();
        assert!(
            r.stopped
                .as_deref()
                .unwrap()
                .contains("piece file limit (2)"),
            "{:?}",
            r.stopped
        );
        assert!(r.pieces.len() <= 2, "{}", r.pieces.len());
        assert!(r.pieces.iter().all(|(_, o)| *o == PieceOutcome::Clean));
        assert_eq!(r.exit_code(), 3);

        let first = r.pieces[0].0.metadata().unwrap().len();
        let low_b = ScrubLimits {
            max_pieces: 100_000,
            max_bytes: first, // the next piece would go over
            max_secs: 15 * 60,
        };
        let r = scrub_dir_ex(dir, &low_b, Instant::now()).unwrap();
        assert!(
            r.stopped.as_deref().unwrap().contains("piece data limit"),
            "{:?}",
            r.stopped
        );
        assert!(r.pieces.len() <= 1, "{}", r.pieces.len());
        assert_eq!(r.exit_code(), 3);

        let no_time = ScrubLimits {
            max_pieces: 100_000,
            max_bytes: 64 << 30,
            max_secs: 0,
        };
        let r = scrub_dir_ex(dir, &no_time, Instant::now()).unwrap();
        assert!(
            r.stopped.as_deref().unwrap().contains("time limit"),
            "{:?}",
            r.stopped
        );
        assert_eq!(r.exit_code(), 3);
        assert!(r.render().contains("STOPPED:"), "{}", r.render());
    }
}
