//! Combined repair (opt-in: `sigil seal --combined-repair`).
//!
//! A combined-repair file wraps a whole large-file pack (whose parts carry no repair pieces
//! of their own) in two layers of Reed–Solomon coding, the concatenated-code design of
//! Forney (*Concatenated Codes*, MIT Press, 1966) also used by CD and DVD storage:
//!
//! * an **inner code** inside every stored 512-byte block corrects scattered wrong bytes
//!   (bit rot) where they are ([`inner`]);
//! * an **outer code**, long Reed–Solomon over GF(2^16), rebuilds whole lost blocks (sector
//!   loss, bursts, a cut-off end) from parity spread across the file ([`outer`]);
//! * the head is kept in 256 copies in eight 4 KiB slots at both ends ([`head`]).
//!
//! Byte layout and threat model: `docs/COMBINED-REPAIR.md`. Integrity is not this layer's
//! job: CRC-32 and Reed–Solomon are not authenticators. Rebuilt bytes are only offered to
//! the pack readers, which check every part against its header, digests and AEAD tag and
//! the part list before anything is written, so damaged or forged repair data can make a
//! repair fail but never makes wrong output.

mod head;
mod inner;
mod outer;
mod shape;
mod view;
mod wrap;

#[cfg(test)]
mod tests;

pub(crate) use head::is_combined_prefix;
pub use head::HeadFound;
pub(crate) use shape::{Shape, DEFAULT_T};
pub use view::CombinedReport;
pub(crate) use view::CombinedView;

use crate::{Error, Result};
use std::fs::File;
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Smallest single file, in bytes (1 MiB), that `sigil seal` protects with combined repair
/// when no repair layout is asked for. Smaller files keep the standard layout: the 32 KiB of
/// head copies would make a combined-repair file larger than the standard one.
pub const COMBINED_DEFAULT_MIN_BYTES: u64 = 1 << 20;

/// `true` when a single file of `len` bytes gets combined repair by default.
pub fn combined_by_default(len: u64) -> bool {
    len >= COMBINED_DEFAULT_MIN_BYTES
}

/// A view shared by every open of the same unchanged file in this process, so one command
/// (which may open a pack several times) repairs each word once.
pub(crate) type SharedView = Arc<Mutex<CombinedView>>;

/// Most views kept for reuse (oldest dropped first).
const VIEW_CACHE: usize = 4;

type Cache = Vec<(crate::group_repair::ViewKey, SharedView)>;
static VIEWS: Mutex<Cache> = Mutex::new(Vec::new());

/// The repairing view of `path` (opened as `f`), reused when this process already has one
/// for the same unchanged file; `None` when the file is not a combined-repair file.
pub(crate) fn shared_view(path: &Path, f: &File) -> Result<Option<SharedView>> {
    // A combined-repair Tome body behind a destroyed Tome head is not a top-level
    // combined file, even though the end of the file holds its head copies.
    {
        let mut probe = f.try_clone().map_err(io)?;
        let mut p = [0u8; 22];
        let got = head::read_some_at(&mut probe, 0, &mut p);
        if got == p.len() && !is_combined_prefix(&p) && is_combined_prefix(&p[17..]) {
            return Ok(None);
        }
    }
    let key = crate::group_repair::view_key(path, f)?;
    if let Some((_, v)) = VIEWS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .find(|(k, _)| *k == key)
    {
        return Ok(Some(v.clone()));
    }
    let Some(v) = CombinedView::open(path)? else {
        return Ok(None);
    };
    let v = Arc::new(Mutex::new(v));
    let mut cache = VIEWS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if cache.len() >= VIEW_CACHE {
        cache.remove(0);
    }
    cache.push((key, v.clone()));
    Ok(Some(v))
}

static FOLDER_VIEWS: Mutex<Cache> = Mutex::new(Vec::new());

/// The 17 bytes of a Tome head and the repairing view of the combined-repair body behind it.
pub(crate) type FolderView = ([u8; 17], SharedView);

/// The combined-repair body of a Tome, when the file is one. Older Tomes (a classic seal
/// or an SGWK pack as the body) give Ok(None). When damage changed the body's first
/// bytes, the combined head copies still decide.
pub(crate) fn folder_view(path: &Path, f: &File) -> Result<Option<FolderView>> {
    let mut f = f.try_clone().map_err(io)?;
    let mut prefix = [0u8; 25];
    let got = head::read_some_at(&mut f, 0, &mut prefix);
    if got < 17 {
        return Ok(None);
    }
    let body = &prefix[17..got];
    let marked = is_combined_prefix(body);
    let tome_head = prefix[..4] == crate::folder::DIR_MAGIC && crate::folder::has_body(prefix[4]);
    // The outer head may be destroyed while the combined body right behind it remains:
    // lost-head recovery can then still prove and restore the folder.
    let lost_head = !tome_head
        && marked
        && prefix[..4] != crate::work::WORK_MAGIC
        && !is_combined_prefix(&prefix[..17]);
    if !tome_head && !lost_head {
        return Ok(None);
    }
    if !marked && (body.starts_with(&crate::work::WORK_MAGIC) || body.starts_with(b"SGIL")) {
        return Ok(None);
    }
    let mut tome = [0u8; 17];
    tome.copy_from_slice(&prefix[..17]);
    let key = crate::group_repair::view_key(path, &f)?;
    if let Some((_, v)) = FOLDER_VIEWS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .find(|(k, _)| *k == key)
    {
        return Ok(Some((tome, v.clone())));
    }
    let Some(v) = CombinedView::open_at(path, crate::folder::SEALED_HEAD_LEN as u64)? else {
        if marked {
            return Err(Error::Msg(
                "combined repair head of this Tome cannot be read (damaged); refusing".into(),
            ));
        }
        return Ok(None);
    };
    let v = Arc::new(Mutex::new(v));
    let mut cache = FOLDER_VIEWS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if cache.len() >= VIEW_CACHE {
        cache.remove(0);
    }
    cache.push((key, v.clone()));
    Ok(Some((tome, v)))
}

/// The repaired combined-repair body of a Tome, with the length of the stored wrapper as
/// written. None for an older Tome.
pub(crate) fn folder_stored_len(path: &Path) -> Result<Option<(u64, u64)>> {
    let f = File::open(path).map_err(io)?;
    let Some((_, v)) = folder_view(path, &f)? else {
        return Ok(None);
    };
    let v = v
        .lock()
        .map_err(|_| Error::Msg("combined repair: view unavailable".into()))?;
    Ok(Some((v.shape().stored(), v.payload_len())))
}

/// Refuse a combined-repair Tome body whose decoded bytes do not match the SHA-256
/// recorded in its combined head.
pub(crate) fn check_folder_sha(path: &Path) -> Result<()> {
    let f = File::open(path).map_err(io)?;
    let Some((_, v)) = folder_view(path, &f)? else {
        return Err(Error::Msg(
            "combined repair head of this Tome cannot be read (damaged); refusing".into(),
        ));
    };
    let mut v = v
        .lock()
        .map_err(|_| Error::Msg("combined repair: view unavailable".into()))?;
    if v.payload_matches()? {
        Ok(())
    } else {
        Err(Error::Msg(
            "combined repair: the Tome body does not match its checksum; refusing".into(),
        ))
    }
}

/// Combined-repair facts for a Tome whose body is wrapped in combined repair.
pub(crate) fn folder_peek(path: &Path) -> Option<CombinedFacts> {
    let f = File::open(path).ok()?;
    let (_, v) = folder_view(path, &f).ok()??;
    let v = v.lock().ok()?;
    let s = v.shape();
    Some(CombinedFacts {
        inner_t: s.t,
        words: s.groups,
        data: s.orig,
        parity: s.rec,
        mode: v.mode(),
    })
}

/// Whether `path` is a combined-repair file whose payload is a large-file pack (found
/// through its head copies even when its first bytes are damaged).
///
/// `Err` when the head says the file is a combined-repair file this Sigil must not read: a
/// newer layout version or an unknown seal mode ("made by a newer sigil"), or head copies
/// that disagree. The error is passed
/// up, never read as "not a combined file", so the caller can show it instead of falling
/// through to a reader that would call the file damaged.
pub(crate) fn wraps_pack(path: &Path) -> Result<bool> {
    let Ok(f) = File::open(path) else {
        return Ok(false);
    };
    let Some(v) = shared_view(path, &f)? else {
        return Ok(false);
    };
    let mut v = v.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut m = [0u8; 4];
    Ok(v.read_at(0, &mut m).is_ok() && m == crate::work::WORK_MAGIC)
}

/// Whether `path` is a combined-repair file, judged before any Tome parse.
///
/// The marker (`SGDR` plus the reserved Tome version) says so at once. When damage has
/// changed the version byte to a value no Tome uses, the head copies at both ends of the
/// file still say what it is: they are read, and a file they name (or refuse as newer or
/// disagreeing) is combined, never a Tome of an unknown version. A Tome (versions 1 to 5),
/// a file that does not start with the Tome magic, and an unreadable file are not.
pub(crate) fn is_combined_file(path: &Path) -> bool {
    use std::io::Read;
    let mut raw = Vec::with_capacity(5);
    let Ok(f) = File::open(path) else {
        return false;
    };
    if f.take(5).read_to_end(&mut raw).is_err() {
        return false;
    }
    if is_combined_prefix(&raw) {
        return true;
    }
    raw.len() == 5
        && raw[..4] == crate::folder::DIR_MAGIC
        && !(1..=5).contains(&raw[4])
        && wraps_pack(path).unwrap_or(true)
}

/// Facts for the summary card, from the head alone (no repair).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CombinedFacts {
    /// Inner strength: wrong bytes each 255-byte inner word can correct.
    pub inner_t: u8,
    /// Outer code words.
    pub words: u32,
    /// Data blocks per outer word.
    pub data: u32,
    /// Parity blocks per outer word.
    pub parity: u32,
    /// The seal mode the repair share was sized for, when the head records it.
    pub mode: Option<crate::Mode>,
}

impl CombinedFacts {
    /// One plain line for summaries and the details view.
    pub fn describe(&self) -> String {
        format!(
            "combined: every 512-byte block fixes up to {} wrong bytes per half; {} repair blocks for every {} data blocks ({}), spread across the file",
            self.inner_t,
            self.parity,
            self.data,
            crate::pretty::count(u64::from(self.words), "group", "groups")
        )
    }
}

/// The combined-repair geometry of `path`, or `None` when it is not a combined-repair file.
pub(crate) fn peek(path: &Path) -> Option<CombinedFacts> {
    let mut f = File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    let mut first = [0u8; 5];
    if head::read_some_at(&mut f, 0, &mut first) == first.len()
        && first[..4] == crate::folder::DIR_MAGIC
        && (1..=5).contains(&first[4])
    {
        return None;
    }
    let mut body = [0u8; 5];
    if !is_combined_prefix(&first)
        && head::read_some_at(&mut f, 17, &mut body) == body.len()
        && is_combined_prefix(&body)
    {
        return None;
    }
    let (h, _) = head::locate(&mut f, len).ok()??;
    Some(CombinedFacts {
        inner_t: h.shape.t,
        words: h.shape.groups,
        data: h.shape.orig,
        parity: h.shape.rec,
        mode: h.mode,
    })
}

/// Wrap the file `input` as a combined-repair file at `output` (created, never an existing
/// file) at inner strength `t`, with the most outer parity that keeps the stored size at
/// most `target` bytes. `mode` is recorded in the head as the file's seal mode.
pub(crate) fn wrap_file(
    input: &Path,
    output: &Path,
    t: u8,
    target: u64,
    mode: Option<crate::Mode>,
) -> Result<Shape> {
    let len = std::fs::metadata(input).map_err(io)?.len();
    let shape = shape::fit(len, t, target)?;
    wrap_with(input, output, shape, mode)?;
    Ok(shape)
}

/// The geometry for a payload of `new_len` bytes at the strength of `old`: the same share
/// of parity per word (rounded up), so a mend keeps the file's repair strength.
pub(crate) fn same_strength(old: Shape, new_len: u64) -> Result<Shape> {
    let probe = Shape::new(old.t, new_len, 1)?;
    let want = (u64::from(old.rec) * u64::from(probe.orig)).div_ceil(u64::from(old.orig));
    let mut rec = u32::try_from(want).unwrap_or(u32::MAX).clamp(1, 65_535);
    while rec > 1 && !shape::supported(probe.orig, rec) {
        rec -= 1;
    }
    Shape::new(old.t, new_len, rec)
}

/// Write `input` (a payload) as a combined-repair file at `output` (created, never an
/// existing file) with the geometry `shape`, recording `mode` as its seal mode.
pub(crate) fn wrap_with(
    input: &Path,
    output: &Path,
    shape: Shape,
    mode: Option<crate::Mode>,
) -> Result<()> {
    wrap_selected(input, output, shape, mode, false)
}

/// Write a folder body as a combined-repair file with bounded memory.
pub(crate) fn wrap_folder_with(
    input: &Path,
    output: &Path,
    shape: Shape,
    mode: Option<crate::Mode>,
) -> Result<()> {
    wrap_selected(input, output, shape, mode, true)
}

/// Fit and write a folder body as a combined-repair file with bounded memory.
pub(crate) fn wrap_folder_file(
    input: &Path,
    output: &Path,
    t: u8,
    target: u64,
    mode: Option<crate::Mode>,
) -> Result<()> {
    let len = std::fs::metadata(input).map_err(io)?.len();
    let shape = shape::fit(len, t, target)?;
    wrap_folder_with(input, output, shape, mode)
}

fn wrap_selected(
    input: &Path,
    output: &Path,
    shape: Shape,
    mode: Option<crate::Mode>,
    bounded: bool,
) -> Result<()> {
    let mut src = File::open(input).map_err(io)?;
    drop(crate::staging::create_private(output)?);
    let mut out = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(output)
        .map_err(io)?;
    if bounded {
        wrap::wrap_bounded(&mut src, &mut out, shape, mode).map(|_| ())
    } else {
        wrap::wrap(&mut src, &mut out, shape, mode).map(|_| ())
    }
}

fn io(e: std::io::Error) -> Error {
    Error::Msg(e.to_string())
}

/// Plain-English lines for what combined repair did (empty when it did nothing).
pub(crate) fn summary(r: &CombinedReport) -> Vec<String> {
    let blocks = |n: u64| crate::pretty::count(n, "512-byte block", "512-byte blocks");
    let mut v = Vec::new();
    if r.blocks_corrected > 0 {
        v.push(format!(
            "combined repair fixed {} in place",
            blocks(r.blocks_corrected)
        ));
    }
    if r.blocks_rebuilt > 0 {
        v.push(format!(
            "rebuilt {} from repair data",
            blocks(r.blocks_rebuilt)
        ));
    }
    if r.blocks_rescued > 0 {
        v.push(format!(
            "recovered {} by deep retry",
            blocks(r.blocks_rescued)
        ));
    }
    if r.head.by_vote {
        v.push("file head rebuilt by majority vote".into());
    }
    if r.length_changed {
        v.push("file was cut short or grown; repair data written again".into());
    } else if r.repair_blocks_damaged > 0 || r.head.copies_damaged > 0 {
        v.push("damaged repair data written again".into());
    }
    v
}

/// What a failed combined repair could and could not rebuild, for the error message.
/// `parts` is the list of parts that overlap the lost bytes ("3, 7 of 12"), when the pack
/// layout could still be read.
pub(crate) fn failure_note(r: &CombinedReport, parts: Option<&str>) -> String {
    let blocks = |n: u64| crate::pretty::count(n, "512-byte block", "512-byte blocks");
    let mut tried = vec!["inner fix".to_string()];
    tried.push("rebuild from repair data".into());
    if r.words_deep_tried > 0 {
        tried.push("deep retry".into());
    }
    if r.head.by_vote {
        tried.push("head vote".into());
    }
    let lost = if r.blocks_lost > 0 {
        format!(
            "{} could not be rebuilt ({} of {} repair groups too damaged)",
            blocks(r.blocks_lost),
            r.words_failed,
            r.words_total
        )
    } else {
        "every block was rebuilt, but the pack's own checks still failed".into()
    };
    let parts = parts.map_or(String::new(), |p| {
        format!("; parts lost: {p}, all others recovered")
    });
    format!(
        "combined repair tried {}: {}{parts}",
        tried.join(", "),
        lost
    )
}
