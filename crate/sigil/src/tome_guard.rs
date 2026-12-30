//! Checks that keep a damaged plain-Tome folder list from giving wrong output.
//!
//! A plain Tome stores its folder list in the clear between the members: the member
//! count, then for each member its name length, name and star length. Those bytes have no
//! repair data or checksum of their own (each member star has both). These checks are
//! decoder-only (the layout is unchanged); they turn folder-list damage into a clear
//! refusal, `folder list damaged` (exit 2, nothing written), instead of files restored
//! under a wrong name, one file overwriting another, or members silently left out:
//!
//! * a name no Inscribe writes: empty, not UTF-8, or with an empty folder part;
//! * a name that disagrees with the member's own protected header. A classic member star
//!   keeps the first 16 bytes of the path; the first chunk star of a large-file member
//!   keeps the first 16 bytes of `file-name.0000`. Encrypted stars keep no name in the
//!   clear and are not checked this way (a Warded Tome's list is inside its locked body);
//! * two members with the same name;
//! * another complete member after the last one the count allows (a lowered count);
//! * a stored length that runs past the end of the file while later members are still
//!   there: a damaged length, not a cut-off copy.
//!
//! The header comparison covers only the first 16 bytes of a path (or of a large file's
//! own name); damage further into a long name is caught only when it breaks UTF-8 or
//! makes two names equal.

use crate::packhead::{self, Src};
use crate::Result;

/// Start of every folder-list refusal (exit 2).
pub const LIST_DAMAGED: &str = "folder list damaged";

/// A folder-list refusal.
pub(crate) fn damaged(why: impl std::fmt::Display) -> crate::Error {
    crate::Error::Msg(format!(
        "{LIST_DAMAGED}: {why} (the member data may still be intact)"
    ))
}

/// Why `raw` cannot be a member name any Inscribe wrote, or `None`.
pub(crate) fn bad_name(raw: &[u8]) -> Option<&'static str> {
    let Ok(s) = std::str::from_utf8(raw) else {
        return Some("a member name is not valid UTF-8");
    };
    if s.is_empty() {
        return Some("a member name is empty");
    }
    if s.split('/').any(str::is_empty) {
        return Some("a member name has an empty folder part");
    }
    None
}

/// A member name that must never be joined under an output folder: empty, a NUL byte,
/// an absolute path (a leading `/` or `\`, a drive or UNC prefix), an empty part, or a
/// part that is exactly `.` or `..` (parts split at `/` and at `\`). A name that only
/// contains two dots inside a part (`a..b.txt`, `..hidden`, `...`) is an ordinary name.
///
/// On Windows a part made only of dots and spaces (`...`, `.. `), which Windows would
/// trim to `..` or to nothing, and any `:` (drive-relative names such as `C:x`, alternate
/// data streams) are refused as well.
///
/// The one check shared by every way out of a Tome or Constellation (unseal, mount
/// `--export-dir`, open, Vault restore) and by folder Inscribe, so a Tome never holds a
/// name it then refuses to restore.
pub(crate) fn unsafe_member_path(rel: &str) -> bool {
    unsafe_member_path_for(rel, cfg!(windows))
}

/// [`unsafe_member_path`] with the Windows rules on or off (tested on every platform).
fn unsafe_member_path_for(rel: &str, windows: bool) -> bool {
    use std::path::{Component, Path};
    if rel.is_empty()
        || rel.contains('\0')
        || rel.starts_with(['/', '\\'])
        || Path::new(rel).is_absolute()
        || rel.split('/').any(str::is_empty)
        || rel.split(['/', '\\']).any(|p| p == "." || p == "..")
        || Path::new(rel)
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        return true;
    }
    windows
        && (rel.contains(':')
            || rel
                .split(['/', '\\'])
                .any(|p| p.trim_end_matches(['.', ' ']).is_empty()))
}

/// Bytes of a star enough to read its header (the primary copy or a Keystone copy).
pub(crate) const STAR_PEEK: usize = crate::header::KEYSTONE_SPAN + 64;

/// What a star header keeps of `name`: its first 16 bytes, trailing zero bytes dropped.
pub(crate) fn header_prefix(name: &str) -> String {
    let b = name.as_bytes();
    let cut = &b[..b.len().min(16)];
    let end = cut.iter().rposition(|&x| x != 0).map_or(0, |i| i + 1);
    String::from_utf8_lossy(&cut[..end]).into_owned()
}

/// The name a plain star's protected header carries, when it carries one.
pub(crate) fn header_name(star_head: &[u8]) -> Option<String> {
    let (h, _, _) = crate::locate_header(star_head).ok()?;
    if h.encrypted() || h.private_label() || h.name.is_empty() {
        return None;
    }
    Some(h.name)
}

fn mismatch(rel: &str, header: &str) -> crate::Error {
    damaged(format!(
        "the list names a member '{}', but that member's own header names '{}'",
        crate::shown::name(rel),
        crate::shown::name(header)
    ))
}

/// Check a classic member star (whole, or at least its first [`STAR_PEEK`] bytes)
/// against its folder-list name. A star whose header cannot be read is left to its own
/// checks (it is then damaged, and `sigil mend` reports that).
pub(crate) fn check_classic(rel: &str, star_head: &[u8]) -> Result<()> {
    match header_name(star_head) {
        Some(h) if h != header_prefix(rel) => Err(mismatch(rel, &h)),
        _ => Ok(()),
    }
}

/// Check a large-file member (its whole pack in `src`) against its folder-list name: the
/// first chunk star of a plain pack is named `file-name.0000`. A pack whose layout
/// cannot be read is left to its own checks.
pub(crate) fn check_pack(rel: &str, src: &mut dyn Src) -> Result<()> {
    let mut src = crate::folder::DynSrc(src);
    let Ok(l) = packhead::layout(&mut src) else {
        return Ok(());
    };
    let Some(&(off, len)) = l.stars.first() else {
        return Ok(());
    };
    let mut head = vec![0u8; usize::try_from(len).unwrap_or(usize::MAX).min(STAR_PEEK)];
    if src.read_at(off, &mut head).is_err() {
        return Ok(());
    }
    let Some(h) = header_name(&head) else {
        return Ok(());
    };
    let base = rel.rsplit('/').next().unwrap_or(rel);
    // `file` is the name a pack gets when its file name is not valid UTF-8.
    let ok = [
        format!("{base}.0000"),
        base.to_string(),
        "file.0000".to_string(),
    ]
    .iter()
    .any(|n| header_prefix(n) == h);
    if ok {
        Ok(())
    } else {
        Err(mismatch(rel, &h))
    }
}

/// Check a member star that is either a classic star (`star`) or a large-file pack.
pub(crate) fn check_star_bytes(rel: &str, star: &[u8]) -> Result<()> {
    if star.starts_with(&crate::work::WORK_MAGIC) {
        check_pack(rel, &mut packhead::MemSrc(star))
    } else {
        check_classic(rel, star)
    }
}

/// Refuse a second member with the same name (one would overwrite the other), or a
/// name out of the order Inscribe writes names in.
pub(crate) fn check_unique(seen: &mut ListNames, rel: &str) -> Result<()> {
    if !seen.seen.insert(rel.to_string()) {
        return Err(damaged(format!(
            "two members are both named '{}'",
            crate::shown::name(rel)
        )));
    }
    // Inscribe has always written members depth-first with each folder's entries sorted
    // by name, so the names rise strictly, compared folder part by folder part. A name
    // that breaks that order was damaged. Names with U+FFFD (a file name that was not
    // UTF-8 when sealed) may sort differently, so they restart the comparison.
    let last = seen.last.take();
    if rel.contains('\u{fffd}') {
        return Ok(());
    }
    if let Some(prev) = last {
        if rel.split('/').cmp(prev.split('/')) != std::cmp::Ordering::Greater {
            return Err(damaged(format!(
                "the member '{}' is out of the order Inscribe writes names in (it follows '{}')",
                crate::shown::name(rel),
                crate::shown::name(&prev)
            )));
        }
    }
    seen.last = Some(rel.to_string());
    Ok(())
}

/// Names already read from a folder list, for [`check_unique`].
#[derive(Default)]
pub(crate) struct ListNames {
    seen: std::collections::HashSet<String>,
    last: Option<String>,
}

/// True when a complete member starts at `off` in `src`: a name an Inscribe could
/// write, a star length that fits in the file, and a star whose header (or large-file
/// pack head) parses. Reads at most one name and [`STAR_PEEK`] bytes.
pub(crate) fn member_at<S: Src + ?Sized>(src: &mut S, off: u64) -> bool {
    let size = src.size();
    let mut lb = [0u8; 2];
    if off.checked_add(2).is_none_or(|e| e > size) || src.read_at(off, &mut lb).is_err() {
        return false;
    }
    let nlen = u64::from(u16::from_le_bytes(lb));
    let name_off = off + 2;
    if nlen == 0 || name_off + nlen + 8 > size {
        return false;
    }
    let mut name = vec![0u8; nlen as usize];
    let mut sl = [0u8; 8];
    if src.read_at(name_off, &mut name).is_err()
        || bad_name(&name).is_some()
        || src.read_at(name_off + nlen, &mut sl).is_err()
    {
        return false;
    }
    let star = name_off + nlen + 8;
    let slen = u64::from_le_bytes(sl);
    if slen < 4 || slen > size - star {
        return false;
    }
    let mut head = vec![0u8; usize::try_from(slen).unwrap_or(usize::MAX).min(STAR_PEEK)];
    if src.read_at(star, &mut head).is_err() {
        return false;
    }
    if head.starts_with(&crate::work::WORK_MAGIC) {
        crate::work::read_head(&mut &head[..]).is_ok()
    } else {
        crate::locate_header(&head).is_ok()
    }
}

/// After the last member the count allows, at `off`: refuse when another complete
/// member follows (the count was lowered). Bytes that are not a member are left alone.
pub(crate) fn check_no_member_after<S: Src + ?Sized>(
    src: &mut S,
    off: u64,
    count: u32,
) -> Result<()> {
    if off < src.size() && member_at(src, off) {
        return Err(damaged(format!(
            "the member count says {count}, but another member follows the last one"
        )));
    }
    Ok(())
}

/// Magic at the start of every classic star header.
const STAR_MAGIC: &[u8] = b"SGIL";

/// Longest name the scan in [`later_member`] tries (most paths are far shorter).
const SCAN_NAME: usize = 4096;
/// How far past a member's start [`later_member`] looks.
const SCAN_BYTES: u64 = 64 << 20;
/// Star magics [`later_member`] tries before it stops.
const SCAN_HITS: usize = 4096;
/// CPU-time budget of one [`later_member`] scan.
const SCAN_SECS: u64 = 3;

/// A member whose star (at `start`) claims to run past the end of the file: is a
/// complete member still found after `start`? Then the stored length is wrong (folder
/// list damage), not a cut-off copy. Bounded: at most [`SCAN_BYTES`] past `start`,
/// [`SCAN_HITS`] star magics, names up to [`SCAN_NAME`] bytes, [`SCAN_SECS`] seconds, and
/// Ctrl-C. When a bound is hit the answer is "no" (the copy is reported as cut off,
/// as before).
pub(crate) fn later_member<S: Src + ?Sized>(src: &mut S, start: u64) -> Result<bool> {
    let size = src.size();
    let end = size.min(start.saturating_add(SCAN_BYTES));
    let t0 = std::time::Instant::now();
    let keep = SCAN_NAME + 2 + 8;
    let window = packhead::COPY_WINDOW;
    let mut buf: Vec<u8> = Vec::new();
    let mut buf_off = start;
    let mut next = start;
    let mut hits = 0usize;
    while next < end {
        crate::repair_ctl::check()?;
        if t0.elapsed().as_secs() >= SCAN_SECS {
            return Ok(false);
        }
        let n = usize::try_from((end - next).min(window as u64)).unwrap_or(window);
        let mut chunk = vec![0u8; n];
        if src.read_at(next, &mut chunk).is_err() {
            return Ok(false);
        }
        // Keep the tail of the previous window so a name may straddle the boundary.
        let drop = buf.len().saturating_sub(keep + 3);
        buf.drain(..drop);
        buf_off += drop as u64;
        let scan_from = buf.len().saturating_sub(3);
        buf.extend_from_slice(&chunk);
        next += n as u64;
        let mut i = scan_from;
        while i + 4 <= buf.len() {
            let m = &buf[i..i + 4];
            if m == STAR_MAGIC || m == crate::work::WORK_MAGIC {
                hits += 1;
                if hits > SCAN_HITS {
                    return Ok(false);
                }
                // A member head ends right before its star: u16 name length, name, u64 length.
                for v in 1..=SCAN_NAME.min(i.saturating_sub(10)) {
                    let h = i - 10 - v;
                    if usize::from(u16::from_le_bytes([buf[h], buf[h + 1]])) == v {
                        let at = buf_off + h as u64;
                        if at > start && member_at(src, at) {
                            return Ok(true);
                        }
                    }
                }
            }
            i += 1;
        }
    }
    Ok(false)
}

/// A Tome whose first bytes (`SGDR` and the version) are damaged, so it no longer reads
/// as a Tome: `Some(why)` when its magic is at most two bits away from `SGDR` (or the
/// version byte is unknown) and the rest of the file still has a Tome's shape (a Warded
/// Tome's body length and body, or a plain Tome's first complete member). Also `Some` when
/// the whole head is lost and the rest of the file is a Tome body: a one-seal body that
/// fills it exactly ([`lost_head_body`]) or a body pack ([`lost_head_pack`]), including
/// when the first bytes were removed rather than zeroed ([`lost_head_recovered_body`],
/// [`lost_head_recovered_pack`]). Other readers would take such a file for a damaged single archive,
/// could call it repairable, and `unseal` would write the body as one file.
pub fn damaged_tome_head(path: &std::path::Path) -> Option<String> {
    // Combined repair shares the Tome magic. Decide that before any Tome parse (and before
    // the repairing view) so a combined file is never judged as a Tome.
    if crate::combined::is_combined_file(path) {
        return None;
    }
    let mut src = packhead::FileSrc::open(path).ok()?;
    let size = src.size();
    if src.is_combined_folder() && !crate::is_dir_pack(path) {
        return Some(LOST_HEAD.into());
    }
    let mut head = [0u8; 21];
    if size < head.len() as u64 || src.read_at(0, &mut head).is_err() {
        return None;
    }
    let flips: u32 = head[..4]
        .iter()
        .zip(crate::folder::DIR_MAGIC.iter())
        .map(|(a, b)| (a ^ b).count_ones())
        .sum();
    let known = (1..=5).contains(&head[4]);
    if !((flips == 0 && !known) || (flips > 0 && flips <= 2 && known)) {
        // An intact `SGDR` and known version is a Tome head, not a lost one.
        if flips == 0 && known {
            return None;
        }
        if lost_head_body(&mut src, size)
            || lost_head_pack(path, &mut src)
            || lost_head_recovered_body(&mut src, size)
            || lost_head_recovered_pack(&mut src)
        {
            return Some(LOST_HEAD.into());
        }
        return lost_head_list(&mut src, size).then(|| LOST_HEAD_LIST.into());
    }
    let body_len = u64::from_le_bytes(head[9..17].try_into().ok()?);
    let body = &head[17..21];
    let warded = body_len == size - 17 && (body == STAR_MAGIC || body == crate::work::WORK_MAGIC);
    if (warded || member_at(&mut src, 9)) && flips == 0 {
        Some(crate::folder::unknown_version(head[4]))
    } else if warded || member_at(&mut src, 9) {
        Some(
            "Tome head damaged: the first bytes that mark it as a Tome are changed, though the rest still has a Tome's shape"
                .into(),
        )
    } else {
        None
    }
}

/// Why a Tome whose whole head is lost is refused (see [`lost_head_body`]).
pub const LOST_HEAD: &str = "Tome head lost: the first bytes of this file (the folder header) \
     are damaged, and what follows is the body of a Tome. Opening it as one file would return \
     the folder's packed contents instead of the folder";

/// How far [`embedded_tome_offset`] reads from the start of a file.
const EMBED_TOME_SCAN: u64 = 16 << 20;
/// Candidate `SGDR` magics [`embedded_tome_offset`] will inspect (the scan is
/// otherwise a linear walk of the window).
const EMBED_TOME_HITS: u32 = 64;

/// Offset of an intact Tome head (`SGDR` and a known version, with a body that
/// still fits) found later in the file — for example a mark sitting inside
/// other bytes. Offset 0 is left to [`crate::is_dir_pack`]. The read is capped
/// at [`EMBED_TOME_SCAN`] and [`EMBED_TOME_HITS`].
pub fn embedded_tome_offset(path: &std::path::Path) -> Option<u64> {
    let mut src = packhead::FileSrc::open(path).ok()?;
    let size = src.size();
    if size < 17 {
        return None;
    }
    let n = usize::try_from(size.min(EMBED_TOME_SCAN)).ok()?;
    let mut buf = vec![0u8; n];
    src.read_at(0, &mut buf).ok()?;
    // A later `SGDR` inside an ordinary seal is payload (for example a Tome
    // file wrapped as one archive), not an embedded Tome. A Tome body seal
    // (hidden name or `folder.sgdr`) is left for the hunt / lost-head path.
    if let Ok((h, _, _)) = crate::header::locate_header(&buf) {
        if !h.private_label() && h.name != BODY_SEAL_NAME {
            return None;
        }
    }
    let magic = crate::folder::DIR_MAGIC;
    let mut hits = 0u32;
    // Offset 0 is a normal Tome start, not an embedding.
    let mut i = 1usize;
    while i + 17 <= buf.len() {
        if buf[i..i + 4] != magic {
            i += 1;
            continue;
        }
        hits += 1;
        if hits > EMBED_TOME_HITS {
            return None;
        }
        if looks_like_embedded_head(&buf[i..], size, i as u64) {
            return Some(i as u64);
        }
        i += 1;
    }
    None
}

fn looks_like_embedded_head(data: &[u8], file_len: u64, off: u64) -> bool {
    if data.len() < 17 || data[0..4] != crate::folder::DIR_MAGIC {
        return false;
    }
    let ver = data[4];
    if !(1..=5).contains(&ver) {
        return false;
    }
    let count = u32::from_le_bytes(data[5..9].try_into().unwrap_or([0; 4]));
    let body_len = u64::from_le_bytes(data[9..17].try_into().unwrap_or([0; 8]));
    if count == 0 || count > 1_000_000 {
        return false;
    }
    off.checked_add(17)
        .and_then(|s| s.checked_add(body_len))
        .is_some_and(|end| end <= file_len)
}

/// Bytes in front of a protected plain or Warded Tome's body: `SGDR | ver | count u32 |
/// body_len u64`.
const SEALED_HEAD_LEN: u64 = 17;

/// Largest file [`lost_head_body`] reads into memory. A one-seal body is at most one
/// `--chunk`; larger files are not checked here.
const LOST_HEAD_READ_MAX: u64 = 256 << 20;

/// Where the proven Tome body starts when the 17-byte folder header is lost.
/// `Some(17)` when the prefix is still present (for example zeroed); `Some(0)` when
/// the prefix was removed and the file itself is the inner body. `None` when this
/// is not a lost-head Tome body (including an ordinary file or large-file pack).
pub(crate) fn lost_body_offset(
    path: &std::path::Path,
    src: &mut packhead::FileSrc,
    size: u64,
) -> Option<u64> {
    if (src.is_combined_folder() && !crate::is_dir_pack(path))
        || lost_head_body(src, size)
        || lost_head_pack(path, src)
    {
        Some(SEALED_HEAD_LEN)
    } else if lost_head_recovered_body(src, size)
        || lost_head_recovered_pack(src)
        || looks_like_recovered_body(src, size)
    {
        Some(0)
    } else {
        None
    }
}

/// True when the file itself starts with an intact classic body seal named like a
/// Tome body (`folder.sgdr`) or with a hidden (Warded) name. A seal of a Tome
/// *file* keeps the file's name and is not a lost-head body.
/// Largest classic body `looks_like_body_seal_at_zero` will treat as a lost-head
/// candidate. A default Tome body is at most one `--chunk` (4 MiB). A 96 MiB
/// Warded *file* must not be read whole by `scry` just to see if it is a list.
const LOST_HEAD_CLASSIC_MAX: u64 = 32 << 20;

pub(crate) fn looks_like_body_seal_at_zero(src: &mut packhead::FileSrc, size: u64) -> bool {
    if size < crate::header::HEADER_SIZE as u64 || size > LOST_HEAD_CLASSIC_MAX {
        return false;
    }
    let mut head = vec![0u8; crate::header::HEADER_SIZE];
    if src.read_at(0, &mut head).is_err() {
        return false;
    }
    let Ok(h) = crate::header::read_header(&head) else {
        return false;
    };
    h.private_label() || h.name == BODY_SEAL_NAME
}

/// First look for `scry` without a key: the official header is gone, but a
/// recovered header (a Keystone copy or the trailer) is a private label or a
/// Tome body name (`folder.sgdr`). The folder list is not proven. A healthy
/// Warded file starts with an intact header and does not match. Reads only a
/// front window and a trailer window, never the whole file, so a large Warded
/// file is not pulled into memory just to classify it.
pub fn looks_like_locked_lost_head(path: &std::path::Path) -> bool {
    if crate::is_dir_pack(path) {
        return false;
    }
    let mut src = match packhead::FileSrc::open(path) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let size = src.size();
    if size <= SEALED_HEAD_LEN || starts_intact(&mut src) {
        return false;
    }
    recovered_header_looks_like_body(&mut src, size)
}

/// Whether a recovered header (front Keystone or end-of-file trailer) looks like
/// a Tome body or a locked (private) label. Bounded: the first 16 KiB and a
/// short trailer window, or the whole file when it fits in the front window.
fn recovered_header_looks_like_body(src: &mut packhead::FileSrc, size: u64) -> bool {
    const FRONT: u64 = 16 << 10;
    let tail_n = (crate::header::KEYSTONE_TRAILER_SIZE as u64)
        .saturating_add(1024)
        .min(size);
    let front_n = FRONT.min(size);
    let mut front = vec![0u8; front_n as usize];
    if src.read_at(0, &mut front).is_err() {
        return false;
    }
    if crate::header::read_header(&front).is_ok() {
        return false;
    }
    if header_is_private_or_body(&front) {
        return true;
    }
    if size <= front_n {
        return false;
    }
    let mut tail = vec![0u8; tail_n as usize];
    if src.read_at(size - tail_n, &mut tail).is_err() {
        return false;
    }
    header_is_private_or_body(&tail)
}

fn header_is_private_or_body(data: &[u8]) -> bool {
    match crate::header::locate_header(data) {
        Ok((h, _, _)) => h.private_label() || h.name == BODY_SEAL_NAME,
        Err(_) => false,
    }
}

/// Plaintext of a recovered Tome body: a v1 folder list, optionally preceded by
/// the file-details record.
pub(crate) fn is_folder_list(inner: &[u8]) -> bool {
    (inner.len() >= 13 && inner.starts_with(&crate::details::MAGIC))
        || (inner.len() >= 9
            && inner[0..4] == crate::folder::DIR_MAGIC
            && inner[4] == crate::folder::DIR_VER_PLAIN)
}

/// True when the 17-byte Tome head was removed and the file itself opens as the
/// inner Tome body (a folder list), so `unseal` can restore the folder. After a
/// drop the file is shorter than the original seal, so an exact end-of-file fit
/// is not required; the recovered plaintext is the proof.
fn lost_head_recovered_body(src: &mut packhead::FileSrc, size: u64) -> bool {
    let Some(data) = recovered_body_bytes(src, size) else {
        return false;
    };
    match crate::unseal_ex_keys(&data, None, &[], &[]) {
        Ok(plain) => is_folder_list(&plain),
        Err(_) => false,
    }
}

/// Same first look as [`lost_head_recovered_body`], without opening the body.
/// Used at unseal time so a Warded body can still be proven with a key.
fn looks_like_recovered_body(src: &mut packhead::FileSrc, size: u64) -> bool {
    recovered_body_bytes(src, size).is_some()
}

fn recovered_body_bytes(src: &mut packhead::FileSrc, size: u64) -> Option<Vec<u8>> {
    if size <= SEALED_HEAD_LEN || size > LOST_HEAD_READ_MAX || starts_intact(src) {
        return None;
    }
    let len = usize::try_from(size).ok()?;
    let mut data = vec![0u8; len];
    if src.read_at(0, &mut data).is_err() {
        return None;
    }
    if crate::header::read_header(&data).is_ok() {
        return None;
    }
    let (h, _, _) = crate::header::locate_header(&data).ok()?;
    (h.private_label() || h.name == BODY_SEAL_NAME).then_some(data)
}

/// True when the file itself is a recovered Tome body pack (the 17-byte head was
/// removed). A pack named after the writer's scratch file is enough. A nameless
/// pack is accepted only when it opens, without a key, as a folder list — an
/// ordinary nameless large-file pack recovered from offset 0 would otherwise
/// look like a Warded Tome body (its guards land, and it fills the file).
fn lost_head_recovered_pack(src: &mut packhead::FileSrc) -> bool {
    if starts_intact(src) {
        return false;
    }
    let size = src.size();
    if size <= SEALED_HEAD_LEN {
        return false;
    }
    let Ok(Some(l)) = packhead::recover_src(src) else {
        return false;
    };
    if is_body_pack_name(&l.head.name) {
        return true;
    }
    if !l.head.name.is_empty() {
        return false;
    }
    let mut plain = Vec::new();
    match crate::work::unseal_pack_stream(src, &l, &mut plain, None, &[], &[]) {
        Ok(_) => is_folder_list(&plain),
        Err(_) => false,
    }
}

/// True when the file is a one-seal Tome body with its 17-byte head damaged beyond
/// recognition (for example zeroed): there is no intact Sigil header at offset 0, the
/// seal located from offset 17 (its own Keystone copies or trailer) is named like a Tome
/// body (or hides its name), and it ends exactly at the end of the file. An ordinary single seal starts at offset 0, so measured from offset 17
/// it ends 17 bytes past the end of the file and does not match.
fn lost_head_body(src: &mut packhead::FileSrc, size: u64) -> bool {
    if size <= SEALED_HEAD_LEN || size > LOST_HEAD_READ_MAX || starts_intact(src) {
        return false;
    }
    let Ok(len) = usize::try_from(size) else {
        return false;
    };
    let mut data = vec![0u8; len];
    if src.read_at(0, &mut data).is_err() {
        return false;
    }
    if crate::header::read_header(&data).is_ok() {
        return false;
    }
    let body = &data[SEALED_HEAD_LEN as usize..];
    let Ok((h, prefix, _)) = crate::header::locate_header(body) else {
        return false;
    };
    // A plain body seal is named `folder.sgdr`. A Warded body hides its name (private
    // label), so only the exact fit is checked there. The name check keeps a large-file
    // pack's first star (a u64 length in front, which can also put it at offset 17) out.
    (h.private_label() || h.name == BODY_SEAL_NAME) && seal_fills(body, &h, prefix)
}

/// Why an older-layout Tome (v1, `--old-tome-layout`) whose head is lost is refused (see
/// [`lost_head_list`]).
pub const LOST_HEAD_LIST: &str =
    "Tome head lost: the first bytes of this file (the folder header) \
     are damaged, and what follows is an older-layout Tome's file list and members. Opening it \
     as one file would return a single member instead of the folder";

/// True when the file is an older-layout plain Tome (v1: `SGDR | 1 | count u32 | { name_len
/// u16 | name | star_len u64 | star }*`) whose first bytes are damaged beyond recognition.
/// Its members are complete archives, so a reader that hunts for a header finds the first
/// surviving member and would open that one file. An ordinary archive whose own header is
/// damaged (also one that holds a Tome as its contents) is located from offset 0 and fills
/// the file, so it does not match. Bounded like [`lost_head_body`] (files up to
/// [`LOST_HEAD_READ_MAX`]) and [`later_member`] (bytes, hits and seconds).
fn lost_head_list(src: &mut packhead::FileSrc, size: u64) -> bool {
    if size <= 9 || size > LOST_HEAD_READ_MAX || starts_intact(src) {
        return false;
    }
    let Ok(len) = usize::try_from(size) else {
        return false;
    };
    let mut data = vec![0u8; len];
    if src.read_at(0, &mut data).is_err() || crate::header::read_header(&data).is_ok() {
        return false;
    }
    if let Ok((h, prefix, _)) = crate::header::locate_header(&data) {
        if framed_last_member(src, &data, prefix) {
            return true;
        }
        if seal_fills(&data, &h, prefix) {
            return false;
        }
    }
    later_member(src, 0).unwrap_or(false)
}

/// The seal whose body starts at `prefix` is the last member of a v1 Tome: its header sits
/// at some `p` > 9, the 8 bytes in front of it are a `star_len` that runs exactly to the
/// end of the file, and in front of that sits the member's `name_len` and name
/// ([`member_at`]). A seal behind a few junk bytes (such as a byte-order mark) has no such
/// framing, and neither has the first chunk star of a large-file pack (its pack head ends
/// in a star count, not a name).
fn framed_last_member(src: &mut packhead::FileSrc, data: &[u8], prefix: usize) -> bool {
    let hunt = prefix
        .min(data.len())
        .min(8192 + crate::header::HEADER_SIZE * 8);
    for p in 10..hunt {
        let framed = data.get(p..p + 4) == Some(STAR_MAGIC)
            && crate::header::read_header(&data[p..])
                .is_ok_and(|h| p + crate::header::body_prefix_file(&h, &data[p..]) == prefix)
            && data
                .get(p - 8..p)
                .and_then(|b| b.try_into().ok())
                .map(u64::from_le_bytes)
                == Some((data.len() - p) as u64);
        if !framed {
            continue;
        }
        for v in 1..=SCAN_NAME.min(p.saturating_sub(10)) {
            let h = p - 10 - v;
            if usize::from(u16::from_le_bytes([data[h], data[h + 1]])) == v
                && member_at(src, h as u64)
            {
                return true;
            }
        }
    }
    false
}

/// The name a Tome writer gives a one-seal body (see `inscribe_dir_any` in `folder.rs`).
const BODY_SEAL_NAME: &str = "folder.sgdr";

/// True when the file starts with an intact Sigil header or the large-file pack magic:
/// an ordinary archive, checked without reading the rest of the file.
fn starts_intact(src: &mut packhead::FileSrc) -> bool {
    let mut head = vec![0u8; crate::header::HEADER_SIZE];
    if src.read_at(0, &mut head).is_err() {
        return false;
    }
    head.starts_with(&crate::work::WORK_MAGIC) || crate::header::read_header(&head).is_ok()
}

/// True when the file is a large Tome body (a large-file pack) with the 17-byte Tome head
/// in front of it damaged beyond recognition. The body is the window after that head:
/// its layout is recovered there (so a Warded body's empty name does not hide it), and it
/// is a Tome body when the writer named it after the scratch file
/// (`.<output>.sgdr-inner-<pid>-<16 hex digits>`, see [`crate::folder::scratch_beside`])
/// or when a nameless pack fills that window exactly. An ordinary pack is named after
/// the file it holds and is recovered from the start of the file, not this window.
fn lost_head_pack(_path: &std::path::Path, src: &mut packhead::FileSrc) -> bool {
    if starts_intact(src) {
        return false;
    }
    let size = src.size();
    if size <= SEALED_HEAD_LEN {
        return false;
    }
    let Ok(mut body) = packhead::SubSrc::new(src, SEALED_HEAD_LEN, size - SEALED_HEAD_LEN) else {
        return false;
    };
    let window = body.size();
    match layout_or_recover_body(&mut body) {
        Some(l) => is_tome_body_pack(&mut body, &l, window),
        None => false,
    }
}

/// Layout of the window after a lost 17-byte Tome head: ordinary layout when the
/// window still starts with a pack magic, otherwise recover from guards or the
/// facet list. `None` when neither finds a pack.
fn layout_or_recover_body<S: packhead::Src>(body: &mut S) -> Option<packhead::PackLayout> {
    let mut mag = [0u8; 4];
    if body.size() >= 4 && body.read_at(0, &mut mag).is_ok() && mag == crate::work::WORK_MAGIC {
        return packhead::layout_or_resync(body).ok();
    }
    packhead::recover_src(body).ok().flatten()
}

/// True when a recovered pack occupies the whole body window (`size` is the
/// window length, not the outer file). The trailer, when present, is eight
/// length bytes plus a 32-byte facet for each star.
fn pack_fills_window(l: &packhead::PackLayout, size: u64) -> bool {
    let n = u64::try_from(l.stars.len()).ok();
    let Some(n) = n else {
        return false;
    };
    if l.stars.is_empty() {
        return false;
    }
    let end = match l.facets() {
        Some(f) if u64::try_from(f.len()).ok() == Some(n) => {
            let list = 8u64.saturating_add(32u64.saturating_mul(n));
            l.trailer_off.saturating_add(list)
        }
        None => return false,
        Some(_) => return false,
    };
    end == size
}

/// A large-file pack that is a Tome body (the 17-byte Tome head is in front of it):
/// either the writer-named scratch file, or a nameless pack that fills the body
/// window *and* whose claimed star offsets hold real guards (a Warded body hides
/// its name; an ordinary nameless pack recovered from this window is shifted and
/// its guards do not land).
fn is_tome_body_pack<S: packhead::Src>(src: &mut S, l: &packhead::PackLayout, window: u64) -> bool {
    if is_body_pack_name(&l.head.name) {
        return true;
    }
    l.head.name.is_empty() && pack_fills_window(l, window) && packhead::layout_guards_agree(src, l)
}

/// A large Tome body's name: the fixed name written now, or the scratch-file name older
/// builds wrote.
pub(crate) fn is_body_pack_name(name: &str) -> bool {
    name == BODY_SEAL_NAME || is_body_scratch_name(name)
}

/// True for the name an older Tome writer gave its body pack:
/// `.<output>.sgdr-inner-<decimal pid>-<16 hex digits>`.
pub(crate) fn is_body_scratch_name(name: &str) -> bool {
    const TAG: &str = ".sgdr-inner-";
    let Some(at) = name.rfind(TAG) else {
        return false;
    };
    if !name.starts_with('.') || at == 0 {
        return false;
    }
    let Some((pid, token)) = name[at + TAG.len()..].split_once('-') else {
        return false;
    };
    !pid.is_empty()
        && pid.bytes().all(|b| b.is_ascii_digit())
        && token.len() == 16
        && token.bytes().all(|b| b.is_ascii_hexdigit())
}

/// True when the seal described by `h` (body at `prefix`) ends exactly at the end of
/// `file`, counting its key-wrap spare and an optional Keystone trailer.
fn seal_fills(file: &[u8], h: &crate::header::Header, prefix: usize) -> bool {
    let shards = (h.n as usize).checked_mul(crate::header::shard_stride(h));
    let Some(mut end) = shards.and_then(|b| prefix.checked_add(b)) else {
        return false;
    };
    end = end.saturating_add(crate::header::sgto_spare_len_at(file, end));
    if crate::header::try_parse_keystone_trailer_at(file, end).is_some() {
        end = end.saturating_add(crate::header::KEYSTONE_TRAILER_SIZE);
    }
    end == file.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn body_scratch_names_are_recognised_exactly() {
        assert!(is_body_scratch_name(
            ".t.sg1.sgdr-inner-687810-cbdf959cc2b0db55"
        ));
        let made = crate::folder::scratch_beside(std::path::Path::new("dir/x.sg1"), "sgdr-inner");
        let made = made.file_name().map(|n| n.to_string_lossy().into_owned());
        assert!(is_body_scratch_name(&made.unwrap_or_default()));
        for not in [
            "",
            "photo.jpg",
            "folder.sgdr",
            ".sgdr-inner-1-cbdf959cc2b0db55",
            "t.sg1.sgdr-inner-1-cbdf959cc2b0db55",
            ".t.sg1.sgdr-inner-1-cbdf959cc2b0db5",
            ".t.sg1.sgdr-inner-x-cbdf959cc2b0db55",
            ".t.sg1.sgdr-inner--cbdf959cc2b0db55",
            ".t.sg1.sgdr-inner-1-cbdf959cc2b0db5g",
        ] {
            assert!(!is_body_scratch_name(not), "{not:?}");
        }
    }

    #[test]
    fn names_with_two_dots_inside_a_part_are_ordinary() {
        for good in [
            "a..b.txt",
            "x..y/z..w",
            "..hidden",
            "trail..",
            "a/b..",
            "...x",
            "a\\b",
            "C:x",
        ] {
            assert!(!unsafe_member_path_for(good, false), "{good:?}");
        }
        for good in ["a..b.txt", "x..y/z..w", "..hidden", "a/b..c/d"] {
            assert!(
                !unsafe_member_path_for(good, true),
                "{good:?} (windows rules)"
            );
        }
        assert!(!unsafe_member_path_for("...", false));
    }

    #[test]
    fn every_escape_is_refused_on_every_platform() {
        for windows in [false, true] {
            for bad in [
                "",
                ".",
                "..",
                "../x",
                "a/../b",
                "a/..",
                "./a",
                "a/./b",
                "/etc/passwd",
                "/",
                "\\x",
                "\\\\server\\share\\x",
                "a\\..\\b",
                "..\\x",
                "a//b",
                "a/",
                "a\0b",
            ] {
                assert!(
                    unsafe_member_path_for(bad, windows),
                    "{bad:?} windows={windows}"
                );
            }
        }
        for bad in [
            "C:x",
            "C:/x",
            "c:\\x",
            "a/b:stream",
            "...",
            ".. ",
            "a/ ../b",
            "a/. /b",
        ] {
            assert!(unsafe_member_path_for(bad, true), "{bad:?} (windows rules)");
        }
    }

    #[test]
    fn names_no_inscribe_writes_are_flagged() {
        assert!(bad_name(b"a/b/c.txt").is_none());
        assert!(bad_name("caf\u{e9}.txt".as_bytes()).is_none());
        assert!(bad_name(b"").is_some());
        assert!(bad_name(b"a//b").is_some());
        assert!(bad_name(b"/abs").is_some());
        assert!(bad_name(b"dir/").is_some());
        assert!(bad_name(&[b'a', 0xff, b'b']).is_some());
    }

    #[test]
    fn header_prefix_is_the_first_sixteen_bytes() {
        assert_eq!(header_prefix("short.txt"), "short.txt");
        assert_eq!(
            header_prefix("level00-folder-with-a-long-name/x"),
            "level00-folder-w"
        );
    }

    #[test]
    fn a_nameless_standalone_pack_with_a_damaged_front_is_not_a_lost_tome_head() {
        let dir = crate::test_tmp::scratch("not-tome");
        let src = dir.join("plain.bin");
        let mut x = 0x2545f4914f6cdd1du64;
        let body: Vec<u8> = (0..200_000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect();
        std::fs::write(&src, &body).unwrap();
        let out = dir.join("in.sg1");
        crate::work::inscribe_path(
            &src,
            &out,
            crate::Mode::Seal,
            Some("fixture pass"),
            "",
            &[],
            64 * 1024,
            None,
            0,
            0,
            None,
        )
        .unwrap();
        let healthy = std::fs::read(&out).unwrap();
        for n in [4usize, 17, 64] {
            let mut bad = healthy.clone();
            let n = n.min(bad.len());
            bad[..n].fill(0);
            std::fs::write(&out, &bad).unwrap();
            assert!(
                damaged_tome_head(&out).is_none(),
                "n={n}: {:?}",
                damaged_tome_head(&out)
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
