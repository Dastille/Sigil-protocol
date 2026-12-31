//! Scatter a .sg1 into piece files. Deluge adds extra (rateless) pieces.
//! Gather rebuilds a normal .sg1 from any k distinct pieces — originals or rain.

use crate::header::{
    locate_header, shard_stride, write_ember, write_header, GradedShard, Header, HEADER_SIZE,
    VOW_SIZE,
};
use crate::{header, merkle, rs, sha256, Result};
use std::fs;
use std::path::Path;

pub const PIECE_MAGIC: [u8; 4] = *b"SGPC";
const MAX_INDEX: usize = 254;

fn piece_bytes(index: u8, n: u8, k: u8, map: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&PIECE_MAGIC);
    out.push(1);
    out.push(index);
    out.push(n);
    out.push(k);
    out.extend_from_slice(&(map.len() as u32).to_le_bytes());
    out.extend_from_slice(map);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    out
}

fn piece_path(dir: &Path, index: usize) -> std::path::PathBuf {
    dir.join(format!("piece-{index:03}.sgp"))
}

fn write_piece(dir: &Path, index: u8, n: u8, k: u8, map: &[u8], body: &[u8]) -> Result<()> {
    fs::write(
        piece_path(dir, index as usize),
        piece_bytes(index, n, k, map, body),
    )
    .map_err(|e| crate::Error::Msg(e.to_string()))?;
    Ok(())
}

/// Largest existing file read back to compare with what would be written (a piece is
/// one shard stride plus the map, far below this).
const SAME_BYTES_MAX: u64 = 256 * 1024 * 1024;

/// Whether `path` already holds exactly `want` (so writing it again changes nothing).
/// False when it is missing, a different size, unreadable or over [`SAME_BYTES_MAX`].
fn holds_exactly(path: &Path, want: &[u8]) -> bool {
    match fs::metadata(path) {
        Ok(m) if m.is_file() && m.len() == want.len() as u64 && m.len() <= SAME_BYTES_MAX => {
            fs::read(path).is_ok_and(|b| b == want)
        }
        _ => false,
    }
}

/// The manifest lines that name the Sigil (everything but the `pieces=` count, which
/// changes as rain is added).
fn manifest_identity(text: &str) -> Vec<&str> {
    text.lines().filter(|l| !l.starts_with("pieces=")).collect()
}

/// Before anything is written: refuse when a piece file or `manifest.txt` this run
/// would write is already in `dir` with other contents (another Sigil's pieces, or
/// a damaged copy), unless `force`. Pieces that already hold exactly the same bytes,
/// and a manifest of the same Sigil, are fine: writing them again changes nothing.
fn refuse_taken(
    dir: &Path,
    pieces: &[(usize, Vec<u8>)],
    manifest: &str,
    force: bool,
) -> Result<()> {
    if force {
        return Ok(());
    }
    let mut taken: Vec<String> = Vec::new();
    for (i, bytes) in pieces {
        let p = piece_path(dir, *i);
        if fs::symlink_metadata(&p).is_ok() && !holds_exactly(&p, bytes) {
            taken.push(format!("piece-{i:03}.sgp"));
        }
    }
    let man = dir.join("manifest.txt");
    if fs::symlink_metadata(&man).is_ok() {
        let same = fs::metadata(&man).is_ok_and(|m| m.is_file() && m.len() <= 64 * 1024)
            && fs::read_to_string(&man)
                .is_ok_and(|t| manifest_identity(&t) == manifest_identity(manifest));
        if !same {
            taken.push("manifest.txt".into());
        }
    }
    if taken.is_empty() {
        return Ok(());
    }
    let shown: Vec<&str> = taken.iter().take(10).map(String::as_str).collect();
    let more = if taken.len() > 10 {
        format!(" and {} more", taken.len() - 10)
    } else {
        String::new()
    };
    Err(crate::Error::Msg(format!(
        "{}: {}{more} {} with other contents (another Sigil's pieces, or a damaged copy). \
         Pick an empty folder with -o, or add --force to replace them",
        crate::shown::name(&dir.to_string_lossy()),
        shown.join(", "),
        crate::out_guard::EXISTS,
    )))
}

fn pack_stride(hdr: &[u8], h: &Header, shard: &[u8], index: u8, vow: Option<&[u8]>) -> Vec<u8> {
    let mut body = Vec::new();
    if h.ember() {
        body.extend_from_slice(&write_ember(hdr, index));
    }
    if let Some(v) = vow {
        body.extend_from_slice(v);
    }
    body.extend_from_slice(shard);
    body.extend_from_slice(&crc32fast::hash(shard).to_le_bytes());
    body
}

fn shard_from_stride(h: &Header, body: &[u8]) -> Option<Vec<u8>> {
    let lead = if h.ember() { HEADER_SIZE } else { 0 } + if h.vow() { VOW_SIZE } else { 0 };
    let sl = h.shard_len as usize;
    if lead + sl + 4 > body.len() {
        return None;
    }
    let shard = body[lead..lead + sl].to_vec();
    let crc = u32::from_le_bytes(body[lead + sl..lead + sl + 4].try_into().ok()?);
    if crc32fast::hash(&shard) == crc {
        Some(shard)
    } else {
        None
    }
}

/// True when a piece body's shard passes its own checksum.
pub(crate) fn stride_intact(h: &Header, body: &[u8]) -> bool {
    shard_from_stride(h, body).is_some()
}

/// Write piece-000.sgp … into dir. Each piece carries a copy of the map so any k can Gather.
/// A piece or manifest already there with other contents is refused (nothing written);
/// see [`scatter_force`].
pub fn scatter(file: &[u8], dir: &Path) -> Result<u8> {
    deluge_force(file, 0, dir, false, None, false)
}

/// [`scatter`], replacing pieces already there when `force`.
pub fn scatter_force(file: &[u8], dir: &Path, force: bool) -> Result<u8> {
    deluge_force(file, 0, dir, false, None, force)
}

/// Extra rain pieces. `from` is the first new index (default: n).
/// Different people should pick different `from` so C gets mixed coupons.
/// The numbered pieces (unless `only_rain`) and the manifest are refused when already
/// there with other contents; extra pieces never replace a file. See [`deluge_force`].
pub fn deluge(file: &[u8], extra: u8, dir: &Path, only_rain: bool, from: Option<u8>) -> Result<u8> {
    deluge_force(file, extra, dir, only_rain, from, false)
}

/// [`deluge`], replacing the numbered pieces and manifest already there when `force`.
pub fn deluge_force(
    file: &[u8],
    extra: u8,
    dir: &Path,
    only_rain: bool,
    from: Option<u8>,
    force: bool,
) -> Result<u8> {
    if file.len() >= 4 && &file[0..4] == b"SGWK" {
        return Err(crate::Error::Msg(
            "this is a large-file pack of many Sigils. Deluge each star.sg1.".into(),
        ));
    }
    let (h, prefix, _) = locate_header(file)?;
    if h.mode() == crate::Mode::Glyph && extra > 0 {
        return Err(crate::Error::Msg(
            "Glyph has no rain. Use Reflection or Seal.".into(),
        ));
    }
    let stride = shard_stride(&h);
    let map = &file[..prefix.min(file.len())];
    let n = h.n as usize;
    let k = h.k as usize;
    let base: Vec<(usize, Vec<u8>)> = if only_rain {
        Vec::new()
    } else {
        (0..n)
            .map(|i| {
                let off = prefix + i * stride;
                let body = if off + stride <= file.len() {
                    file[off..off + stride].to_vec()
                } else {
                    vec![0u8; stride]
                };
                (i, piece_bytes(i as u8, h.n, h.k, map, &body))
            })
            .collect()
    };
    let man_id = format!(
        "n={}\nk={}\nshard_len={}\nname={}\n",
        h.n, h.k, h.shard_len, h.name
    );
    refuse_taken(dir, &base, &man_id, force)?;
    fs::create_dir_all(dir).map_err(|e| crate::Error::Msg(e.to_string()))?;
    let mut wrote = 0u8;
    for (i, bytes) in &base {
        let p = piece_path(dir, *i);
        if !holds_exactly(&p, bytes) {
            // With --force a link in the piece's place is replaced, never written through.
            if fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_symlink()) {
                fs::remove_file(&p).map_err(|e| crate::Error::Msg(e.to_string()))?;
            }
            fs::write(&p, bytes).map_err(|e| crate::Error::Msg(e.to_string()))?;
        }
        wrote += 1;
    }
    if extra > 0 && h.mode() != crate::Mode::Glyph {
        let live = header::gather_live_shards(file, &h, prefix);
        let mut parts: Vec<(usize, Vec<u8>)> = Vec::new();
        for (i, s) in live.iter().enumerate() {
            if let Some(sh) = s {
                parts.push((i, sh.clone()));
            }
        }
        if parts.len() < k {
            return Err(crate::Error::Msg(format!(
                "need {k} live pieces in the Sigil to rain more, have {}",
                parts.len()
            )));
        }
        let payload = rs::decode_indexed(&parts, k, h.folded_len as usize, h.version >= 2)?;
        let hdr = write_header(&h);
        let vow = if h.vow() && prefix >= VOW_SIZE {
            Some(&file[prefix - VOW_SIZE..prefix])
        } else {
            None
        };
        let start = from.map(|x| x as usize).unwrap_or(n).clamp(n, MAX_INDEX);
        let last = (start + extra as usize).min(MAX_INDEX + 1);
        for i in start..last {
            let path = dir.join(format!("piece-{i:03}.sgp"));
            if path.exists() {
                continue;
            }
            let shard = rs::encode_shard_index(&payload, k, i, h.version >= 2)?;
            let body = pack_stride(&hdr, &h, &shard, i as u8, vow);
            write_piece(dir, i as u8, h.n, h.k, map, &body)?;
            wrote += 1;
        }
    }
    let man = format!("{man_id}pieces={wrote}\n");
    let man_path = dir.join("manifest.txt");
    // A link in the manifest's place is replaced, never written through.
    if fs::symlink_metadata(&man_path).is_ok_and(|m| m.file_type().is_symlink()) {
        fs::remove_file(&man_path).map_err(|e| crate::Error::Msg(e.to_string()))?;
    }
    fs::write(&man_path, man).map_err(|e| crate::Error::Msg(e.to_string()))?;
    Ok(wrote)
}

pub const VESSEL: &str = "VESSEL";

/// How many distinct good pieces, and how many are required (k of n).
pub fn tally(dir: &Path) -> Result<(usize, usize, usize)> {
    let (shards, k, n, ..) = scan(dir)?;
    Ok((shards.len(), k, n))
}

pub fn write_vessel(dir: &Path, found: usize, k: usize) -> Result<()> {
    let body = format!("full\nfound={found}\nneed={k}\n");
    fs::write(dir.join(VESSEL), body).map_err(|e| crate::Error::Msg(e.to_string()))?;
    Ok(())
}

pub fn vessel_present(dir: &Path) -> bool {
    dir.join(VESSEL).is_file()
}

/// (data pieces by index, k, n, true-name digest, parity pieces by index).
type ScanResult = (
    Vec<(usize, Vec<u8>)>,
    usize,
    usize,
    Vec<u8>,
    Vec<(usize, Vec<u8>)>,
);

fn scan(dir: &Path) -> Result<ScanResult> {
    scan_dirs(&[dir])
}

/// One `.sgp` file as read from disk (header fields not yet trusted).
struct Candidate {
    file: String,
    index: usize,
    n: u8,
    k: u8,
    map: Vec<u8>,
    body: Vec<u8>,
}

fn read_candidate(path: &Path, file: String) -> Result<Option<Candidate>> {
    let raw = fs::read(path).map_err(|e| crate::Error::Msg(e.to_string()))?;
    if raw.len() < 16 || raw[0..4] != PIECE_MAGIC {
        return Ok(None);
    }
    let index = raw[5] as usize;
    let map_len = u32::from_le_bytes(raw[8..12].try_into().map_err(crate::short_field)?) as usize;
    let Some(map_end) = 12usize.checked_add(map_len) else {
        return Ok(None);
    };
    if map_end + 4 > raw.len() {
        return Ok(None);
    }
    let body_len = u32::from_le_bytes(
        raw[map_end..map_end + 4]
            .try_into()
            .map_err(crate::short_field)?,
    ) as usize;
    let start = map_end + 4;
    let Some(body_end) = start.checked_add(body_len) else {
        return Ok(None);
    };
    if body_end > raw.len() || index > MAX_INDEX {
        return Ok(None);
    }
    Ok(Some(Candidate {
        file,
        index,
        n: raw[6],
        k: raw[7],
        map: raw[12..map_end].to_vec(),
        body: raw[start..body_end].to_vec(),
    }))
}

/// Collect pieces from one or more folders (e.g. cold-USB `usb-*` dirs).
///
/// Every piece carries its own copy of the map, so pieces are grouped by the file
/// header their map decodes to. Pieces of more than one file are refused rather than
/// mixed. Within the file, a damaged copy of a piece never hides a good copy of the
/// same piece in another folder (or under another name): for each index the first
/// copy whose checksum holds is used. Folders are read in the order given and file
/// names in sorted order, so the result does not depend on directory listing order.
fn scan_dirs(dirs: &[&Path]) -> Result<ScanResult> {
    let mut cands: Vec<Candidate> = Vec::new();
    for dir in dirs {
        crate::repair_ctl::check()?;
        if dir.is_file() {
            if let Some(c) = read_candidate(dir, dir.display().to_string())? {
                cands.push(c);
            }
            continue;
        }
        let rd = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        let mut names: Vec<std::path::PathBuf> = Vec::new();
        for ent in rd {
            let ent = ent.map_err(|e| crate::Error::Msg(e.to_string()))?;
            if ent.file_name().to_string_lossy().ends_with(".sgp") {
                names.push(ent.path());
            }
        }
        names.sort();
        for path in names {
            if let Some(c) = read_candidate(&path, path.display().to_string())? {
                cands.push(c);
            }
        }
    }
    if cands.is_empty() {
        return Err(crate::Error::Msg("no pieces yet".into()));
    }
    // Group by decoded header: (header bytes, header, member indices).
    let mut groups: Vec<(Vec<u8>, Header, Vec<usize>)> = Vec::new();
    for (ci, c) in cands.iter().enumerate() {
        let Ok((h, _, _)) = locate_header(&c.map) else {
            continue;
        };
        if h.n != c.n || h.k != c.k {
            continue;
        }
        let key = write_header(&h);
        match groups.iter_mut().find(|(gk, _, _)| *gk == key) {
            Some((_, _, members)) => members.push(ci),
            None => groups.push((key, h, vec![ci])),
        }
    }
    if groups.len() > 1 {
        let files: Vec<String> = groups
            .iter()
            .map(|(_, h, m)| {
                let first = m.first().map(|&i| cands[i].file.as_str()).unwrap_or("?");
                format!(
                    "{:?} ({}, e.g. {first})",
                    h.name,
                    crate::pretty::count(m.len() as u64, "piece", "pieces")
                )
            })
            .collect();
        return Err(crate::Error::Msg(format!(
            "these folders hold pieces of more than one file: {}. Gather each file from its own pieces.",
            files.join("; ")
        )));
    }
    let Some((_, h, members)) = groups.into_iter().next() else {
        return Err(crate::Error::Msg(
            "no readable piece map: every piece header is damaged".into(),
        ));
    };
    // Most common exact map copy among this file's pieces (first seen wins a tie).
    let mut maps: Vec<(&[u8], usize)> = Vec::new();
    for &ci in &members {
        let m = cands[ci].map.as_slice();
        match maps.iter_mut().find(|(x, _)| *x == m) {
            Some((_, count)) => *count += 1,
            None => maps.push((m, 1)),
        }
    }
    let mut best: Option<(&[u8], usize)> = None;
    for &(m, count) in &maps {
        if best.is_none_or(|(_, c)| count > c) {
            best = Some((m, count));
        }
    }
    let map = best.map(|(m, _)| m.to_vec()).unwrap_or_default();
    let mut shards: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut parts: Vec<(usize, Vec<u8>)> = Vec::new();
    for &ci in &members {
        let c = &cands[ci];
        if shards.iter().any(|(i, _)| *i == c.index) {
            continue;
        }
        if let Some(sh) = shard_from_stride(&h, &c.body) {
            shards.push((c.index, sh));
            parts.retain(|(i, _)| *i != c.index);
            parts.push((c.index, c.body.clone()));
        } else if !parts.iter().any(|(i, _)| *i == c.index) {
            // Kept only as a last resort (Glyph copies the raw stride); a later good
            // copy of the same index replaces it.
            parts.push((c.index, c.body.clone()));
        }
    }
    let k = h.k as usize;
    let n = h.n as usize;
    if k == 0 || n == 0 {
        return Err(crate::Error::Msg("piece headers missing k/n".into()));
    }
    Ok((shards, k, n, map, parts))
}

/// Rewrite a healthy classic mark (keystone / SGTO / vow / ember / shards) from payload shards.
fn assemble_mark(
    h: &Header,
    shards: &[Vec<u8>],
    vow: Option<&[u8]>,
    sgto: Option<&[u8]>,
) -> Vec<u8> {
    let hdr = write_header(h);
    let mut out = if h.keystone() {
        header::wrap_keystone(&hdr)
    } else {
        hdr.clone()
    };
    if let Some(s) = sgto {
        out.extend_from_slice(s);
    }
    if let Some(v) = vow {
        out.extend_from_slice(v);
    }
    for (i, s) in shards.iter().enumerate() {
        let body = pack_stride(&hdr, h, s, i as u8, vow);
        out.extend_from_slice(&body);
    }
    // An SGTO v3 seal gets both key-wrap copies back, whichever one survived.
    if let Some(spare) = header::write_sgto_spare(sgto) {
        out.extend_from_slice(&spare);
    }
    if h.keystone() {
        out.extend_from_slice(&header::write_keystone_trailer(&hdr));
    }
    out
}

pub(crate) fn sgto_from_prefix(file: &[u8], h: &Header) -> Option<Vec<u8>> {
    header::sgto_slice(h, file).map(std::borrow::Cow::into_owned)
}

fn vow_from_prefix(file: &[u8], h: &Header, prefix: usize) -> Result<Option<Vec<u8>>> {
    header::agreed_vow_bytes(file, h, prefix)
}

/// In-place mend: rebuild a healthy .sg1 from ≥k CRC-good shards in a torn mark.
/// Glyph requires every shard; Seal/Reflection need any k.
pub fn mend_bytes(file: &[u8]) -> Result<Vec<u8>> {
    mend_bytes_ex(file, false).map(|(bytes, _)| bytes)
}

/// Soft-capable mend. When `soft`, falls back after hard CRC-kill fails to the
/// easy-first column repair in [`crate::soft_ratchet`] (clean columns, then
/// Berlekamp–Welch, then confirmed erasure guesses, then per-shard CRC matching, then a
/// best guess), with no full-file check per guess. The result is checked **once**
/// (Merkle binding of every re-encoded shard, plus the true name when not encrypted);
/// only if that fails are the old shard-order GMD-lite candidates tried, at most
/// 2(n−k)+1 more checks. Returns `(mark, used_soft_salvage)`.
pub fn mend_bytes_ex(file: &[u8], soft: bool) -> Result<(Vec<u8>, bool)> {
    let mut stats = SoftMendStats::default();
    mend_bytes_stats(file, soft, &mut stats)
}

/// Work done by one [`mend_bytes_ex`] call (for tests and benchmarks).
#[derive(Clone, Debug, Default)]
pub(crate) struct SoftMendStats {
    /// Full-file checks run (re-encode all shards + Merkle + true name).
    pub gate_calls: usize,
    /// What the column repair did, when it ran.
    pub ratchet: Option<crate::soft_ratchet::RatchetReport>,
    /// What the bad-sector-map pass did, when a map was active.
    pub map: Option<crate::badmap::MapPass>,
}

pub(crate) fn mend_bytes_stats(
    file: &[u8],
    soft: bool,
    stats: &mut SoftMendStats,
) -> Result<(Vec<u8>, bool)> {
    mend_bytes_stats_threads(file, soft, stats, crate::race::MAX_THREADS)
}

/// [`mend_bytes_stats`] on at most `threads` CPU threads. The bytes returned (or the
/// error) are the same for every thread count; tests compare 1 thread with many.
pub(crate) fn mend_bytes_stats_threads(
    file: &[u8],
    soft: bool,
    stats: &mut SoftMendStats,
    threads: usize,
) -> Result<(Vec<u8>, bool)> {
    if !crate::badmap::active() {
        return mend_bytes_stats_inner(file, soft, stats, threads);
    }
    // A bad-sector map is only a hint and only a second chance: plain mend runs first, and
    // its result is kept when it repairs the file (so a map never slows or changes a repair
    // plain mend can do). Only when plain mend fails does the map-guided repair run; its
    // result must pass the same full check, otherwise plain mend's error is reported.
    let plain = crate::badmap::without(|| mend_bytes_stats_inner(file, soft, stats, threads));
    if plain.is_ok() {
        return plain;
    }
    crate::repair_ctl::check()?;
    let mut guided_stats = SoftMendStats::default();
    match mend_bytes_stats_inner(file, soft, &mut guided_stats, threads) {
        Ok(r) => {
            *stats = guided_stats;
            Ok(r)
        }
        Err(_) => plain,
    }
}

fn mend_bytes_stats_inner(
    file: &[u8],
    soft: bool,
    stats: &mut SoftMendStats,
    threads: usize,
) -> Result<(Vec<u8>, bool)> {
    if file.len() >= 4 && &file[0..4] == b"SGWK" {
        return Err(crate::Error::Msg(
            "this is a work pack of many Sigils; use `sigil mend` on the file (work::mend_pack_path)".into(),
        ));
    }
    let (h, prefix, _) = locate_header(file)?;
    header::ensure_single_seal(file, &h, prefix)?;
    let n = h.n as usize;
    let k = h.k as usize;
    let vow = vow_from_prefix(file, &h, prefix)?;
    let sgto = sgto_from_prefix(file, &h);
    // A private-label (v3) seal opens only through its key wrap; a copy rebuilt without
    // it could never be unsealed, so do not write one and call it repaired.
    if h.encrypted() && h.private_label() && sgto.is_none() {
        return Err(crate::Error::Msg(
            "the key wrap (SGTO) of this encrypted Sigil is damaged (front copy and any tail spare), so a rebuilt copy could not be opened".into(),
        ));
    }

    if h.mode() == crate::Mode::Glyph {
        let live = header::gather_live_shards(file, &h, prefix);
        let live_count = live.iter().filter(|s| s.is_some()).count();
        let Some(shards) = live.into_iter().collect::<Option<Vec<Vec<u8>>>>() else {
            return Err(crate::Error::Msg(format!(
                "Glyph needs all {n} shards, have {live_count}"
            )));
        };
        let mut payload = Vec::new();
        for s in &shards {
            payload.extend_from_slice(s);
        }
        payload.truncate(h.folded_len as usize);
        stats.gate_calls += 1;
        if checked_shards(&h, &payload).is_none() {
            return Err(crate::Error::Msg(
                "quick repair failed the true-name/Merkle check".into(),
            ));
        }
        return Ok((
            assemble_mark(&h, &shards, vow.as_deref(), sgto.as_deref()),
            false,
        ));
    }

    let live = header::gather_live_shards(file, &h, prefix);
    let live_count = live.iter().filter(|s| s.is_some()).count();
    if live_count >= k {
        let parts: Vec<(usize, Vec<u8>)> = live
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.as_ref().map(|b| (i, b.clone())))
            .collect();
        let decoded = rs::decode_indexed(&parts, k, h.folded_len as usize, h.version >= 2);
        drop(parts);
        match decoded {
            Ok(payload) => {
                stats.gate_calls += 1;
                if let Some(shards) = checked_shards(&h, &payload) {
                    return Ok((
                        assemble_mark(&h, &shards, vow.as_deref(), sgto.as_deref()),
                        false,
                    ));
                }
                if !soft {
                    return Err(crate::Error::Msg(
                        "quick repair failed the true-name/Merkle check".into(),
                    ));
                }
            }
            Err(e) if !soft => return Err(e),
            Err(_) => {}
        }
    } else if !soft {
        return Err(crate::Error::Msg(format!(
            "need {k} live shards to mend, have {live_count}"
        )));
    }
    drop(live);

    // Soft path: keep CRC-failed bodies; repair column by column, easy first.
    crate::repair_ctl::check()?;
    let (mut graded, offs) = header::gather_graded_shards_at(file, &h, prefix);
    let present = graded.iter().filter(|g| g.is_present()).count();
    if present < k {
        return Err(crate::Error::Msg(format!(
            "soft mend needs {k} shards with some data, have {present} (hard live {live_count})"
        )));
    }
    if let Some(pass) = crate::badmap::guided_pass(&mut graded, &offs, k, h.shard_len as usize) {
        stats.map = Some(pass);
        // The map-guided run is a second chance after plain mend failed.
        // The guided run is kept short: it goes on only when the map made at least k pieces
        // whole (their stored checksums match), so the rest is a plain decode and check, never
        // a long search on pieces the map could not fix.
        let whole = graded.iter().filter(|g| g.is_hard()).count();
        if pass.promoted == 0 || whole < k {
            return Err(crate::Error::Msg(format!(
                "the bad-sector map made {whole} pieces whole; {k} are needed"
            )));
        }
    }
    let systematic = h.version >= 2;
    let ratchet_parts: Vec<crate::soft_ratchet::RatchetPart<'_>> = graded
        .iter()
        .enumerate()
        .filter_map(|(i, g)| match g {
            GradedShard::Hard(b) => Some(crate::soft_ratchet::RatchetPart {
                index: i,
                body: b,
                hard: true,
                stored_crc: None,
            }),
            GradedShard::Soft(b, crc) => Some(crate::soft_ratchet::RatchetPart {
                index: i,
                body: b,
                hard: false,
                stored_crc: Some(*crc),
            }),
            GradedShard::Missing => None,
        })
        .collect();
    let ratchet = crate::soft_ratchet::decode_threads(
        &ratchet_parts,
        k,
        h.shard_len as usize,
        h.folded_len as usize,
        systematic,
        threads,
    );
    // Out of guess-building work: stop here with that message, do not search on.
    if let Err(e) = &ratchet {
        if e.to_string()
            .starts_with(crate::soft_ratchet::GUESS_BUILD_STOPPED)
        {
            return Err(crate::Error::Msg(e.to_string()));
        }
    }
    if let Ok((payload, rep)) = ratchet {
        stats.ratchet = Some(rep);
        stats.gate_calls += 1;
        if let Some(shards) = checked_shards(&h, &payload) {
            return Ok((
                assemble_mark(&h, &shards, vow.as_deref(), sgto.as_deref()),
                true,
            ));
        }
    }
    drop(ratchet_parts);
    // A stopped column repair is an error above; do not fall back as if it had failed.
    crate::repair_ctl::check()?;

    // Bounded fallback: the old shard-order GMD-lite candidates (≤ 2(n−k)+1 checks).
    let parts: Vec<rs::SoftPart> = graded
        .into_iter()
        .enumerate()
        .filter_map(|(i, g)| match g {
            GradedShard::Hard(body) => Some(rs::SoftPart {
                index: i,
                body,
                hard: true,
            }),
            GradedShard::Soft(body, _) => Some(rs::SoftPart {
                index: i,
                body,
                hard: false,
            }),
            GradedShard::Missing => None,
        })
        .collect();
    // The candidates are raced across threads (each one: decode, then the full check);
    // the first passing one in the fixed order wins, exactly as one thread would pick,
    // and the rest are cancelled. Each worker holds about one decoded payload, its
    // re-encoded shards and the unfolded plain bytes.
    let shard_bytes = n.saturating_mul(h.shard_len as usize);
    let each = (h.folded_len as usize)
        .saturating_mul(3)
        .saturating_add(shard_bytes.saturating_mul(2))
        .saturating_add(h.orig_len as usize);
    let race_threads = crate::race::threads_for(threads, each);
    let gates = std::sync::atomic::AtomicUsize::new(0);
    let accepted = rs::decode_soft_gmd_race(
        &parts,
        k,
        n,
        h.folded_len as usize,
        systematic,
        race_threads,
        |p| {
            gates.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            checked_shards(&h, p)
        },
    );
    stats.gate_calls += gates.into_inner();
    let accepted = accepted?;
    crate::repair_ctl::check()?;
    let shards = accepted.ok_or_else(|| {
        crate::Error::Msg("soft mend could not reconstruct a true-name match".into())
    })?;
    Ok((
        assemble_mark(&h, &shards, vow.as_deref(), sgto.as_deref()),
        true,
    ))
}

/// The pre-ratchet soft path (column repair, then the full GMD + stripe×pair search with a
/// full-file check per candidate). Test oracle only; returns the result and gate calls.
#[cfg(test)]
pub(crate) fn mend_soft_legacy(file: &[u8]) -> (Result<Vec<u8>>, usize) {
    let mut gates = 0usize;
    let run = |gates: &mut usize| -> Result<Vec<u8>> {
        let (h, prefix, _) = locate_header(file)?;
        let n = h.n as usize;
        let k = h.k as usize;
        let vow = vow_from_prefix(file, &h, prefix)?;
        let sgto = sgto_from_prefix(file, &h);
        let systematic = h.version >= 2;
        let graded = header::gather_graded_shards(file, &h, prefix);
        let bodies: Vec<(usize, Vec<u8>)> = graded
            .iter()
            .enumerate()
            .filter_map(|(i, g)| g.body().map(|b| (i, b.to_vec())))
            .collect();
        if let Ok((payload, _)) = rs::decode_column_errors(
            &bodies,
            k,
            h.shard_len as usize,
            h.folded_len as usize,
            systematic,
        ) {
            *gates += 1;
            if let Some(shards) = checked_shards(&h, &payload) {
                return Ok(assemble_mark(&h, &shards, vow.as_deref(), sgto.as_deref()));
            }
        }
        let parts: Vec<rs::SoftPart> = graded
            .iter()
            .enumerate()
            .filter_map(|(i, g)| match g {
                GradedShard::Hard(b) => Some(rs::SoftPart {
                    index: i,
                    body: b.clone(),
                    hard: true,
                }),
                GradedShard::Soft(b, _) => Some(rs::SoftPart {
                    index: i,
                    body: b.clone(),
                    hard: false,
                }),
                GradedShard::Missing => None,
            })
            .collect();
        let payload = rs::decode_soft(&parts, k, n, h.folded_len as usize, systematic, |p| {
            *gates += 1;
            accept_folded(&h, p)
        })?;
        let shards =
            checked_shards(&h, &payload).ok_or_else(|| crate::Error::Msg("legacy: gate".into()))?;
        Ok(assemble_mark(&h, &shards, vow.as_deref(), sgto.as_deref()))
    };
    let r = run(&mut gates);
    (r, gates)
}

/// What a multi-copy mend found: how many good shards each copy held and how many
/// distinct good shards they held together.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CopiesMend {
    /// The rebuilt, healthy `.sg1` bytes.
    pub bytes: Vec<u8>,
    /// Good (CRC-checked) shards found in each copy, in the order given.
    pub live_per_copy: Vec<usize>,
    /// Whether each copy's own front header (or a Keystone spare) was readable.
    pub header_per_copy: Vec<bool>,
    /// Distinct good shards across all copies.
    pub live_combined: usize,
    /// Shards in the Sigil.
    pub n: usize,
    /// Shards needed to rebuild it.
    pub k: usize,
}

/// Rebuild one healthy `.sg1` from two or more damaged copies of the **same** Sigil.
///
/// Each copy may have lost different shards; the good shards are pooled by index and
/// the result is decoded as usual. Fails closed:
/// - fewer than two copies, or no copy with a readable header, is refused;
/// - copies whose readable headers differ are refused (not copies of one Sigil);
/// - two copies holding different CRC-good bytes for the same shard are refused;
/// - work packs, folder packs and stacked seals are refused (mend them one at a time);
/// - the rebuilt payload must match the header's Merkle root (and, when not
///   encrypted, the plaintext length and SHA-256), or nothing is returned.
///
/// A copy whose own header is unreadable still contributes shards, located with the
/// header taken from another copy; its shards are still CRC-checked and the
/// result still has to pass the Merkle check.
pub fn mend_copies(copies: &[&[u8]]) -> Result<CopiesMend> {
    if copies.len() < 2 {
        return Err(crate::Error::Msg(
            "multi-copy mend needs at least two copies".into(),
        ));
    }
    for c in copies {
        if c.len() >= 4 && &c[0..4] == b"SGWK" {
            return Err(crate::Error::Msg(
                "a large-file work pack can only be mended one copy at a time".into(),
            ));
        }
    }
    let located: Vec<Option<(Header, usize)>> = copies
        .iter()
        .map(|c| locate_header(c).ok().map(|(h, p, _)| (h, p)))
        .collect();
    let Some((ref_idx, (h, _))) = located
        .iter()
        .enumerate()
        .find_map(|(i, l)| l.as_ref().map(|v| (i, v.clone())))
    else {
        return Err(crate::Error::Msg(
            "no copy has a readable header; cannot tell where the shards are".into(),
        ));
    };
    let ref_hdr = write_header(&h);
    for (i, l) in located.iter().enumerate() {
        if let Some((hi, prefix)) = l {
            if write_header(hi) != ref_hdr {
                return Err(crate::Error::Msg(format!(
                    "copy {} is not a copy of the same Sigil as copy {} (headers differ); refusing to mix them",
                    i + 1,
                    ref_idx + 1
                )));
            }
            header::ensure_single_seal(copies[i], hi, *prefix)?;
        }
    }
    let n = h.n as usize;
    let k = h.k as usize;
    let mut pooled: Vec<Option<Vec<u8>>> = vec![None; n];
    let mut live_per_copy = Vec::with_capacity(copies.len());
    let mut vow: Option<Vec<u8>> = None;
    let mut sgto: Option<Vec<u8>> = None;
    for (i, c) in copies.iter().enumerate() {
        let prefix = match &located[i] {
            Some((_, p)) => *p,
            None => header::body_prefix_file(&h, c),
        };
        let live = header::gather_live_shards(c, &h, prefix);
        live_per_copy.push(live.iter().filter(|s| s.is_some()).count());
        for (slot, shard) in pooled.iter_mut().zip(live) {
            let Some(shard) = shard else { continue };
            match slot {
                Some(have) if *have != shard => {
                    return Err(crate::Error::Msg(format!(
                        "copy {} holds a different shard than an earlier copy (same position, both pass their checks); refusing to mix them",
                        i + 1
                    )));
                }
                Some(_) => {}
                None => *slot = Some(shard),
            }
        }
        if vow.is_none() {
            if let Ok(v) = vow_from_prefix(c, &h, prefix) {
                vow = v;
            }
        }
        if sgto.is_none() {
            sgto = sgto_from_prefix(c, &h);
        }
    }
    let live_combined = pooled.iter().filter(|s| s.is_some()).count();
    let header_per_copy: Vec<bool> = located.iter().map(|l| l.is_some()).collect();
    if h.vow() && vow.is_none() {
        return Err(crate::Error::Msg(
            "the vow record is damaged in every copy; refusing".into(),
        ));
    }
    let need = if h.mode() == crate::Mode::Glyph { n } else { k };
    if live_combined < need {
        return Err(crate::Error::Msg(format!(
            "NOT recoverable from these copies: together they hold {live_combined} good shards, {need} needed"
        )));
    }
    let systematic = h.version >= 2;
    let shards: Vec<Vec<u8>> = if h.mode() == crate::Mode::Glyph {
        let all: Vec<Vec<u8>> = pooled.into_iter().flatten().collect();
        let mut payload = Vec::new();
        for s in &all {
            payload.extend_from_slice(s);
        }
        payload.truncate(h.folded_len as usize);
        checked_shards(&h, &payload).ok_or_else(|| {
            crate::Error::Msg(
                "pooled shards fail the true-name/Merkle check; refusing to write a result".into(),
            )
        })?
    } else {
        let parts: Vec<(usize, Vec<u8>)> = pooled
            .into_iter()
            .enumerate()
            .filter_map(|(i, s)| s.map(|b| (i, b)))
            .collect();
        let payload = rs::decode_indexed(&parts, k, h.folded_len as usize, systematic)?;
        checked_shards(&h, &payload).ok_or_else(|| {
            crate::Error::Msg(
                "pooled shards fail the true-name/Merkle check; refusing to write a result".into(),
            )
        })?
    };
    Ok(CopiesMend {
        bytes: assemble_mark(&h, &shards, vow.as_deref(), sgto.as_deref()),
        live_per_copy,
        header_per_copy,
        live_combined,
        n,
        k,
    })
}

#[cfg(test)]
fn accept_folded(h: &Header, payload: &[u8]) -> bool {
    checked_shards(h, payload).is_some()
}

/// The full-file gate: re-encode every shard of `payload` (one encode pass), and return
/// the shards only if their Merkle root matches the header and, when not encrypted, the
/// unfolded plaintext has the header's length and SHA-256 (true name). Fails closed.
fn checked_shards(h: &Header, payload: &[u8]) -> Option<Vec<Vec<u8>>> {
    if payload.len() != h.folded_len as usize {
        return None;
    }
    let systematic = h.version >= 2;
    let n = h.n as usize;
    let k = h.k as usize;
    // A shape that cannot be re-encoded is not accepted (fail closed).
    let shards = rs::encode_shards_ex(payload, k, n, systematic).ok()?;
    if shards.len() != n {
        return None;
    }
    let leaves: Vec<[u8; 32]> = shards.iter().map(|s| sha256(s)).collect();
    if merkle::merkle_root(&leaves) != h.merkle {
        return None;
    }
    if !h.encrypted() {
        let unfolded = crate::chaos::unfold(payload, &h.salt);
        let plain = if h.compressed() {
            inflate_local(&unfolded, h.orig_len).ok()?
        } else {
            unfolded
        };
        if plain.len() != h.orig_len as usize || sha256(&plain) != h.digest {
            return None;
        }
    }
    Some(shards)
}

/// Inflate `data`, stopping one byte past `want` (the stated length), so a deflate
/// bomb is refused without first growing to its full size.
fn inflate_local(data: &[u8], want: u64) -> Result<Vec<u8>> {
    use flate2::read::DeflateDecoder;
    use std::io::Read;
    let d = DeflateDecoder::new(data);
    let mut out = Vec::new();
    d.take(want.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| crate::Error::Msg(e.to_string()))?;
    if out.len() as u64 > want {
        return Err(crate::Error::Msg("length mismatch".into()));
    }
    Ok(out)
}

pub fn gather(dir: &Path) -> Result<Vec<u8>> {
    gather_dirs(&[dir])
}

/// Per-source read outcome for a piece pool.
///
/// A missing or unreadable folder is skipped. A readable folder or piece file that
/// holds at least one `.sgp` file is counted as used.
pub fn piece_pool_outcomes(dirs: &[&Path]) -> Vec<crate::SourceOutcome> {
    let mut out = Vec::with_capacity(dirs.len());
    for dir in dirs {
        let path = (*dir).to_path_buf();
        match fs::metadata(dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                out.push(crate::SourceOutcome {
                    path,
                    used: false,
                    packets_accepted: 0,
                    packets_rejected: 0,
                    error_if_skipped: Some("not found".into()),
                });
            }
            Err(e) => {
                out.push(crate::SourceOutcome {
                    path,
                    used: false,
                    packets_accepted: 0,
                    packets_rejected: 0,
                    error_if_skipped: Some(format!("unreadable ({e})")),
                });
            }
            Ok(meta) if meta.is_file() => {
                let used = dir
                    .extension()
                    .and_then(|x| x.to_str())
                    .is_some_and(|x| x == "sgp")
                    && fs::read(dir).is_ok();
                out.push(crate::SourceOutcome {
                    path,
                    used,
                    packets_accepted: usize::from(used),
                    packets_rejected: usize::from(!used),
                    error_if_skipped: if used {
                        None
                    } else {
                        Some("not a readable piece file".into())
                    },
                });
            }
            Ok(meta) if meta.is_dir() => match fs::read_dir(dir) {
                Err(e) => {
                    out.push(crate::SourceOutcome {
                        path,
                        used: false,
                        packets_accepted: 0,
                        packets_rejected: 0,
                        error_if_skipped: Some(format!("unreadable ({e})")),
                    });
                }
                Ok(rd) => {
                    let mut n = 0usize;
                    for ent in rd.flatten() {
                        if ent
                            .path()
                            .extension()
                            .and_then(|x| x.to_str())
                            .is_some_and(|x| x == "sgp")
                        {
                            n += 1;
                        }
                    }
                    let used = n > 0;
                    out.push(crate::SourceOutcome {
                        path,
                        used,
                        packets_accepted: n,
                        packets_rejected: 0,
                        error_if_skipped: if used {
                            None
                        } else {
                            Some("no pieces here".into())
                        },
                    });
                }
            },
            Ok(_) => {
                out.push(crate::SourceOutcome {
                    path,
                    used: false,
                    packets_accepted: 0,
                    packets_rejected: 0,
                    error_if_skipped: Some("not a file or folder".into()),
                });
            }
        }
    }
    out
}

/// Rebuild a healthy .sg1 from pieces spread across several folders or piece files.
/// A missing or unreadable folder is skipped; pieces from the rest are pooled.
pub fn gather_dirs(dirs: &[&Path]) -> Result<Vec<u8>> {
    let (shards, k, n, map, _parts) = scan_dirs(dirs)?;
    let (h, _, _) = locate_header(&map)?;
    if h.mode() == crate::Mode::Glyph {
        let mut slot: Vec<Option<Vec<u8>>> = vec![None; n];
        for (i, body) in shards {
            if i < n && slot[i].is_none() {
                slot[i] = Some(body);
            }
        }
        let have = slot.iter().filter(|s| s.is_some()).count();
        let Some(payloads) = slot.into_iter().collect::<Option<Vec<_>>>() else {
            return Err(crate::Error::Msg(format!(
                "Glyph needs all {n} pieces, have {have}"
            )));
        };
        // The sealed Merkle root is the hash tree of these shard bodies. A CRC-valid
        // wrong shard changes that tree, so the root check is enough; re-encoding and
        // hashing the plaintext again only repeats it.
        let leaves: Vec<[u8; 32]> = payloads.iter().map(|s| sha256(s)).collect();
        if merkle::merkle_root(&leaves) != h.merkle {
            return Err(crate::Error::Msg(
                "gathered pieces fail the true-name/Merkle check; refusing to write a result"
                    .into(),
            ));
        }
        let rebuilt = payloads;
        let prefix = header::body_prefix_file(&h, &map);
        let vow = header::agreed_vow_bytes(&map, &h, prefix)?;
        return Ok(assemble_mark(
            &h,
            &rebuilt,
            vow.as_deref(),
            sgto_from_prefix(&map, &h).as_deref(),
        ));
    }
    if shards.len() < k {
        return Err(crate::Error::Msg(format!(
            "need {k} pieces, have {}",
            shards.len()
        )));
    }
    // Every original shard is here and the hash tree matches: write those bodies.
    // Re-encoding (and the plaintext hash) is only for a short or mismatched set,
    // where a bad parity shard can still be rebuilt from good data shards.
    let mut slot: Vec<Option<Vec<u8>>> = vec![None; n];
    let mut spare: Vec<(usize, Vec<u8>)> = Vec::new();
    for (i, body) in shards {
        if i < n && slot[i].is_none() {
            slot[i] = Some(body);
        } else {
            spare.push((i, body));
        }
    }
    let full = spare.is_empty() && slot.iter().all(|s| s.is_some());
    let rebuilt = if full {
        let ordered: Vec<Vec<u8>> = slot.into_iter().flatten().collect();
        let leaves: Vec<[u8; 32]> = ordered.iter().map(|s| sha256(s)).collect();
        if merkle::merkle_root(&leaves) == h.merkle {
            ordered
        } else {
            let parts: Vec<(usize, Vec<u8>)> = ordered.into_iter().enumerate().collect();
            let payload = rs::decode_indexed(&parts, k, h.folded_len as usize, h.version >= 2)?;
            checked_shards(&h, &payload).ok_or_else(|| {
                crate::Error::Msg(
                    "gathered pieces fail the true-name/Merkle check; refusing to write a result"
                        .into(),
                )
            })?
        }
    } else {
        let mut parts: Vec<(usize, Vec<u8>)> = slot
            .into_iter()
            .enumerate()
            .filter_map(|(i, s)| s.map(|b| (i, b)))
            .collect();
        parts.extend(spare);
        let payload = rs::decode_indexed(&parts, k, h.folded_len as usize, h.version >= 2)?;
        checked_shards(&h, &payload).ok_or_else(|| {
            crate::Error::Msg(
                "gathered pieces fail the true-name/Merkle check; refusing to write a result"
                    .into(),
            )
        })?
    };
    let prefix = header::body_prefix_file(&h, &map);
    let vow = if h.vow() && map.len() >= prefix {
        if prefix >= VOW_SIZE {
            Some(map[prefix - VOW_SIZE..prefix].to_vec())
        } else {
            None
        }
    } else {
        None
    };
    Ok(assemble_mark(
        &h,
        &rebuilt,
        vow.as_deref(),
        sgto_from_prefix(&map, &h).as_deref(),
    ))
}

/// Outcome of [`canonical_check`] on a seal whose every shard is present and CRC-good and whose
/// Merkle root matches.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Canon {
    /// The file is byte for byte what `mend` would write.
    Same,
    /// The file is that, minus a trailing Keystone spare (an older layout, not damage).
    TrailerOnly,
    /// Some redundant copy or framing byte differs (data still intact; `mend` rewrites it).
    Differs,
}

/// Columns re-encoded per step by [`canonical_check`]: k + 1 buffers of this size at most.
const CANON_STEP: usize = 1 << 20;

/// Bounded-memory equivalent of `mend_bytes(file) == file` for a healthy systematic seal
/// (format v2+): the same verdict `detect`'s health check reached by mending a full copy, but
/// computed from borrowed shard slices a megabyte of columns at a time, so the extra memory
/// does not grow with the file.
///
/// It proves what the mend path proved: the shards re-encode from their own payload exactly
/// (data padding zero, parity matches column by column), the payload's true name (size and
/// SHA-256 of the unfolded, inflated plain bytes) matches the header when not encrypted, and the
/// file is the canonical layout of those shards. `None`: not a case this handles (Glyph-free
/// non-systematic v1 seals, work packs, a missing shard); the caller then uses the full mend
/// path. `Some(Err)` is exactly the cases where the mend path failed (fail closed).
pub(crate) fn canonical_check(file: &[u8]) -> Option<Result<Canon>> {
    if file.len() >= 4 && &file[0..4] == b"SGWK" {
        return None;
    }
    let (h, prefix, _) = locate_header(file).ok()?;
    if let Err(e) = header::ensure_single_seal(file, &h, prefix) {
        return Some(Err(e));
    }
    let n = h.n as usize;
    let k = h.k as usize;
    let live: Vec<&[u8]> = header::gather_live_shard_refs(file, &h, prefix)
        .into_iter()
        .collect::<Option<Vec<&[u8]>>>()?;
    if live.len() != n || k == 0 || k > n {
        return None;
    }
    if h.mode() != crate::Mode::Glyph {
        if h.version < 2 {
            return None;
        }
        if let Err(e) = reencodes_exactly(&h, &live) {
            return Some(Err(e));
        }
    }
    Some(Ok(compare_layout(file, &h, prefix, &live)))
}

fn hard_fail() -> crate::Error {
    crate::Error::Msg("hard mend failed true-name/Merkle check (try --soft)".into())
}

/// The shards are what re-encoding their own payload gives, and (unencrypted) the payload
/// unfolds and inflates to the plain bytes the header names.
fn reencodes_exactly(h: &Header, live: &[&[u8]]) -> Result<()> {
    let k = h.k as usize;
    let n = h.n as usize;
    let sl = h.shard_len as usize;
    let folded = h.folded_len as usize;
    // the shard length a re-encode of `folded` payload bytes would use
    if folded.div_ceil(k).max(1) != sl || live.iter().any(|s| s.len() != sl) {
        return Err(hard_fail());
    }
    // data shards hold the payload, zero-padded past `folded`
    for (i, s) in live.iter().take(k).enumerate() {
        let start = (i * sl).min(folded);
        let used = folded.saturating_sub(start).min(sl);
        if s[used..].iter().any(|b| *b != 0) {
            return Err(hard_fail());
        }
    }
    // parity shards match a re-encode, column slice by column slice
    let mut out = vec![0u8; CANON_STEP.min(sl)];
    let mut a = 0;
    while a < sl {
        let b = (a + CANON_STEP).min(sl);
        let cols: Vec<&[u8]> = live.iter().take(k).map(|s| &s[a..b]).collect();
        let buf = &mut out[..b - a];
        for (j, s) in live.iter().enumerate().skip(k).take(n - k) {
            rs::encode_columns(&cols, j, true, buf)?;
            if buf[..] != s[a..b] {
                return Err(hard_fail());
            }
        }
        a = b;
    }
    if !h.encrypted() {
        true_name_matches(h, live, folded)?;
    }
    Ok(())
}

/// Reads the folded payload (the data shards in order, cut at `folded`) a piece at a time,
/// unfolded. Pieces are [`CANON_STEP`] bytes (even, so the unfold's byte pairs stay whole);
/// only the last may be shorter.
struct PayloadReader<'a> {
    shards: &'a [&'a [u8]],
    left: usize,
    shard: usize,
    off: usize,
    unfold: crate::chaos::Unfolder,
    raw: Vec<u8>,
    buf: Vec<u8>,
    pos: usize,
}

impl PayloadReader<'_> {
    fn refill(&mut self) -> std::io::Result<()> {
        self.raw.clear();
        while self.raw.len() < CANON_STEP && self.left > 0 {
            let Some(s) = self.shards.get(self.shard) else {
                return Err(std::io::Error::other("payload runs past the data shards"));
            };
            let t = (s.len() - self.off)
                .min(self.left)
                .min(CANON_STEP - self.raw.len());
            self.raw.extend_from_slice(&s[self.off..self.off + t]);
            self.off += t;
            self.left -= t;
            if self.off == s.len() {
                self.shard += 1;
                self.off = 0;
            }
        }
        self.unfold.feed(&self.raw, &mut self.buf);
        self.pos = 0;
        Ok(())
    }
}

impl std::io::Read for PayloadReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.pos == self.buf.len() {
            if self.left == 0 {
                return Ok(0);
            }
            self.refill()?;
        }
        let m = (self.buf.len() - self.pos).min(out.len());
        out[..m].copy_from_slice(&self.buf[self.pos..self.pos + m]);
        self.pos += m;
        Ok(m)
    }
}

fn true_name_matches(h: &Header, live: &[&[u8]], folded: usize) -> Result<()> {
    use sha2::Digest;
    use std::io::Read;
    let k = h.k as usize;
    let data = &live[..k.min(live.len())];
    let mut src = PayloadReader {
        shards: data,
        left: folded,
        shard: 0,
        off: 0,
        unfold: crate::chaos::Unfolder::new(&h.salt),
        raw: Vec::new(),
        buf: Vec::new(),
        pos: 0,
    };
    let mut hasher = sha2::Sha256::new();
    let mut total = 0u64;
    let mut chunk = vec![0u8; 64 * 1024];
    let mut pump = |r: &mut dyn Read| -> Result<()> {
        loop {
            let got = r.read(&mut chunk).map_err(|_| hard_fail())?;
            if got == 0 {
                return Ok(());
            }
            hasher.update(&chunk[..got]);
            total += got as u64;
        }
    };
    if h.compressed() {
        pump(&mut flate2::read::DeflateDecoder::new(&mut src))?;
    } else {
        pump(&mut src)?;
    }
    let digest: [u8; 32] = hasher.finalize().into();
    if total != h.orig_len || digest != h.digest {
        return Err(hard_fail());
    }
    Ok(())
}

/// Walk the canonical layout (what `assemble_mark` writes) against `file` without building it.
fn compare_layout(file: &[u8], h: &Header, prefix: usize, shards: &[&[u8]]) -> Canon {
    let vow = match vow_from_prefix(file, h, prefix) {
        Ok(v) => v,
        Err(_) => return Canon::Differs,
    };
    let sgto = sgto_from_prefix(file, h);
    let hdr = write_header(h);
    let mut pos = 0usize;
    let same = |piece: &[u8], pos: &mut usize| -> bool {
        let ok = file.get(*pos..*pos + piece.len()) == Some(piece);
        *pos += piece.len();
        ok
    };
    let lead = if h.keystone() {
        header::wrap_keystone(&hdr)
    } else {
        hdr.clone()
    };
    if !same(&lead, &mut pos) {
        return Canon::Differs;
    }
    if let Some(s) = &sgto {
        if !same(s, &mut pos) {
            return Canon::Differs;
        }
    }
    if let Some(v) = &vow {
        if !same(v, &mut pos) {
            return Canon::Differs;
        }
    }
    for (i, s) in shards.iter().enumerate() {
        if h.ember() && !same(&write_ember(&hdr, i as u8), &mut pos) {
            return Canon::Differs;
        }
        if let Some(v) = &vow {
            if !same(v, &mut pos) {
                return Canon::Differs;
            }
        }
        if !same(s, &mut pos) || !same(&crc32fast::hash(s).to_le_bytes(), &mut pos) {
            return Canon::Differs;
        }
    }
    if let Some(spare) = header::write_sgto_spare(sgto.as_deref()) {
        if !same(&spare, &mut pos) {
            return Canon::Differs;
        }
    }
    if h.keystone() {
        if pos == file.len() {
            return Canon::TrailerOnly;
        }
        if !same(&header::write_keystone_trailer(&hdr), &mut pos) {
            return Canon::Differs;
        }
    }
    if pos == file.len() {
        Canon::Same
    } else {
        Canon::Differs
    }
}

#[cfg(test)]
mod scan_tests {
    use super::*;

    fn tmp(tag: &str) -> crate::test_tmp::Scratch {
        crate::test_tmp::scratch(tag)
    }

    fn mark(seed: u8) -> Vec<u8> {
        let data: Vec<u8> = (0..5000u32).map(|i| (i as u8) ^ seed).collect();
        crate::seal(&data, crate::Mode::Seal, None, "scan.bin", false).unwrap()
    }

    fn flip_shard(path: &Path) {
        let mut raw = fs::read(path).unwrap();
        let last = raw.len() - 10;
        raw[last] ^= 0xFF;
        fs::write(path, raw).unwrap();
    }

    /// A damaged copy in the first folder must not hide a good copy in the second.
    #[test]
    fn damaged_first_copy_does_not_hide_good_copy() {
        let file = mark(1);
        let ta = tmp("a");
        let tb = tmp("b");
        let (a, b) = (ta.path().to_path_buf(), tb.path().to_path_buf());
        scatter(&file, &a).unwrap();
        scatter(&file, &b).unwrap();
        let (h, _, _) = locate_header(&file).unwrap();
        let k = h.k as usize;
        // Remove all but k pieces from b, damage the same k in a, drop the rest of a.
        let mut kept = 0;
        for i in 0..h.n as usize {
            let name = format!("piece-{i:03}.sgp");
            if kept < k {
                flip_shard(&a.join(&name));
                kept += 1;
            } else {
                fs::remove_file(a.join(&name)).unwrap();
                fs::remove_file(b.join(&name)).unwrap();
            }
        }
        // a alone: every piece damaged, gather fails closed.
        assert!(gather_dirs(&[a.as_path()]).is_err());
        // a then b: b's good copies are used.
        let back = gather_dirs(&[a.as_path(), b.as_path()]).unwrap();
        assert_eq!(
            crate::unseal(&back, None).unwrap(),
            crate::unseal(&file, None).unwrap()
        );
        let (shards, ..) = scan_dirs(&[a.as_path(), b.as_path()]).unwrap();
        assert_eq!(shards.len(), k);
    }

    /// Pieces of two different files are refused, not mixed.
    #[test]
    fn pieces_of_two_files_are_refused() {
        let ta = tmp("one");
        let tb = tmp("two");
        let (a, b) = (ta.path().to_path_buf(), tb.path().to_path_buf());
        scatter(&mark(1), &a).unwrap();
        scatter(&mark(2), &b).unwrap();
        let e = gather_dirs(&[a.as_path(), b.as_path()])
            .unwrap_err()
            .to_string();
        assert!(e.contains("more than one file"), "{e}");
    }

    /// A piece whose map copy is unreadable is skipped; the others still gather.
    #[test]
    fn piece_with_damaged_map_is_skipped() {
        let file = mark(3);
        let ta = tmp("map");
        let a = ta.path().to_path_buf();
        scatter(&file, &a).unwrap();
        let p = a.join("piece-000.sgp");
        let mut raw = fs::read(&p).unwrap();
        for b in raw.iter_mut().skip(12).take(64) {
            *b = 0;
        }
        fs::write(&p, raw).unwrap();
        let back = gather_dirs(&[a.as_path()]).unwrap();
        assert_eq!(
            crate::unseal(&back, None).unwrap(),
            crate::unseal(&file, None).unwrap()
        );
    }

    /// Truncated piece files are ignored, never read past their end.
    #[test]
    fn truncated_piece_is_ignored() {
        let file = mark(4);
        let ta = tmp("trunc");
        let a = ta.path().to_path_buf();
        scatter(&file, &a).unwrap();
        let p = a.join("piece-001.sgp");
        let raw = fs::read(&p).unwrap();
        fs::write(&p, &raw[..raw.len() / 2]).unwrap();
        let back = gather_dirs(&[a.as_path()]).unwrap();
        assert_eq!(
            crate::unseal(&back, None).unwrap(),
            crate::unseal(&file, None).unwrap()
        );
    }

    /// An unreadable piece folder is skipped, not treated as a used source.
    #[cfg(unix)]
    #[test]
    fn unreadable_piece_folder_is_skipped() {
        use std::os::unix::fs::PermissionsExt;
        let file = mark(5);
        let ta = tmp("pread-a");
        let tb = tmp("pread-b");
        let tu = tmp("pread-u");
        let (a, b, unread) = (
            ta.path().to_path_buf(),
            tb.path().to_path_buf(),
            tu.path().to_path_buf(),
        );
        scatter(&file, &a).unwrap();
        scatter(&file, &b).unwrap();
        scatter(&file, &unread).unwrap();
        fs::set_permissions(&unread, fs::Permissions::from_mode(0o000)).unwrap();
        let outcomes = piece_pool_outcomes(&[unread.as_path(), a.as_path(), b.as_path()]);
        let _ = fs::set_permissions(&unread, fs::Permissions::from_mode(0o700));
        assert_eq!(outcomes.len(), 3);
        assert!(!outcomes[0].used, "{outcomes:?}");
        assert!(
            outcomes[0]
                .error_if_skipped
                .as_deref()
                .is_some_and(|w| w.contains("unreadable") || w.contains("Permission")),
            "{outcomes:?}"
        );
        assert!(outcomes[1].used && outcomes[2].used, "{outcomes:?}");
    }
}
