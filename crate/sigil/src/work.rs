//! Streamed work pack for files too big for one in-memory mark.
//! Magic SGWK. Each record is a complete .sg1 star of one chunk.

use crate::cdc::{self, ChunkRange, Profile as CdcProfile};
use crate::keys::{Identity, PublicIdentity};
use crate::packhead::{self, HeadSource, PackLayout, Src};
use crate::{seal_kn_to, unseal_ex_keys, Mode, Result, DEFAULT_PIECE};
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

pub const WORK_MAGIC: [u8; 4] = *b"SGWK";
pub const DEFAULT_CHUNK: u32 = 4 * 1024 * 1024;
pub const OVERTURE: &str = "OVERTURE";
pub const DEFAULT_OVERTURE_MB: u32 = 64;

/// Magics of other Sigil files (seals, Tomes, lists, keys, pieces) none of which is within one
/// byte of [`WORK_MAGIC`].
const OTHER_MAGICS: [[u8; 4]; 12] = [
    *b"SGIL", *b"SGDR", *b"SIGG", *b"ATLS", *b"SGAT", *b"SGMT", *b"SGPC", *b"SGFT", *b"SGIP",
    *b"SGTO", *b"SGKP",
    *b"SGKW",
    // Combined repair starts with the Tome magic (`SGDR`), already listed above.
    // `is_work_pack` still counts one, via `wraps_pack`, before this list is used.
];

pub fn is_work_pack(path: &Path) -> bool {
    let mut mag = [0u8; 4];
    match File::open(path).and_then(|mut f| f.read_exact(&mut mag)) {
        // A version-3 pack whose first bytes are damaged is still one when its group repair
        // section rebuilds them.
        // Another Sigil file's own magic is two or more bytes away from the pack magic, so
        // it is that file, not a pack with a damaged head: skip the section lookup.
        // A combined-repair file wrapping a pack is one too (found by its head copies even
        // when its first bytes are damaged). When its head is refused (a newer layout, or
        // copies that disagree) it still counts as one, so the pack readers run and show
        // that refusal rather than the classic reader calling the file damaged.
        Ok(()) => {
            mag == WORK_MAGIC
                || crate::combined::wraps_pack(path).unwrap_or(true)
                || (!OTHER_MAGICS.contains(&mag) && crate::group_repair::repaired_is_pack(path))
        }
        Err(_) => false,
    }
}

/// New encrypted packs hide the name and total on the outside (v3 private label).
fn encrypting(pass: Option<&str>, recipients: &[PublicIdentity]) -> bool {
    pass.is_some_and(|p| !p.is_empty()) || !recipients.is_empty()
}

/// Name a chunk star carries (inside its ciphertext when encrypted): the whole
/// name on an encrypted pack's first star, `name.NNNN` otherwise.
fn star_name(name: &str, i: usize, enc: bool) -> String {
    if enc && i == 0 {
        name.to_string()
    } else {
        format!("{name}.{i:04}")
    }
}

/// Private-label options for chunk star `i`: the first star of an encrypted pack
/// records the pack's real total inside its ciphertext.
fn star_opts(i: usize, enc: bool, total: u64) -> crate::privacy::SealOpts {
    crate::privacy::SealOpts {
        group_total: if enc && i == 0 { total } else { 0 },
        ..Default::default()
    }
}

/// Outer head for a new pack: an encrypted pack shows no name and no total.
fn outer_head(name: &str, orig: u64, enc: bool) -> (String, u64) {
    if enc {
        (String::new(), 0)
    } else {
        (name.to_string(), orig)
    }
}

/// The pack's outer head hides its total (v3 encrypted pack).
pub fn total_hidden(head: &WorkHead) -> bool {
    head.orig_total == 0 && head.stars > 0
}

/// Per-star length to index with when the star's own label hides its size:
/// the chunk size (exact for every fixed-chunk star but the last).
fn star_len_for(h: &crate::Header, head_chunk: u32, remain: u64, hidden: bool) -> u32 {
    if h.private_label() {
        if hidden {
            head_chunk
        } else {
            remain.min(head_chunk as u64) as u32
        }
    } else {
        h.orig_len.min(if hidden { u64::MAX } else { remain }) as u32
    }
}

/// A chunk star matches its SGFC facet: the label's keyed fingerprint for a v3
/// star, the SHA-256 of the opened bytes for older stars.
fn facet_ok(star: &[u8], plain: &[u8], facet: &[u8; 32]) -> Result<bool> {
    let (h, _, _) = crate::locate_header(star)?;
    Ok(if h.private_label() {
        h.digest == *facet
    } else {
        crate::sha256(plain) == *facet
    })
}

/// Expected total after opening every star: the head's, or (hidden) the one
/// recorded inside the first star.
fn expect_total(head: &WorkHead, star0: Option<&crate::privacy::SealMeta>) -> Result<u64> {
    if !total_hidden(head) {
        return Ok(head.orig_total);
    }
    star0.map(|m| m.group_total).ok_or_else(|| {
        crate::Error::Msg("the total size is hidden and the first part is unreadable".into())
    })
}

pub struct WorkHead {
    pub version: u8,
    pub chunk_size: u32,
    pub orig_total: u64,
    pub name: String,
    pub stars: u32,
    pub overture: u32,
}

/// Part size for `seal --even-chunks`: the number of parts stays what `chunk` gives
/// (`ceil(size / chunk)`), but the file is split into parts of equal size (the last one
/// at most `parts - 1` bytes shorter), so no part is a small remainder. Never larger
/// than `chunk`. A file of one part or less, or a zero `chunk`, keeps `chunk`.
pub fn even_chunk(size: u64, chunk: u32) -> u32 {
    let c = u64::from(chunk);
    if c == 0 || size <= c {
        return chunk;
    }
    let parts = size.div_ceil(c);
    u32::try_from(size.div_ceil(parts)).map_or(chunk, |e| e.min(chunk))
}

pub fn choose_overture(stars: u32, orig: u64, chunk: u32, overture_mb: u32) -> u32 {
    if stars == 0 {
        return 0;
    }
    if overture_mb == 0 {
        return stars;
    }
    let want = (overture_mb as u64).saturating_mul(1024 * 1024).min(orig);
    let n = want.div_ceil(chunk.max(1) as u64).max(1) as u32;
    n.min(stars)
}

/// Parse an SGWK head (version 1 or 2) from the start of `r`.
pub(crate) fn read_head<R: Read>(r: &mut R) -> Result<WorkHead> {
    let mut mag = [0u8; 4];
    r.read_exact(&mut mag)
        .map_err(|e| crate::Error::Msg(e.to_string()))?;
    if mag != WORK_MAGIC {
        return Err(crate::Error::Msg("not a work pack (SGWK)".into()));
    }
    let mut one = [0u8; 1];
    r.read_exact(&mut one)
        .map_err(|e| crate::Error::Msg(e.to_string()))?;
    if !(1..=3).contains(&one[0]) {
        return Err(crate::Error::Msg(format!(
            "unknown work version {}",
            one[0]
        )));
    }
    let ver = one[0];
    let mut buf4 = [0u8; 4];
    r.read_exact(&mut buf4)
        .map_err(|e| crate::Error::Msg(e.to_string()))?;
    let chunk_size = u32::from_le_bytes(buf4);
    let mut buf8 = [0u8; 8];
    r.read_exact(&mut buf8)
        .map_err(|e| crate::Error::Msg(e.to_string()))?;
    let orig_total = u64::from_le_bytes(buf8);
    r.read_exact(&mut one)
        .map_err(|e| crate::Error::Msg(e.to_string()))?;
    let mut name = vec![0u8; one[0] as usize];
    if !name.is_empty() {
        r.read_exact(&mut name)
            .map_err(|e| crate::Error::Msg(e.to_string()))?;
    }
    r.read_exact(&mut buf4)
        .map_err(|e| crate::Error::Msg(e.to_string()))?;
    let stars = u32::from_le_bytes(buf4);
    let overture = if ver >= 2 {
        r.read_exact(&mut buf4)
            .map_err(|e| crate::Error::Msg(e.to_string()))?;
        u32::from_le_bytes(buf4).min(stars).max(1)
    } else {
        choose_overture(stars, orig_total, chunk_size, DEFAULT_OVERTURE_MB)
    };
    Ok(WorkHead {
        version: ver,
        chunk_size,
        orig_total,
        name: String::from_utf8_lossy(&name).into_owned(),
        stars,
        overture,
    })
}

/// Inscribe any size: one .sg1 if it fits in one chunk, else an SGWK pack.
/// When `cdc` is set, FastCDC picks variable star boundaries (opt-in).
// Justification: each parameter is an independent user-facing seal option threaded
// straight from the CLI (mode, passphrase, covenant, geas, chunking, wards, recipients...).
// Bundling them into an options struct is a public-API refactor tracked separately;
// this PR keeps signatures stable.
#[allow(clippy::too_many_arguments)]
pub fn inscribe_path(
    input: &Path,
    output: &Path,
    mode: Mode,
    pass: Option<&str>,
    covenant: &str,
    geas: &[[u8; 32]],
    chunk: u32,
    shards: Option<u8>,
    piece_bytes: u32,
    overture_mb: u32,
    cdc: Option<CdcProfile>,
) -> Result<(u64, u32, bool)> {
    inscribe_path_to(
        input,
        output,
        mode,
        pass,
        covenant,
        geas,
        chunk,
        shards,
        piece_bytes,
        overture_mb,
        cdc,
        &[],
    )
}

/// Like `inscribe_path`, with optional encrypt-to recipients on every star.
// Justification: each parameter is an independent user-facing seal option threaded
// straight from the CLI (mode, passphrase, covenant, geas, chunking, wards, recipients...).
// Bundling them into an options struct is a public-API refactor tracked separately;
// this PR keeps signatures stable.
#[allow(clippy::too_many_arguments)]
pub fn inscribe_path_to(
    input: &Path,
    output: &Path,
    mode: Mode,
    pass: Option<&str>,
    covenant: &str,
    geas: &[[u8; 32]],
    chunk: u32,
    shards: Option<u8>,
    piece_bytes: u32,
    overture_mb: u32,
    cdc: Option<CdcProfile>,
    recipients: &[PublicIdentity],
) -> Result<(u64, u32, bool)> {
    crate::refuse_empty_seal_pass(pass)?;
    let meta = std::fs::metadata(input).map_err(|e| crate::Error::Msg(e.to_string()))?;
    let orig = meta.len();
    let piece_bytes = if piece_bytes == 0 {
        DEFAULT_PIECE
    } else {
        piece_bytes
    };
    let name = input
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file")
        .to_string();

    let ranges: Vec<ChunkRange> = if let Some(profile) = cdc {
        let data = std::fs::read(input).map_err(|e| crate::Error::Msg(e.to_string()))?;
        let r = cdc::chunk_ranges(&data, profile);
        // Drop the full buffer; re-read per star below for large files would be better,
        // but we already hold `data` — seal from slices of it.
        return inscribe_ranges(
            &data,
            &name,
            output,
            mode,
            pass,
            covenant,
            geas,
            shards,
            piece_bytes,
            overture_mb,
            &r,
            profile.max as u32,
            recipients,
        );
    } else {
        let chunk = chunk.max(64 * 1024);
        if orig <= chunk as u64 {
            // One classic seal, written a window at a time (same bytes as `seal_kn_to`).
            let n = crate::seal_file_classic(
                input,
                output,
                mode,
                pass,
                &name,
                covenant,
                geas,
                shards,
                piece_bytes,
                &*crate::mds::default_backend(),
                recipients,
                &crate::privacy::SealOpts::default(),
            )?;
            return Ok((n, 1, false));
        }
        let mut r = Vec::new();
        let mut off = 0u64;
        while off < orig {
            let n = (orig - off).min(chunk as u64) as usize;
            r.push(ChunkRange {
                offset: off as usize,
                length: n,
            });
            off += n as u64;
        }
        r
    };

    write_fixed_pack(
        input,
        output,
        orig,
        &name,
        &ranges,
        chunk,
        mode,
        pass,
        covenant,
        geas,
        shards,
        piece_bytes,
        overture_mb,
        recipients,
        None,
    )
}

/// How a single-file pack spends its repair share across the whole file instead of inside
/// each part.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Spread {
    /// Pack head version 3 with a group repair section (`group_repair`).
    CrossChunk(crate::group_repair::GroupMode),
    /// A version-2 pack wrapped in the combined repair layout (`combined`).
    Combined(crate::group_repair::GroupMode),
    /// Combined repair for a Tome body, encoded with bounded memory.
    FolderCombined(crate::group_repair::GroupMode),
}

/// Seal `input` (larger than `chunk`) as a version-3 large-file pack with group repair:
/// parts carry no repair pieces of their own and a group repair section spends the same
/// share of bytes across the whole pack (see `group_repair`). `mode` is Reflection or Seal.
// Justification: same independent seal options as `inscribe_path_to`.
#[allow(clippy::too_many_arguments)]
pub fn inscribe_path_group_to(
    input: &Path,
    output: &Path,
    mode: Mode,
    pass: Option<&str>,
    covenant: &str,
    geas: &[[u8; 32]],
    chunk: u32,
    overture_mb: u32,
    recipients: &[PublicIdentity],
) -> Result<(u64, u32, bool)> {
    let gm = spread_mode(mode, "--cross-chunk-repair")?;
    let orig = std::fs::metadata(input)
        .map_err(|e| crate::Error::Msg(e.to_string()))?
        .len();
    if orig <= chunk.max(64 * 1024) as u64 {
        return Err(crate::Error::Msg(
            "--cross-chunk-repair needs a file larger than one part (--chunk); seal this file without it".into(),
        ));
    }
    inscribe_spread_to(
        input,
        output,
        Spread::CrossChunk(gm),
        pass,
        covenant,
        geas,
        chunk,
        overture_mb,
        recipients,
    )
}

/// Seal a Tome's inner list as its body, under the fixed name `folder.sgdr` instead of the
/// scratch file's name. `combined` selects the combined-repair layout.
// Justification: same independent seal options as `inscribe_path_to`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn inscribe_folder_body(
    input: &Path,
    output: &Path,
    mode: Mode,
    pass: Option<&str>,
    covenant: &str,
    geas: &[[u8; 32]],
    chunk: u32,
    recipients: &[PublicIdentity],
    combined: bool,
) -> Result<()> {
    const NAME: &str = "folder.sgdr";
    if combined {
        let gm = spread_mode(mode, "--combined-repair")?;
        return inscribe_spread_named(
            input,
            output,
            NAME,
            Spread::FolderCombined(gm),
            pass,
            covenant,
            geas,
            chunk,
            DEFAULT_OVERTURE_MB,
            recipients,
        )
        .map(|_| ());
    }
    crate::refuse_empty_seal_pass(pass)?;
    let orig = std::fs::metadata(input)
        .map_err(|e| crate::Error::Msg(e.to_string()))?
        .len();
    let chunk = chunk.max(64 * 1024);
    let mut ranges = Vec::new();
    let mut off = 0u64;
    while off < orig {
        let n = (orig - off).min(u64::from(chunk)) as usize;
        ranges.push(ChunkRange {
            offset: off as usize,
            length: n,
        });
        off += n as u64;
    }
    write_fixed_pack(
        input,
        output,
        orig,
        NAME,
        &ranges,
        chunk,
        mode,
        pass,
        covenant,
        geas,
        None,
        DEFAULT_PIECE,
        DEFAULT_OVERTURE_MB,
        recipients,
        None,
    )
    .map(|_| ())
}

/// Seal `input` (any size) as a large-file pack whose parts carry no repair pieces, wrapped
/// in the combined repair layout (inner per-block code under a long outer code, see
/// `combined`) at the stored size the default layout would use. `mode` is Reflection or
/// Seal.
// Justification: same independent seal options as `inscribe_path_to`.
#[allow(clippy::too_many_arguments)]
pub fn inscribe_path_combined_to(
    input: &Path,
    output: &Path,
    mode: Mode,
    pass: Option<&str>,
    covenant: &str,
    geas: &[[u8; 32]],
    chunk: u32,
    overture_mb: u32,
    recipients: &[PublicIdentity],
) -> Result<(u64, u32, bool)> {
    let gm = spread_mode(mode, "--combined-repair")?;
    inscribe_spread_to(
        input,
        output,
        Spread::Combined(gm),
        pass,
        covenant,
        geas,
        chunk,
        overture_mb,
        recipients,
    )
}

fn spread_mode(mode: Mode, flag: &str) -> Result<crate::group_repair::GroupMode> {
    match mode {
        Mode::Reflection => Ok(crate::group_repair::GroupMode::Reflection),
        Mode::Seal => Ok(crate::group_repair::GroupMode::Seal),
        Mode::Glyph => Err(crate::Error::Msg(format!(
            "{flag} needs --mode reflection or seal (Glyph has no repair data to spread)"
        ))),
    }
}

// Justification: same independent seal options as `inscribe_path_to`.
#[allow(clippy::too_many_arguments)]
fn inscribe_spread_to(
    input: &Path,
    output: &Path,
    spread: Spread,
    pass: Option<&str>,
    covenant: &str,
    geas: &[[u8; 32]],
    chunk: u32,
    overture_mb: u32,
    recipients: &[PublicIdentity],
) -> Result<(u64, u32, bool)> {
    let name = input
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file")
        .to_string();
    inscribe_spread_named(
        input,
        output,
        &name,
        spread,
        pass,
        covenant,
        geas,
        chunk,
        overture_mb,
        recipients,
    )
}

// Justification: same independent seal options as inscribe_path_to.
#[allow(clippy::too_many_arguments)]
fn inscribe_spread_named(
    input: &Path,
    output: &Path,
    name: &str,
    spread: Spread,
    pass: Option<&str>,
    covenant: &str,
    geas: &[[u8; 32]],
    chunk: u32,
    overture_mb: u32,
    recipients: &[PublicIdentity],
) -> Result<(u64, u32, bool)> {
    crate::refuse_empty_seal_pass(pass)?;
    let orig = std::fs::metadata(input)
        .map_err(|e| crate::Error::Msg(e.to_string()))?
        .len();
    let chunk = chunk.max(64 * 1024);
    let name = name.to_string();
    let mut ranges = Vec::new();
    let mut off = 0u64;
    while off < orig {
        let n = (orig - off).min(chunk as u64) as usize;
        ranges.push(ChunkRange {
            offset: off as usize,
            length: n,
        });
        off += n as u64;
    }
    write_fixed_pack(
        input,
        output,
        orig,
        &name,
        &ranges,
        chunk,
        Mode::Glyph,
        pass,
        covenant,
        geas,
        None,
        DEFAULT_PIECE,
        overture_mb,
        recipients,
        Some(spread),
    )
}

/// A lower bound on the bytes the repair pieces of one part would take in the default
/// layout: the part sealed with `gm`'s mode has the same payload as the repair-free part
/// `h` (whose `k` data pieces of `shard_len` bytes hold at least `k·(shard_len−1)+1` payload
/// bytes), split over `choose_kn` pieces instead.
fn default_repair_bytes(
    gm: crate::group_repair::GroupMode,
    h: &crate::Header,
    plain_len: u64,
    piece_bytes: u32,
) -> u64 {
    let mode = match gm {
        crate::group_repair::GroupMode::Reflection => Mode::Reflection,
        crate::group_repair::GroupMode::Seal => Mode::Seal,
    };
    let (kt, nt) = crate::choose_kn(mode, plain_len, piece_bytes, None);
    let (k, n, s) = (u64::from(h.k), u64::from(h.n), u64::from(h.shard_len));
    if k == 0 || kt == 0 || s == 0 {
        return 0;
    }
    let payload_min = k * (s - 1) + 1;
    let st = payload_min.div_ceil(kt as u64);
    (nt as u64 * st).saturating_sub(n * s)
}

/// The exact stored size of the file the default layout would write for the same input and
/// seal options, so the combined layout can be fitted to never exceed it.
///
/// A file that fits in one chunk is a single classic seal (no pack framing); a larger one is
/// a pack: head, then per part an 8-byte length, the seal and a guard, then the facet list.
/// The seal length of a part depends only on the part's payload, so it is measured by sealing
/// the part once more in the default mode, and reused for parts whose repair-free seal has
/// the same length (the key below).
struct DefaultSize {
    mode: Mode,
    single: bool,
    guard_len: u64,
    total: u64,
    seen: std::collections::HashMap<(usize, usize, bool), usize>,
}

impl DefaultSize {
    fn new(gm: crate::group_repair::GroupMode, stars: usize, head_bytes: &[u8]) -> Self {
        let mode = match gm {
            crate::group_repair::GroupMode::Reflection => Mode::Reflection,
            crate::group_repair::GroupMode::Seal => Mode::Seal,
        };
        let single = stars <= 1;
        // The guard's length depends only on the head's length.
        let guard_len = packhead::guard_bytes(0, 0, 0, &[0u8; 16], head_bytes).len() as u64;
        Self {
            mode,
            single,
            guard_len,
            total: if single { 0 } else { head_bytes.len() as u64 },
            seen: std::collections::HashMap::new(),
        }
    }

    /// Account for part `i` (`part` bytes) whose repair-free seal is `glyph_len` bytes long.
    // Justification: the same independent seal options as `write_fixed_pack`.
    #[allow(clippy::too_many_arguments)]
    fn add_part(
        &mut self,
        i: usize,
        part: &[u8],
        glyph_len: usize,
        name: &str,
        orig: u64,
        pass: Option<&str>,
        covenant: &str,
        geas: &[[u8; 32]],
        piece_bytes: u32,
        recipients: &[PublicIdentity],
    ) -> Result<()> {
        let enc = encrypting(pass, recipients);
        let (seal_name, opts) = if self.single {
            // `seal_file_classic`: the plain name, no group total.
            (name.to_string(), crate::privacy::SealOpts::default())
        } else {
            (star_name(name, i, enc), star_opts(i, enc, orig))
        };
        let key = (glyph_len, seal_name.len(), opts.group_total != 0);
        let len = match self.seen.get(&key) {
            Some(&l) => l,
            None => {
                let l = crate::seal_kn_to_opts(
                    part,
                    self.mode,
                    pass,
                    &seal_name,
                    false,
                    covenant,
                    geas,
                    None,
                    piece_bytes,
                    recipients,
                    &opts,
                )?
                .len();
                self.seen.insert(key, l);
                l
            }
        };
        self.total = self.total.saturating_add(len as u64);
        if !self.single {
            self.total = self.total.saturating_add(8 + self.guard_len);
        }
        Ok(())
    }

    /// The stored size of the whole default-layout file once `stars` parts are added.
    fn finish(&self, stars: usize) -> u64 {
        if self.single {
            self.total
        } else {
            self.total.saturating_add(8 + 32 * stars as u64)
        }
    }
}

/// The fixed-chunk pack writer: streams `input` one part at a time. With `group` set the
/// head says version 3 and a group repair section is appended before the file is put in
/// place.
// Justification: same independent seal options as `inscribe_path_to`.
#[allow(clippy::too_many_arguments)]
fn write_fixed_pack(
    input: &Path,
    output: &Path,
    orig: u64,
    name: &str,
    ranges: &[ChunkRange],
    chunk: u32,
    mode: Mode,
    pass: Option<&str>,
    covenant: &str,
    geas: &[[u8; 32]],
    shards: Option<u8>,
    piece_bytes: u32,
    overture_mb: u32,
    recipients: &[PublicIdentity],
    spread: Option<Spread>,
) -> Result<(u64, u32, bool)> {
    let chunk = chunk.max(64 * 1024);
    let stars = ranges.len() as u32;
    let overture = choose_overture(stars, orig, chunk, overture_mb);
    let mut reader =
        BufReader::new(File::open(input).map_err(|e| crate::Error::Msg(e.to_string()))?);
    let enc = encrypting(pass, recipients);
    let (outer_name, outer_total) = outer_head(name, orig, enc);
    let head_bytes = packhead::head_to_bytes(&WorkHead {
        version: if matches!(spread, Some(Spread::CrossChunk(_))) {
            3
        } else {
            2
        },
        chunk_size: chunk,
        orig_total: outer_total,
        name: outer_name,
        stars,
        overture,
    });
    let (part, mut writer) = open_part(output)?;
    writer
        .write_all(&head_bytes)
        .map_err(|e| crate::Error::Msg(e.to_string()))?;
    let mut pos = head_bytes.len() as u64;
    let pack_id = packhead::new_pack_id()?;
    let mut buf = vec![0u8; chunk as usize];
    let mut facets = Vec::new();
    // Bytes the default layout would spend on per-part repair pieces (a lower bound), the
    // budget of the cross-chunk group repair section.
    let mut budget = 0u64;
    // The exact stored size of the default layout, the target of the combined layout.
    let mut default_size = match spread {
        Some(Spread::Combined(gm) | Spread::FolderCombined(gm)) => {
            Some(DefaultSize::new(gm, ranges.len(), &head_bytes))
        }
        _ => None,
    };
    for (i, range) in ranges.iter().enumerate() {
        let n = range.length;
        reader
            .read_exact(&mut buf[..n])
            .map_err(|e| crate::Error::Msg(e.to_string()))?;
        let sealed = crate::seal_kn_to_opts(
            &buf[..n],
            mode,
            pass,
            &star_name(name, i, enc),
            false,
            covenant,
            geas,
            shards,
            piece_bytes,
            recipients,
            &star_opts(i, enc, orig),
        )?;
        pos = write_star(&mut writer, pos, i as u32, &sealed, &head_bytes, &pack_id)?;
        if let Some(ds) = default_size.as_mut() {
            ds.add_part(
                i,
                &buf[..n],
                sealed.len(),
                name,
                orig,
                pass,
                covenant,
                geas,
                piece_bytes,
                recipients,
            )?;
        }
        if let Ok((h, _, _)) = crate::locate_header(&sealed) {
            if let Some(Spread::CrossChunk(gm)) = spread {
                budget = budget.saturating_add(default_repair_bytes(gm, &h, n as u64, piece_bytes));
            }
            facets.push(h.digest);
        } else {
            facets.push([0u8; 32]);
        }
    }
    writer
        .write_all(b"SGFC")
        .map_err(|e| crate::Error::Msg(e.to_string()))?;
    writer
        .write_all(&(facets.len() as u32).to_le_bytes())
        .map_err(|e| crate::Error::Msg(e.to_string()))?;
    for d in &facets {
        writer
            .write_all(d)
            .map_err(|e| crate::Error::Msg(e.to_string()))?;
    }
    if spread.is_some() {
        writer
            .flush()
            .map_err(|e| crate::Error::Msg(e.to_string()))?;
    }
    let data_len = || -> Result<u64> {
        Ok(std::fs::metadata(&part.0)
            .map_err(|e| crate::Error::Msg(e.to_string()))?
            .len())
    };
    match spread {
        Some(Spread::CrossChunk(gm)) => {
            let pc = crate::group_repair::fit_parity(gm, data_len()?, budget)?;
            crate::group_repair::append_section(&part.0, gm, pc, pack_id)?;
        }
        Some(Spread::Combined(gm) | Spread::FolderCombined(gm)) => {
            let target = match &default_size {
                Some(d) => d.finish(ranges.len()),
                None => data_len()?,
            };
            let wrapped =
                crate::folder::Scratch(crate::folder::scratch_beside(output, "sgcb-part"));
            let mode = match gm {
                crate::group_repair::GroupMode::Reflection => Mode::Reflection,
                crate::group_repair::GroupMode::Seal => Mode::Seal,
            };
            if matches!(spread, Some(Spread::FolderCombined(_))) {
                crate::combined::wrap_folder_file(
                    &part.0,
                    &wrapped.0,
                    crate::combined::DEFAULT_T,
                    target,
                    Some(mode),
                )?;
            } else {
                crate::combined::wrap_file(
                    &part.0,
                    &wrapped.0,
                    crate::combined::DEFAULT_T,
                    target,
                    Some(mode),
                )?;
            }
            drop(writer);
            std::fs::rename(&wrapped.0, output).map_err(|e| crate::Error::Msg(e.to_string()))?;
            return Ok((orig, stars, true));
        }
        None => {}
    }
    finish_part(part, writer, output)?;
    Ok((orig, stars, true))
}

/// A new hidden part file beside `output` (never an existing path or link), so a pack that
/// fails part way (a read error, a refused star, a failing random source) leaves nothing
/// at `output`. The part is removed when the returned guard drops, unless
/// [`finish_part`] has renamed it into place.
pub(crate) fn open_part(output: &Path) -> Result<(crate::folder::Scratch, BufWriter<File>)> {
    let part = crate::folder::Scratch(crate::folder::scratch_beside(output, "sgwk-part"));
    let f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&part.0)
        .map_err(|e| crate::Error::Msg(format!("{}: {e}", part.0.display())))?;
    Ok((part, BufWriter::new(f)))
}

/// Flush the part file from [`open_part`] and rename it to `output`.
pub(crate) fn finish_part(
    part: crate::folder::Scratch,
    writer: BufWriter<File>,
    output: &Path,
) -> Result<()> {
    let f = writer
        .into_inner()
        .map_err(|e| crate::Error::Msg(e.error().to_string()))?;
    drop(f);
    std::fs::rename(&part.0, output).map_err(|e| crate::Error::Msg(e.to_string()))?;
    drop(part);
    Ok(())
}

/// The SGFC facet list for `facets`.
fn facet_trailer(facets: &[[u8; 32]]) -> Vec<u8> {
    let mut t = Vec::with_capacity(8 + 32 * facets.len());
    t.extend_from_slice(b"SGFC");
    t.extend_from_slice(&(facets.len() as u32).to_le_bytes());
    for d in facets {
        t.extend_from_slice(d);
    }
    t
}

/// Write star `index` at file offset `pos`: its 8-byte length, its seal, then a
/// pack-head guard (copy of the head + index + offset, see `packhead`). Returns
/// the offset after it.
fn write_star<W: Write>(
    w: &mut W,
    pos: u64,
    index: u32,
    sealed: &[u8],
    head_bytes: &[u8],
    pack_id: &[u8; 16],
) -> Result<u64> {
    let io = |e: std::io::Error| crate::Error::Msg(e.to_string());
    let guard = packhead::guard_bytes(index, pos, sealed.len() as u64, pack_id, head_bytes);
    let len = (sealed.len() + guard.len()) as u64;
    w.write_all(&len.to_le_bytes()).map_err(io)?;
    w.write_all(sealed).map_err(io)?;
    w.write_all(&guard).map_err(io)?;
    Ok(pos + 8 + len)
}

// Justification: each parameter is an independent user-facing seal option threaded
// straight from the CLI (mode, passphrase, covenant, geas, chunking, wards, recipients...).
// Bundling them into an options struct is a public-API refactor tracked separately;
// this PR keeps signatures stable.
#[allow(clippy::too_many_arguments)]
fn inscribe_ranges(
    data: &[u8],
    name: &str,
    output: &Path,
    mode: Mode,
    pass: Option<&str>,
    covenant: &str,
    geas: &[[u8; 32]],
    shards: Option<u8>,
    piece_bytes: u32,
    overture_mb: u32,
    ranges: &[ChunkRange],
    header_chunk: u32,
    recipients: &[PublicIdentity],
) -> Result<(u64, u32, bool)> {
    let orig = data.len() as u64;
    if ranges.len() <= 1 {
        let slice = if ranges.is_empty() {
            data
        } else {
            &data[ranges[0].offset..ranges[0].end()]
        };
        let out = seal_kn_to(
            slice,
            mode,
            pass,
            name,
            false,
            covenant,
            geas,
            shards,
            piece_bytes,
            recipients,
        )?;
        std::fs::write(output, out).map_err(|e| crate::Error::Msg(e.to_string()))?;
        return Ok((orig, 1, false));
    }
    let stars = ranges.len() as u32;
    let chunk = header_chunk.max(64 * 1024);
    let overture = choose_overture(stars, orig, chunk, overture_mb);
    let enc = encrypting(pass, recipients);
    let (outer_name, outer_total) = outer_head(name, orig, enc);
    let head_bytes = packhead::head_to_bytes(&WorkHead {
        version: 2,
        chunk_size: chunk,
        orig_total: outer_total,
        name: outer_name,
        stars,
        overture,
    });
    let (part, mut writer) = open_part(output)?;
    writer
        .write_all(&head_bytes)
        .map_err(|e| crate::Error::Msg(e.to_string()))?;
    let mut pos = head_bytes.len() as u64;
    let pack_id = packhead::new_pack_id()?;
    let mut facets = Vec::new();
    for (i, range) in ranges.iter().enumerate() {
        let slice = &data[range.offset..range.end()];
        let sealed = crate::seal_kn_to_opts(
            slice,
            mode,
            pass,
            &star_name(name, i, enc),
            false,
            covenant,
            geas,
            shards,
            piece_bytes,
            recipients,
            &star_opts(i, enc, orig),
        )?;
        pos = write_star(&mut writer, pos, i as u32, &sealed, &head_bytes, &pack_id)?;
        if let Ok((h, _, _)) = crate::locate_header(&sealed) {
            facets.push(h.digest);
        } else {
            facets.push([0u8; 32]);
        }
    }
    writer
        .write_all(b"SGFC")
        .map_err(|e| crate::Error::Msg(e.to_string()))?;
    writer
        .write_all(&(facets.len() as u32).to_le_bytes())
        .map_err(|e| crate::Error::Msg(e.to_string()))?;
    for d in &facets {
        writer
            .write_all(d)
            .map_err(|e| crate::Error::Msg(e.to_string()))?;
    }
    finish_part(part, writer, output)?;
    Ok((orig, stars, true))
}

pub struct Facet {
    pub index: u32,
    pub orig_off: u64,
    pub orig_len: u32,
    pub digest: [u8; 32],
}

/// Chunk true names from the SGFC trailer, or by walking stars.
pub fn read_facet_digests(input: &Path) -> Result<Vec<[u8; 32]>> {
    let mut f = packhead::PackReader::open(input)?;
    let len = f.len();
    let head = read_head(&mut f)?;
    let n = head.stars as u64;
    let trailer = 4 + 4 + 32 * n;
    if len >= trailer && f.seek(SeekFrom::End(-(trailer as i64))).is_ok() {
        let mut mag = [0u8; 4];
        if f.read_exact(&mut mag).is_ok() && mag == *b"SGFC" {
            let mut nb = [0u8; 4];
            if f.read_exact(&mut nb).is_ok() {
                let cnt = u32::from_le_bytes(nb);
                if cnt == head.stars {
                    let mut out = Vec::with_capacity(cnt as usize);
                    let mut ok = true;
                    for _ in 0..cnt {
                        let mut d = [0u8; 32];
                        if f.read_exact(&mut d).is_err() {
                            ok = false;
                            break;
                        }
                        out.push(d);
                    }
                    if ok {
                        return Ok(out);
                    }
                }
            }
        }
    }
    Ok(scry_facets(input)?.into_iter().map(|f| f.digest).collect())
}

/// Bao-style slice list: each work-pack star is a checkable 4 MiB facet.
pub fn scry_facets(input: &Path) -> Result<Vec<Facet>> {
    let file = packhead::PackReader::open(input)?;
    let file_len = file.len();
    let mut reader = BufReader::new(file);
    let head = read_head(&mut reader)?;
    let mut out = Vec::new();
    let mut remain = head.orig_total;
    let mut orig_off = 0u64;
    for i in 0..head.stars {
        crate::tty_progress::part(i + 1, head.stars);
        let mut lenb = [0u8; 8];
        reader
            .read_exact(&mut lenb)
            .map_err(|e| crate::Error::Msg(e.to_string()))?;
        let len_u64 = u64::from_le_bytes(lenb);
        if len_u64 > file_len {
            return Err(crate::Error::Msg(
                "a part length in the file is larger than the file itself".into(),
            ));
        }
        let len = len_u64 as usize;
        // Prefer a bounded header peek. Only read the rest of the star when the
        // front header (and its spare copies) cannot be parsed, so a spare
        // copy deeper in the star can still be found.
        let peek_n = len.min(crate::header::KEYSTONE_SPAN + 64);
        let mut star = vec![0u8; peek_n];
        reader
            .read_exact(&mut star)
            .map_err(|e| crate::Error::Msg(e.to_string()))?;
        let leftover = len - peek_n;
        let parsed = crate::locate_header(&star).ok();
        let (digest, orig_len) = if let Some((h, _, _)) = parsed {
            if leftover > 0
                && std::io::Seek::seek(&mut reader, SeekFrom::Current(leftover as i64)).is_err()
            {
                return Err(crate::Error::Msg(
                    "the file is cut short inside a part".into(),
                ));
            }
            (
                h.digest,
                star_len_for(&h, head.chunk_size, remain, total_hidden(&head)),
            )
        } else if leftover > 0 {
            star.resize(len, 0);
            reader
                .read_exact(&mut star[peek_n..])
                .map_err(|e| crate::Error::Msg(e.to_string()))?;
            match crate::locate_header(&star) {
                Ok((h, _, _)) => (
                    h.digest,
                    star_len_for(&h, head.chunk_size, remain, total_hidden(&head)),
                ),
                Err(_) => ([0u8; 32], remain.min(head.chunk_size as u64) as u32),
            }
        } else {
            ([0u8; 32], remain.min(head.chunk_size as u64) as u32)
        };
        out.push(Facet {
            index: i,
            orig_off,
            orig_len,
            digest,
        });
        orig_off += orig_len as u64;
        remain = remain.saturating_sub(orig_len as u64);
    }
    Ok(out)
}

#[derive(Clone)]
pub struct StarLoc {
    pub index: u32,
    pub file_off: u64,
    pub star_len: u64,
    pub orig_off: u64,
    pub orig_len: u32,
}

/// Locate every chunk star of a pack (stops quietly at a partly copied tail).
///
/// When the pack head does not parse, the head is rebuilt from the facet list
/// and the stars' own headers (see `packhead`); if that fails too, the original
/// error is returned.
pub fn index_pack(input: &Path) -> Result<(WorkHead, Vec<StarLoc>)> {
    let mut f = packhead::PackReader::open(input)?;
    let head = match read_head(&mut f) {
        Ok(h) => h,
        Err(e) => {
            return match packhead::layout_path(input) {
                Ok(l) => index_from_layout(input, l),
                Err(_) => Err(e),
            }
        }
    };
    let mut loc = Vec::new();
    let mut remain = head.orig_total;
    let mut orig_off = 0u64;
    for i in 0..head.stars {
        crate::tty_progress::part(i + 1, head.stars);
        let mut lenb = [0u8; 8];
        if f.read_exact(&mut lenb).is_err() {
            break;
        }
        let star_len = u64::from_le_bytes(lenb);
        if star_len < crate::header::HEADER_SIZE as u64 {
            break;
        }
        let file_off = match f.stream_position() {
            Ok(o) => o,
            Err(_) => break,
        };
        // Read enough of the star to parse the header (CDC lengths vary).
        let peek_n = (star_len as usize).min(crate::header::KEYSTONE_SPAN + 64);
        let mut peek = vec![0u8; peek_n];
        if f.read_exact(&mut peek).is_err() {
            break;
        }
        let orig_len = crate::locate_header(&peek)
            .map(|(h, _, _)| star_len_for(&h, head.chunk_size, remain, total_hidden(&head)))
            .unwrap_or(remain.min(head.chunk_size as u64) as u32);
        let leftover = star_len as i64 - peek_n as i64;
        if leftover > 0 && std::io::Seek::seek(&mut f, SeekFrom::Current(leftover)).is_err() {
            break;
        }
        loc.push(StarLoc {
            index: i,
            file_off,
            star_len,
            orig_off,
            orig_len,
        });
        orig_off += orig_len as u64;
        remain = remain.saturating_sub(orig_len as u64);
    }
    Ok((head, loc))
}

/// Like [`index_pack`], with exact offsets for a pack whose head hides its total
/// (v3 encrypted): opens the first star for the real total. Every star but the last
/// is then taken as `chunk_size` long (true for fixed chunking); readers that slice
/// by these offsets must check each opened star's length ([`StarLoc::orig_len`]).
/// A total that cannot be tiled that way (CDC packs) opens every star to measure it.
pub fn index_pack_keys(
    input: &Path,
    pass: Option<&str>,
    companions: &[Vec<u8>],
    identities: &[Identity],
) -> Result<(WorkHead, Vec<StarLoc>)> {
    let (mut head, mut locs) = index_pack(input)?;
    if !total_hidden(&head) || locs.is_empty() {
        return Ok((head, locs));
    }
    let total = payload_label_keys(input, pass, companions, identities)?
        .map(|(_, t)| t)
        .ok_or_else(|| crate::Error::Msg("this pack is locked: give its key".into()))?;
    let n = locs.len() as u64;
    let chunk = head.chunk_size as u64;
    let fixed_last = total.checked_sub((n - 1) * chunk);
    let lens: Vec<u64> = match fixed_last {
        Some(last) if last > 0 && last <= chunk => (0..n)
            .map(|i| if i + 1 == n { last } else { chunk })
            .collect(),
        _ => {
            let mut v = Vec::with_capacity(locs.len());
            for l in &locs {
                v.push(unseal_star_at_keys(input, l, pass, companions, identities)?.len() as u64);
            }
            v
        }
    };
    let mut off = 0u64;
    for (l, len) in locs.iter_mut().zip(lens) {
        l.orig_off = off;
        l.orig_len =
            u32::try_from(len).map_err(|_| crate::Error::Msg("a part is too large".into()))?;
        off += len;
    }
    head.orig_total = total;
    Ok((head, locs))
}

/// Result of a bounded header/label check of a large-file pack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackHeaderCheck {
    /// The part (1-based) found cut short, when the pack is cut but every part is
    /// still there (the same reading `unseal` and `mend` use). Whether it can be
    /// rebuilt needs the full check.
    pub cut_part: Option<u32>,
    /// Parts the pack head says it has.
    pub parts_declared: u32,
    /// Parts whose length frame was present in the file.
    pub parts_present: u32,
    /// 0-based parts whose header could not be parsed from a bounded peek.
    pub bad_headers: Vec<u32>,
    /// 0-based parts whose header digest does not match the facet list.
    pub mismatched: Vec<u32>,
}

/// Bounded header/label check of a large-file pack: the pack head, each part's
/// length and header, and the facet list when present. Never reads a part body;
/// if a header cannot be parsed from the front of the part, that part is reported
/// unreadable rather than scanning the body for a spare copy.
///
/// This is not a data verdict: piece checksums and the hash tree are not checked.
/// A lost pack head is reported as unreadable; it does not scan the file for a
/// spare copy of the head.
pub fn check_pack_headers(input: &Path) -> Result<PackHeaderCheck> {
    let mut c = check_pack_headers_walk(input)?;
    if c.parts_present < c.parts_declared {
        if let Some(p) = cut_part(input) {
            c.parts_present = c.parts_declared;
            c.cut_part = Some(p);
        }
    }
    Ok(c)
}

/// The part (1-based) [`packhead::resync_frames`] finds cut short, when it can
/// account for every part. A walk of the length frames only (one small read per
/// part); run only after a cheaper check already found the pack short.
fn cut_part(input: &Path) -> Option<u32> {
    let mut src = packhead::FileSrc::open(input).ok()?;
    let l = packhead::resync_frames(&mut src).ok()?;
    let &(i, _) = l.cut.first()?;
    u32::try_from(i + 1).ok()
}

/// Plain reason a pack that is cut short needs repair: where the cut is and which part
/// is short. `None` when the pack is not cut short. Walks the length frames only (one
/// small read per part), so call it only after a repair already found work to do.
pub(crate) fn cut_reason<S: Src>(src: &mut S) -> Option<String> {
    let l = packhead::resync_frames(src).ok()?;
    let (what, part) = l.cut_words()?;
    Some(format!("{what} ({part})"))
}

fn check_pack_headers_walk(input: &Path) -> Result<PackHeaderCheck> {
    let mut f = packhead::PackReader::open(input)?;
    let file_len = f.len();
    let head = read_head(&mut f)?;
    let mut present = 0u32;
    let mut bad_headers = Vec::new();
    let mut digests: Vec<[u8; 32]> = Vec::new();
    for i in 0..head.stars {
        crate::tty_progress::part(i + 1, head.stars);
        let mut lenb = [0u8; 8];
        if f.read_exact(&mut lenb).is_err() {
            break;
        }
        let star_len = u64::from_le_bytes(lenb);
        let pos = match f.stream_position() {
            Ok(o) => o,
            Err(_) => break,
        };
        if star_len < crate::header::HEADER_SIZE as u64 || pos.saturating_add(star_len) > file_len {
            break;
        }
        present += 1;
        let peek_n = (star_len as usize).min(crate::header::KEYSTONE_SPAN + 64);
        let mut peek = vec![0u8; peek_n];
        if f.read_exact(&mut peek).is_err() {
            bad_headers.push(i);
            break;
        }
        match crate::locate_header(&peek) {
            Ok((h, _, _)) => digests.push(h.digest),
            Err(_) => {
                bad_headers.push(i);
                digests.push([0u8; 32]);
            }
        }
        let leftover = star_len as i64 - peek_n as i64;
        if leftover > 0 && std::io::Seek::seek(&mut f, SeekFrom::Current(leftover)).is_err() {
            break;
        }
    }
    let mut mismatched = Vec::new();
    // Facet list at the end of the file, when present and well-formed.
    if present == head.stars {
        if let Ok(pos) = f.stream_position() {
            let rest = file_len.saturating_sub(pos);
            let want = 8u64 + 32 * u64::from(head.stars);
            if rest == want {
                let mut t = vec![0u8; rest as usize];
                if f.read_exact(&mut t).is_ok()
                    && t.starts_with(b"SGFC")
                    && t[4..8] == head.stars.to_le_bytes()
                {
                    for (i, d) in t[8..].as_chunks::<32>().0.iter().enumerate() {
                        if digests.get(i) != Some(d) && !bad_headers.contains(&(i as u32)) {
                            mismatched.push(i as u32);
                        }
                    }
                }
            }
        }
    }
    Ok(PackHeaderCheck {
        cut_part: None,
        parts_declared: head.stars,
        parts_present: present,
        bad_headers,
        mismatched,
    })
}

/// Result of [`check_pack_label`]: the pack head, the first part's label, and a
/// lower-bound size check. Later part headers are not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackLabelCheck {
    /// The part (1-based) found cut short when the size check failed but every
    /// part is still there (see [`PackHeaderCheck::cut_part`]).
    pub cut_part: Option<u32>,
    /// Parts the pack head declares.
    pub parts_declared: u32,
    /// The first part's header parsed from a bounded peek.
    pub first_header_ok: bool,
    /// The file is shorter than the declared parts can occupy (head + first
    /// part + a minimum size for each remaining part).
    pub truncated: bool,
}

/// Pack head, first part label, and a size lower bound. A few bounded reads;
/// never walks later parts and never reads a part body. This is the default
/// `scry` path for a large-file pack: walking every part header means a seek
/// past each body, which is tens of seconds on a multi-thousand-part pack
/// stored on a spinning disk.
///
/// This is not a headers-or-data verdict. Piece checksums, later part headers,
/// and the hash tree are not checked.
pub fn check_pack_label(input: &Path) -> Result<PackLabelCheck> {
    let mut c = check_pack_label_peek(input)?;
    if c.truncated {
        // Short: walk the length frames (one small read per part, only here) the
        // way `unseal` and `mend` do, so a cut they can still read is not called lost.
        if let Some(p) = cut_part(input) {
            c.truncated = false;
            c.cut_part = Some(p);
        }
    }
    Ok(c)
}

fn check_pack_label_peek(input: &Path) -> Result<PackLabelCheck> {
    let mut f = packhead::PackReader::open(input)?;
    let file_len = f.len();
    let head = read_head(&mut f)?;
    let head_len = f
        .stream_position()
        .map_err(|e| crate::Error::Msg(e.to_string()))?;
    let mut lenb = [0u8; 8];
    if f.read_exact(&mut lenb).is_err() {
        return Ok(PackLabelCheck {
            cut_part: None,
            parts_declared: head.stars,
            first_header_ok: false,
            truncated: true,
        });
    }
    let star_len = u64::from_le_bytes(lenb);
    let pos = f
        .stream_position()
        .map_err(|e| crate::Error::Msg(e.to_string()))?;
    if star_len < crate::header::HEADER_SIZE as u64 || pos.saturating_add(star_len) > file_len {
        return Ok(PackLabelCheck {
            cut_part: None,
            parts_declared: head.stars,
            first_header_ok: false,
            truncated: true,
        });
    }
    let peek_n = (star_len as usize).min(crate::header::KEYSTONE_SPAN + 64);
    let mut peek = vec![0u8; peek_n];
    if f.read_exact(&mut peek).is_err() {
        return Ok(PackLabelCheck {
            cut_part: None,
            parts_declared: head.stars,
            first_header_ok: false,
            truncated: true,
        });
    }
    let first_header_ok = crate::locate_header(&peek).is_ok();
    let after_first = pos.saturating_add(star_len);
    let rest_min =
        u64::from(head.stars.saturating_sub(1)) * (8 + crate::header::HEADER_SIZE as u64);
    let mut truncated = file_len < after_first.saturating_add(rest_min);
    if !truncated {
        // The lower bound above never fires on a real pack; three more small reads at
        // the end of the file tell a cut file from a whole one (no part body is read).
        if let Ok(mut src) = packhead::FileSrc::open(input) {
            truncated = packhead::short_of_written(&mut src, head_len, head.stars);
        }
    }
    Ok(PackLabelCheck {
        cut_part: None,
        parts_declared: head.stars,
        first_header_ok,
        truncated,
    })
}

/// [`scry_path`] without listing every part: the pack head line only, or the
/// ordinary first line of a single-file Sigil. For the default view, which does
/// not print this report.
pub fn scry_path_brief(input: &Path) -> Result<String> {
    let mut f = packhead::PackReader::open(input)?;
    let mut mag = [0u8; 4];
    f.read_exact(&mut mag)
        .map_err(|e| crate::Error::Msg(e.to_string()))?;
    if mag == WORK_MAGIC {
        drop(f);
        let mut reader = BufReader::new(packhead::PackReader::open(input)?);
        let head = read_head(&mut reader)?;
        return Ok(work_head_line(&head));
    }
    drop(f);
    scry_path(input)
}

/// Star locations from a (possibly rebuilt) layout.
fn index_from_layout(input: &Path, l: PackLayout) -> Result<(WorkHead, Vec<StarLoc>)> {
    let mut src = packhead::FileSrc::open(input)?;
    let mut loc = Vec::with_capacity(l.stars.len());
    let mut remain = l.head.orig_total;
    let mut orig_off = 0u64;
    for (i, &(file_off, star_len)) in l.stars.iter().enumerate() {
        let mut peek = vec![0u8; star_len.min(crate::header::KEYSTONE_SPAN as u64 + 64) as usize];
        src.read_at(file_off, &mut peek)?;
        let orig_len = crate::locate_header(&peek)
            .map(|(h, _, _)| star_len_for(&h, l.head.chunk_size, remain, total_hidden(&l.head)))
            .unwrap_or(remain.min(l.head.chunk_size as u64) as u32);
        loc.push(StarLoc {
            index: i as u32,
            file_off,
            star_len,
            orig_off,
            orig_len,
        });
        orig_off += orig_len as u64;
        remain = remain.saturating_sub(orig_len as u64);
    }
    Ok((l.head, loc))
}

pub fn unseal_star_at(
    input: &Path,
    loc: &StarLoc,
    pass: Option<&str>,
    companions: &[Vec<u8>],
) -> Result<Vec<u8>> {
    unseal_star_at_keys(input, loc, pass, companions, &[])
}

pub fn unseal_star_at_keys(
    input: &Path,
    loc: &StarLoc,
    pass: Option<&str>,
    companions: &[Vec<u8>],
    identities: &[Identity],
) -> Result<Vec<u8>> {
    let mut f = packhead::PackReader::open(input)?;
    std::io::Seek::seek(&mut f, SeekFrom::Start(loc.file_off))
        .map_err(|e| crate::Error::Msg(e.to_string()))?;
    let mut star = vec![0u8; loc.star_len as usize];
    f.read_exact(&mut star)
        .map_err(|e| crate::Error::Msg(e.to_string()))?;
    unseal_ex_keys(&star, pass, companions, identities)
}

pub fn unseal_range(
    input: &Path,
    output: &Path,
    pass: Option<&str>,
    companions: &[Vec<u8>],
    from_star: u32,
    to_star: u32,
) -> Result<(u64, u32)> {
    unseal_range_keys(input, output, pass, companions, from_star, to_star, &[])
}

pub fn unseal_range_keys(
    input: &Path,
    output: &Path,
    pass: Option<&str>,
    companions: &[Vec<u8>],
    from_star: u32,
    to_star: u32,
    identities: &[Identity],
) -> Result<(u64, u32)> {
    let (head, locs) = index_pack(input)?;
    if !locs
        .iter()
        .any(|l| l.index >= from_star && l.index <= to_star)
    {
        return Err(crate::Error::Msg(format!(
            "no slices in {from_star}..{to_star} (pack has 0..{})",
            head.stars.saturating_sub(1)
        )));
    }
    write_atomic(output, |writer| {
        let mut written = 0u64;
        let mut n = 0u32;
        for loc in &locs {
            if loc.index < from_star || loc.index > to_star {
                continue;
            }
            let plain = unseal_star_at_keys(input, loc, pass, companions, identities)?;
            writer
                .write_all(&plain)
                .map_err(|e| crate::Error::Msg(e.to_string()))?;
            written += plain.len() as u64;
            n += 1;
        }
        Ok((written, n))
    })
}

/// Write each star as its own .sg1 in a folder (for torrent/IPFS of large work).
// Justification: each parameter is an independent user-facing seal option threaded
// straight from the CLI (mode, passphrase, covenant, geas, chunking, wards, recipients...).
// Bundling them into an options struct is a public-API refactor tracked separately;
// this PR keeps signatures stable.
#[allow(clippy::too_many_arguments)]
pub fn inscribe_stars_dir(
    input: &Path,
    dir: &Path,
    mode: Mode,
    pass: Option<&str>,
    covenant: &str,
    geas: &[[u8; 32]],
    chunk: u32,
    shards: Option<u8>,
    piece_bytes: u32,
    overture_mb: u32,
    cdc: Option<CdcProfile>,
) -> Result<(u64, u32)> {
    inscribe_stars_dir_to(
        input,
        dir,
        mode,
        pass,
        covenant,
        geas,
        chunk,
        shards,
        piece_bytes,
        overture_mb,
        cdc,
        &[],
    )
}

/// Like `inscribe_stars_dir`, with optional encrypt-to recipients on every star.
// Justification: each parameter is an independent user-facing seal option threaded
// straight from the CLI (mode, passphrase, covenant, geas, chunking, wards, recipients...).
// Bundling them into an options struct is a public-API refactor tracked separately;
// this PR keeps signatures stable.
#[allow(clippy::too_many_arguments)]
pub fn inscribe_stars_dir_to(
    input: &Path,
    dir: &Path,
    mode: Mode,
    pass: Option<&str>,
    covenant: &str,
    geas: &[[u8; 32]],
    chunk: u32,
    shards: Option<u8>,
    piece_bytes: u32,
    overture_mb: u32,
    cdc: Option<CdcProfile>,
    recipients: &[PublicIdentity],
) -> Result<(u64, u32)> {
    crate::refuse_empty_seal_pass(pass)?;
    std::fs::create_dir_all(dir).map_err(|e| crate::Error::Msg(e.to_string()))?;
    let orig = std::fs::metadata(input)
        .map_err(|e| crate::Error::Msg(e.to_string()))?
        .len();
    let piece_bytes = if piece_bytes == 0 {
        DEFAULT_PIECE
    } else {
        piece_bytes
    };
    let name = input.file_name().and_then(|s| s.to_str()).unwrap_or("file");
    let enc = encrypting(pass, recipients);
    // An encrypted star folder's manifest shows no name or size (both are inside star 0).
    let (man_name, man_orig) = outer_head(name, orig, enc);
    if orig == 0 {
        let sealed = seal_kn_to(
            &[],
            mode,
            pass,
            name,
            false,
            covenant,
            geas,
            shards,
            piece_bytes,
            recipients,
        )?;
        std::fs::write(dir.join("star-0000.sg1"), sealed)
            .map_err(|e| crate::Error::Msg(e.to_string()))?;
        return Ok((0, 1));
    }
    if let Some(profile) = cdc {
        let data = std::fs::read(input).map_err(|e| crate::Error::Msg(e.to_string()))?;
        let r = cdc::chunk_ranges(&data, profile);
        let stars = r.len().max(1) as u32;
        let chunk = profile.max as u32;
        for (i, range) in r.iter().enumerate() {
            let slice = &data[range.offset..range.end()];
            let sealed = crate::seal_kn_to_opts(
                slice,
                mode,
                pass,
                &star_name(name, i, enc),
                false,
                covenant,
                geas,
                shards,
                piece_bytes,
                recipients,
                &star_opts(i, enc, orig),
            )?;
            std::fs::write(dir.join(format!("star-{i:04}.sg1")), sealed)
                .map_err(|e| crate::Error::Msg(e.to_string()))?;
        }
        let ov = choose_overture(stars, orig, chunk, overture_mb);
        let man = format!(
            "name={man_name}\nstars={stars}\norig={man_orig}\nchunk={chunk}\ncdc={}\noverture={ov}\n",
            profile.name
        );
        std::fs::write(dir.join("manifest.txt"), man)
            .map_err(|e| crate::Error::Msg(e.to_string()))?;
        let mut boot =
            String::from("Overture — copy these first; you can start before the rest arrives.\n");
        for i in 0..ov {
            boot.push_str(&format!("star-{i:04}.sg1\n"));
        }
        std::fs::write(dir.join(OVERTURE), boot).map_err(|e| crate::Error::Msg(e.to_string()))?;
        return Ok((orig, stars));
    }
    let chunk = chunk.max(64 * 1024);
    let stars = orig.div_ceil(chunk as u64).max(1) as u32;
    let mut reader =
        BufReader::new(File::open(input).map_err(|e| crate::Error::Msg(e.to_string()))?);
    let mut buf = vec![0u8; chunk as usize];
    let mut remain = orig;
    let mut i = 0u32;
    while remain > 0 {
        let n = remain.min(chunk as u64) as usize;
        reader
            .read_exact(&mut buf[..n])
            .map_err(|e| crate::Error::Msg(e.to_string()))?;
        let sealed = crate::seal_kn_to_opts(
            &buf[..n],
            mode,
            pass,
            &star_name(name, i as usize, enc),
            false,
            covenant,
            geas,
            shards,
            piece_bytes,
            recipients,
            &star_opts(i as usize, enc, orig),
        )?;
        std::fs::write(dir.join(format!("star-{i:04}.sg1")), sealed)
            .map_err(|e| crate::Error::Msg(e.to_string()))?;
        remain -= n as u64;
        i += 1;
    }
    let ov = choose_overture(stars, orig, chunk, overture_mb);
    let man =
        format!("name={man_name}\nstars={stars}\norig={man_orig}\nchunk={chunk}\noverture={ov}\n");
    std::fs::write(dir.join("manifest.txt"), man).map_err(|e| crate::Error::Msg(e.to_string()))?;
    let mut boot =
        String::from("Overture — copy these first; you can start before the rest arrives.\n");
    for i in 0..ov {
        boot.push_str(&format!("star-{i:04}.sg1\n"));
    }
    std::fs::write(dir.join(OVERTURE), boot).map_err(|e| crate::Error::Msg(e.to_string()))?;
    Ok((orig, stars))
}

/// Outcome of [`mend_pack_path`].
#[derive(Debug)]
pub struct PackMendReport {
    /// Number of chunk stars in the pack.
    pub stars: u32,
    /// Indexes of chunk stars that were healed.
    pub mended: Vec<u32>,
    /// At least one star needed soft-RS salvage.
    pub soft_used: bool,
    /// Every star's header true-name matched the SGFC facet trailer.
    pub facets_checked: bool,
    /// Size of the mended pack in bytes.
    pub bytes: u64,
    /// Where the pack head came from; anything but [`HeadSource::Intact`] means
    /// the head was damaged and the output carries a rebuilt one.
    pub head: HeadSource,
    /// The facet list was damaged and the output carries one rebuilt from the
    /// stars' own headers, in the order their guards prove (guarded packs only).
    pub facets_rebuilt: bool,
    /// Stars of a guarded pack whose guard was missing or damaged and has been
    /// written again (for example after a mend by a pre-guard binary).
    pub guards_restored: u32,
    /// The per-star length prefixes were rebuilt (and confirmed against SGFC).
    pub framing_rebuilt: bool,
    /// 512-byte blocks rebuilt by cross-chunk repair (a version-3 pack) and confirmed by
    /// their checksums before the parts were checked.
    pub group_cells_rebuilt: u64,
    /// A version-3 pack's cross-chunk repair data was damaged and has been written again.
    pub group_data_rewritten: bool,
    /// What combined repair did (a combined-repair file only; its repair data is always
    /// written again over the mended pack).
    pub combined: Option<crate::combined::CombinedReport>,
}

/// Plain-English summary of what a pack mend did. This is the only source for
/// that wording: the CLI prints it, and tests run both this helper and
/// `sigil mend` itself.
pub fn pack_mend_summary(rep: &PackMendReport) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(c) = &rep.combined {
        parts.extend(crate::combined::summary(c));
    }
    if rep.group_cells_rebuilt > 0 {
        parts.push(format!(
            "cross-chunk repair rebuilt {}",
            crate::pretty::count(
                rep.group_cells_rebuilt,
                "damaged 512-byte block",
                "damaged 512-byte blocks"
            )
        ));
    } else if rep.group_data_rewritten {
        parts.push("cross-chunk repair data written again".into());
    }
    if rep.framing_rebuilt {
        parts.push("part lengths rebuilt".into());
    }
    if rep.facets_rebuilt {
        parts.push("part list rebuilt".into());
    }
    if rep.guards_restored > 0 {
        parts.push(format!(
            "restored {}",
            crate::pretty::count(rep.guards_restored, "part guard", "part guards")
        ));
    }
    match rep.head {
        crate::packhead::HeadSource::FacetList => {
            parts.push("file head rebuilt from the part list".into())
        }
        crate::packhead::HeadSource::Guard => {
            parts.push("file head restored from a guard copy".into())
        }
        crate::packhead::HeadSource::Intact => {}
    }
    if !rep.mended.is_empty() {
        let list: Vec<String> = rep
            .mended
            .iter()
            .map(|i| i.saturating_add(1).to_string())
            .collect();
        parts.push(format!(
            "healed {}: {}",
            crate::pretty::count(rep.mended.len() as u64, "part", "parts"),
            list.join(", ")
        ));
    } else if parts.is_empty() {
        parts.push("no damage".into());
    }
    parts.join("; ")
}

/// Heal one chunk star without keys: returns `Some(healed)` when it was torn.
/// A healed star must verify clean (all shards, Merkle) and keep its true-name.
fn mend_chunk_star(i: u32, stars: u32, star: &[u8], soft: bool) -> Result<Option<(Vec<u8>, bool)>> {
    if !star_torn(star) {
        return Ok(None);
    }
    let (healed, used_soft) = crate::pieces::mend_bytes_ex(star, soft).map_err(|e| {
        crate::Error::Msg(format!(
            "part {} of {stars} is too damaged to mend: {e}",
            i + 1
        ))
    })?;
    match crate::verify(&healed) {
        Ok((_, true, _, _, _)) => Ok(Some((healed, used_soft))),
        _ => Err(crate::Error::Msg(format!(
            "part {} of {stars} did not verify clean after mend",
            i + 1
        ))),
    }
}

/// Lay out the pack at `input` for mend: a damaged facet trailer is refused.
/// Layout (including framing rebuild) is decided in [`packhead::layout`].
/// A Damaged trailer that still reaches here means the SGFC list itself is
/// gone and could not be rebuilt; that is the error we report. Other errors
/// (I/O, a torn star, a wrong key) pass through unchanged.
pub(crate) fn mend_layout<S: Src>(src: &mut S) -> Result<PackLayout> {
    let l = packhead::layout_or_resync(src)?;
    if matches!(l.trailer, packhead::Trailer::Damaged) {
        return Err(crate::Error::Msg(
            "work pack facet trailer (SGFC) damaged; not RS-coded, refusing".into(),
        ));
    }
    Ok(l)
}

/// Standalone, key-free mend of a whole SGWK large-file pack (`sigil mend`).
///
/// Streams star by star (one chunk in memory at a time), heals every torn chunk
/// star with the same RS mend as a single mark, and checks every star's header
/// true-name against the SGFC facet trailer when present. Output goes to a temp
/// file beside `output` and is renamed into place only when every star is clean,
/// so `output` may equal `input`. A damaged pack head is rebuilt from the facet
/// list and the stars' own headers when that is unambiguous (see
/// `docs/PACK-HEAD-REPAIR.md`); damaged per-star length prefixes are rebuilt
/// when every star confirms against the SGFC list (decoder-only, no format
/// change). A damaged facet trailer that cannot be rebuilt is refused, never
/// guessed. Nothing is decrypted, so Warded / encrypt-to packs mend without a
/// passphrase or identity.
pub fn mend_pack_path(input: &Path, output: &Path, soft: bool) -> Result<PackMendReport> {
    mend_pack_selected(input, output, soft, false)
}

/// Mend a folder body, rewrapping combined repair with bounded memory.
pub(crate) fn mend_folder_body(input: &Path, output: &Path, soft: bool) -> Result<PackMendReport> {
    mend_pack_selected(input, output, soft, true)
}

fn mend_pack_selected(
    input: &Path,
    output: &Path,
    soft: bool,
    folder: bool,
) -> Result<PackMendReport> {
    let io = |e: std::io::Error| crate::Error::Msg(e.to_string());
    let mut src = packhead::FileSrc::open(input)?;
    if folder {
        src.limit_combined_memory()?;
    }
    // Heal + write to a temp file beside the output.
    let mut tmp = output.as_os_str().to_os_string();
    tmp.push(".mend-part");
    let tmp = std::path::PathBuf::from(tmp);
    let attempt = |src: &mut packhead::FileSrc, l: &PackLayout| -> Result<PackMendReport> {
        let result = (|| -> Result<PackMendReport> {
            let mut w = BufWriter::new(File::create(&tmp).map_err(io)?);
            let rep = mend_pack_layout_to(src, l, &mut w, soft)?;
            w.flush().map_err(io)?;
            w.get_ref().sync_all().map_err(io)?;
            crate::repair_ctl::check()?;
            Ok(rep)
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result
    };
    let first = match mend_layout(&mut src) {
        Ok(l) => attempt(&mut src, &l).map_err(|e| (e, Some(l.stars))),
        Err(e) => Err((e, None)),
    };
    let result = match first {
        Ok(rep) => Ok(rep),
        // Bytes inserted into or deleted from a part shift everything after them;
        // find the parts again by their own headers and the facet list. Fail-closed:
        // every part must still mend clean and match its facet, or the first error stands.
        Err((e, stars)) => match packhead::resync_shifted(&mut src) {
            Ok(l2) if stars.as_ref() != Some(&l2.stars) => attempt(&mut src, &l2).map_err(|_| e),
            _ => Err(e),
        },
    };
    let group = src.group_section();
    let cells = src.group_report().map_or(0, |r| r.cells_rebuilt);
    let has_combined = src.combined_shape().is_some();
    // A full check of the repair data (and, for combined repair, of the payload checksum)
    // so the report says what was rewritten.
    let findings = if result.is_ok() && (group.is_some() || has_combined) {
        src.group_findings().ok().flatten()
    } else {
        None
    };
    let combined_mode = src.combined_mode();
    let combined = src.combined_shape().zip(src.combined_report());
    let lost_parts = match (&result, &combined) {
        (Err(_), Some((_, r))) if !r.lost_ranges.is_empty() => mend_layout(&mut src)
            .ok()
            .map(|l| lost_part_list(&l, &r.lost_ranges)),
        _ => None,
    };
    drop(src);
    let result = match (result, combined) {
        // A combined-repair file keeps its repair: the mended pack is wrapped again at the
        // same strength.
        (Ok(mut rep), Some((shape, report))) => {
            rep.combined = Some(report);
            rewrap_combined(&tmp, shape, combined_mode, folder).map(|_| rep)
        }
        (Err(e), Some((_, report))) => Err(crate::Error::Msg(format!(
            "{e}\n{}",
            crate::combined::failure_note(&report, lost_parts.as_deref())
        ))),
        (r, _) => r,
    };
    let result = match (result, group) {
        // A version-3 pack keeps its cross-chunk repair: the section is computed again over
        // the mended bytes, with the same pack id and strength.
        (Ok(mut rep), Some((mode, pc, id))) => {
            rep.group_cells_rebuilt = cells;
            rep.group_data_rewritten = findings.is_some();
            // Bind the new section to the pack id the mended parts carry (a section copied
            // in from another pack must not pass its id on).
            let own = packhead::FileSrc::open_plain(&tmp)
                .and_then(|mut s| packhead::layout(&mut s))
                .map(|l| l.pack_id)
                .ok()
                .filter(|p| *p != [0u8; 16])
                .unwrap_or(id);
            crate::group_repair::append_section(&tmp, mode, pc, own).map(|_| rep)
        }
        (r, _) => r,
    };
    match result {
        Ok(mut rep) => {
            std::fs::rename(&tmp, output).map_err(|e| {
                let _ = std::fs::remove_file(&tmp);
                io(e)
            })?;
            rep.bytes = std::fs::metadata(output).map_err(io)?.len();
            Ok(rep)
        }
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// Wrap the mended pack at `tmp` in combined repair again, at the strength of `old`, keeping
/// the recorded seal mode.
fn rewrap_combined(
    tmp: &Path,
    old: crate::combined::Shape,
    mode: Option<Mode>,
    folder: bool,
) -> Result<()> {
    let len = std::fs::metadata(tmp)
        .map_err(|e| crate::Error::Msg(e.to_string()))?
        .len();
    let shape = crate::combined::same_strength(old, len)?;
    let mut wrapped = tmp.as_os_str().to_os_string();
    wrapped.push(".sgcb");
    let wrapped = crate::folder::Scratch(std::path::PathBuf::from(wrapped));
    if folder {
        crate::combined::wrap_folder_with(tmp, &wrapped.0, shape, mode)?;
    } else {
        crate::combined::wrap_with(tmp, &wrapped.0, shape, mode)?;
    }
    std::fs::rename(&wrapped.0, tmp).map_err(|e| crate::Error::Msg(e.to_string()))
}

/// Parts (1-based) that overlap the pack byte ranges `lost`, as "3, 7 of 12".
fn lost_part_list(l: &PackLayout, lost: &[(u64, u64)]) -> String {
    let hit: Vec<String> = l
        .stars
        .iter()
        .enumerate()
        .filter(|(_, (off, len))| {
            let (a, b) = (off.saturating_sub(8), off.saturating_add(*len));
            lost.iter().any(|(s, e)| *s < b && a < *e)
        })
        .map(|(i, _)| (i + 1).to_string())
        .collect();
    format!("{} of {}", hit.join(", "), l.stars.len())
}

/// The check `sigil detect` runs on a large-file pack: the same repair and the same
/// retry as [`mend_pack_path`] (the usual layout first; when that fails, the parts found
/// again after inserted or deleted bytes), written nowhere. Reads one star at a time.
pub(crate) fn check_pack_src<S: Src>(src: &mut S) -> Result<PackMendReport> {
    let first = match mend_layout(src) {
        Ok(l) => mend_pack_layout_to(src, &l, &mut std::io::sink(), false)
            .map_err(|e| (e, Some(l.stars))),
        Err(e) => Err((e, None)),
    };
    match first {
        Ok(rep) => Ok(rep),
        Err((e, stars)) => match packhead::resync_shifted(src) {
            Ok(l2) if stars.as_ref() != Some(&l2.stars) => {
                mend_pack_layout_to(src, &l2, &mut std::io::sink(), false).map_err(|_| e)
            }
            _ => Err(e),
        },
    }
}

/// The repair of [`mend_pack_path`] for a pack already laid out as `l` (by [`mend_layout`]),
/// writing the healed pack to `w` (`std::io::sink()` to only check what a mend would do).
/// Reads one star at a time; the trailer is copied through a bounded window. `bytes` is 0.
fn mend_pack_layout_to<S: Src, W: Write>(
    src: &mut S,
    l: &PackLayout,
    w: &mut W,
    soft: bool,
) -> Result<PackMendReport> {
    let io = |e: std::io::Error| crate::Error::Msg(e.to_string());
    let n = l.head.stars;
    let facets = l.facets().map(<[[u8; 32]]>::to_vec);
    // The trailer is copied through a bounded window below, never read whole: a
    // damaged or hostile pack can make "the trailer" most of the file.
    let trailer_len = src.size().saturating_sub(l.trailer_off);
    w.write_all(&l.head_bytes).map_err(io)?;
    let mut pos = l.head_bytes.len() as u64;
    let mut mended = Vec::new();
    let mut soft_used = false;
    let mut guards_restored = 0u32;
    for i in 0..l.stars.len() {
        // Ctrl-C: stop between stars; the caller removes any partial output.
        crate::repair_ctl::check()?;
        crate::repair_ctl::set_progress(i as u64, l.stars.len() as u64);
        crate::tty_progress::repair(
            u32::try_from(i + 1).unwrap_or(u32::MAX),
            u32::try_from(l.stars.len()).unwrap_or(u32::MAX),
        );
        // A star cut short is padded to its declared length; it must then mend
        // clean and match its facet, or the whole mend is refused.
        let mut star = l.read_star(src, i)?;
        let i = i as u32;
        if l.guarded {
            if packhead::guard_of_star(&star).is_none() {
                guards_restored += 1;
            }
            // Heal the seal alone; a fresh guard is written after it below.
            let seal_len = packhead::seal_part(&star).len();
            star.truncate(seal_len);
        }
        // A bad-sector map (when given) is in file offsets; this part starts here.
        crate::badmap::set_base(l.stars[i as usize].0);
        if let Some((healed, used_soft)) = mend_chunk_star(i, n, &star, soft)? {
            star = healed;
            soft_used |= used_soft;
            mended.push(i);
        }
        if let Some(f) = &facets {
            let (h, _, _) = crate::locate_header(&star)?;
            if h.digest != f[i as usize] {
                return Err(crate::Error::Msg(format!(
                    "part {} does not match the part list (swapped part or damaged list); refusing",
                    i + 1
                )));
            }
        }
        if l.guarded {
            pos = write_star(w, pos, i, &star, &l.head_bytes, &l.pack_id)?;
        } else {
            w.write_all(&(star.len() as u64).to_le_bytes())
                .map_err(io)?;
            w.write_all(&star).map_err(io)?;
        }
    }
    match (&facets, l.facets_rebuilt) {
        (Some(f), true) => w.write_all(&facet_trailer(f)).map_err(io)?,
        _ => packhead::copy_range(src, l.trailer_off, trailer_len, w)?,
    }
    crate::repair_ctl::set_progress(l.stars.len() as u64, l.stars.len() as u64);
    Ok(PackMendReport {
        stars: n,
        mended,
        soft_used,
        facets_checked: facets.is_some(),
        bytes: 0,
        head: l.source,
        facets_rebuilt: l.facets_rebuilt,
        guards_restored,
        framing_rebuilt: l.framing_rebuilt,
        group_cells_rebuilt: 0,
        group_data_rewritten: false,
        combined: None,
    })
}

/// Outcome of [`mend_pack_to`].
// `written` and `mended` are part of the report and asserted by the tests, but the only
// in-crate caller (folder::unseal_dir_mend) needs just `healed`; keep them rather than
// lose information callers may want.
#[allow(dead_code)]
pub struct WorkMend {
    /// Plaintext bytes written.
    pub written: u64,
    /// Rebuilt SGWK bytes when at least one star was healed or the pack head was
    /// rebuilt (same layout, same facets).
    pub healed: Option<Vec<u8>>,
    /// Indexes of stars that were mended.
    pub mended: Vec<u32>,
    /// Where the pack head came from.
    pub head: HeadSource,
}

/// True when a star still opens but shards / Merkle (or its primary header) are damaged.
pub fn star_torn(star: &[u8]) -> bool {
    match crate::verify(star) {
        Ok((h, merkle_ok, _, _, recovered)) => {
            !merkle_ok || recovered || crate::header::vow_copy_damaged(star, &h)
        }
        Err(_) => true,
    }
}

fn span(l: &PackLayout, i: usize) -> (usize, usize) {
    let (o, n) = l.stars[i];
    (o as usize, (o + n) as usize)
}

/// Unseal an in-memory SGWK pack into `out`, mending torn chunk stars on the way.
///
/// Each chunk star is a complete `.sg1`, so it heals with the same RS mend as a
/// single-file mark. A star is mended when it fails to unseal, or opens but still
/// shows damage (bad shard CRC / Merkle / primary header). Healed stars must keep
/// the chunk true-name recorded in the SGFC facet trailer. A damaged pack head is
/// rebuilt from the facet list when that is unambiguous; damaged per-star length
/// prefixes are rebuilt when every star confirms against the SGFC list, and
/// refused when they cannot be confirmed.
pub fn mend_pack_to<W: Write>(
    pack: &[u8],
    out: &mut W,
    pass: Option<&str>,
    companions: &[Vec<u8>],
    identities: &[Identity],
) -> Result<WorkMend> {
    let l = packhead::layout_or_resync(&mut packhead::MemSrc(pack))?;
    let facets = l.facets();
    let mut healed_stars: Vec<(u32, Vec<u8>)> = Vec::new();
    let mut written = 0u64;
    let mut star0: Option<crate::privacy::SealMeta> = None;
    for i in 0..l.stars.len() {
        let (a, b) = span(&l, i);
        let i = i as u32;
        let star = &pack[a..b];
        let opened = unseal_ex_keys(star, pass, companions, identities);
        let plain = match opened {
            Ok(p) if !star_torn(star) => p,
            opened => match crate::pieces::mend_bytes(star) {
                Ok(healed) => {
                    let p = unseal_ex_keys(&healed, pass, companions, identities)?;
                    if let Some(f) = facets {
                        let (h, _, _) = crate::locate_header(&healed)?;
                        if h.digest != f[i as usize] {
                            return Err(crate::Error::Msg(format!(
                                "mended part {} does not match the part list",
                                i + 1
                            )));
                        }
                    }
                    healed_stars.push((i, healed));
                    p
                }
                // Opened within budget but couldn't be re-sealed clean: keep bytes as-is.
                Err(e) => match opened {
                    Ok(p) => p,
                    Err(_) => {
                        return Err(crate::Error::Msg(format!(
                            "part {} of {} is too damaged to mend: {e}",
                            i + 1,
                            l.head.stars
                        )))
                    }
                },
            },
        };
        let cur: &[u8] = match healed_stars.last() {
            Some((j, h)) if *j == i => h,
            _ => star,
        };
        if let Some(f) = facets {
            if !facet_ok(cur, &plain, &f[i as usize])? {
                return Err(crate::Error::Msg(format!(
                    "part {} does not match the part list (swapped or reordered part); refusing",
                    i + 1
                )));
            }
        }
        if i == 0 && total_hidden(&l.head) {
            star0 = crate::unseal_meta_keys(cur, pass, companions, identities)?.1;
        }
        out.write_all(&plain)
            .map_err(|e| crate::Error::Msg(e.to_string()))?;
        written += plain.len() as u64;
    }
    let expect = expect_total(&l.head, star0.as_ref())?;
    if written != expect {
        return Err(crate::Error::Msg(format!(
            "work length mismatch: got {written} expected {expect}"
        )));
    }
    let mended: Vec<u32> = healed_stars.iter().map(|(i, _)| *i).collect();
    let healed = if healed_stars.is_empty()
        && l.source == HeadSource::Intact
        && !l.guarded
        && !l.framing_rebuilt
    {
        None
    } else {
        let mut rebuilt = Vec::with_capacity(pack.len());
        rebuilt.extend_from_slice(&l.head_bytes);
        let mut pos = l.head_bytes.len() as u64;
        let mut next = healed_stars.into_iter().peekable();
        for i in 0..l.stars.len() {
            let (a, b) = span(&l, i);
            let replacement = match next.peek() {
                Some((j, _)) if *j as usize == i => next.next().map(|(_, s)| s),
                _ => None,
            };
            if l.guarded {
                let seal: &[u8] = match replacement.as_deref() {
                    Some(r) => r,
                    None => packhead::seal_part(&pack[a..b]),
                };
                pos = write_star(&mut rebuilt, pos, i as u32, seal, &l.head_bytes, &l.pack_id)?;
            } else {
                let star: &[u8] = replacement.as_deref().unwrap_or(&pack[a..b]);
                rebuilt.extend_from_slice(&(star.len() as u64).to_le_bytes());
                rebuilt.extend_from_slice(star);
            }
        }
        match (facets, l.facets_rebuilt) {
            (Some(f), true) => rebuilt.extend_from_slice(&facet_trailer(f)),
            _ => rebuilt.extend_from_slice(&pack[l.trailer_off as usize..]),
        }
        // A clean guarded pack rewrites to exactly the same bytes.
        (rebuilt != pack).then_some(rebuilt)
    };
    Ok(WorkMend {
        written,
        healed,
        mended,
        head: l.source,
    })
}

/// Unseal a single mark or an SGWK pack at `input` to `output` (all-or-nothing).
pub fn unseal_path(
    input: &Path,
    output: &Path,
    pass: Option<&str>,
    companions: &[Vec<u8>],
) -> Result<u64> {
    unseal_path_keys(input, output, pass, companions, &[])
}

/// Like [`unseal_path`], with `--identity` keys.
///
/// A pack whose head is damaged is opened through a rebuilt head when the
/// facet list and the stars' own headers make that unambiguous; otherwise the
/// error stands and nothing is written.
pub fn unseal_path_keys(
    input: &Path,
    output: &Path,
    pass: Option<&str>,
    companions: &[Vec<u8>],
    identities: &[Identity],
) -> Result<u64> {
    crate::refuse_empty_open_pass(pass)?;
    crate::repair_ctl::check()?;
    // A Tome whose head is damaged is not a single file: refuse before writing anything.
    if let Some(why) = crate::tome_guard::damaged_tome_head(input) {
        return Err(crate::Error::Msg(why));
    }
    if is_work_pack(input) {
        let mut src = packhead::FileSrc::open(input)?;
        let l = packhead::layout_or_resync(&mut src)?;
        return write_atomic(output, |writer| {
            unseal_pack_stream(&mut src, &l, writer, pass, companions, identities)
        });
    }
    if let Some(l) = packhead::recover_path_result(input)? {
        let mut src = packhead::FileSrc::open(input)?;
        return write_atomic(output, |writer| {
            unseal_pack_stream(&mut src, &l, writer, pass, companions, identities)
        });
    }
    // A classic seal with intact framing is opened a window at a time (same checks).
    // `open` declines (before writing anything) when the parts must be placed the way
    // only the in-memory scan places them; the empty part file is then removed.
    if crate::classic::is_clean(input)? {
        const DECLINED: &str = "classic stream declined";
        let r = write_atomic(output, |w| {
            match crate::classic::open(
                input,
                w,
                pass,
                companions,
                &*crate::mds::default_backend(),
                identities,
                output,
                false,
            )? {
                Some(o) => Ok(o.len),
                None => Err(crate::Error::Msg(DECLINED.into())),
            }
        });
        match r {
            Err(crate::Error::Msg(m)) if m == DECLINED => {}
            r => return r,
        }
    }
    crate::repair_ctl::check()?;
    let data = std::fs::read(input).map_err(|e| crate::Error::Msg(e.to_string()))?;
    // unseal_ex_keys checks length + SHA-256 against the header and refuses a
    // buffer holding more than one seal (damaged pack head).
    let plain = match unseal_ex_keys(&data, pass, companions, identities) {
        Ok(p) => p,
        Err(e) => {
            // The SGWK magic itself may be what was damaged.
            if let Some(l) = packhead::recover_bytes(&data) {
                let mut src = packhead::MemSrc(&data);
                return write_atomic(output, |writer| {
                    unseal_pack_stream(&mut src, &l, writer, pass, companions, identities)
                });
            }
            return Err(e);
        }
    };
    let n = plain.len() as u64;
    write_atomic(output, |w| {
        w.write_all(&plain)
            .map_err(|e| crate::Error::Msg(e.to_string()))
    })?;
    Ok(n)
}

/// Unseal the seal or SGWK pack at `input` into `writer` (no output file is
/// created; the caller decides where the bytes land). Returns the bytes written.
pub(crate) fn unseal_path_into<W: Write>(
    input: &Path,
    writer: &mut W,
    pass: Option<&str>,
    companions: &[Vec<u8>],
    identities: &[Identity],
) -> Result<u64> {
    crate::refuse_empty_open_pass(pass)?;
    if is_work_pack(input) {
        let mut src = packhead::FileSrc::open(input)?;
        let l = packhead::layout_or_resync(&mut src)?;
        return unseal_pack_stream(&mut src, &l, writer, pass, companions, identities);
    }
    let data = std::fs::read(input).map_err(|e| crate::Error::Msg(e.to_string()))?;
    unseal_bytes_into(&data, writer, pass, companions, identities)
}

/// Unseal an in-memory seal or SGWK pack into `writer`, with the same checks as
/// [`unseal_path_keys`]. Returns the bytes written.
pub(crate) fn unseal_bytes_into<W: Write>(
    data: &[u8],
    writer: &mut W,
    pass: Option<&str>,
    companions: &[Vec<u8>],
    identities: &[Identity],
) -> Result<u64> {
    crate::refuse_empty_open_pass(pass)?;
    let mut src = packhead::MemSrc(data);
    if data.starts_with(&WORK_MAGIC) {
        let l = packhead::layout_or_resync(&mut src)?;
        return unseal_pack_stream(&mut src, &l, writer, pass, companions, identities);
    }
    match unseal_ex_keys(data, pass, companions, identities) {
        Ok(plain) => {
            writer
                .write_all(&plain)
                .map_err(|e| crate::Error::Msg(e.to_string()))?;
            Ok(plain.len() as u64)
        }
        Err(e) => match packhead::recover_bytes_result(data)? {
            Some(l) => unseal_pack_stream(&mut src, &l, writer, pass, companions, identities),
            None => Err(e),
        },
    }
}

/// True when `path` is not a readable SGWK pack as written but its head can be
/// rebuilt (for example the magic itself is damaged). Reads the whole file in
/// the worst case; call it only after the ordinary readers have failed.
pub fn is_damaged_work_pack(path: &Path) -> bool {
    packhead::recover_path(path).is_some()
}

/// True when `path` is a large-file pack whose parts can still be found after bytes
/// were inserted, deleted or dropped from the front (see `packhead::resync_shifted`).
/// Reads the whole file in the worst case; call it only after the ordinary readers
/// and [`is_damaged_work_pack`] have failed.
pub fn is_shifted_work_pack(path: &Path) -> bool {
    packhead::FileSrc::open(path)
        .ok()
        .is_some_and(|mut s| packhead::resync_shifted(&mut s).is_ok())
}

/// Like [`is_damaged_work_pack`], returning `Err` when the guard scan hits its
/// cap (fail-closed) instead of collapsing the limit error into `false`.
pub fn try_recover_work_pack(path: &Path) -> Result<bool> {
    Ok(packhead::recover_path_result(path)?.is_some())
}

/// True when `path` is a damaged-head work pack or hit the guard scan limit
/// (so callers treat it as a large-file archive without reading it whole).
pub fn is_damaged_work_pack_or_limit(path: &Path) -> bool {
    !matches!(packhead::recover_path_result(path), Ok(None))
}

/// Why a large-file pack whose official head is gone cannot be opened as one file.
/// `locate_header` still finds a later part, and a second header or facet list
/// sits after that part. `None` when this is not that case, including when the
/// head can still be rebuilt. Reads only a 1 MiB peek plus a short window after
/// the first part — never the whole file — so `scry` stays within its memory cap.
pub fn lost_pack_front(path: &Path) -> Option<String> {
    if is_work_pack(path) {
        return None;
    }
    // A Tome (intact or with a lost/damaged head) is not a large-file pack.
    if crate::is_dir_pack(path) || crate::damaged_tome_head(path).is_some() {
        return None;
    }
    let size = std::fs::metadata(path).ok()?.len();
    if size == 0 {
        return None;
    }
    if !pack_has_later_part(path, size) {
        return None;
    }
    if packhead::recover_path(path).is_some() {
        return None;
    }
    Some(LOST_PACK_FRONT.into())
}

/// Plain reason shown by `scry` when [`lost_pack_front`] matches. Shorter than the
/// unseal refusal, and it does not suggest `mend` when this copy cannot be rebuilt.
pub const LOST_PACK_FRONT: &str =
    "the front of this large-file pack is damaged; this copy cannot be opened as one file";

/// True when a header in the first megabyte describes one seal, and a second
/// Sigil header or facet list begins right after that seal's end.
fn pack_has_later_part(path: &Path, size: u64) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    const PEEK: u64 = 1 << 20;
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(_) => return false,
    };
    let mut head = vec![0u8; PEEK.min(size) as usize];
    if f.read_exact(&mut head).is_err() {
        return false;
    }
    if head.len() >= 4 && head.starts_with(&crate::folder::DIR_MAGIC) {
        return false;
    }
    let Ok((h, prefix, _)) = crate::locate_header(&head) else {
        return false;
    };
    let Some(shards) = (h.n as usize).checked_mul(crate::header::shard_stride(&h)) else {
        return false;
    };
    let Some(body_end) = prefix.checked_add(shards) else {
        return false;
    };
    if body_end as u64 > size {
        return false;
    }
    const TAIL: usize = 8192 + crate::header::KEYSTONE_TRAILER_SIZE;
    let win = ((size - body_end as u64) as usize).min(TAIL);
    if win == 0 {
        return false;
    }
    let mut tail = vec![0u8; win];
    if f.seek(SeekFrom::Start(body_end as u64)).is_err() || f.read_exact(&mut tail).is_err() {
        return false;
    }
    let mut end = crate::header::sgto_spare_len_at(&tail, 0);
    if crate::header::try_parse_keystone_trailer_at(&tail, end).is_some() {
        end = end.saturating_add(crate::header::KEYSTONE_TRAILER_SIZE);
    }
    if (body_end as u64).saturating_add(end as u64) >= size {
        return false;
    }
    let rest = &tail[end.min(tail.len())..];
    later_part_magic(rest, &h)
}

fn later_part_magic(tail: &[u8], h: &crate::header::Header) -> bool {
    let mut i = 0;
    while i + 4 <= tail.len() {
        let w = &tail[i..i + 4];
        // This seal's own Ember maps can sit past the recorded body end after a
        // mid-file insertion; they are not a later pack part.
        if crate::header::own_ember_at(&tail[i..], h) {
            i += crate::header::HEADER_SIZE;
            continue;
        }
        let hit = (w == b"SGIL" && crate::header::read_header(&tail[i..]).is_ok())
            || (w == b"SGEM" && tail.len() >= i + crate::header::HEADER_SIZE)
            || (w == b"SGFC" && tail.len() >= i + 8 && (tail.len() - i - 8).is_multiple_of(32));
        if hit {
            return true;
        }
        i += 1;
    }
    false
}

/// Stream every chunk star of an SGWK pack into `writer`, verifying each star
/// (length + SHA-256 in its own header), the SGFC facet true-names when the
/// trailer is present, and the pack's total length.
pub(crate) fn unseal_pack_stream<S: Src, W: Write>(
    src: &mut S,
    l: &PackLayout,
    writer: &mut W,
    pass: Option<&str>,
    companions: &[Vec<u8>],
    identities: &[Identity],
) -> Result<u64> {
    let io = |e: std::io::Error| crate::Error::Msg(e.to_string());
    let mut r = PackReader::new(src, l, pass, companions, identities);
    loop {
        crate::repair_ctl::check()?;
        let Some(plain) = r.next_star()? else {
            break;
        };
        writer.write_all(&plain).map_err(io)?;
    }
    Ok(r.written)
}

/// The plaintext of an SGWK pack, read one chunk star at a time.
///
/// Holds one star and its plaintext in memory (the pack's chunk size), whatever the
/// pack's total. Each star is checked as [`unseal_pack_stream`] checks it (its own
/// length + SHA-256, the SGFC facet true-name), and the pack's total length is
/// checked when the last star has been read: a reader that stops before
/// end-of-file has not seen that check, so callers must read to the end before
/// trusting the whole.
pub(crate) struct PackReader<'a, S: Src> {
    src: &'a mut S,
    l: &'a PackLayout,
    pass: Option<&'a str>,
    companions: &'a [Vec<u8>],
    identities: &'a [Identity],
    next: usize,
    star0: Option<crate::privacy::SealMeta>,
    written: u64,
    buf: Vec<u8>,
    pos: usize,
    done: bool,
}

impl<'a, S: Src> PackReader<'a, S> {
    /// A reader over the pack laid out as `l` in `src`.
    pub(crate) fn new(
        src: &'a mut S,
        l: &'a PackLayout,
        pass: Option<&'a str>,
        companions: &'a [Vec<u8>],
        identities: &'a [Identity],
    ) -> Self {
        PackReader {
            src,
            l,
            pass,
            companions,
            identities,
            next: 0,
            star0: None,
            written: 0,
            buf: Vec::new(),
            pos: 0,
            done: false,
        }
    }

    /// The next star's plaintext, or `None` after the last star once the pack's
    /// total length has been checked. One star per call; at most `stars` calls.
    pub(crate) fn next_star(&mut self) -> Result<Option<Vec<u8>>> {
        crate::repair_ctl::check()?;
        let i = self.next;
        let Some(&(off, len)) = self.l.stars.get(i) else {
            if !self.done {
                self.done = true;
                let expect = expect_total(&self.l.head, self.star0.as_ref())?;
                if self.written != expect {
                    return Err(crate::Error::Msg(format!(
                        "work length mismatch: got {} expected {expect}",
                        self.written
                    )));
                }
            }
            return Ok(None);
        };
        self.next += 1;
        let (plain, meta) = open_star_checked(
            self.src,
            self.l,
            i,
            (off, len),
            self.pass,
            self.companions,
            self.identities,
        )?;
        if i == 0 {
            self.star0 = meta;
        }
        self.written += plain.len() as u64;
        Ok(Some(plain))
    }
}

/// Open chunk star `i` (at `(off, len)` in `src`) with the checks every reader of a
/// pack applies: the star's own length and SHA-256 (or its authentication tag when
/// encrypted) and, when the facet list is intact, that its true-name is the one the
/// list puts at position `i` (a swapped or reordered star is refused). Holds one star
/// and its plaintext in memory.
pub(crate) fn open_star_checked<S: Src>(
    src: &mut S,
    l: &PackLayout,
    i: usize,
    (off, len): (u64, u64),
    pass: Option<&str>,
    companions: &[Vec<u8>],
    identities: &[Identity],
) -> Result<(Vec<u8>, Option<crate::privacy::SealMeta>)> {
    let n = l.head.stars;
    if l.stars.get(i) != Some(&(off, len)) {
        return Err(crate::Error::Msg(format!(
            "part {} of {n} is not where the file layout puts it",
            i + 1
        )));
    }
    // Zero-padded to its declared length when it was cut short (see `packhead::resync`).
    let star = l.read_star(src, i)?;
    let (plain, meta) = crate::unseal_meta_keys(&star, pass, companions, identities)
        .map_err(|e| crate::Error::Msg(format!("part {} of {n}: {e}", i + 1)))?;
    if let Some(f) = l.facets() {
        let want = f.get(i).ok_or_else(|| {
            crate::Error::Msg(format!(
                "part {} has no entry in the part list; refusing",
                i + 1
            ))
        })?;
        if crate::locate_header(&star)?.0.digest != *want {
            return Err(crate::Error::Msg(format!(
                "part {} does not match the part list (swapped or reordered part); refusing",
                i + 1
            )));
        }
    }
    Ok((plain, meta))
}

impl<S: Src> Read for PackReader<'_, S> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        // Skips empty stars; bounded by the star count (one star per pass).
        while self.pos == self.buf.len() {
            match self.next_star() {
                Ok(Some(p)) => {
                    self.buf = p;
                    self.pos = 0;
                }
                Ok(None) => return Ok(0),
                Err(e) => return Err(std::io::Error::other(e.to_string())),
            }
        }
        let n = out.len().min(self.buf.len() - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Unseal the seal or SGWK pack held in `src` into `writer`, with the same checks and
/// fallbacks as [`unseal_bytes_into`]. An SGWK pack is streamed one star at a time; a
/// classic seal is one AES-GCM message, so it is read whole (its size is what it was
/// sealed with, at most the `--chunk` of the Tome or pack that holds it).
pub(crate) fn unseal_src_into<S: Src, W: Write>(
    src: &mut S,
    writer: &mut W,
    pass: Option<&str>,
    companions: &[Vec<u8>],
    identities: &[Identity],
) -> Result<u64> {
    crate::refuse_empty_open_pass(pass)?;
    let mut mag = [0u8; 4];
    if src.size() >= 4 {
        src.read_at(0, &mut mag)?;
    }
    if mag == WORK_MAGIC {
        let l = packhead::layout_or_resync(src)?;
        return unseal_pack_stream(src, &l, writer, pass, companions, identities);
    }
    let mut data = vec![0u8; src.size() as usize];
    src.read_at(0, &mut data)?;
    unseal_bytes_into(&data, writer, pass, companions, identities)
}

/// Write `output` all-or-nothing: bytes go to `<output>.sigil-part`, which is
/// flushed, synced and renamed over `output` only if `f` succeeds. On any error
/// the part file is removed and an existing `output` is left untouched.
pub(crate) fn write_atomic<T>(
    output: &Path,
    f: impl FnOnce(&mut BufWriter<File>) -> Result<T>,
) -> Result<T> {
    let io = |e: std::io::Error| crate::Error::Msg(e.to_string());
    let mut part = output.as_os_str().to_os_string();
    part.push(".sigil-part");
    let part = std::path::PathBuf::from(part);
    let result = (|| {
        let mut w = BufWriter::new(File::create(&part).map_err(io)?);
        let v = f(&mut w)?;
        let file = w
            .into_inner()
            .map_err(|e| crate::Error::Msg(e.to_string()))?;
        file.sync_all().map_err(io)?;
        drop(file);
        std::fs::rename(&part, output).map_err(io)?;
        Ok(v)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    result
}

/// Name stored in a mark or pack ("payload.bin" when none was recorded).
pub fn payload_name(input: &Path) -> Result<String> {
    let mut f = packhead::PackReader::open(input)?;
    let mut mag = [0u8; 4];
    f.read_exact(&mut mag)
        .map_err(|e| crate::Error::Msg(e.to_string()))?;
    if mag == WORK_MAGIC {
        drop(f);
        let mut reader = BufReader::new(packhead::PackReader::open(input)?);
        let head = match read_head(&mut reader) {
            Ok(h) => h,
            Err(e) => packhead::layout_path(input).map_err(|_| e)?.head,
        };
        if head.name.is_empty() {
            return Ok("payload.bin".into());
        }
        return Ok(head.name);
    }
    drop(f);
    let data = std::fs::read(input).map_err(|e| crate::Error::Msg(e.to_string()))?;
    let (h, prefix, _) = crate::locate_header(&data)?;
    if crate::header::ensure_single_seal(&data, &h, prefix).is_err() {
        // Several seals in a row: a pack whose magic is damaged.
        if let Some(l) = packhead::recover_bytes(&data) {
            if l.head.name.is_empty() {
                return Ok("payload.bin".into());
            }
            return Ok(l.head.name);
        }
    }
    if h.name.is_empty() {
        Ok("payload.bin".into())
    } else {
        Ok(h.name)
    }
}

/// Name and size of a mark's or pack's payload, opening the private label when it
/// is hidden (v3 encrypted mark, or a pack with a hidden head). `Ok(None)` when it
/// is hidden and no key was given; a wrong key is an error.
pub fn payload_label_keys(
    input: &Path,
    pass: Option<&str>,
    companions: &[Vec<u8>],
    identities: &[Identity],
) -> Result<Option<(String, u64)>> {
    let keyless = pass.is_none_or(str::is_empty) && identities.is_empty();
    if is_work_pack(input) {
        let (head, locs) = index_pack(input)?;
        if !total_hidden(&head) {
            return Ok(Some((head.name, head.orig_total)));
        }
        if keyless {
            return Ok(None);
        }
        let first = locs
            .first()
            .ok_or_else(|| crate::Error::Msg("the file has no parts".into()))?;
        let mut f = packhead::PackReader::open(input)?;
        f.seek(SeekFrom::Start(first.file_off))
            .map_err(|e| crate::Error::Msg(e.to_string()))?;
        let mut star = vec![0u8; first.star_len as usize];
        f.read_exact(&mut star)
            .map_err(|e| crate::Error::Msg(e.to_string()))?;
        let meta = crate::unseal_meta_keys(&star, pass, companions, identities)?.1;
        return Ok(meta.map(|m| (m.name, m.group_total)));
    }
    let data = std::fs::read(input).map_err(|e| crate::Error::Msg(e.to_string()))?;
    let (h, _, _) = crate::locate_header(&data)?;
    if !h.private_label() {
        return Ok(Some((h.name, h.orig_len)));
    }
    if keyless {
        return Ok(None);
    }
    let meta = crate::unseal_meta_keys(&data, pass, companions, identities)?.1;
    Ok(meta.map(|m| (m.name, m.orig_len)))
}

/// Suggested filename for De-scribe. Basename only — never a path.
pub fn suggested_output_name(input: &Path) -> String {
    payload_name(input)
        .ok()
        .as_deref()
        .and_then(basename_only)
        .or_else(|| {
            input
                .file_stem()
                .and_then(|s| s.to_str())
                .and_then(basename_only)
        })
        .unwrap_or_else(|| "recovered.bin".into())
}

fn basename_only(name: &str) -> Option<String> {
    let cleaned = name.replace('\\', "/");
    let base = Path::new(&cleaned)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let base = base.trim();
    if base.is_empty() || base == "." || base == ".." {
        None
    } else {
        Some(base.to_string())
    }
}

/// Why a sealed star (classic `.sg1` bytes or an in-memory SGWK pack) cannot be
/// restored without more pieces: `None` when every part has at least `need`
/// intact pieces. Keyless; nothing is decrypted; no repair probe (see
/// [`crate::recovery`] for that).
pub fn star_bytes_unrecoverable(star: &[u8]) -> Option<String> {
    if star.starts_with(&WORK_MAGIC) {
        let l = match packhead::layout(&mut packhead::MemSrc(star)) {
            Ok(l) => l,
            Err(e) => return Some(format!("large-file pack unreadable: {e}")),
        };
        if (l.stars.len() as u64) < u64::from(l.head.stars) {
            return Some(format!(
                "only {} of {} parts present",
                l.stars.len(),
                l.head.stars
            ));
        }
        for (i, &(o, n)) in l.stars.iter().enumerate() {
            let (a, b) = (o as usize, (o + n) as usize);
            let Some(part) = star.get(a..b) else {
                return Some(format!("part {i} is cut off"));
            };
            if let Some(why) = classic_unrecoverable(part) {
                return Some(format!("part {i}: {why}"));
            }
        }
        return None;
    }
    classic_unrecoverable(star)
}

fn classic_unrecoverable(star: &[u8]) -> Option<String> {
    match crate::verify(star) {
        Ok((h, _, live, k, _)) if live < k => Some(format!("live={live}/{} need={k}", h.n)),
        Ok(_) => None,
        Err(e) => Some(format!("unreadable: {e}")),
    }
}

/// Why the file on disk cannot be restored by `sigil mend`, or `None`. Unlike
/// [`star_bytes_unrecoverable`] (a count of intact pieces), this runs the repair probe of
/// [`crate::recovery`] when too few pieces are intact, within the time limit of
/// [`crate::recovery::ProbeBudget::from_env`]; a large-file pack is checked one part at a
/// time (never loaded whole).
pub fn path_unrecoverable(input: &Path) -> Result<Option<String>> {
    let mut budget = crate::recovery::ProbeBudget::from_env()?;
    Ok(crate::recovery::assess_path(input, &mut budget)?
        .unrecoverable_reason()
        .map(str::to_string))
}

/// [`scry_path`] plus a recoverability verdict. When the file can no longer be
/// restored, the report's first line starts with `NOT recoverable` (not `ok`)
/// and the verdict is `Some(reason)`. Runs the repair probe of [`crate::recovery`]
/// within [`crate::recovery::ProbeBudget::from_env`].
pub fn scry_path_checked(input: &Path) -> Result<(String, Option<String>)> {
    let s = scry_path(input)?;
    let mut budget = crate::recovery::ProbeBudget::from_env()?;
    let condition = crate::recovery::assess_path(input, &mut budget)?;
    Ok((
        path_report(s, &condition),
        condition.unrecoverable_reason().map(str::to_string),
    ))
}

/// A file's [`scry_path`] text marked with its condition: a first line `ok  …` becomes
/// `NOT recoverable  …` or (will not open as-is, may be repaired) `damaged  …`.
pub fn path_report(text: String, condition: &crate::recovery::Condition) -> String {
    use crate::recovery::Condition;
    match condition {
        Condition::Unrecoverable(why) => match text.strip_prefix("ok  ") {
            Some(rest) => format!("NOT recoverable  {rest}"),
            None => format!("{text}\nNOT recoverable: {why}"),
        },
        Condition::Repairable(_) | Condition::Unconfirmed { .. } => match text.strip_prefix("ok  ")
        {
            Some(rest) => format!("damaged  {rest}"),
            None => text,
        },
        Condition::Healthy | Condition::Torn(_) => text,
    }
}

/// First Scry line of a large-file pack: what its head says (name and total shown as
/// `(locked)` when the pack hides them).
pub(crate) fn work_head_line(head: &WorkHead) -> String {
    let hidden = total_hidden(head);
    format!(
        "work  name={} orig={} chunk={} parts={} overture={}/{} (first ~{} MiB to start)",
        if hidden {
            "(locked)"
        } else {
            head.name.as_str()
        },
        if hidden {
            "(locked)".to_string()
        } else {
            head.orig_total.to_string()
        },
        head.chunk_size,
        head.stars,
        head.overture,
        head.stars,
        (head.overture as u64 * head.chunk_size as u64) / (1024 * 1024)
    )
}

pub fn scry_path(input: &Path) -> Result<String> {
    let mut f = packhead::PackReader::open(input)?;
    let mut mag = [0u8; 4];
    f.read_exact(&mut mag)
        .map_err(|e| crate::Error::Msg(e.to_string()))?;
    if mag == WORK_MAGIC {
        drop(f);
        let mut reader = BufReader::new(packhead::PackReader::open(input)?);
        let head = read_head(&mut reader)?;
        let mut s = work_head_line(&head);
        drop(reader);
        if let Ok(facets) = scry_facets(input) {
            for f in facets {
                let tag = if f.index < head.overture {
                    "overture"
                } else {
                    "follow"
                };
                s.push_str(&format!(
                    "\nfacet {:>5}  {tag}  off={}  {} bytes  {}",
                    f.index,
                    f.orig_off,
                    f.orig_len,
                    hex::encode(f.digest)
                ));
            }
        }
        return Ok(s);
    }
    drop(f);
    let _ = packhead::recover_path_result(input)?;
    let (h, merkle_ok, live, k, recovered) = match crate::classic::verify_path(input)? {
        Some(v) => v,
        None => {
            let data = std::fs::read(input).map_err(|e| crate::Error::Msg(e.to_string()))?;
            crate::verify(&data)?
        }
    };
    let mut s = if h.private_label() {
        // v3: name, size, SHA-256 and entropy are inside the lock; shown only after unlock.
        format!(
            "ok  v{}  live={live}/{} need={k} piece_list={} headers={} label=private (name, size and fingerprint inside the lock)",
            h.version,
            h.n,
            if merkle_ok { "complete" } else { "incomplete" },
            if recovered { "recovered" } else { "intact" },
        )
    } else {
        format!(
            "ok  v{}  live={live}/{} need={k} piece_list={} headers={} orig={} entropy={} name={}",
            h.version,
            h.n,
            if merkle_ok { "complete" } else { "incomplete" },
            if recovered { "recovered" } else { "intact" },
            h.orig_len,
            h.entropy_milli,
            crate::shown::name(&h.name)
        )
    };
    if let Ok(a) = crate::verify_attestation(input) {
        s.push('\n');
        s.push_str(&a);
    }
    if recipient_list_caveat(input) {
        s.push('\n');
        s.push_str(RECIPIENT_LIST_CAVEAT);
    }
    Ok(s)
}

/// Said by verify and scry for a file sealed to identity keys (--to). The recipient
/// list is protected by a CRC32 only, which anyone can recompute, so a removed or changed
/// recipient is not detected by the checks behind the status line.
pub const RECIPIENT_LIST_CAVEAT: &str = "recipient list: not authenticated (a removed or changed recipient is not detected by this check)";

/// True when the file has an encrypt-to key-wrap block with at least one recipient record.
/// Reads only the front of the file and its tail, where the block and its spare copy sit.
/// Whether verify, scry and `path --pretty` must say the recipient list is not
/// authenticated. True when the file has an identity-key recipient list, and also when
/// the check could not run (fail closed: an unreadable file is not reported as if its
/// recipient list were authenticated).
pub fn recipient_list_caveat(input: &Path) -> bool {
    let Ok(h) = read_mark_header(input) else {
        return true;
    };
    has_recipient_list(input, &h).unwrap_or(true)
}

/// The single-file header, read from the front of the file.
fn read_mark_header(input: &Path) -> std::io::Result<crate::header::Header> {
    use std::io::Read;
    let mut f = std::fs::File::open(input)?;
    let mut buf =
        vec![0u8; crate::header::KEYSTONE_SPAN + crate::header::VOW_SIZE + 8 + 255 * 101 + 4];
    let mut n = 0;
    while n < buf.len() {
        let k = f.read(&mut buf[n..])?;
        if k == 0 {
            break;
        }
        n += k;
    }
    buf.truncate(n);
    crate::locate_header(&buf)
        .map(|(h, _, _)| h)
        .map_err(|e| std::io::Error::other(e.to_string()))
}

/// \`Ok(true)\` when the file has an encrypt-to key-wrap block with at least one recipient
/// record, \`Ok(false)\` when it does not, and \`Err\` when the file could not be read.
/// Reads only the front of the file and its tail, where the block and its spare copy sit.
fn has_recipient_list(input: &Path, h: &crate::header::Header) -> std::io::Result<bool> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(input)?;
    let len = f.metadata()?.len();
    let block_max = 8 + 255 * 101 + 4;
    let front_len = (crate::header::KEYSTONE_SPAN + crate::header::VOW_SIZE + block_max) as u64;
    let mut front = Vec::new();
    std::io::Read::by_ref(&mut f)
        .take(front_len.min(len))
        .read_to_end(&mut front)?;
    let maps = crate::header::maps_len(h);
    for off in [maps, maps + crate::header::VOW_SIZE] {
        if crate::keys::read_sgto_at(&front, off).is_some_and(crate::keys::sgto_has_recipients) {
            return Ok(true);
        }
    }
    let reach = (block_max + 4096) as u64;
    let start = len.saturating_sub(reach);
    f.seek(SeekFrom::Start(start))?;
    let mut tail = Vec::new();
    f.read_to_end(&mut tail)?;
    let mut i = 0;
    while let Some(off) = tail[i..].windows(4).position(|w| w == b"SGTO") {
        let at = i + off;
        if crate::keys::read_sgto_at(&tail, at).is_some_and(crate::keys::sgto_has_recipients) {
            return Ok(true);
        }
        i = at + 1;
    }
    Ok(false)
}

/// How many bytes of this pack to copy before Play is possible.
pub fn overture_report(input: &Path) -> Result<String> {
    let mut mag = [0u8; 4];
    packhead::PackReader::open(input)?
        .read_exact(&mut mag)
        .map_err(|e| crate::Error::Msg(e.to_string()))?;
    if mag == WORK_MAGIC {
        let (head, locs) = index_pack(input)?;
        let have = locs.len() as u32;
        let end = locs
            .iter()
            .filter(|l| l.index < head.overture)
            .map(|l| l.file_off + l.star_len)
            .max()
            .unwrap_or(0);
        let ready = have >= head.overture;
        return Ok(format!(
            "Overture: first {} of {} slices (~{} MiB of payload).\nCopy the first {} bytes of this file to start.\nOn disk now: {have} slices. {}",
            head.overture,
            head.stars,
            (head.overture as u64 * head.chunk_size as u64) / (1024 * 1024),
            end,
            if ready {
                "Boot is here — you can Play / mount while the rest arrives."
            } else {
                "Boot is not complete yet."
            }
        ));
    }
    if input.is_dir() {
        let ov = input.join(OVERTURE);
        if ov.exists() {
            return std::fs::read_to_string(&ov).map_err(|e| crate::Error::Msg(e.to_string()));
        }
        return Err(crate::Error::Msg("no OVERTURE list in this folder".into()));
    }
    Ok("This is one small Sigil — copy the whole file; there is no separate boot.".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn other_sigil_magics_are_two_bytes_from_the_pack_magic() {
        for m in OTHER_MAGICS {
            let diff = m.iter().zip(WORK_MAGIC).filter(|(a, b)| **a != *b).count();
            assert!(diff >= 2, "{m:?}");
        }
    }

    fn tmp(tag: &str) -> crate::test_tmp::Scratch {
        crate::test_tmp::scratch(tag)
    }

    fn data(n: usize) -> Vec<u8> {
        let mut x = 0x9e3779b97f4a7c15u64;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    /// (start, end) of each chunk star inside an SGWK pack.
    pub(crate) fn star_spans(pack: &[u8]) -> Vec<(usize, usize)> {
        let mut cur = std::io::Cursor::new(pack);
        let head = read_head(&mut cur).unwrap();
        let mut off = cur.position() as usize;
        let mut v = Vec::new();
        for _ in 0..head.stars {
            let len = u64::from_le_bytes(pack[off..off + 8].try_into().unwrap()) as usize;
            off += 8;
            v.push((off, off + len));
            off += len;
        }
        v
    }

    /// Zero shard `shard` of the star starting at `star_off` (past Keystone/header).
    pub(crate) fn smash_shard(pack: &mut [u8], star_off: usize, star_end: usize, shard: usize) {
        let (h, prefix, _) = crate::locate_header(&pack[star_off..star_end]).unwrap();
        let stride = crate::header::shard_stride(&h);
        let a = star_off + prefix + shard * stride;
        assert!(a + stride <= star_end);
        pack[a..a + stride].fill(0);
        pack[a] = 3;
    }

    #[test]
    fn pack_mend_summary_is_the_only_wording_source() {
        let base = crate::work::PackMendReport {
            stars: 4,
            mended: vec![],
            soft_used: false,
            facets_checked: true,
            bytes: 0,
            head: HeadSource::Intact,
            facets_rebuilt: false,
            guards_restored: 0,
            framing_rebuilt: false,
            group_cells_rebuilt: 0,
            group_data_rewritten: false,
            combined: None,
        };
        assert_eq!(crate::work::pack_mend_summary(&base), "no damage");
        let mut r = base;
        r.framing_rebuilt = true;
        assert_eq!(crate::work::pack_mend_summary(&r), "part lengths rebuilt");
        r.mended = vec![1, 3];
        assert_eq!(
            crate::work::pack_mend_summary(&r),
            "part lengths rebuilt; healed 2 parts: 2, 4"
        );
        r.facets_rebuilt = true;
        r.head = HeadSource::Guard;
        r.guards_restored = 1;
        assert_eq!(
            crate::work::pack_mend_summary(&r),
            "part lengths rebuilt; part list rebuilt; restored 1 part guard; file head restored from a guard copy; healed 2 parts: 2, 4"
        );
    }

    fn make_pack(dir: &Path, n: usize, recipients: &[PublicIdentity]) -> (Vec<u8>, Vec<u8>) {
        let d = data(n);
        let src = dir.join("big.bin");
        std::fs::write(&src, &d).unwrap();
        let out = dir.join("big.sg1");
        let (_, stars, is_work) = inscribe_path_to(
            &src,
            &out,
            Mode::Seal,
            None,
            "",
            &[],
            64 * 1024,
            None,
            DEFAULT_PIECE,
            0,
            None,
            recipients,
        )
        .unwrap();
        assert!(is_work && stars >= 4, "want a multi-star work pack");
        (d, std::fs::read(&out).unwrap())
    }

    #[test]
    fn mend_pack_heals_torn_chunk_stars_and_keeps_layout() {
        let dir = tmp("mend");
        let (d, pack) = make_pack(&dir, 300 * 1024, &[]);
        let spans = star_spans(&pack);
        let mut torn = pack.clone();
        smash_shard(&mut torn, spans[1].0, spans[1].1, 0);
        smash_shard(&mut torn, spans[3].0, spans[3].1, 2);
        assert!(star_torn(&torn[spans[1].0..spans[1].1]));

        let mut out = Vec::new();
        let m = mend_pack_to(&torn, &mut out, None, &[], &[]).unwrap();
        assert_eq!(out, d);
        assert_eq!(m.written, d.len() as u64);
        assert_eq!(m.mended, vec![1, 3]);
        let healed = m.healed.expect("healed pack");
        assert_eq!(healed.len(), pack.len(), "same layout");
        assert_eq!(&healed[..spans[0].0], &pack[..spans[0].0], "same head");
        assert_eq!(
            read_facet_digests_bytes(&healed),
            read_facet_digests_bytes(&pack)
        );
        for (a, b) in star_spans(&healed) {
            assert!(!star_torn(&healed[a..b]));
        }
        // Healed pack opens with the ordinary streaming path and needs no more mending.
        let hp = dir.join("healed.sg1");
        std::fs::write(&hp, &healed).unwrap();
        unseal_path_keys(&hp, &dir.join("o.bin"), None, &[], &[]).unwrap();
        assert_eq!(std::fs::read(dir.join("o.bin")).unwrap(), d);
        let mut again = Vec::new();
        let m2 = mend_pack_to(&healed, &mut again, None, &[], &[]).unwrap();
        assert!(m2.healed.is_none() && m2.mended.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn read_facet_digests_bytes(pack: &[u8]) -> Vec<u8> {
        let i = pack.len() - pack.windows(4).rev().position(|w| w == b"SGFC").unwrap() - 4;
        pack[i..].to_vec()
    }

    #[test]
    fn mend_pack_refuses_too_damaged_star_and_bad_framing() {
        let dir = tmp("refuse");
        let (_, pack) = make_pack(&dir, 300 * 1024, &[]);
        let spans = star_spans(&pack);
        let (h, _, _) = crate::locate_header(&pack[spans[2].0..spans[2].1]).unwrap();
        let mut torn = pack.clone();
        // Seal tolerates n-k losses; smash one more than that.
        for s in 0..=(h.n - h.k) as usize {
            smash_shard(&mut torn, spans[2].0, spans[2].1, s);
        }
        let mut out = Vec::new();
        let e = mend_pack_to(&torn, &mut out, None, &[], &[])
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("part 3"), "{e}");

        // Repairable framing (SGFC + stars intact) is rebuilt byte-identically.
        let mut framing = pack.clone();
        framing[spans[1].0 - 8..spans[1].0].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(
            mend_pack_to(&framing, &mut Vec::new(), None, &[], &[])
                .unwrap()
                .healed
                .unwrap(),
            pack
        );
        // Unconfirmable framing (length gone and SGFC damaged) still refuses
        // and still names framing — the check is not weakened.
        framing[pack.len() - 32 * spans.len() - 8] = b'X';
        let e = mend_pack_to(&framing, &mut Vec::new(), None, &[], &[])
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("part 2 of"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mend_pack_encrypt_to_member() {
        let dir = tmp("mend-to");
        let id = Identity::generate().unwrap();
        let (d, pack) = make_pack(&dir, 260 * 1024, &[id.public()]);
        let spans = star_spans(&pack);
        let mut torn = pack.clone();
        smash_shard(&mut torn, spans[0].0, spans[0].1, 1);
        assert!(
            mend_pack_to(&torn, &mut Vec::new(), None, &[], &[]).is_err(),
            "needs identity"
        );
        let mut out = Vec::new();
        let m = mend_pack_to(&torn, &mut out, None, &[], &[id]).unwrap();
        assert_eq!(out, d);
        assert_eq!(m.mended, vec![0]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mend_pack_path_heals_all_torn_chunks_in_place() {
        let dir = tmp("mendpath");
        let (d, pack) = make_pack(&dir, 300 * 1024, &[]);
        let spans = star_spans(&pack);
        let mut torn = pack.clone();
        smash_shard(&mut torn, spans[0].0, spans[0].1, 1);
        smash_shard(&mut torn, spans[2].0, spans[2].1, 0);
        smash_shard(&mut torn, spans[4].0, spans[4].1, 3);
        let p = dir.join("torn.sg1");
        std::fs::write(&p, &torn).unwrap();
        let rep = mend_pack_path(&p, &p, false).unwrap();
        assert_eq!(rep.mended, vec![0, 2, 4]);
        assert!(rep.facets_checked && !rep.soft_used);
        let healed = std::fs::read(&p).unwrap();
        assert_eq!(healed.len(), pack.len());
        for (a, b) in star_spans(&healed) {
            assert!(!star_torn(&healed[a..b]));
        }
        assert!(!dir.join("torn.sg1.mend-part").exists());
        unseal_path_keys(&p, &dir.join("o.bin"), None, &[], &[]).unwrap();
        assert_eq!(std::fs::read(dir.join("o.bin")).unwrap(), d);
        // Clean pack: nothing to heal, bytes unchanged.
        let rep2 = mend_pack_path(&p, &dir.join("again.sg1"), false).unwrap();
        assert!(rep2.mended.is_empty());
        assert_eq!(std::fs::read(dir.join("again.sg1")).unwrap(), healed);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mend_pack_path_needs_no_keys_for_encrypt_to() {
        let dir = tmp("mendpath-to");
        let id = Identity::generate().unwrap();
        let (d, pack) = make_pack(&dir, 260 * 1024, &[id.public()]);
        let spans = star_spans(&pack);
        let mut torn = pack.clone();
        smash_shard(&mut torn, spans[1].0, spans[1].1, 0);
        let p = dir.join("torn.sg1");
        let out = dir.join("fixed.sg1");
        std::fs::write(&p, &torn).unwrap();
        assert_eq!(mend_pack_path(&p, &out, false).unwrap().mended, vec![1]);
        unseal_path_keys(&out, &dir.join("o.bin"), None, &[], &[id]).unwrap();
        assert_eq!(std::fs::read(dir.join("o.bin")).unwrap(), d);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mend_pack_path_refuses_cleanly() {
        let dir = tmp("mendpath-refuse");
        let (_, pack) = make_pack(&dir, 300 * 1024, &[]);
        let spans = star_spans(&pack);
        let p = dir.join("in.sg1");
        let out = dir.join("out.sg1");
        let check = |bytes: &[u8], want: &str| {
            std::fs::write(&p, bytes).unwrap();
            let e = mend_pack_path(&p, &out, false)
                .expect_err("should refuse")
                .to_string();
            assert!(e.contains(want), "{e}");
            assert!(!out.exists(), "no output on refusal");
            assert!(!dir.join("out.sg1.mend-part").exists());
            assert_eq!(std::fs::read(&p).unwrap(), bytes, "input untouched");
        };
        // Over budget in star 3.
        let (h, _, _) = crate::locate_header(&pack[spans[3].0..spans[3].1]).unwrap();
        let mut over = pack.clone();
        for s in 0..=(h.n - h.k) as usize {
            smash_shard(&mut over, spans[3].0, spans[3].1, s);
        }
        check(&over, "part 4 of");
        // Length framing: repairable when SGFC + star confirm it.
        let mut fr = pack.clone();
        fr[spans[2].0 - 8..spans[2].0].copy_from_slice(&(1u64 << 40).to_le_bytes());
        std::fs::write(&p, &fr).unwrap();
        assert!(mend_pack_path(&p, &out, false).is_ok());
        assert_eq!(std::fs::read(&out).unwrap(), pack);
        std::fs::remove_file(&out).unwrap();
        // Unconfirmable framing (SGFC also damaged) still refuses and names
        // framing — the check is not weakened.
        let fr_len = fr.len();
        fr[fr_len - 32 * spans.len() - 8] = b'X';
        check(&fr, "part 3 of");
        // Trailer: every star's guard proves the order, so a guarded pack's
        // facet list is rebuilt (old packs still refuse; see packhead tests).
        let mut tr = pack.clone();
        let n = tr.len();
        tr[n - 32 * spans.len() - 8] = b'X';
        std::fs::write(&p, &tr).unwrap();
        let rep = mend_pack_path(&p, &out, false).unwrap();
        assert!(rep.facets_rebuilt && rep.facets_checked);
        assert_eq!(std::fs::read(&out).unwrap(), pack);
        std::fs::remove_file(&out).unwrap();
        // Swapped equal-length stars → facet mismatch.
        let (a0, a1) = spans[0];
        let (b0, b1) = spans[1];
        assert_eq!(a1 - a0, b1 - b0);
        let mut sw = pack.clone();
        let first = pack[a0..a1].to_vec();
        sw[a0..a1].copy_from_slice(&pack[b0..b1]);
        sw[b0..b1].copy_from_slice(&first);
        // Their guards name other positions.
        check(&sw, "out of place");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Rebuild a pack with stars `a` and `b` swapped (framing rewritten).
    fn swap_stars(pack: &[u8], a: usize, b: usize) -> Vec<u8> {
        let spans = star_spans(pack);
        let head_end = spans[0].0 - 8;
        let mut stars: Vec<&[u8]> = spans.iter().map(|&(x, y)| &pack[x..y]).collect();
        stars.swap(a, b);
        let mut out = pack[..head_end].to_vec();
        for st in stars {
            out.extend_from_slice(&(st.len() as u64).to_le_bytes());
            out.extend_from_slice(st);
        }
        out.extend_from_slice(&pack[spans.last().unwrap().1..]);
        out
    }

    #[test]
    fn swapped_stars_refused_by_unseal_and_mend() {
        let dir = tmp("swap");
        let (_, pack) = make_pack(&dir, 300 * 1024, &[]);
        let bad = swap_stars(&pack, 0, 1);
        let p = dir.join("swapped.sg1");
        std::fs::write(&p, &bad).unwrap();
        let out = dir.join("out.bin");
        let e = unseal_path_keys(&p, &out, None, &[], &[])
            .unwrap_err()
            .to_string();
        assert!(e.contains("out of place"), "{e}");
        assert!(!out.exists());
        let e = mend_pack_to(&bad, &mut Vec::new(), None, &[], &[])
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("out of place"), "{e}");
        // Without guards (a pack written before them) the facet list catches it.
        let old = crate::packhead::tests::strip_guards(&pack);
        let bad = swap_stars(&old, 0, 1);
        std::fs::write(&p, &bad).unwrap();
        let e = unseal_path_keys(&p, &out, None, &[], &[])
            .unwrap_err()
            .to_string();
        assert!(e.contains("part list"), "{e}");
        assert!(!out.exists());
    }

    #[test]
    fn damaged_pack_head_refused_in_memory_paths() {
        let dir = tmp("head");
        let (_, pack) = make_pack(&dir, 300 * 1024, &[]);
        let mut torn = pack.clone();
        torn[..4].fill(0);
        let e = unseal_ex_keys(&torn, None, &[], &[])
            .unwrap_err()
            .to_string();
        assert!(e.contains("more than one seal"), "{e}");
        let e = crate::pieces::mend_bytes(&torn).unwrap_err().to_string();
        assert!(e.contains("more than one seal"), "{e}");
    }

    #[test]
    fn single_seal_with_trailing_junk_still_opens_but_two_seals_do_not() {
        let msg: Vec<u8> = data(50_000);
        let one = crate::seal(&msg, Mode::Seal, None, "x.bin", false).unwrap();
        let mut junk = one.clone();
        junk.extend_from_slice(&data(3000));
        assert_eq!(unseal_ex_keys(&junk, None, &[], &[]).unwrap(), msg);
        let mut two = one.clone();
        two.extend_from_slice(&crate::seal(b"other", Mode::Seal, None, "y", false).unwrap());
        assert!(unseal_ex_keys(&two, None, &[], &[]).is_err());
        assert!(crate::pieces::mend_bytes(&two).is_err());
    }

    #[test]
    fn range_unseal_is_all_or_nothing() {
        let dir = tmp("range");
        let (_, pack) = make_pack(&dir, 300 * 1024, &[]);
        let spans = star_spans(&pack);
        let mut torn = pack.clone();
        // Destroy star 2 beyond repair (every shard and every header copy).
        torn[spans[2].0..spans[2].1].fill(0);
        let p = dir.join("torn.sg1");
        std::fs::write(&p, &torn).unwrap();
        let out = dir.join("range.bin");
        assert!(unseal_range_keys(&p, &out, None, &[], 0, 3, &[]).is_err());
        assert!(!out.exists(), "no partial range output");
        let full = dir.join("full.bin");
        assert!(unseal_path_keys(&p, &full, None, &[], &[]).is_err());
        assert!(!full.exists(), "no partial full output");
        // Range that avoids the dead star still works.
        let (_, n) = unseal_range_keys(&p, &out, None, &[], 0, 1, &[]).unwrap();
        assert_eq!(n, 2);
    }

    #[test]
    fn index_pack_breaks_on_zero_star_length_with_huge_star_count() {
        let dir = tmp("zero-star-len");
        let head = WorkHead {
            version: 2,
            chunk_size: 65536,
            orig_total: 65536,
            name: "x.bin".into(),
            stars: u32::MAX,
            overture: 0,
        };
        let mut buf = crate::packhead::head_to_bytes(&head);
        buf.extend_from_slice(&0u64.to_le_bytes());
        let p = dir.join("bad.sg1");
        std::fs::write(&p, &buf).unwrap();
        let start = std::time::Instant::now();
        let (parsed, locs) = index_pack(&p).unwrap();
        assert_eq!(parsed.stars, u32::MAX);
        assert!(locs.is_empty());
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn scry_facets_rejects_star_length_exceeding_file_size() {
        let dir = tmp("scry-huge-len");
        let head = WorkHead {
            version: 2,
            chunk_size: 65536,
            orig_total: 65536,
            name: "x.bin".into(),
            stars: 1,
            overture: 1,
        };
        let mut buf = crate::packhead::head_to_bytes(&head);
        buf.extend_from_slice(&u64::MAX.to_le_bytes());
        let p = dir.join("bad.sg1");
        std::fs::write(&p, &buf).unwrap();
        assert!(scry_facets(&p).is_err());
    }
}

#[cfg(test)]
mod even_chunk_tests {
    use super::even_chunk;

    #[test]
    fn even_chunk_keeps_the_part_count_and_never_grows_a_part() {
        let mib = 1024 * 1024u32;
        // one part or less: unchanged
        assert_eq!(even_chunk(0, 4 * mib), 4 * mib);
        assert_eq!(even_chunk(u64::from(4 * mib), 4 * mib), 4 * mib);
        assert_eq!(even_chunk(10, 0), 0);
        // 4,356,000 bytes: two parts of 2,178,000
        assert_eq!(even_chunk(4_356_000, 4 * mib), 2_178_000);
        // 38,000,000 bytes: ten parts of 3,800,000
        assert_eq!(even_chunk(38_000_000, 4 * mib), 3_800_000);
        for (size, chunk) in [
            (4_194_305u64, 4 * mib),
            (123_456_789, 4 * mib),
            (9_999_999_999, 4 * mib),
            (1_000_001, 65_536),
            (u64::from(u32::MAX) * 3 + 7, u32::MAX),
        ] {
            let e = even_chunk(size, chunk);
            let parts = size.div_ceil(u64::from(chunk));
            assert!(e <= chunk, "{size} {chunk}");
            assert_eq!(size.div_ceil(u64::from(e)), parts, "{size} {chunk}");
            let last = size - (parts - 1) * u64::from(e);
            assert!(last + parts > u64::from(e), "last part {last} of {e}");
        }
    }
}
