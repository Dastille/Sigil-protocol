//! RaptorQ rain (RFC 6330). Extra packets are not limited to 255 RS indices.
//!
//! ## Packet numbering
//!
//! RFC 6330 section 3.2 (FEC Payload ID) gives every encoding symbol an 8-bit
//! Source Block Number and a **24-bit Encoding Symbol ID** (ESI), so ESIs run
//! from 0 to 2^24 - 1 = 16 777 215 ([`MAX_ESI`]). ESIs 0..K-1 of a block are its
//! source symbols and K.. are repair symbols (RFC 6330 section 4.4.2); a decoder
//! rebuilds the block from any K (usually) or K+1 / K+2 distinct symbols.
//!
//! By default `deluge --fountain` gives every packet a **random ESI drawn from
//! the whole 24-bit space**, so people raining the same file without talking to
//! each other almost never send the same packet, and partial shares pooled from
//! several senders add up. `--sequential` keeps the old order (source symbols
//! 0..K-1, then K..K+extra-1 per block).
//!
//! `--extra N` is a target: rerunning into the same folder tops each block up to
//! K + N valid packets of this file and writes nothing once it is there
//! ([`DelugeReport`]).
//!
//! ## Packet file
//!
//! - v1 (old, still read): `"SGFT" | 1 | OTI (12) | payload id (4) | symbol`.
//! - v2 (written now): `"SGFT" | 2 | OTI (12) | object SHA-256 (32) | payload id (4)
//!   | symbol | SHA-256 of every byte before it (32)`.
//!
//! Gather checks each v2 packet's SHA-256 (skips damaged files), groups packets by
//! object (skips strays from another file), and after decoding checks the result
//! against the object SHA-256, so a forged packet fails closed instead of yielding
//! different bytes. Distinct copies of the same `(source_block, ESI)` are kept up
//! to 16; if the first set fails that check, gather retries other copies, including
//! mixed copy positions, within 128 decode attempts. A pool with two or more sources
//! also retries reversed and rotated source orders inside that same budget. When the folder holds complete
//! mana for more than one file,
//! gather refuses (nothing written) instead of silently rebuilding one.

use crate::Result;
use raptorq::{
    partition, Decoder, Encoder, EncodingPacket, ObjectTransmissionInformation, PayloadId,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

pub const FT_MAGIC: [u8; 4] = *b"SGFT";
/// Largest packet symbol (bytes); also what `deluge --fountain` asks the encoder for.
pub(crate) const MTU: u16 = 16 * 1024;
/// Largest Encoding Symbol ID: RFC 6330 section 3.2, the ESI is a 24-bit field.
pub const MAX_ESI: u32 = (1 << 24) - 1;
/// Largest source block RFC 6330 supports (K'max, section 5.1.2 / Table 2).
/// Start of the error `gather` gives when a Channel folder does not hold enough mana yet.
pub(crate) const MANA_SHORT: &str = "not enough mana yet";
/// Start of the error `gather` gives when a Channel folder holds complete mana for more than one file.
pub(crate) const MANA_MIXED: &str = "this folder has complete Channel mana for more than one file";

const MAX_K: u32 = 56_403;
/// Refuse to allocate a decoder for more than this (a hostile OTI could ask for TBs).
const MAX_TRANSFER: u64 = 1 << 40;

fn err(m: impl Into<String>) -> crate::Error {
    crate::Error::Msg(m.into())
}

/// Encode one v2 packet file.
fn packet_v2(cfg: &[u8; 12], object: &[u8; 32], pkt: &EncodingPacket) -> Vec<u8> {
    let ser = pkt.serialize();
    let mut out = Vec::with_capacity(4 + 1 + 12 + 32 + ser.len() + 32);
    out.extend_from_slice(&FT_MAGIC);
    out.push(2);
    out.extend_from_slice(cfg);
    out.extend_from_slice(object);
    out.extend_from_slice(&ser);
    let h: [u8; 32] = Sha256::digest(&out).into();
    out.extend_from_slice(&h);
    out
}

/// One parsed packet file.
struct Parsed {
    cfg: [u8; 12],
    /// Object SHA-256 (v2 only).
    object: Option<[u8; 32]>,
    pkt: EncodingPacket,
}

/// Number of source symbols in each source block (RFC 6330 section 4.4.1.2:
/// Kt = ceil(F/T), Partition[Kt, Z]). `None` when the OTI is not one we will decode.
pub(crate) fn block_sizes(oti: &ObjectTransmissionInformation) -> Option<Vec<u32>> {
    let (f, t, z) = (
        oti.transfer_length(),
        u64::from(oti.symbol_size()),
        u32::from(oti.source_blocks()),
    );
    if f == 0 || f > MAX_TRANSFER || t == 0 || z == 0 || oti.sub_blocks() == 0 {
        return None;
    }
    let kt = u32::try_from(f.div_ceil(t)).ok()?;
    if kt < z {
        return None;
    }
    let (kl, ks, zl, _zs) = partition(kt, z);
    if kl > MAX_K {
        return None;
    }
    Some((0..z).map(|i| if i < zl { kl } else { ks }).collect())
}

fn parse_packet(b: &[u8]) -> std::result::Result<Parsed, String> {
    if b.len() < 5 || b[0..4] != FT_MAGIC {
        return Err("not a Channel mana file".into());
    }
    let (cfg_at, body_at, end, object) = match b[4] {
        1 => (5usize, 17usize, b.len(), None),
        2 => {
            if b.len() < 4 + 1 + 12 + 32 + 4 + 32 {
                return Err("cut off".into());
            }
            let end = b.len() - 32;
            let want: [u8; 32] = Sha256::digest(&b[..end]).into();
            if b[end..] != want {
                return Err("checksum mismatch (damaged)".into());
            }
            let mut o = [0u8; 32];
            o.copy_from_slice(&b[17..49]);
            (5, 49, end, Some(o))
        }
        v => return Err(format!("unknown packet version {v}")),
    };
    if end < body_at + 4 {
        return Err("cut off".into());
    }
    let mut cfg = [0u8; 12];
    cfg.copy_from_slice(&b[cfg_at..cfg_at + 12]);
    let oti = ObjectTransmissionInformation::deserialize(&cfg);
    let sizes = block_sizes(&oti).ok_or("unusable transmission parameters")?;
    let body = &b[body_at..end];
    if body.len() != 4 + usize::from(oti.symbol_size()) {
        return Err("wrong symbol size (damaged or cut off)".into());
    }
    let pkt = EncodingPacket::deserialize(body);
    if usize::from(pkt.payload_id().source_block_number()) >= sizes.len() {
        return Err("source block number out of range".into());
    }
    Ok(Parsed { cfg, object, pkt })
}

/// What one mana packet says about the archive it carries (keyless).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PacketInfo {
    /// Size of the Sigil Archive the packets rebuild.
    pub archive_len: u64,
    /// Source symbols in all blocks: about this many packets rebuild it.
    pub source_symbols: u64,
    /// The packet passed its own checks.
    pub intact: bool,
}

/// [`PacketInfo`] of the packet file at `path`, read whole only when it is at most `max` bytes.
pub(crate) fn packet_info_path(path: &Path, max: u64) -> Option<PacketInfo> {
    use std::io::Read;
    let f = fs::File::open(path).ok()?;
    if f.metadata().ok()?.len() > max {
        return None;
    }
    let mut b = Vec::new();
    f.take(max).read_to_end(&mut b).ok()?;
    let p = parse_packet(&b).ok()?;
    let oti = ObjectTransmissionInformation::deserialize(&p.cfg);
    let sizes = block_sizes(&oti)?;
    Some(PacketInfo {
        archive_len: oti.transfer_length(),
        source_symbols: sizes.iter().map(|&s| u64::from(s)).sum(),
        intact: true,
    })
}

/// What `deluge --fountain` found and wrote in the output folder.
///
/// `--extra N` is a target, not an increment: each source block ends up with
/// K + N valid packets of this file (K = its source-symbol count). Packets already
/// in the folder count toward it only if they are byte-for-byte the packet this
/// file produces for their symbol ID; nothing that is already there is overwritten.
#[derive(Debug, Default, Clone)]
pub struct DelugeReport {
    /// Valid packets of this file wanted in the folder: sum over blocks of K + extra.
    pub target: u32,
    /// Valid packets of this file that were already there and were kept (counted
    /// toward the target; may exceed it when an earlier run used a bigger `--extra`).
    pub kept: u32,
    /// New packet files written by this run.
    pub written: u32,
    /// `.mana` files not counted: unreadable, damaged, or claiming to be this file
    /// but not matching it. Left in place.
    pub bad: Vec<(PathBuf, String)>,
    /// `.mana` files of another file. Left in place, not counted.
    pub stray: Vec<PathBuf>,
    /// Extra copies of a packet already counted (same block and symbol ID).
    pub duplicates: usize,
}

impl DelugeReport {
    /// Valid packets of this file in the folder after the run.
    pub fn total(&self) -> u32 {
        self.kept.saturating_add(self.written)
    }
}

/// Write source packets plus `repair` extra RaptorQ packets of the whole .sg1,
/// with random ESIs (the default; see the module docs). Returns how many valid
/// packets of this file the folder holds afterwards.
pub fn deluge_fountain(file: &[u8], dir: &Path, repair: u32) -> Result<u32> {
    deluge_fountain_opts(file, dir, repair, false)
}

/// Like [`deluge_fountain`]; `sequential` writes ESIs 0..K+repair-1 per block
/// (the order used before random numbering). See [`deluge_fountain_report`].
pub fn deluge_fountain_opts(file: &[u8], dir: &Path, repair: u32, sequential: bool) -> Result<u32> {
    deluge_fountain_report(file, dir, repair, sequential).map(|r| r.total())
}

/// The packet this file's encoder produces for `esi` in one source block.
fn expected_packet(
    block: &raptorq::SourceBlockEncoder,
    source: &[EncodingPacket],
    esi: u32,
) -> Result<EncodingPacket> {
    let k = source.len() as u32;
    if esi < k {
        source
            .get(esi as usize)
            .cloned()
            .ok_or_else(|| err("internal: source symbol out of range"))
    } else {
        block
            .repair_packets(esi - k, 1)
            .into_iter()
            .next()
            .ok_or_else(|| err("internal: no repair packet"))
    }
}

/// Top the folder up to `repair` spare packets per source block beyond K (see
/// [`DelugeReport`]). Random mode (default) counts the valid packets of this file
/// already in `dir` (any name, v1 or v2) and writes only the missing number, with
/// fresh random ESIs that collide with none already there; at or above the target
/// it writes nothing. `sequential` fills in the missing `mana-NNNNN.mana` files of
/// ESIs 0..K+repair-1; an existing one that does not match is reported, not replaced.
pub fn deluge_fountain_report(
    file: &[u8],
    dir: &Path,
    repair: u32,
    sequential: bool,
) -> Result<DelugeReport> {
    deluge_fountain_with(file, dir, repair, sequential, &mut random_esi)
}

/// Consecutive already-taken random ESIs tolerated before a top-up gives up.
const ESI_MISS_LIMIT: u32 = 100_000;

fn esi_miss_err(sbn: usize, misses: u32, written: u32, missing: u32) -> crate::Error {
    err(format!(
        "could not find a fresh symbol ID for block {sbn} after {misses} tries; \
         wrote {}, {missing} still short",
        crate::pretty::count(u64::from(written), "new packet", "new packets")
    ))
}

/// A fresh ESI from the OS random source, masked to the 24-bit ESI space.
fn random_esi() -> Result<u32> {
    let mut r = [0u8; 4];
    getrandom::getrandom(&mut r).map_err(|e| err(format!("random ESI: {e}")))?;
    Ok(u32::from_le_bytes(r) & MAX_ESI)
}

/// [`deluge_fountain_report`] with the source of random ESIs passed in, so tests
/// can make a whole transfer repeatable with a seeded generator. Values above
/// [`MAX_ESI`] are masked into range.
pub(crate) fn deluge_fountain_with(
    file: &[u8],
    dir: &Path,
    repair: u32,
    sequential: bool,
    next_esi: &mut dyn FnMut() -> Result<u32>,
) -> Result<DelugeReport> {
    if file.len() >= 4 && file.starts_with(&crate::work::WORK_MAGIC) {
        return Err(err(
            "work pack: channel each star, or Scatter the pack first.",
        ));
    }
    if file.is_empty() {
        return Err(err("nothing to rain: the file is empty"));
    }
    fs::create_dir_all(dir).map_err(|e| err(e.to_string()))?;
    let enc = Encoder::with_defaults(file, MTU);
    let cfg = enc.get_config().serialize();
    let object: [u8; 32] = Sha256::digest(file).into();
    let blocks = enc.get_block_encoders();
    let sources: Vec<Vec<EncodingPacket>> = blocks.iter().map(|b| b.source_packets()).collect();
    let mut rep = DelugeReport::default();
    if sequential {
        for (i, pkt) in enc.get_encoded_packets(repair).iter().enumerate() {
            rep.target = rep.target.saturating_add(1);
            let path = dir.join(format!("mana-{i:05}.{MANA_EXT}"));
            let want = packet_v2(&cfg, &object, pkt);
            if path.exists() {
                if fs::read(&path).ok().as_deref() == Some(want.as_slice()) {
                    rep.kept += 1;
                } else {
                    rep.bad.push((
                        path,
                        "does not match this file's packet; left in place".into(),
                    ));
                }
            } else {
                write_new(&path, &want)?;
                rep.written += 1;
            }
        }
        return Ok(rep);
    }
    // Per block: ESIs of valid packets of this file, and every ESI any packet of
    // this file claims (valid or not), so new ones never collide.
    let mut valid: Vec<HashSet<u32>> = vec![HashSet::new(); blocks.len()];
    let mut taken: Vec<HashSet<u32>> = vec![HashSet::new(); blocks.len()];
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| err(e.to_string()))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| crate::fountain::is_packet_file(p))
        .collect();
    files.sort();
    for p in files {
        let x = match fs::read(&p) {
            Ok(b) => match parse_packet(&b) {
                Ok(x) => x,
                Err(why) => {
                    rep.bad.push((p, why));
                    continue;
                }
            },
            Err(e) => {
                rep.bad.push((p, e.to_string()));
                continue;
            }
        };
        if x.cfg != cfg || x.object.is_some_and(|o| o != object) {
            rep.stray.push(p);
            continue;
        }
        let id = x.pkt.payload_id();
        let (sbn, esi) = (
            usize::from(id.source_block_number()),
            id.encoding_symbol_id(),
        );
        let (Some(block), Some(source)) = (blocks.get(sbn), sources.get(sbn)) else {
            rep.bad.push((p, "source block number out of range".into()));
            continue;
        };
        let want = expected_packet(block, source, esi)?;
        if want.serialize() != x.pkt.serialize() {
            if x.object.is_some() {
                taken[sbn].insert(esi);
                rep.bad.push((
                    p,
                    "symbol does not match this file (damaged or forged)".into(),
                ));
            } else {
                // v1 carries no object id: same parameters, but another file.
                rep.stray.push(p);
            }
            continue;
        }
        taken[sbn].insert(esi);
        if valid[sbn].insert(esi) {
            rep.kept += 1;
        } else {
            rep.duplicates += 1;
        }
    }
    for (sbn, (block, source)) in blocks.iter().zip(&sources).enumerate() {
        let k = source.len() as u32;
        let sbn_u8 = u8::try_from(sbn).map_err(|_| err("internal: too many source blocks"))?;
        let want = k.saturating_add(repair);
        rep.target = rep.target.saturating_add(want);
        let mut missing = want.saturating_sub(valid[sbn].len() as u32);
        // Fail closed instead of spinning forever if the ESI source keeps repeating
        // taken IDs (a stuck generator, or a block whose ESI space is used up).
        let mut misses = 0u32;
        while missing > 0 {
            let esi = next_esi()? & MAX_ESI;
            let path = dir.join(format!("mana-{sbn_u8:03}-{esi:08}.{MANA_EXT}"));
            if taken[sbn].contains(&esi) || path.exists() {
                misses += 1;
                if misses >= ESI_MISS_LIMIT {
                    return Err(esi_miss_err(sbn, misses, rep.written, missing));
                }
                continue;
            }
            misses = 0;
            let pkt = expected_packet(block, source, esi)?;
            debug_assert_eq!(pkt.payload_id(), &PayloadId::new(sbn_u8, esi));
            write_new(&path, &packet_v2(&cfg, &object, &pkt))?;
            taken[sbn].insert(esi);
            rep.written += 1;
            missing -= 1;
        }
    }
    Ok(rep)
}

/// Write a packet file whole (temp + rename), so a reader never sees half of one.
fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut part = path.as_os_str().to_os_string();
    part.push(".part");
    let part = PathBuf::from(part);
    fs::write(&part, bytes).map_err(|e| err(e.to_string()))?;
    fs::rename(&part, path).map_err(|e| err(e.to_string()))
}

/// What gather did with the packet files in a folder.
#[derive(Debug, Default, Clone)]
pub struct FountainReport {
    /// Distinct packets used for the chosen object.
    pub packets: usize,
    /// Source symbols needed in total (sum of K over the source blocks).
    pub needed: u32,
    /// `.mana` files skipped as damaged / unreadable, with the reason.
    pub bad: Vec<(PathBuf, String)>,
    /// `.mana` files skipped because they belong to another file (stray).
    pub stray: Vec<PathBuf>,
    /// Duplicate packets (same block and ESI) ignored.
    pub duplicates: usize,
}

impl FountainReport {
    /// One line naming the skipped files, or empty.
    pub fn skipped_note(&self) -> String {
        let mut parts = Vec::new();
        if !self.bad.is_empty() {
            parts.push(format!("{} damaged", self.bad.len()));
        }
        if !self.stray.is_empty() {
            parts.push(format!("{} from another file", self.stray.len()));
        }
        if parts.is_empty() {
            String::new()
        } else {
            format!("skipped packet files: {}", parts.join(", "))
        }
    }
}

pub fn gather_fountain(dir: &Path) -> Result<Vec<u8>> {
    gather_fountain_report(dir).map(|(d, _)| d)
}

/// Rebuild from the `.mana` mana files in `dir`. Damaged and stray packet files are
/// skipped (listed in the report); when too few are left the error says how many
/// more are needed ("have 4 of 10 needed, need 6 more").
/// Packets of the chosen object in a folder, deduplicated, with per-block counts.
struct Collected {
    rep: FountainReport,
    chosen: ([u8; 12], Option<[u8; 32]>),
    sizes: Vec<u32>,
    have: Vec<u32>,
    uniq: Vec<EncodingPacket>,
    /// Distinct payloads for each kept `(source_block, ESI)`, first-seen order.
    copies: Vec<Vec<EncodingPacket>>,
    /// Files that already have enough distinct packets to rebuild.
    complete: usize,
    /// True when these packets rebuilt and matched the object SHA-256.
    verified: bool,
}

/// True when this group already has at least as many distinct packets as source symbols.
fn group_is_complete(cfg: &[u8; 12], pkts: &[&EncodingPacket]) -> bool {
    let oti = ObjectTransmissionInformation::deserialize(cfg);
    let Some(sizes) = block_sizes(&oti) else {
        return false;
    };
    let needed: u32 = sizes.iter().sum();
    if needed == 0 {
        return false;
    }
    let mut seen: HashSet<(u8, u32)> = HashSet::new();
    for pkt in pkts {
        let id = pkt.payload_id();
        seen.insert((id.source_block_number(), id.encoding_symbol_id()));
    }
    (seen.len() as u32) >= needed
}

/// How many distinct files in `parsed` already have enough packets to rebuild.
///
/// v2 packets are grouped by object id. Old v1 packets (no object id) are grouped
/// by transmission parameters and only count as their own file when no v2 object
/// with the same parameters is present (so old and new packets of one file still
/// pool together).
fn complete_file_count(parsed: &[(PathBuf, Parsed)]) -> usize {
    let mut v2: BTreeMap<([u8; 12], [u8; 32]), Vec<&EncodingPacket>> = BTreeMap::new();
    let mut v1: BTreeMap<[u8; 12], Vec<&EncodingPacket>> = BTreeMap::new();
    for (_, x) in parsed {
        match x.object {
            Some(o) => v2.entry((x.cfg, o)).or_default().push(&x.pkt),
            None => v1.entry(x.cfg).or_default().push(&x.pkt),
        }
    }
    let mut n = 0usize;
    for ((cfg, _), pkts) in &v2 {
        if group_is_complete(cfg, pkts) {
            n += 1;
        }
    }
    for (cfg, pkts) in &v1 {
        if v2.keys().any(|(c, _)| c == cfg) {
            continue;
        }
        if group_is_complete(cfg, pkts) {
            n += 1;
        }
    }
    n
}

fn mixed_complete_err(n: usize) -> crate::Error {
    err(format!(
        "{MANA_MIXED} ({n} files); nothing was written. put each file's packets in its own folder, then run: sigil gather -o <file.sg1> <folder>"
    ))
}

/// Error when `dir` already holds complete mana for more than one file; `None` otherwise
/// (including an empty or short folder).
pub fn mixed_complete_mana_error(dir: &Path) -> Option<crate::Error> {
    match collect(dir) {
        Ok(c) if c.complete >= 2 => Some(mixed_complete_err(c.complete)),
        _ => None,
    }
}

fn collect(dir: &Path) -> Result<Collected> {
    let mut rep = FountainReport::default();
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| err(e.to_string()))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| crate::fountain::is_packet_file(p))
        .collect();
    files.sort();
    let mut parsed = Vec::new();
    for p in files {
        match fs::read(&p) {
            Ok(b) => match parse_packet(&b) {
                Ok(x) => parsed.push((p, x)),
                Err(why) => rep.bad.push((p, why)),
            },
            Err(e) => rep.bad.push((p, e.to_string())),
        }
    }
    if parsed.is_empty() {
        let note = rep.skipped_note();
        return Err(err(if note.is_empty() {
            "no Channel mana (.mana files) here".to_string()
        } else {
            format!("no usable Channel mana here ({note})")
        }));
    }
    // Choose the object: the v2 object with the most packets, else the commonest v1 config.
    let mut by_obj: BTreeMap<([u8; 12], [u8; 32]), usize> = BTreeMap::new();
    let mut by_cfg: BTreeMap<[u8; 12], usize> = BTreeMap::new();
    for (_, x) in &parsed {
        match x.object {
            Some(o) => *by_obj.entry((x.cfg, o)).or_default() += 1,
            None => *by_cfg.entry(x.cfg).or_default() += 1,
        }
    }
    let chosen: ([u8; 12], Option<[u8; 32]>) = match by_obj
        .iter()
        .max_by_key(|(k, n)| (**n, std::cmp::Reverse(**k)))
    {
        Some(((c, o), _)) => (*c, Some(*o)),
        None => match by_cfg
            .iter()
            .max_by_key(|(k, n)| (**n, std::cmp::Reverse(**k)))
        {
            Some((c, _)) => (*c, None),
            None => return Err(err("no Channel mana (.mana files) here")),
        },
    };
    let complete = complete_file_count(&parsed);
    // v2 packets of the chosen object first; old v1 packets with the same transmission
    // parameters after them (they carry no object id; the final check still applies).
    let mut ordered: Vec<EncodingPacket> = Vec::new();
    let mut v1_tail: Vec<EncodingPacket> = Vec::new();
    for (p, x) in parsed {
        if x.cfg != chosen.0 {
            rep.stray.push(p);
            continue;
        }
        match (x.object, chosen.1) {
            (Some(o), Some(c)) if o == c => ordered.push(x.pkt),
            (Some(_), _) => rep.stray.push(p),
            (None, _) => v1_tail.push(x.pkt),
        }
    }
    ordered.extend(v1_tail);
    let oti = ObjectTransmissionInformation::deserialize(&chosen.0);
    let sizes = block_sizes(&oti).ok_or_else(|| err("unusable transmission parameters"))?;
    rep.needed = sizes.iter().sum();
    let mut index: HashMap<(u8, u32), usize> = HashMap::new();
    let mut copies: Vec<Vec<EncodingPacket>> = Vec::new();
    let mut have = vec![0u32; sizes.len()];
    for pkt in ordered {
        crate::repair_ctl::check()?;
        let id = pkt.payload_id();
        let key = (id.source_block_number(), id.encoding_symbol_id());
        if let Some(&gi) = index.get(&key) {
            let group = copies
                .get_mut(gi)
                .ok_or_else(|| err("internal: candidate group missing"))?;
            if group.len() < MAX_ALT_COPIES
                && !group.iter().any(|p| p.serialize() == pkt.serialize())
            {
                group.push(pkt);
            }
            rep.duplicates += 1;
        } else {
            index.insert(key, copies.len());
            if let Some(slot) = have.get_mut(usize::from(id.source_block_number())) {
                *slot = slot.saturating_add(1);
            }
            copies.push(vec![pkt]);
        }
    }
    let uniq = copies
        .iter()
        .filter_map(|g| g.first().cloned())
        .collect::<Vec<_>>();
    Ok(Collected {
        rep,
        chosen,
        sizes,
        have,
        uniq,
        copies,
        complete,
        verified: false,
    })
}

pub fn gather_fountain_report(dir: &Path) -> Result<(Vec<u8>, FountainReport)> {
    let Collected {
        mut rep,
        chosen,
        sizes,
        have,
        uniq,
        copies,
        complete,
        verified: _,
    } = collect(dir)?;
    if complete >= 2 {
        return Err(mixed_complete_err(complete));
    }
    rep.packets = uniq.len();
    let note = rep.skipped_note();
    let note = if note.is_empty() {
        String::new()
    } else {
        format!("; {note}")
    };
    match decode_copy_groups(chosen, &copies) {
        Ok(data) => Ok((data, rep)),
        Err(e) if mana_short(&e) => {
            let usable: u32 = have.iter().zip(&sizes).map(|(h, k)| (*h).min(*k)).sum();
            let more: u32 = have
                .iter()
                .zip(&sizes)
                .map(|(h, k)| k.saturating_sub(*h))
                .sum();
            Err(err(if more > 0 {
                format!(
                    "{MANA_SHORT}: have {usable} of {} needed, need {more} more (keep raining){note}",
                    rep.needed
                )
            } else {
                format!(
                    "{MANA_SHORT}: have {} for {} needed; RaptorQ sometimes needs 1-2 extra, keep raining{note}",
                    rep.packets, rep.needed
                )
            }))
        }
        Err(e) => Err(e),
    }
}

/// Magic word at the start of a receiver report line (`gather --report`).
pub const NAK_MAGIC: &str = "SGNAK1";

/// Compact receiver report (deferred-NAK style, `sigil gather --report`): one short
/// ASCII line `SGNAK1 <object-id-prefix> <blocks> <have>/<needed> <need-list>` that fits
/// in one uplink packet. `<need-list>` gives, per source block, how many more packets
/// that block needs (K minus the distinct packets held, never negative), run-length
/// coded as comma-separated `count*value` or `value` items. Needs v2 packets (they carry
/// the object id). Reports what is here; it does not claim the data rebuilds.
/// How far a fountain folder got, for `gather --partial`. Never fails: a folder with no
/// usable packets reports zeros (damaged files counted, never as progress).
#[derive(Debug, Clone, Default)]
pub struct FountainProgress {
    /// Distinct packets of the chosen object (duplicates, damaged and stray not counted).
    pub packets_accepted: usize,
    /// Accepted packets that count toward a block (capped at each block's K).
    pub usable: u32,
    /// Source symbols needed in total.
    pub needed: u32,
    /// Packets still missing (at least; RaptorQ may want 1-2 extra).
    pub more: u32,
    pub blocks: usize,
    pub damaged: usize,
    pub stray: usize,
    pub duplicates: usize,
    /// The `gather --report` line, when the packets carry an object id.
    pub report: Option<String>,
    /// True when the counted packets rebuilt and matched the object SHA-256.
    /// False when the pool is short, unverified, or failed that check.
    pub verified: bool,
}

pub fn fountain_progress(dir: &Path) -> FountainProgress {
    match collect(dir) {
        Ok(c) => {
            let usable: u32 = c.have.iter().zip(&c.sizes).map(|(h, k)| (*h).min(*k)).sum();
            let more: u32 = c
                .have
                .iter()
                .zip(&c.sizes)
                .map(|(h, k)| k.saturating_sub(*h))
                .sum();
            let report = c.chosen.1.map(|obj| {
                let need: Vec<u32> = c
                    .have
                    .iter()
                    .zip(&c.sizes)
                    .map(|(h, k)| k.saturating_sub(*h))
                    .collect();
                format_report(&obj, &need, usable, c.rep.needed)
            });
            FountainProgress {
                packets_accepted: c.uniq.len(),
                usable,
                needed: c.rep.needed,
                more,
                blocks: c.sizes.len(),
                damaged: c.rep.bad.len(),
                stray: c.rep.stray.len(),
                duplicates: c.rep.duplicates,
                report,
                verified: more == 0 && gather_fountain(dir).is_ok(),
            }
        }
        Err(_) => FountainProgress {
            damaged: fs::read_dir(dir)
                .map(|rd| {
                    rd.flatten()
                        .filter(|e| crate::fountain::is_packet_file(&e.path()))
                        .count()
                })
                .unwrap_or(0),
            ..FountainProgress::default()
        },
    }
}

pub fn receiver_report(dir: &Path) -> Result<String> {
    let c = collect(dir)?;
    if c.complete >= 2 {
        return Err(mixed_complete_err(c.complete));
    }
    let Some(obj) = c.chosen.1 else {
        return Err(err(
            "these are old v1 packets (no object id); --report needs mana from a current `deluge --channel`",
        ));
    };
    let need: Vec<u32> = c
        .have
        .iter()
        .zip(&c.sizes)
        .map(|(h, k)| k.saturating_sub(*h))
        .collect();
    let usable: u32 = c.have.iter().zip(&c.sizes).map(|(h, k)| (*h).min(*k)).sum();
    let needed: u32 = c.sizes.iter().sum();
    Ok(format_report(&obj, &need, usable, needed))
}

/// Hex of the first 8 bytes of the object SHA-256 (the report's object id).
fn obj_prefix(obj: &[u8; 32]) -> String {
    obj[..8].iter().map(|b| format!("{b:02x}")).collect()
}

fn format_report(obj: &[u8; 32], need: &[u32], usable: u32, needed: u32) -> String {
    let mut items: Vec<String> = Vec::new();
    let mut i = 0;
    while i < need.len() {
        let v = need[i];
        let mut run = 1;
        while i + run < need.len() && need[i + run] == v {
            run += 1;
        }
        items.push(if run == 1 {
            v.to_string()
        } else {
            format!("{run}*{v}")
        });
        i += run;
    }
    format!(
        "{NAK_MAGIC} {} {} {usable}/{needed} {}",
        obj_prefix(obj),
        need.len(),
        items.join(",")
    )
}

/// Parse a receiver report and check it is for `file` (object id and block count must
/// match, or it is refused). Returns the per-block missing counts.
pub fn parse_report_for(file: &[u8], report: &str) -> Result<Vec<u32>> {
    let bad = || {
        err("not a Sigil receiver report (expected `SGNAK1 <id> <blocks> <have>/<need> <list>`)")
    };
    let parts: Vec<&str> = report.split_whitespace().collect();
    if parts.len() != 5 || parts[0] != NAK_MAGIC {
        return Err(bad());
    }
    let object: [u8; 32] = Sha256::digest(file).into();
    if parts[1] != obj_prefix(&object) {
        return Err(err(
            "this report is for a different file (object id does not match); nothing written",
        ));
    }
    let blocks: usize = parts[2].parse().map_err(|_| bad())?;
    let enc = Encoder::with_defaults(file, MTU);
    let sizes: Vec<u32> = enc
        .get_block_encoders()
        .iter()
        .map(|b| b.source_packets().len() as u32)
        .collect();
    if blocks != sizes.len() {
        return Err(err(
            "report block count does not match this file; nothing written",
        ));
    }
    let mut need = Vec::with_capacity(blocks);
    for item in parts[4].split(',') {
        let (run, v) = match item.split_once('*') {
            Some((r, v)) => (
                r.parse::<usize>().map_err(|_| bad())?,
                v.parse::<u32>().map_err(|_| bad())?,
            ),
            None => (1, item.parse::<u32>().map_err(|_| bad())?),
        };
        if run == 0 || need.len() + run > blocks {
            return Err(bad());
        }
        need.extend(std::iter::repeat_n(v, run));
    }
    if need.len() != blocks {
        return Err(bad());
    }
    for (n, k) in need.iter().zip(&sizes) {
        if n > k {
            return Err(err(
                "report asks for more packets than a block has source symbols; refused",
            ));
        }
    }
    Ok(need)
}

/// Answer a receiver report: write exactly the missing count of fresh random-ESI
/// packets per block of `file` into `dir` (never overwriting). Returns packets written.
pub fn deluge_answer_report(file: &[u8], dir: &Path, report: &str) -> Result<u32> {
    let need = parse_report_for(file, report)?;
    answer_with(file, dir, &need, &mut random_esi)
}

fn answer_with(
    file: &[u8],
    dir: &Path,
    need: &[u32],
    next_esi: &mut dyn FnMut() -> Result<u32>,
) -> Result<u32> {
    fs::create_dir_all(dir).map_err(|e| err(e.to_string()))?;
    let enc = Encoder::with_defaults(file, MTU);
    let cfg = enc.get_config().serialize();
    let object: [u8; 32] = Sha256::digest(file).into();
    let mut written = 0u32;
    for (sbn, (block, n)) in enc.get_block_encoders().iter().zip(need).enumerate() {
        let source = block.source_packets();
        let k = source.len() as u32;
        let sbn_u8 = u8::try_from(sbn).map_err(|_| err("internal: too many source blocks"))?;
        let mut taken = HashSet::new();
        let mut left = *n;
        let mut misses = 0u32;
        while left > 0 {
            // Fresh repair symbols only (ESI >= K): the receiver may hold any source ones.
            let esi = next_esi()? & MAX_ESI;
            let path = dir.join(format!("mana-{sbn_u8:03}-{esi:08}.{MANA_EXT}"));
            if esi < k || !taken.insert(esi) || path.exists() {
                misses += 1;
                if misses >= ESI_MISS_LIMIT {
                    return Err(esi_miss_err(sbn, misses, written, left));
                }
                continue;
            }
            misses = 0;
            let pkt = expected_packet(block, &source, esi)?;
            write_new(&path, &packet_v2(&cfg, &object, &pkt))?;
            written += 1;
            left -= 1;
        }
    }
    Ok(written)
}

/// Extension of Channel packet files (one file = one mana). Only `.mana` is read or written.
pub const MANA_EXT: &str = "mana";

/// True for a Channel mana file (`.mana`).
pub fn is_packet_file(p: &Path) -> bool {
    p.extension().and_then(|x| x.to_str()) == Some(MANA_EXT)
}

pub fn is_fountain_dir(dir: &Path) -> bool {
    fs::read_dir(dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .any(|e| crate::fountain::is_packet_file(&e.path()))
}

/// True when `path` is a Channel folder or a single `.mana` packet file.
pub fn is_fountain_path(path: &Path) -> bool {
    is_packet_file(path) || is_fountain_dir(path)
}

/// What one source contributed to a Channel pool.
#[derive(Debug, Clone)]
pub struct SourceOutcome {
    /// Path as given.
    pub path: PathBuf,
    /// True when this source supplied at least one accepted packet of the rebuilt object.
    pub used: bool,
    /// Distinct packets of the chosen object taken from this source.
    pub packets_accepted: usize,
    /// Packet files from this source that were damaged, stray, unreadable, or duplicate.
    pub packets_rejected: usize,
    /// Why the whole source was skipped, if it was unreachable, empty, or unreadable.
    pub error_if_skipped: Option<String>,
}

/// Gather result plus per-source outcomes for a Channel pool.
#[derive(Debug, Clone)]
pub struct FountainPool {
    /// Combined packet report (same fields as a single-folder gather).
    pub report: FountainReport,
    /// One entry per source, in the order given.
    pub sources: Vec<SourceOutcome>,
}

/// One parsed packet tagged with the source it came from.
struct PoolPacket {
    path: PathBuf,
    parsed: Parsed,
    source: usize,
}

fn skip_outcome(path: &Path, why: String) -> SourceOutcome {
    SourceOutcome {
        path: path.to_path_buf(),
        used: false,
        packets_accepted: 0,
        packets_rejected: 0,
        error_if_skipped: Some(why),
    }
}

/// Packet files held by one source: every `.mana` in a folder, or the file itself.
fn packet_files_of(path: &Path) -> std::result::Result<Vec<PathBuf>, String> {
    let meta = fs::metadata(path).map_err(|e| e.to_string())?;
    if meta.is_dir() {
        let mut files: Vec<PathBuf> = fs::read_dir(path)
            .map_err(|e| e.to_string())?
            .flatten()
            .map(|e| e.path())
            .filter(|p| is_packet_file(p))
            .collect();
        files.sort();
        Ok(files)
    } else if meta.is_file() {
        Ok(vec![path.to_path_buf()])
    } else {
        Err("not a file or folder".into())
    }
}

fn read_pool_sources(
    sources: &[&Path],
) -> Result<(Vec<PoolPacket>, Vec<SourceOutcome>, FountainReport)> {
    let mut parsed = Vec::new();
    let mut outcomes = Vec::with_capacity(sources.len());
    let mut rep = FountainReport::default();
    for (si, src) in sources.iter().enumerate() {
        crate::repair_ctl::check()?;
        let files = match packet_files_of(src) {
            Ok(f) => f,
            Err(why) => {
                outcomes.push(skip_outcome(src, why));
                continue;
            }
        };
        if files.is_empty() {
            outcomes.push(skip_outcome(
                src,
                "no Channel mana (.mana files) here".into(),
            ));
            continue;
        }
        let mut outcome = SourceOutcome {
            path: (*src).to_path_buf(),
            used: false,
            packets_accepted: 0,
            packets_rejected: 0,
            error_if_skipped: None,
        };
        let mut any_parsed = false;
        for p in files {
            crate::repair_ctl::check()?;
            match fs::read(&p) {
                Ok(b) => match parse_packet(&b) {
                    Ok(x) => {
                        any_parsed = true;
                        parsed.push(PoolPacket {
                            path: p,
                            parsed: x,
                            source: si,
                        });
                    }
                    Err(why) => {
                        outcome.packets_rejected += 1;
                        rep.bad.push((p, why));
                    }
                },
                Err(e) => {
                    outcome.packets_rejected += 1;
                    rep.bad.push((p, e.to_string()));
                }
            }
        }
        if !any_parsed {
            outcome.error_if_skipped = Some("no usable Channel mana here".into());
        }
        outcomes.push(outcome);
    }
    Ok((parsed, outcomes, rep))
}

fn object_keys(parsed: &[PoolPacket]) -> Vec<([u8; 12], Option<[u8; 32]>)> {
    let mut v2: BTreeMap<([u8; 12], [u8; 32]), usize> = BTreeMap::new();
    let mut v1: BTreeMap<[u8; 12], usize> = BTreeMap::new();
    for x in parsed {
        match x.parsed.object {
            Some(o) => *v2.entry((x.parsed.cfg, o)).or_default() += 1,
            None => *v1.entry(x.parsed.cfg).or_default() += 1,
        }
    }
    let mut keys: Vec<([u8; 12], Option<[u8; 32]>)> =
        v2.keys().map(|(c, o)| (*c, Some(*o))).collect();
    for cfg in v1.keys() {
        if !v2.keys().any(|(c, _)| c == cfg) {
            keys.push((*cfg, None));
        }
    }
    keys
}

fn packets_for_object(
    parsed: &[PoolPacket],
    chosen: ([u8; 12], Option<[u8; 32]>),
    skip_source: Option<usize>,
) -> Vec<&PoolPacket> {
    let mut ordered = Vec::new();
    let mut v1_tail = Vec::new();
    for x in parsed {
        if skip_source == Some(x.source) {
            continue;
        }
        if x.parsed.cfg != chosen.0 {
            continue;
        }
        match (x.parsed.object, chosen.1) {
            (Some(o), Some(c)) if o == c => ordered.push(x),
            (Some(_), _) => {}
            (None, _) => v1_tail.push(x),
        }
    }
    ordered.extend(v1_tail);
    ordered
}

/// Successful decode of one object from a packet list.
struct DecodedObject {
    data: Vec<u8>,
    needed: u32,
    packets: usize,
    duplicates: usize,
    /// Source index and path of each packet used in the winning decode.
    used: Vec<(usize, PathBuf)>,
}

/// Cap on distinct copies kept and tried per `(source_block, ESI)` so a crafted
/// pool cannot force an unbounded decode search.
const MAX_ALT_COPIES: usize = 16;
/// Cap on decode attempts while retrying duplicate copies (uniform index,
/// per-source copies, then mixed positions).
const MAX_DECODE_ATTEMPTS: usize = 128;
/// When a pool has two or more sources, the listed source order uses at most
/// this many decode attempts so a reversed or rotated order still has budget.
const PRIMARY_SOURCE_ORDER_ATTEMPTS: usize = MAX_DECODE_ATTEMPTS / 2;

fn sha_mismatch(e: &crate::Error) -> bool {
    e.to_string()
        .contains("do not match the packets' object SHA-256")
}

fn mana_short(e: &crate::Error) -> bool {
    e.to_string().starts_with(MANA_SHORT)
}

fn packet_key(pkt: &PoolPacket) -> (u8, u32) {
    let id = pkt.parsed.pkt.payload_id();
    (id.source_block_number(), id.encoding_symbol_id())
}

/// Distinct packet payloads for each `(source_block, ESI)`, first-seen order.
fn candidate_groups<'a>(ordered: &[&'a PoolPacket]) -> Result<Vec<Vec<&'a PoolPacket>>> {
    let mut index: HashMap<(u8, u32), usize> = HashMap::new();
    let mut groups: Vec<Vec<&PoolPacket>> = Vec::new();
    for pkt in ordered {
        crate::repair_ctl::check()?;
        let key = packet_key(pkt);
        if let Some(&gi) = index.get(&key) {
            let group = groups
                .get_mut(gi)
                .ok_or_else(|| err("internal: candidate group missing"))?;
            if group.len() < MAX_ALT_COPIES
                && !group
                    .iter()
                    .any(|p| p.parsed.pkt.serialize() == pkt.parsed.pkt.serialize())
            {
                group.push(*pkt);
            }
        } else {
            index.insert(key, groups.len());
            groups.push(vec![*pkt]);
        }
    }
    Ok(groups)
}

fn pick_alt<'a>(groups: &'a [Vec<&'a PoolPacket>], alt: usize) -> Result<Vec<&'a PoolPacket>> {
    let mut uniq = Vec::with_capacity(groups.len());
    for g in groups {
        let pkt = g
            .get(alt)
            .or_else(|| g.last())
            .copied()
            .ok_or_else(|| err("internal: empty candidate group"))?;
        uniq.push(pkt);
    }
    Ok(uniq)
}

fn pick_indices<'a, T>(groups: &'a [Vec<T>], indices: &[usize]) -> Result<Vec<&'a T>> {
    let mut uniq = Vec::with_capacity(groups.len());
    for (g, &alt) in groups.iter().zip(indices) {
        let pkt = g
            .get(alt)
            .or_else(|| g.last())
            .ok_or_else(|| err("internal: empty candidate group"))?;
        uniq.push(pkt);
    }
    if uniq.len() != groups.len() {
        return Err(err("internal: retry index length mismatch"));
    }
    Ok(uniq)
}

fn next_combination(comb: &mut [usize], n: usize) -> bool {
    let k = comb.len();
    if k == 0 || k > n {
        return false;
    }
    let mut i = k;
    while i > 0 {
        i -= 1;
        let Some(slot) = comb.get_mut(i) else {
            return false;
        };
        if *slot != i + n - k {
            *slot += 1;
            for j in i + 1..k {
                let prev = comb.get(j - 1).copied().unwrap_or(0);
                if let Some(dst) = comb.get_mut(j) {
                    *dst = prev + 1;
                }
            }
            return true;
        }
    }
    false
}

fn next_varied(vals: &mut [usize], maxes: &[usize]) -> bool {
    let mut i = vals.len();
    while i > 0 {
        i -= 1;
        let (Some(v), Some(&max)) = (vals.get_mut(i), maxes.get(i)) else {
            return false;
        };
        if *v < max {
            *v += 1;
            for later in vals.iter_mut().skip(i + 1) {
                *later = 1;
            }
            return true;
        }
    }
    false
}

fn mixed_maxes(lens: &[usize], dup: &[usize], comb: &[usize], radius: usize) -> (Vec<usize>, bool) {
    let mut maxes = Vec::with_capacity(comb.len());
    let mut can_reach = false;
    for &ci in comb {
        let Some(&dup_i) = dup.get(ci) else {
            maxes.push(1);
            continue;
        };
        let len = lens.get(dup_i).copied().unwrap_or(1).min(MAX_ALT_COPIES);
        let hi = len.saturating_sub(1).min(radius).max(1);
        if hi >= radius {
            can_reach = true;
        }
        maxes.push(hi);
    }
    (maxes, can_reach)
}

fn dist1_choice(lens: &[usize], dup_i: usize, copy_idx: usize) -> Vec<usize> {
    let mut idx = vec![0usize; lens.len()];
    if let Some(slot) = idx.get_mut(dup_i) {
        *slot = copy_idx;
    }
    idx
}

fn mixed_choice_vec(
    lens: &[usize],
    dup: &[usize],
    comb: &[usize],
    vals: &[usize],
) -> Option<Vec<usize>> {
    let dist = comb.len();
    let uniform = dist == dup.len() && vals.windows(2).all(|w| w[0] == w[1]);
    if uniform {
        return None;
    }
    let mut idx = vec![0usize; lens.len()];
    for (k, &ci) in comb.iter().enumerate() {
        if let (Some(&dup_i), Some(&v)) = (dup.get(ci), vals.get(k)) {
            if let Some(slot) = idx.get_mut(dup_i) {
                *slot = v;
            }
        }
    }
    Some(idx)
}

/// Stream A: one symbol at a time, walking that symbol's copy indexes.
struct Dist1SymbolMajor {
    lens: Vec<usize>,
    dup: Vec<usize>,
    ci: usize,
    copy_idx: usize,
}

impl Dist1SymbolMajor {
    fn new(lens: &[usize], dup: &[usize]) -> Self {
        Self {
            lens: lens.to_vec(),
            dup: dup.to_vec(),
            ci: 0,
            copy_idx: 1,
        }
    }

    fn next_choice(&mut self) -> Option<Vec<usize>> {
        while self.ci < self.dup.len() {
            let &dup_i = self.dup.get(self.ci)?;
            let len = self
                .lens
                .get(dup_i)
                .copied()
                .unwrap_or(1)
                .min(MAX_ALT_COPIES);
            if self.copy_idx < len {
                let idx = dist1_choice(&self.lens, dup_i, self.copy_idx);
                self.copy_idx = self.copy_idx.saturating_add(1);
                return Some(idx);
            }
            self.ci = self.ci.saturating_add(1);
            self.copy_idx = 1;
        }
        None
    }
}

/// Stream C: one copy index at a time, walking every duplicated symbol.
struct Dist1RadiusMajor {
    lens: Vec<usize>,
    dup: Vec<usize>,
    max_len: usize,
    copy_idx: usize,
    ci: usize,
}

impl Dist1RadiusMajor {
    fn new(lens: &[usize], dup: &[usize], max_len: usize) -> Self {
        Self {
            lens: lens.to_vec(),
            dup: dup.to_vec(),
            max_len,
            copy_idx: 1,
            ci: 0,
        }
    }

    fn next_choice(&mut self) -> Option<Vec<usize>> {
        while self.copy_idx < self.max_len {
            while self.ci < self.dup.len() {
                let &dup_i = self.dup.get(self.ci)?;
                self.ci = self.ci.saturating_add(1);
                let len = self
                    .lens
                    .get(dup_i)
                    .copied()
                    .unwrap_or(1)
                    .min(MAX_ALT_COPIES);
                if self.copy_idx < len {
                    return Some(dist1_choice(&self.lens, dup_i, self.copy_idx));
                }
            }
            self.copy_idx = self.copy_idx.saturating_add(1);
            self.ci = 0;
        }
        None
    }
}

/// Stream B: each pair of duplicated symbols, walking copy-index radius upward.
struct Dist2PairMajor {
    lens: Vec<usize>,
    dup: Vec<usize>,
    n: usize,
    max_len: usize,
    comb: Vec<usize>,
    radius: usize,
    vals: Vec<usize>,
    maxes: Vec<usize>,
    live: bool,
    finished: bool,
}

impl Dist2PairMajor {
    fn new(lens: &[usize], dup: &[usize], max_len: usize) -> Self {
        let n = dup.len();
        let mut walk = Self {
            lens: lens.to_vec(),
            dup: dup.to_vec(),
            n,
            max_len,
            comb: vec![0, 1],
            radius: 1,
            vals: vec![1, 1],
            maxes: vec![1, 1],
            live: false,
            finished: n < 2,
        };
        if !walk.finished {
            walk.arm_radius();
        }
        walk
    }

    fn arm_radius(&mut self) {
        loop {
            if self.finished {
                return;
            }
            if self.radius >= self.max_len {
                if next_combination(&mut self.comb, self.n) {
                    self.radius = 1;
                    continue;
                }
                self.finished = true;
                self.live = false;
                return;
            }
            let (maxes, can_reach) = mixed_maxes(&self.lens, &self.dup, &self.comb, self.radius);
            if can_reach {
                self.maxes = maxes;
                self.vals = vec![1usize; self.comb.len()];
                self.live = true;
                return;
            }
            self.radius = self.radius.saturating_add(1);
        }
    }

    fn next_choice(&mut self) -> Option<Vec<usize>> {
        loop {
            if self.finished {
                return None;
            }
            if !self.live {
                self.arm_radius();
                if self.finished {
                    return None;
                }
            }
            let peak = self.vals.iter().copied().max().unwrap_or(0);
            let at_radius = peak == self.radius;
            let choice = if at_radius {
                mixed_choice_vec(&self.lens, &self.dup, &self.comb, &self.vals)
            } else {
                None
            };
            if next_varied(&mut self.vals, &self.maxes) {
                if choice.is_some() {
                    return choice;
                }
                continue;
            }
            self.live = false;
            self.radius = self.radius.saturating_add(1);
            if choice.is_some() {
                return choice;
            }
        }
    }
}

fn take_unique_choice(
    next: &mut dyn FnMut() -> Option<Vec<usize>>,
    seen: &mut HashSet<Vec<usize>>,
) -> Option<Vec<usize>> {
    loop {
        let idx = next()?;
        if seen.insert(idx.clone()) {
            return Some(idx);
        }
    }
}

/// Mixed copy-index vectors for groups with more than one copy. Uniform
/// all-same-index vectors are left to the earlier uniform pass.
/// Three streams are interleaved and deduplicated: one symbol walking its copy
/// indexes, each pair walking copy-index radius upward, and one copy index
/// walking every duplicated symbol. Generation stops at `limit`.
fn mixed_copy_choices(lens: &[usize], limit: usize) -> Vec<Vec<usize>> {
    let dup: Vec<usize> = lens
        .iter()
        .enumerate()
        .filter(|(_, &n)| n > 1)
        .map(|(i, _)| i)
        .collect();
    let n = dup.len();
    if n < 2 || limit == 0 {
        return Vec::new();
    }
    let max_len = lens
        .iter()
        .copied()
        .max()
        .unwrap_or(1)
        .clamp(1, MAX_ALT_COPIES);
    let mut stream_a = Dist1SymbolMajor::new(lens, &dup);
    let mut stream_b = Dist2PairMajor::new(lens, &dup, max_len);
    let mut stream_c = Dist1RadiusMajor::new(lens, &dup, max_len);
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    while out.len() < limit {
        let mut progressed = false;
        if let Some(idx) = take_unique_choice(&mut || stream_a.next_choice(), &mut seen) {
            out.push(idx);
            progressed = true;
            if out.len() >= limit {
                break;
            }
        }
        if let Some(idx) = take_unique_choice(&mut || stream_b.next_choice(), &mut seen) {
            out.push(idx);
            progressed = true;
            if out.len() >= limit {
                break;
            }
        }
        if let Some(idx) = take_unique_choice(&mut || stream_c.next_choice(), &mut seen) {
            out.push(idx);
            progressed = true;
        }
        if !progressed {
            break;
        }
    }
    out
}

fn decode_encoding_set(
    chosen: ([u8; 12], Option<[u8; 32]>),
    uniq: &[&EncodingPacket],
) -> Result<Vec<u8>> {
    let oti = ObjectTransmissionInformation::deserialize(&chosen.0);
    let sizes = block_sizes(&oti).ok_or_else(|| err("unusable transmission parameters"))?;
    let needed: u32 = sizes.iter().sum();
    let mut have = vec![0u32; sizes.len()];
    for pkt in uniq {
        crate::repair_ctl::check()?;
        let sbn = usize::from(pkt.payload_id().source_block_number());
        if let Some(slot) = have.get_mut(sbn) {
            *slot = slot.saturating_add(1);
        }
    }
    let mut dec = Decoder::new(oti);
    let mut out = None;
    for pkt in uniq {
        crate::repair_ctl::check()?;
        if let Some(data) = dec.decode((*pkt).clone()) {
            out = Some(data);
            break;
        }
    }
    let Some(data) = out else {
        let usable: u32 = have.iter().zip(&sizes).map(|(h, k)| (*h).min(*k)).sum();
        let more: u32 = have
            .iter()
            .zip(&sizes)
            .map(|(h, k)| k.saturating_sub(*h))
            .sum();
        return Err(err(if more > 0 {
            format!(
                "{MANA_SHORT}: have {usable} of {needed} needed, need {more} more (keep raining)"
            )
        } else {
            format!(
                "{MANA_SHORT}: have {} for {needed} needed; RaptorQ sometimes needs 1-2 extra, keep raining",
                uniq.len()
            )
        }));
    };
    if let Some(want) = chosen.1 {
        let got: [u8; 32] = Sha256::digest(&data).into();
        if got != want {
            return Err(err(
                "rebuilt bytes do not match the packets' object SHA-256 (forged or mixed packets); nothing written",
            ));
        }
    }
    Ok(data)
}

fn decode_copy_groups(
    chosen: ([u8; 12], Option<[u8; 32]>),
    groups: &[Vec<EncodingPacket>],
) -> Result<Vec<u8>> {
    let lens: Vec<usize> = groups.iter().map(|g| g.len().min(MAX_ALT_COPIES)).collect();
    let max_alt = lens.iter().copied().max().unwrap_or(1).max(1);
    let mut attempts = 0usize;
    let mut last_sha: Option<crate::Error> = None;
    for alt in 0..max_alt {
        if attempts >= MAX_DECODE_ATTEMPTS {
            break;
        }
        crate::repair_ctl::check()?;
        attempts += 1;
        let idx = vec![alt; groups.len()];
        let uniq = pick_indices(groups, &idx)?;
        match decode_encoding_set(chosen, &uniq) {
            Ok(data) => return Ok(data),
            Err(e) if sha_mismatch(&e) => last_sha = Some(e),
            Err(e) => return Err(e),
        }
    }
    if last_sha.is_some() {
        let remain = MAX_DECODE_ATTEMPTS.saturating_sub(attempts);
        for idx in mixed_copy_choices(&lens, remain) {
            if attempts >= MAX_DECODE_ATTEMPTS {
                break;
            }
            crate::repair_ctl::check()?;
            attempts += 1;
            let uniq = pick_indices(groups, &idx)?;
            match decode_encoding_set(chosen, &uniq) {
                Ok(data) => return Ok(data),
                Err(e) if sha_mismatch(&e) => last_sha = Some(e),
                Err(e) => return Err(e),
            }
        }
    }
    Err(last_sha.unwrap_or_else(|| {
        err(format!(
            "{MANA_SHORT}: pooled sources do not hold enough valid packets"
        ))
    }))
}

/// Prefer `source`'s `alt`-th distinct copy of each symbol, then that source's
/// last copy, then the pooled copy at the same alternate index.
fn pick_source_alt<'a>(
    groups: &'a [Vec<&'a PoolPacket>],
    source: usize,
    alt: usize,
) -> Result<Vec<&'a PoolPacket>> {
    let mut uniq = Vec::with_capacity(groups.len());
    for g in groups {
        let mut seen = 0usize;
        let mut chosen = None;
        let mut last_src = None;
        for pkt in g.iter().copied() {
            if pkt.source == source {
                last_src = Some(pkt);
                if seen == alt {
                    chosen = Some(pkt);
                    break;
                }
                seen = seen.saturating_add(1);
            }
        }
        let pkt = chosen
            .or(last_src)
            .or_else(|| g.get(alt).copied())
            .or_else(|| g.last().copied())
            .ok_or_else(|| err("internal: empty candidate group"))?;
        uniq.push(pkt);
    }
    Ok(uniq)
}

fn decode_packet_set(
    chosen: ([u8; 12], Option<[u8; 32]>),
    uniq: &[&PoolPacket],
    duplicates: usize,
) -> Result<DecodedObject> {
    let oti = ObjectTransmissionInformation::deserialize(&chosen.0);
    let sizes = block_sizes(&oti).ok_or_else(|| err("unusable transmission parameters"))?;
    let needed: u32 = sizes.iter().sum();
    let mut have = vec![0u32; sizes.len()];
    for pkt in uniq {
        crate::repair_ctl::check()?;
        let sbn = usize::from(pkt.parsed.pkt.payload_id().source_block_number());
        if let Some(slot) = have.get_mut(sbn) {
            *slot = slot.saturating_add(1);
        }
    }
    let mut dec = Decoder::new(oti);
    let mut out = None;
    for pkt in uniq {
        crate::repair_ctl::check()?;
        if let Some(data) = dec.decode(pkt.parsed.pkt.clone()) {
            out = Some(data);
            break;
        }
    }
    let Some(data) = out else {
        let usable: u32 = have.iter().zip(&sizes).map(|(h, k)| (*h).min(*k)).sum();
        let more: u32 = have
            .iter()
            .zip(&sizes)
            .map(|(h, k)| k.saturating_sub(*h))
            .sum();
        return Err(err(if more > 0 {
            format!(
                "{MANA_SHORT}: have {usable} of {needed} needed, need {more} more (keep raining)"
            )
        } else {
            format!(
                "{MANA_SHORT}: have {} for {needed} needed; RaptorQ sometimes needs 1-2 extra, keep raining",
                uniq.len()
            )
        }));
    };
    if let Some(want) = chosen.1 {
        let got: [u8; 32] = Sha256::digest(&data).into();
        if got != want {
            return Err(err(
                "rebuilt bytes do not match the packets' object SHA-256 (forged or mixed packets); nothing written",
            ));
        }
    }
    Ok(DecodedObject {
        data,
        needed,
        packets: uniq.len(),
        duplicates,
        used: uniq.iter().map(|p| (p.source, p.path.clone())).collect(),
    })
}

fn source_appearance_order(ordered: &[&PoolPacket]) -> Vec<usize> {
    let mut seq = Vec::new();
    for pkt in ordered {
        if !seq.contains(&pkt.source) {
            seq.push(pkt.source);
        }
    }
    seq
}

fn source_order_candidates(primary: &[usize]) -> Vec<Vec<usize>> {
    let mut orders = vec![primary.to_vec()];
    if primary.len() < 2 {
        return orders;
    }
    let mut rev = primary.to_vec();
    rev.reverse();
    if !orders.iter().any(|o| o == &rev) {
        orders.push(rev);
    }
    for rot in 1..primary.len() {
        let mut rotated = Vec::with_capacity(primary.len());
        rotated.extend_from_slice(primary.get(rot..).unwrap_or(&[]));
        rotated.extend_from_slice(primary.get(..rot).unwrap_or(&[]));
        if rotated.len() == primary.len() && !orders.iter().any(|o| o == &rotated) {
            orders.push(rotated);
        }
    }
    orders
}

fn packets_in_source_order<'a>(
    ordered: &[&'a PoolPacket],
    source_order: &[usize],
) -> Vec<&'a PoolPacket> {
    let mut out = Vec::with_capacity(ordered.len());
    for &src in source_order {
        for pkt in ordered {
            if pkt.source == src {
                out.push(*pkt);
            }
        }
    }
    out
}

fn decode_chosen_ordered(
    chosen: ([u8; 12], Option<[u8; 32]>),
    ordered: &[&PoolPacket],
    attempt_cap: usize,
) -> (Result<DecodedObject>, usize) {
    let groups = match candidate_groups(ordered) {
        Ok(g) => g,
        Err(e) => return (Err(e), 0),
    };
    let duplicates = ordered.len().saturating_sub(groups.len());
    let lens: Vec<usize> = groups.iter().map(|g| g.len().min(MAX_ALT_COPIES)).collect();
    let max_alt = lens.iter().copied().max().unwrap_or(1).max(1);
    let mut attempts = 0usize;
    let mut last_sha: Option<crate::Error> = None;
    for alt in 0..max_alt {
        if attempts >= attempt_cap {
            break;
        }
        if let Err(e) = crate::repair_ctl::check() {
            return (Err(e), attempts);
        }
        attempts += 1;
        let uniq = match pick_alt(&groups, alt) {
            Ok(u) => u,
            Err(e) => return (Err(e), attempts),
        };
        match decode_packet_set(chosen, &uniq, duplicates) {
            Ok(decoded) => return (Ok(decoded), attempts),
            Err(e) if sha_mismatch(&e) => last_sha = Some(e),
            Err(e) => return (Err(e), attempts),
        }
    }
    let mut sources: Vec<usize> = ordered.iter().map(|p| p.source).collect();
    sources.sort_unstable();
    sources.dedup();
    for src in &sources {
        for alt in 0..max_alt {
            if attempts >= attempt_cap {
                break;
            }
            if let Err(e) = crate::repair_ctl::check() {
                return (Err(e), attempts);
            }
            attempts += 1;
            let uniq = match pick_source_alt(&groups, *src, alt) {
                Ok(u) => u,
                Err(e) => return (Err(e), attempts),
            };
            match decode_packet_set(chosen, &uniq, duplicates) {
                Ok(decoded) => return (Ok(decoded), attempts),
                Err(e) if sha_mismatch(&e) => last_sha = Some(e),
                Err(e) => return (Err(e), attempts),
            }
        }
    }
    if last_sha.is_some() {
        let remain = attempt_cap.saturating_sub(attempts);
        for idx in mixed_copy_choices(&lens, remain) {
            if attempts >= attempt_cap {
                break;
            }
            if let Err(e) = crate::repair_ctl::check() {
                return (Err(e), attempts);
            }
            attempts += 1;
            let uniq = match pick_indices(&groups, &idx) {
                Ok(u) => u,
                Err(e) => return (Err(e), attempts),
            };
            let uniq: Vec<&PoolPacket> = uniq.into_iter().copied().collect();
            match decode_packet_set(chosen, &uniq, duplicates) {
                Ok(decoded) => return (Ok(decoded), attempts),
                Err(e) if sha_mismatch(&e) => last_sha = Some(e),
                Err(e) => return (Err(e), attempts),
            }
        }
    }
    (
        Err(last_sha.unwrap_or_else(|| {
            err(format!(
                "{MANA_SHORT}: pooled sources do not hold enough valid packets"
            ))
        })),
        attempts,
    )
}

fn decode_chosen(
    chosen: ([u8; 12], Option<[u8; 32]>),
    ordered: &[&PoolPacket],
) -> Result<DecodedObject> {
    let primary = source_appearance_order(ordered);
    let orders = source_order_candidates(&primary);
    if orders.len() < 2 {
        return decode_chosen_ordered(chosen, ordered, MAX_DECODE_ATTEMPTS).0;
    }
    let mut used = 0usize;
    let mut last_sha: Option<crate::Error> = None;
    let n_orders = orders.len();
    for (i, order) in orders.iter().enumerate() {
        if used >= MAX_DECODE_ATTEMPTS {
            break;
        }
        let remain = MAX_DECODE_ATTEMPTS.saturating_sub(used);
        let budget = if i == 0 {
            PRIMARY_SOURCE_ORDER_ATTEMPTS.min(remain)
        } else {
            let left = n_orders.saturating_sub(i).max(1);
            if left <= 1 {
                remain
            } else {
                remain.saturating_div(left).max(1).min(remain)
            }
        };
        if budget == 0 {
            break;
        }
        let reordered = if i == 0 {
            ordered.to_vec()
        } else {
            packets_in_source_order(ordered, order)
        };
        let (result, attempts) = decode_chosen_ordered(chosen, &reordered, budget);
        used = used.saturating_add(attempts);
        match result {
            Ok(decoded) => return Ok(decoded),
            Err(e) if sha_mismatch(&e) => last_sha = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last_sha.unwrap_or_else(|| {
        err(format!(
            "{MANA_SHORT}: pooled sources do not hold enough valid packets"
        ))
    }))
}

fn sources_holding(parsed: &[PoolPacket], chosen: ([u8; 12], Option<[u8; 32]>)) -> usize {
    let mut seen = HashSet::new();
    for x in parsed {
        if x.parsed.cfg != chosen.0 {
            continue;
        }
        let matches = match (x.parsed.object, chosen.1) {
            (Some(o), Some(c)) => o == c,
            (None, _) => true,
            (Some(_), None) => false,
        };
        if matches {
            seen.insert(x.source);
        }
    }
    seen.len()
}

fn fill_outcomes(
    parsed: &[PoolPacket],
    chosen: ([u8; 12], Option<[u8; 32]>),
    skip_source: Option<usize>,
    keep_only: Option<usize>,
    used: &[(usize, PathBuf)],
    outcomes: &mut [SourceOutcome],
    stray_rep: &mut FountainReport,
) {
    let used_paths: HashSet<&Path> = used.iter().map(|(_, p)| p.as_path()).collect();
    for x in parsed {
        if skip_source == Some(x.source) || keep_only.is_some_and(|k| k != x.source) {
            if let Some(o) = outcomes.get_mut(x.source) {
                o.packets_rejected += 1;
            }
            continue;
        }
        let of_object = x.parsed.cfg == chosen.0
            && match (x.parsed.object, chosen.1) {
                (Some(obj), Some(c)) => obj == c,
                (None, _) => true,
                (Some(_), None) => false,
            };
        if !of_object {
            if let Some(o) = outcomes.get_mut(x.source) {
                o.packets_rejected += 1;
            }
            stray_rep.stray.push(x.path.clone());
            continue;
        }
        if used_paths.contains(x.path.as_path()) {
            if let Some(o) = outcomes.get_mut(x.source) {
                o.packets_accepted += 1;
                o.used = true;
            }
        } else if let Some(o) = outcomes.get_mut(x.source) {
            o.packets_rejected += 1;
        }
    }
    for o in outcomes.iter_mut() {
        if !o.used
            && o.error_if_skipped.is_none()
            && o.packets_accepted == 0
            && o.packets_rejected > 0
        {
            o.error_if_skipped = Some("no accepted packets of the rebuilt file".into());
        }
    }
}

fn short_have(e: &crate::Error) -> u32 {
    let s = e.to_string();
    s.split("have ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

/// Number of distinct files whose packets, pooled across `parsed`, reach that
/// file's needed count. Counted, not decoded: exactly k symbols can fail to decode.
fn pool_complete_file_count(parsed: &[PoolPacket]) -> usize {
    let dummy: Vec<(PathBuf, Parsed)> = parsed
        .iter()
        .map(|x| {
            (
                x.path.clone(),
                Parsed {
                    cfg: x.parsed.cfg,
                    object: x.parsed.object,
                    pkt: x.parsed.pkt.clone(),
                },
            )
        })
        .collect();
    complete_file_count(&dummy)
}

/// The mixed-file refusal, naming which sources hold packets of which file, so
/// the user can drop the unwanted sources and gather the rest.
fn pool_mixed_err(n: usize, sources: &[&Path], parsed: &[PoolPacket]) -> crate::Error {
    const MAX_LISTED: usize = 10;
    let mut by_source: BTreeMap<usize, std::collections::BTreeSet<String>> = BTreeMap::new();
    for x in parsed {
        let id = match &x.parsed.object {
            Some(o) => format!("file {}", obj_prefix(o)),
            None => "old v1 packets".to_string(),
        };
        by_source.entry(x.source).or_default().insert(id);
    }
    let mut listed: Vec<String> = by_source
        .iter()
        .take(MAX_LISTED)
        .filter_map(|(i, ids)| {
            sources.get(*i).map(|src| {
                let ids = ids.iter().cloned().collect::<Vec<_>>().join(", ");
                format!("{}: {ids}", src.display())
            })
        })
        .collect();
    if by_source.len() > MAX_LISTED {
        listed.push(format!("{} more sources", by_source.len() - MAX_LISTED));
    }
    let crate::Error::Msg(base) = mixed_complete_err(n);
    err(format!(
        "{base}. Files in each source: {}. Drop the sources of the files you do not want and gather the rest",
        listed.join("; ")
    ))
}

/// Pool Channel packets from several folders or files and rebuild the `.sg1`.
///
/// A missing, empty, unreadable, or junk-only source is skipped; valid packets from
/// the rest are pooled. Distinct copies of the same `(source_block, ESI)` are kept,
/// and if the first set fails the object SHA-256 check gather retries alternate
/// copies, then each source's copies at each alternate index, then mixed copy
/// positions, within 16 copies per symbol and 128 decode attempts. A pool with
/// two or more sources also retries reversed and rotated source orders inside
/// that same budget. Failover can still skip each source in turn.
/// Nothing is returned unless the rebuilt bytes match the object SHA-256.
pub fn gather_fountain_pool(sources: &[&Path]) -> Result<(Vec<u8>, FountainPool)> {
    if sources.is_empty() {
        return Err(err("no Channel sources given"));
    }
    if sources.len() == 1 && sources[0].is_dir() {
        let (data, report) = gather_fountain_report(sources[0])?;
        let used = report.packets > 0;
        return Ok((
            data,
            FountainPool {
                sources: vec![SourceOutcome {
                    path: sources[0].to_path_buf(),
                    used,
                    packets_accepted: report.packets,
                    packets_rejected: report.bad.len() + report.stray.len() + report.duplicates,
                    error_if_skipped: None,
                }],
                report,
            },
        ));
    }
    let (parsed, mut outcomes, mut rep) = read_pool_sources(sources)?;
    if parsed.is_empty() {
        let skipped: Vec<String> = outcomes
            .iter()
            .filter_map(|o| {
                o.error_if_skipped
                    .as_ref()
                    .map(|e| format!("{}: {e}", o.path.display()))
            })
            .collect();
        return Err(err(if skipped.is_empty() {
            format!("{MANA_SHORT}: no usable Channel mana in any source")
        } else {
            format!(
                "{MANA_SHORT}: no usable Channel mana in any source ({})",
                skipped.join("; ")
            )
        }));
    }
    // Same rule as a single folder: when the pooled packets hold enough for more
    // than one file, refuse instead of writing whichever file happens to decode.
    let complete = pool_complete_file_count(&parsed);
    if complete >= 2 {
        return Err(pool_mixed_err(complete, sources, &parsed));
    }
    let keys = object_keys(&parsed);
    let mut wins: Vec<PoolWin> = Vec::new();
    let mut full_short: Option<crate::Error> = None;
    let mut full_sha: Option<crate::Error> = None;
    for chosen in &keys {
        crate::repair_ctl::check()?;
        let full: Vec<&PoolPacket> = packets_for_object(&parsed, *chosen, None);
        match decode_chosen(*chosen, &full) {
            Ok(decoded) => {
                wins.push(PoolWin {
                    data: decoded.data,
                    chosen: *chosen,
                    skip: None,
                    keep: None,
                    held: sources_holding(&parsed, *chosen).max(1),
                    packets: decoded.packets,
                    needed: decoded.needed,
                    duplicates: decoded.duplicates,
                    used: decoded.used,
                });
                continue;
            }
            Err(e) if mana_short(&e) => {
                if full_short
                    .as_ref()
                    .is_none_or(|prev| short_have(&e) >= short_have(prev))
                {
                    full_short = Some(e);
                }
                continue;
            }
            Err(e) => full_sha = Some(e),
        }
        let mut attempts: Vec<(Option<usize>, Option<usize>)> = Vec::new();
        for si in 0..sources.len() {
            attempts.push((Some(si), None));
        }
        for keep in 0..sources.len() {
            attempts.push((None, Some(keep)));
        }
        for (skip, keep) in attempts {
            crate::repair_ctl::check()?;
            let ordered: Vec<&PoolPacket> = packets_for_object(&parsed, *chosen, skip)
                .into_iter()
                .filter(|p| keep.is_none_or(|k| p.source == k))
                .collect();
            if let Ok(decoded) = decode_chosen(*chosen, &ordered) {
                let held = if keep.is_some() {
                    1
                } else {
                    sources_holding(&parsed, *chosen).saturating_sub(usize::from(skip.is_some()))
                };
                wins.push(PoolWin {
                    data: decoded.data,
                    chosen: *chosen,
                    skip,
                    keep,
                    held: held.max(1),
                    packets: decoded.packets,
                    needed: decoded.needed,
                    duplicates: decoded.duplicates,
                    used: decoded.used,
                });
                break;
            }
        }
    }
    if wins.is_empty() {
        return Err(full_sha.or(full_short).unwrap_or_else(|| {
            err(format!(
                "{MANA_SHORT}: pooled sources do not hold enough valid packets"
            ))
        }));
    }
    wins.sort_by(|a, b| b.held.cmp(&a.held).then(b.packets.cmp(&a.packets)));
    if wins.len() >= 2 && wins[0].held == wins[1].held && wins[0].chosen != wins[1].chosen {
        return Err(pool_mixed_err(wins.len(), sources, &parsed));
    }
    let win = wins.remove(0);
    fill_outcomes(
        &parsed,
        win.chosen,
        win.skip,
        win.keep,
        &win.used,
        &mut outcomes,
        &mut rep,
    );
    rep.packets = win.packets;
    rep.needed = win.needed;
    rep.duplicates = win.duplicates;
    Ok((
        win.data,
        FountainPool {
            report: rep,
            sources: outcomes,
        },
    ))
}

struct PoolWin {
    data: Vec<u8>,
    chosen: ([u8; 12], Option<[u8; 32]>),
    skip: Option<usize>,
    keep: Option<usize>,
    held: usize,
    packets: usize,
    needed: u32,
    duplicates: usize,
    used: Vec<(usize, PathBuf)>,
}

fn pool_collected(sources: &[&Path]) -> Result<(Collected, Vec<SourceOutcome>)> {
    let (parsed, mut outcomes, mut rep) = read_pool_sources(sources)?;
    if parsed.is_empty() {
        return Err(err(format!(
            "{MANA_SHORT}: no usable Channel mana in any source"
        )));
    }
    let keys = object_keys(&parsed);
    let chosen = keys
        .iter()
        .copied()
        .max_by_key(|k| {
            (
                sources_holding(&parsed, *k),
                packets_for_object(&parsed, *k, None).len(),
            )
        })
        .ok_or_else(|| err("no Channel mana (.mana files) here"))?;
    let ordered_pkts = packets_for_object(&parsed, chosen, None);
    let oti = ObjectTransmissionInformation::deserialize(&chosen.0);
    let sizes = block_sizes(&oti).ok_or_else(|| err("unusable transmission parameters"))?;
    rep.needed = sizes.iter().sum();
    let groups = candidate_groups(&ordered_pkts)?;
    let mut have = vec![0u32; sizes.len()];
    let mut uniq = Vec::new();
    for g in &groups {
        crate::repair_ctl::check()?;
        let Some(pkt) = g.first() else {
            continue;
        };
        let id = pkt.parsed.pkt.payload_id();
        if let Some(slot) = have.get_mut(usize::from(id.source_block_number())) {
            *slot = slot.saturating_add(1);
        }
        uniq.push(pkt.parsed.pkt.clone());
    }
    rep.duplicates = ordered_pkts.len().saturating_sub(groups.len());
    for x in &parsed {
        crate::repair_ctl::check()?;
        let of_object = x.parsed.cfg == chosen.0
            && match (x.parsed.object, chosen.1) {
                (Some(obj), Some(c)) => obj == c,
                (None, _) => true,
                (Some(_), None) => false,
            };
        if !of_object {
            rep.stray.push(x.path.clone());
        }
    }
    let mut verified = false;
    match decode_chosen(chosen, &ordered_pkts) {
        Ok(decoded) => {
            verified = true;
            have = vec![0u32; sizes.len()];
            uniq.clear();
            for g in &groups {
                crate::repair_ctl::check()?;
                if let Some(pkt) = g.iter().find(|p| {
                    decoded
                        .used
                        .iter()
                        .any(|(s, path)| *s == p.source && path == &p.path)
                }) {
                    let id = pkt.parsed.pkt.payload_id();
                    if let Some(slot) = have.get_mut(usize::from(id.source_block_number())) {
                        *slot = slot.saturating_add(1);
                    }
                    uniq.push(pkt.parsed.pkt.clone());
                }
            }
            fill_outcomes(
                &parsed,
                chosen,
                None,
                None,
                &decoded.used,
                &mut outcomes,
                &mut rep,
            );
        }
        Err(e) if sha_mismatch(&e) => {
            have.fill(0);
            uniq.clear();
            fill_outcomes(&parsed, chosen, None, None, &[], &mut outcomes, &mut rep);
        }
        Err(_) => {
            let first: Vec<(usize, PathBuf)> = groups
                .iter()
                .filter_map(|g| g.first().map(|p| (p.source, p.path.clone())))
                .collect();
            fill_outcomes(&parsed, chosen, None, None, &first, &mut outcomes, &mut rep);
        }
    }
    let dummy: Vec<(PathBuf, Parsed)> = parsed
        .iter()
        .map(|x| {
            (
                x.path.clone(),
                Parsed {
                    cfg: x.parsed.cfg,
                    object: x.parsed.object,
                    pkt: x.parsed.pkt.clone(),
                },
            )
        })
        .collect();
    Ok((
        Collected {
            complete: complete_file_count(&dummy),
            rep,
            chosen,
            sizes,
            have,
            uniq,
            copies: Vec::new(),
            verified,
        },
        outcomes,
    ))
}

/// Combined `gather --partial` progress across a Channel pool. Unreachable sources
/// count as skipped, not as progress.
pub fn fountain_progress_pool(sources: &[&Path]) -> (FountainProgress, Vec<SourceOutcome>) {
    if sources.len() == 1 {
        return (
            fountain_progress(sources[0]),
            vec![SourceOutcome {
                path: sources[0].to_path_buf(),
                used: false,
                packets_accepted: 0,
                packets_rejected: 0,
                error_if_skipped: None,
            }],
        );
    }
    match pool_collected(sources) {
        Ok((c, outcomes)) => {
            let usable: u32 = c.have.iter().zip(&c.sizes).map(|(h, k)| (*h).min(*k)).sum();
            let mut more: u32 = c
                .have
                .iter()
                .zip(&c.sizes)
                .map(|(h, k)| k.saturating_sub(*h))
                .sum();
            if !c.verified && more == 0 {
                more = c.rep.needed.max(1);
            }
            let report = c.chosen.1.map(|obj| {
                let need: Vec<u32> = c
                    .have
                    .iter()
                    .zip(&c.sizes)
                    .map(|(h, k)| k.saturating_sub(*h))
                    .collect();
                format_report(&obj, &need, usable, c.rep.needed)
            });
            (
                FountainProgress {
                    packets_accepted: c.uniq.len(),
                    usable,
                    needed: c.rep.needed,
                    more,
                    blocks: c.sizes.len(),
                    damaged: c.rep.bad.len(),
                    stray: c.rep.stray.len(),
                    duplicates: c.rep.duplicates,
                    report,
                    verified: c.verified,
                },
                outcomes,
            )
        }
        Err(_) => (
            FountainProgress::default(),
            sources
                .iter()
                .map(|p| skip_outcome(p, "unreachable or empty".into()))
                .collect(),
        ),
    }
}

/// `gather --report` across a Channel pool: one SGNAK1 line for the pooled packets.
pub fn receiver_report_pool(sources: &[&Path]) -> Result<String> {
    if sources.len() == 1 {
        return receiver_report(sources[0]);
    }
    let (c, _) = pool_collected(sources)?;
    if c.complete >= 2 {
        let (parsed, _, _) = read_pool_sources(sources)?;
        return Err(pool_mixed_err(c.complete, sources, &parsed));
    }
    let Some(obj) = c.chosen.1 else {
        return Err(err(
            "these are old v1 packets (no object id); --report needs mana from a current `deluge --channel`",
        ));
    };
    let need: Vec<u32> = c
        .have
        .iter()
        .zip(&c.sizes)
        .map(|(h, k)| k.saturating_sub(*h))
        .collect();
    let usable: u32 = c.have.iter().zip(&c.sizes).map(|(h, k)| (*h).min(*k)).sum();
    let needed: u32 = c.sizes.iter().sum();
    if !c.verified && usable >= needed && needed > 0 {
        return Err(err(
            "pooled packets failed the object SHA-256 check (forged or mixed packets); nothing written",
        ));
    }
    Ok(format_report(&obj, &need, usable, needed))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> crate::test_tmp::Scratch {
        crate::test_tmp::scratch(tag)
    }

    fn mark(n: usize) -> Vec<u8> {
        let mut x = 0x9e3779b97f4a7c15u64;
        let data: Vec<u8> = (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect();
        crate::seal(&data, crate::Mode::Glyph, None, "f.bin", false).unwrap()
    }

    fn rq_files(d: &Path) -> Vec<PathBuf> {
        let mut v: Vec<_> = fs::read_dir(d)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| crate::fountain::is_packet_file(p))
            .collect();
        v.sort();
        v
    }

    fn esi_of(p: &Path) -> (u8, u32) {
        let x = parse_packet(&fs::read(p).unwrap()).unwrap();
        (
            x.pkt.payload_id().source_block_number(),
            x.pkt.payload_id().encoding_symbol_id(),
        )
    }

    #[test]
    fn report_for_100_blocks_fits_in_1kib() {
        let obj = [7u8; 32];
        // Worst case: every block needs a different (large) count, so no runs compress.
        let need: Vec<u32> = (0..100u32).map(|i| 56_403 - i).collect();
        let line = format_report(&obj, &need, 1_000_000, 5_640_300);
        assert!(line.len() <= 1024, "{} bytes", line.len());
        let all_done = format_report(&obj, &[0; 100], 10, 10);
        assert!(all_done.ends_with(" 100*0"), "{all_done}");
    }

    #[test]
    fn report_round_trip_answers_exact_missing_and_rebuilds() {
        let m = mark(200_000);
        let full = scratch("nak-full");
        deluge_fountain(&m, &full, 6).unwrap();
        let rx = scratch("nak-rx");
        // Receiver keeps only 5 packets: far short of K.
        for p in rq_files(&full).into_iter().take(5) {
            fs::copy(&p, rx.join(p.file_name().unwrap())).unwrap();
        }
        let line = receiver_report(&rx).unwrap();
        assert!(line.starts_with("SGNAK1 ") && line.len() <= 1024, "{line}");
        let need = parse_report_for(&m, &line).unwrap();
        let sizes: Vec<u32> = Encoder::with_defaults(&m, MTU)
            .get_block_encoders()
            .iter()
            .map(|b| b.source_packets().len() as u32)
            .collect();
        let want: u32 = sizes.iter().sum::<u32>() - 5;
        assert_eq!(need.iter().sum::<u32>(), want);
        // Sender answers into the receiver's folder: exactly the missing count.
        let mut seed = 0x1234_5678u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            Ok(seed as u32)
        };
        let wrote = answer_with(&m, &rx, &need, &mut next).unwrap();
        assert_eq!(wrote, want);
        let after = receiver_report(&rx).unwrap();
        assert!(
            after.ends_with(&format!(" {}*0", sizes.len())) || after.ends_with(" 0"),
            "{after}"
        );
        // RaptorQ at exactly K almost always decodes; top up 2 more if this seed is unlucky.
        if gather_fountain(&rx).is_err() {
            answer_with(&m, &rx, &vec![2; sizes.len()], &mut next).unwrap();
        }
        assert_eq!(gather_fountain(&rx).unwrap(), m);
    }

    #[test]
    fn report_for_other_file_or_garbage_is_refused() {
        let m = mark(50_000);
        let d = scratch("nak-other");
        deluge_fountain(&m, &d, 1).unwrap();
        let line = receiver_report(&d).unwrap();
        let other = mark(60_000);
        assert!(parse_report_for(&other, &line).is_err());
        assert!(parse_report_for(&m, "SGNAK1 zz 1 0/1 1").is_err());
        assert!(parse_report_for(&m, "hello").is_err());
        let id = line.split_whitespace().nth(1).unwrap();
        assert!(parse_report_for(&m, &format!("SGNAK1 {id} 1 0/1 99999999")).is_err());
        assert!(parse_report_for(&m, &format!("SGNAK1 {id} 1 0/1 2*0")).is_err());
        let out = scratch("nak-other-out");
        assert!(deluge_answer_report(&other, &out, &line).is_err());
        assert!(rq_files(&out).is_empty());
    }

    #[test]
    fn random_esis_span_the_24_bit_space_and_round_trip() {
        let m = mark(200_000);
        let d = scratch("rand");
        let n = deluge_fountain(&m, &d, 4).unwrap();
        let files = rq_files(&d);
        assert_eq!(files.len() as u32, n);
        let esis: Vec<u32> = files.iter().map(|p| esi_of(p).1).collect();
        assert!(esis.iter().all(|e| *e <= MAX_ESI));
        // With K small and 2^24 choices, random ESIs land far above the old 0..K+extra.
        assert!(esis.iter().any(|e| *e > 1_000_000), "{esis:?}");
        let (back, rep) = gather_fountain_report(&d).unwrap();
        assert_eq!(back, m);
        assert!(rep.bad.is_empty() && rep.stray.is_empty());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn sequential_keeps_the_old_order() {
        let m = mark(100_000);
        let d = scratch("seq");
        deluge_fountain_opts(&m, &d, 3, true).unwrap();
        let files = rq_files(&d);
        let k = rq_files(&d).len() as u32 - 3;
        let esis: Vec<u32> = files.iter().map(|p| esi_of(p).1).collect();
        assert_eq!(esis, (0..k + 3).collect::<Vec<_>>());
        assert_eq!(gather_fountain(&d).unwrap(), m);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn pooled_partial_shares_from_independent_senders_rebuild() {
        let m = mark(300_000);
        let (a, b, pool) = (scratch("a"), scratch("b"), scratch("pool"));
        deluge_fountain(&m, &a, 0).unwrap();
        deluge_fountain(&m, &b, 0).unwrap();
        let fa = rq_files(&a);
        let k = fa.len();
        assert!(k >= 4, "need a multi-symbol object, got k={k}");
        // Each sender alone shares only ~60%: not enough.
        let take = k * 6 / 10;
        for p in fa.iter().take(take) {
            fs::copy(p, pool.join(p.file_name().unwrap())).unwrap();
        }
        let e = gather_fountain(&pool).unwrap_err().to_string();
        assert!(
            e.contains(&format!(
                "have {take} of {k} needed, need {} more",
                k - take
            )),
            "{e}"
        );
        for p in rq_files(&b).iter().take(take) {
            fs::copy(p, pool.join(p.file_name().unwrap())).unwrap();
        }
        // Pooled, the two partial shares overlap in (almost) nothing and rebuild.
        let (back, rep) = gather_fountain_report(&pool).unwrap();
        assert_eq!(back, m);
        assert!(
            rep.duplicates <= 1,
            "random ESIs should rarely collide: {}",
            rep.duplicates
        );
        // Sequential senders overlap completely: the same pooling is still short.
        let (sa, sb, sp) = (scratch("sa"), scratch("sb"), scratch("sp"));
        deluge_fountain_opts(&m, &sa, 0, true).unwrap();
        deluge_fountain_opts(&m, &sb, 0, true).unwrap();
        for (i, p) in rq_files(&sa).iter().take(take).enumerate() {
            fs::copy(p, sp.join(format!("a-{i}.mana"))).unwrap();
        }
        for (i, p) in rq_files(&sb).iter().take(take).enumerate() {
            fs::copy(p, sp.join(format!("b-{i}.mana"))).unwrap();
        }
        let e = gather_fountain(&sp).unwrap_err().to_string();
        assert!(e.contains("need"), "{e}");
        for d in [a, b, pool, sa, sb, sp] {
            let _ = fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn rerun_with_the_same_extra_is_a_no_op_and_still_rebuilds() {
        let m = mark(150_000);
        let d = scratch("overlap");
        deluge_fountain(&m, &d, 2).unwrap();
        let first = rq_files(&d);
        let rep = deluge_fountain_report(&m, &d, 2, false).unwrap();
        // --extra is a target: the folder already has K + 2, so nothing is written.
        assert_eq!((rep.written, rep.kept), (0, first.len() as u32));
        assert_eq!(rq_files(&d), first);
        let (back, _) = gather_fountain_report(&d).unwrap();
        assert_eq!(back, m);
        let _ = fs::remove_dir_all(&d);
    }

    fn distinct_esis(d: &Path) -> HashSet<(u8, u32)> {
        rq_files(d).iter().map(|p| esi_of(p)).collect()
    }

    #[test]
    fn random_extra_tops_up_to_the_target_instead_of_adding() {
        let m = mark(150_000);
        let d = scratch("topup");
        deluge_fountain(&m, &d, 2).unwrap();
        let k = rq_files(&d).len() - 2;
        let rep = deluge_fountain_report(&m, &d, 5, false).unwrap();
        assert_eq!(rq_files(&d).len(), k + 5);
        assert_eq!(
            (rep.target, rep.kept, rep.written),
            (k as u32 + 5, k as u32 + 2, 3)
        );
        assert!(rep.bad.is_empty() && rep.stray.is_empty());
        // No ESI collides: every file is a distinct (block, ESI).
        assert_eq!(distinct_esis(&d).len(), k + 5);
        // Repeat: no-op. A smaller --extra: also no-op (never deletes).
        let before = rq_files(&d);
        for extra in [5, 3, 0] {
            let rep = deluge_fountain_report(&m, &d, extra, false).unwrap();
            assert_eq!((rep.written, rep.kept), (0, k as u32 + 5));
        }
        assert_eq!(rq_files(&d), before);
        // Still decodes after the top-up.
        assert_eq!(gather_fountain(&d).unwrap(), m);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn random_top_up_with_a_stuck_esi_source_fails_closed() {
        let m = mark(100_000);
        let d = scratch("stuck");
        // A generator that always returns the same ID: the first packet lands, then
        // every later pick collides. Must error, not hang, and never over-count.
        let mut gen = || Ok(7u32);
        let e = deluge_fountain_with(&m, &d, 2, false, &mut gen);
        assert!(e.is_err(), "stuck generator must fail closed");
        assert_eq!(rq_files(&d).len(), 1);
        // A healthy source then tops the same folder up to exactly the target.
        let rep = deluge_fountain_report(&m, &d, 2, false).unwrap();
        assert_eq!(rep.kept, 1);
        assert_eq!(rep.target as usize, rq_files(&d).len());
        assert_eq!(gather_fountain(&d).unwrap(), m);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn sequential_extra_still_tops_up() {
        let m = mark(100_000);
        let d = scratch("seqtop");
        deluge_fountain_opts(&m, &d, 2, true).unwrap();
        let k = rq_files(&d).len() as u32 - 2;
        let rep = deluge_fountain_report(&m, &d, 5, true).unwrap();
        assert_eq!((rep.target, rep.kept, rep.written), (k + 5, k + 2, 3));
        let esis: Vec<u32> = rq_files(&d).iter().map(|p| esi_of(p).1).collect();
        assert_eq!(esis, (0..k + 5).collect::<Vec<_>>());
        let rep = deluge_fountain_report(&m, &d, 5, true).unwrap();
        assert_eq!(rep.written, 0);
        assert_eq!(gather_fountain(&d).unwrap(), m);
        let _ = fs::remove_dir_all(&d);
    }

    /// Rewrite one packet's symbol and recompute its (unkeyed) checksum.
    fn forge(p: &Path) {
        let b = fs::read(p).unwrap();
        let end = b.len() - 32;
        let mut body = b[..end].to_vec();
        body[60] ^= 0xFF;
        let h: [u8; 32] = Sha256::digest(&body).into();
        body.extend_from_slice(&h);
        fs::write(p, body).unwrap();
    }

    #[test]
    fn top_up_does_not_count_damaged_forged_or_stray_packets() {
        let m = mark(150_000);
        let d = scratch("toptamper");
        deluge_fountain(&m, &d, 2).unwrap();
        let files = rq_files(&d);
        let k = files.len() as u32 - 2;
        // One bit flip (checksum fails), one forgery (checksum recomputed), one stray.
        let mut b = fs::read(&files[0]).unwrap();
        b[60] ^= 0x01;
        fs::write(&files[0], &b).unwrap();
        forge(&files[1]);
        let forged = fs::read(&files[1]).unwrap();
        let o = scratch("topother");
        deluge_fountain(&mark(90_000), &o, 0).unwrap();
        fs::copy(&rq_files(&o)[0], d.join("zz-stray.mana")).unwrap();
        let rep = deluge_fountain_report(&m, &d, 2, false).unwrap();
        assert_eq!((rep.kept, rep.written, rep.target), (k, 2, k + 2));
        assert_eq!(rep.bad.len(), 2, "{:?}", rep.bad);
        assert!(
            rep.bad.iter().any(|(_, w)| w.contains("forged")),
            "{:?}",
            rep.bad
        );
        assert_eq!(rep.stray.len(), 1);
        // Nothing already there was overwritten.
        assert_eq!(fs::read(&files[0]).unwrap(), b);
        assert_eq!(fs::read(&files[1]).unwrap(), forged);
        // Existing design: the forged packet makes gather fail closed...
        let e = gather_fountain(&d).unwrap_err().to_string();
        assert!(e.contains("do not match"), "{e}");
        // ...and without it the topped-up folder rebuilds (damaged + stray skipped).
        fs::remove_file(&files[1]).unwrap();
        let (back, rep) = gather_fountain_report(&d).unwrap();
        assert_eq!(back, m);
        assert_eq!((rep.bad.len(), rep.stray.len()), (1, 1));
        let _ = fs::remove_dir_all(&d);
        let _ = fs::remove_dir_all(&o);
    }

    #[test]
    fn sequential_top_up_reports_a_mismatched_file_and_leaves_it() {
        let m = mark(100_000);
        let d = scratch("seqtamper");
        deluge_fountain_opts(&m, &d, 1, true).unwrap();
        let p = d.join("mana-00000.mana");
        forge(&p);
        let forged = fs::read(&p).unwrap();
        let rep = deluge_fountain_report(&m, &d, 1, true).unwrap();
        assert_eq!(rep.written, 0);
        assert_eq!(rep.kept + 1, rep.target);
        assert_eq!(rep.bad.len(), 1);
        assert_eq!(fs::read(&p).unwrap(), forged);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn damaged_truncated_and_stray_packets_are_skipped() {
        let m = mark(200_000);
        let other = mark(90_000);
        let d = scratch("skip");
        deluge_fountain(&m, &d, 6).unwrap();
        let files = rq_files(&d);
        // bit flip in one, truncate another, garbage, an empty .mana, a 17-byte v1 stub
        let mut b = fs::read(&files[0]).unwrap();
        b[60] ^= 0x01;
        fs::write(&files[0], b).unwrap();
        let b = fs::read(&files[1]).unwrap();
        fs::write(&files[1], &b[..b.len() / 2]).unwrap();
        fs::write(d.join("junk.mana"), b"hello").unwrap();
        fs::write(d.join("empty.mana"), b"").unwrap();
        let mut stub = FT_MAGIC.to_vec();
        stub.push(1);
        stub.extend_from_slice(&[0u8; 12]);
        fs::write(d.join("stub.mana"), &stub).unwrap();
        // stray packets of a different file
        let o = scratch("other");
        deluge_fountain(&other, &o, 0).unwrap();
        for (i, p) in rq_files(&o).iter().take(2).enumerate() {
            fs::copy(p, d.join(format!("zz-stray-{i}.mana"))).unwrap();
        }
        let (back, rep) = gather_fountain_report(&d).unwrap();
        assert_eq!(back, m);
        assert_eq!(rep.bad.len(), 5, "{:?}", rep.bad);
        assert_eq!(rep.stray.len(), 2);
        assert!(rep.skipped_note().contains("5 damaged"));
        let _ = fs::remove_dir_all(&d);
        let _ = fs::remove_dir_all(&o);
    }

    #[test]
    fn forged_packet_with_valid_checksum_fails_closed() {
        let m = mark(120_000);
        let d = scratch("forge");
        deluge_fountain_opts(&m, &d, 0, true).unwrap();
        // Rewrite one packet's symbol and recompute its (unkeyed) checksum.
        let p = &rq_files(&d)[0];
        let b = fs::read(p).unwrap();
        let end = b.len() - 32;
        let mut body = b[..end].to_vec();
        body[60] ^= 0xFF;
        let h: [u8; 32] = Sha256::digest(&body).into();
        body.extend_from_slice(&h);
        fs::write(p, body).unwrap();
        let e = gather_fountain(&d).unwrap_err().to_string();
        assert!(e.contains("do not match"), "{e}");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn hostile_headers_do_not_panic() {
        let d = scratch("hostile");
        // block number out of range, absurd transfer length, zero symbol size
        let m = mark(50_000);
        deluge_fountain_opts(&m, &d, 0, true).unwrap();
        let good = fs::read(&rq_files(&d)[0]).unwrap();
        for (at, val) in [(49usize, 0xFFu8), (5, 0xFF), (11, 0), (12, 0)] {
            let mut b = good[..good.len() - 32].to_vec();
            b[at] = val;
            let h: [u8; 32] = Sha256::digest(&b).into();
            b.extend_from_slice(&h);
            let _ = parse_packet(&b);
        }
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn answer_with_stuck_esi_source_fails_closed() {
        let m = mark(100_000);
        let d = scratch("ans-stuck");
        let mut gen = || Ok(0u32); // Always < k, hits ESI_MISS_LIMIT immediately
        let e = answer_with(&m, &d, &[2], &mut gen);
        assert!(
            e.is_err(),
            "stuck generator in answer_with must fail closed"
        );
        assert!(rq_files(&d).is_empty());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn two_complete_files_refuse_and_an_incomplete_stray_still_rebuilds() {
        let a = mark(80_000);
        let b = mark(90_000);
        assert_ne!(a, b);
        let (da, db, mix, mix2) = (
            scratch("two-a"),
            scratch("two-b"),
            scratch("two-mix"),
            scratch("two-stray"),
        );
        deluge_fountain(&a, &da, 2).unwrap();
        deluge_fountain(&b, &db, 2).unwrap();
        for (i, p) in rq_files(&da).iter().enumerate() {
            fs::copy(p, mix.join(format!("a-{i}.mana"))).unwrap();
        }
        for (i, p) in rq_files(&db).iter().enumerate() {
            fs::copy(p, mix.join(format!("b-{i}.mana"))).unwrap();
        }
        let e = gather_fountain(&mix).unwrap_err().to_string();
        assert!(e.starts_with(MANA_MIXED), "{e}");
        assert!(e.contains("2 files"), "{e}");
        assert!(e.contains("nothing was written"), "{e}");

        // One complete file plus a stray packet of another: still rebuilds, names the stray.
        for (i, p) in rq_files(&da).iter().enumerate() {
            fs::copy(p, mix2.join(format!("a-{i}.mana"))).unwrap();
        }
        fs::copy(&rq_files(&db)[0], mix2.join("zz-stray.mana")).unwrap();
        let (back, rep) = gather_fountain_report(&mix2).unwrap();
        assert_eq!(back, a);
        assert_eq!(rep.stray.len(), 1);

        for d in [da, db, mix, mix2] {
            let _ = fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn pool_partial_sources_and_route_around_a_forged_source() {
        let m = mark(180_000);
        let full = scratch("pool-full");
        deluge_fountain(&m, &full, 2).unwrap();
        let files = rq_files(&full);
        let k = files.len() - 2;
        assert!(k >= 4, "k={k}");
        let take = k / 2;
        let a = scratch("pool-a");
        let b = scratch("pool-b");
        let poison = scratch("pool-poison");
        for p in files.iter().take(take) {
            fs::copy(p, a.join(p.file_name().unwrap())).unwrap();
        }
        for p in files.iter().skip(take).take(take) {
            fs::copy(p, b.join(p.file_name().unwrap())).unwrap();
        }
        assert!(gather_fountain(&a).is_err());
        assert!(gather_fountain(&b).is_err());
        // Forged packet with a recomputed checksum, plus junk.
        let victim = files[0].clone();
        let forged = poison.join("forged.mana");
        fs::copy(&victim, &forged).unwrap();
        forge(&forged);
        fs::write(poison.join("junk.mana"), b"nope").unwrap();
        let (back, pool) = gather_fountain_pool(&[poison.path(), a.path(), b.path()]).unwrap();
        assert_eq!(back, m);
        assert!(pool.sources.iter().any(|s| s.used));
        assert!(
            pool.sources
                .iter()
                .any(|s| s.path == poison.path() && (s.packets_rejected > 0 || !s.used)),
            "{:?}",
            pool.sources
        );
        for d in [full, a, b, poison] {
            let _ = fs::remove_dir_all(&d);
        }
    }

    fn copy_named(from: &Path, to: &Path, name: &str) {
        fs::copy(from, to.join(name)).unwrap();
    }

    #[test]
    fn pool_retries_forged_duplicates_that_sort_before_honest_packets() {
        let m = mark(180_000);
        let full = scratch("dup-full");
        deluge_fountain(&m, &full, 2).unwrap();
        let files = rq_files(&full);
        let k = files.len() - 2;
        assert!(k >= 4, "k={k}");
        let take = k / 2;
        let a = scratch("dup-a");
        let b = scratch("dup-b");
        let mixed = scratch("dup-mixed");
        for p in files.iter().take(take) {
            fs::copy(p, a.join(p.file_name().unwrap())).unwrap();
            fs::copy(p, mixed.join(p.file_name().unwrap())).unwrap();
        }
        for p in files.iter().skip(take).take(k - take) {
            fs::copy(p, b.join(p.file_name().unwrap())).unwrap();
        }
        for (i, p) in rq_files(&a).iter().enumerate() {
            let name = format!("000-{i}.mana");
            copy_named(p, &mixed, &name);
            forge(&mixed.join(&name));
        }
        let (back, _) = gather_fountain_pool(&[mixed.path(), b.path()]).unwrap();
        assert_eq!(back, m);
        for d in [full, a, b, mixed] {
            let _ = fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn pool_retries_two_forged_folders_plus_honest_partials() {
        let m = mark(180_000);
        let full = scratch("tf-full");
        deluge_fountain(&m, &full, 2).unwrap();
        let files = rq_files(&full);
        let k = files.len() - 2;
        let take = k / 2;
        let a = scratch("tf-a");
        let b = scratch("tf-b");
        let fa = scratch("tf-fa");
        let fb = scratch("tf-fb");
        for p in files.iter().take(take) {
            fs::copy(p, a.join(p.file_name().unwrap())).unwrap();
        }
        for p in files.iter().skip(take).take(k - take) {
            fs::copy(p, b.join(p.file_name().unwrap())).unwrap();
        }
        for (i, p) in rq_files(&a).iter().enumerate() {
            let name = format!("000-{i}.mana");
            copy_named(p, &fa, &name);
            forge(&fa.join(&name));
        }
        for (i, p) in rq_files(&b).iter().enumerate() {
            let name = format!("000-{i}.mana");
            copy_named(p, &fb, &name);
            forge(&fb.join(&name));
        }
        let (back, _) = gather_fountain_pool(&[fa.path(), fb.path(), a.path(), b.path()]).unwrap();
        assert_eq!(back, m);
        for d in [full, a, b, fa, fb] {
            let _ = fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn short_pool_error_uses_the_full_pool_count() {
        let m = mark(180_000);
        let full = scratch("short-full");
        deluge_fountain(&m, &full, 2).unwrap();
        let files = rq_files(&full);
        let k = files.len() - 2;
        let a = scratch("short-a");
        let c = scratch("short-c");
        for p in files.iter().take(k / 2) {
            fs::copy(p, a.join(p.file_name().unwrap())).unwrap();
        }
        for p in files.iter().skip(k / 2 + k / 2).take(2) {
            fs::copy(p, c.join(p.file_name().unwrap())).unwrap();
        }
        let gone = PathBuf::from("gone-b-pool-short");
        let e = gather_fountain_pool(&[a.path(), gone.as_path()])
            .unwrap_err()
            .to_string();
        let have_a = rq_files(&a).len();
        assert!(
            e.contains(&format!("have {have_a} of {k} needed")),
            "full-pool shortfall, not a failed subset: {e}"
        );
        let report = receiver_report_pool(&[a.path(), gone.as_path()]).unwrap();
        assert!(report.contains(&format!("{have_a}/{k}")), "{report}");
        let e = gather_fountain_pool(&[a.path(), c.path()])
            .unwrap_err()
            .to_string();
        let have_ac = have_a + rq_files(&c).len();
        assert!(
            e.contains(&format!("have {have_ac} of {k} needed")),
            "full-pool shortfall, not a failed subset: {e}"
        );
        for d in [full, a, c] {
            let _ = fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn pool_collected_honors_repair_stop() {
        let m = mark(80_000);
        let a = scratch("stop-a");
        let b = scratch("stop-b");
        deluge_fountain(&m, &a, 0).unwrap();
        deluge_fountain(&m, &b, 0).unwrap();
        crate::repair_ctl::clear_stop();
        crate::repair_ctl::request_stop();
        let r = receiver_report_pool(&[a.path(), b.path()]);
        crate::repair_ctl::clear_stop();
        let e = r.unwrap_err().to_string();
        assert!(e.contains(crate::repair_ctl::STOPPED), "{e}");
        let _ = fs::remove_dir_all(&a);
        let _ = fs::remove_dir_all(&b);
    }

    #[test]
    fn pool_report_does_not_claim_complete_when_forged_symbols_fail() {
        let m = mark(120_000);
        let full = scratch("forge-full");
        deluge_fountain_opts(&m, &full, 0, true).unwrap();
        let forged = scratch("forge-only");
        let empty = scratch("forge-empty");
        for (i, p) in rq_files(&full).iter().enumerate() {
            let dst = forged.join(format!("p-{i}.mana"));
            fs::copy(p, &dst).unwrap();
            forge(&dst);
        }
        let gathered = gather_fountain_pool(&[forged.path(), empty.path()]);
        assert!(gathered.is_err());
        if let Ok(line) = receiver_report_pool(&[forged.path(), empty.path()]) {
            let needed = rq_files(&full).len();
            assert!(
                !line.contains(&format!("{needed}/{needed}")),
                "unverified forged symbols must not report complete: {line}"
            );
        }
        let (progress, _) = fountain_progress_pool(&[forged.path(), empty.path()]);
        assert!(
            progress.more > 0,
            "partial must not claim 0 more needed for unverified symbols: {progress:?}"
        );
        for d in [full, forged, empty] {
            let _ = fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn pool_retries_staggered_forged_copies_in_either_order() {
        let m = mark(180_000);
        let full = scratch("stg-full");
        deluge_fountain(&m, &full, 2).unwrap();
        let files = rq_files(&full);
        let k = files.len() - 2;
        assert!(k >= 4, "k={k}");
        let take = k / 2;
        let a = scratch("stg-a");
        let b = scratch("stg-b");
        for p in files.iter().take(take) {
            fs::copy(p, a.join(p.file_name().unwrap())).unwrap();
        }
        for p in files.iter().skip(take).take(k - take) {
            fs::copy(p, b.join(p.file_name().unwrap())).unwrap();
        }
        let a_pkts = rq_files(&a);
        assert!(a_pkts.len() >= 3, "{}", a_pkts.len());
        let st1 = scratch("stg-1");
        let st2 = scratch("stg-2");
        copy_named(&a_pkts[0], &st1, "000-a1.mana");
        forge(&st1.join("000-a1.mana"));
        for p in a_pkts.iter().skip(1) {
            fs::copy(p, st1.join(p.file_name().unwrap())).unwrap();
        }
        fs::copy(&a_pkts[0], st2.join(a_pkts[0].file_name().unwrap())).unwrap();
        copy_named(&a_pkts[1], &st2, "zzz-a2.mana");
        forge(&st2.join("zzz-a2.mana"));
        copy_named(&a_pkts[2], &st2, "zzz-a3.mana");
        forge(&st2.join("zzz-a3.mana"));
        for p in a_pkts.iter().skip(3) {
            fs::copy(p, st2.join(p.file_name().unwrap())).unwrap();
        }
        let (back, _) = gather_fountain_pool(&[st1.path(), st2.path(), b.path()]).unwrap();
        assert_eq!(back, m);
        let (back, _) = gather_fountain_pool(&[st2.path(), st1.path(), b.path()]).unwrap();
        assert_eq!(back, m);
        for d in [full, a, b, st1, st2] {
            let _ = fs::remove_dir_all(&d);
        }
    }

    fn forge_variant(p: &Path, salt: u8) {
        let b = fs::read(p).unwrap();
        let end = b.len() - 32;
        let mut body = b[..end].to_vec();
        body[60] ^= 0xFF;
        if body.len() > 61 {
            body[61] ^= salt.wrapping_add(1);
        }
        let h: [u8; 32] = Sha256::digest(&body).into();
        body.extend_from_slice(&h);
        fs::write(p, body).unwrap();
    }

    fn write_trailing_dup_folder(pkts: &[PathBuf], dest: &Path) {
        fs::create_dir_all(dest).unwrap();
        for p in pkts {
            fs::copy(p, dest.join(p.file_name().unwrap())).unwrap();
        }
        copy_named(&pkts[0], dest, "000-s0.mana");
        forge_variant(&dest.join("000-s0.mana"), 1);
        copy_named(&pkts[1], dest, "000-s1a.mana");
        forge_variant(&dest.join("000-s1a.mana"), 2);
        copy_named(&pkts[1], dest, "000-s1b.mana");
        forge_variant(&dest.join("000-s1b.mana"), 3);
        for (i, p) in pkts.iter().enumerate().skip(2) {
            for j in 0..15u8 {
                let name = format!("zzz-{i}-{j:02}.mana");
                copy_named(p, dest, &name);
                forge_variant(&dest.join(&name), j);
            }
        }
    }

    #[test]
    fn trailing_duplicates_do_not_starve_mixed_copy_retry() {
        let m = fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fountain-v1/mark.sg1"),
        )
        .unwrap();
        let full = scratch("td-full");
        deluge_fountain(&m, &full, 10).unwrap();
        let files = rq_files(&full);
        assert!(files.len() >= 16, "{}", files.len());
        let folder = scratch("td-single");
        write_trailing_dup_folder(&files, &folder);
        let back = gather_fountain(&folder).unwrap();
        assert_eq!(back, m);
        let _ = fs::remove_dir_all(&full);
        let _ = fs::remove_dir_all(&folder);
    }

    #[test]
    fn trailing_duplicates_pool_rebuilds_in_either_folder_order() {
        let m = fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fountain-v1/mark.sg1"),
        )
        .unwrap();
        let full = scratch("tdp-full");
        deluge_fountain(&m, &full, 10).unwrap();
        let files = rq_files(&full);
        assert!(files.len() >= 16, "{}", files.len());
        let p1 = scratch("tdp-1");
        let p2 = scratch("tdp-2");
        let poison = |dest: &Path, lead_a: usize, lead_b: usize, ids: std::ops::Range<usize>| {
            for i in ids.clone() {
                fs::copy(&files[i], dest.join(files[i].file_name().unwrap())).unwrap();
            }
            copy_named(&files[lead_a], dest, &format!("000-s{lead_a}.mana"));
            forge_variant(&dest.join(format!("000-s{lead_a}.mana")), 1);
            copy_named(&files[lead_b], dest, &format!("000-s{lead_b}a.mana"));
            forge_variant(&dest.join(format!("000-s{lead_b}a.mana")), 2);
            copy_named(&files[lead_b], dest, &format!("000-s{lead_b}b.mana"));
            forge_variant(&dest.join(format!("000-s{lead_b}b.mana")), 3);
            for i in ids {
                if i == lead_a || i == lead_b {
                    continue;
                }
                for j in 0..15u8 {
                    let name = format!("zzz-{i}-{j:02}.mana");
                    copy_named(&files[i], dest, &name);
                    forge_variant(&dest.join(&name), j);
                }
            }
        };
        poison(&p1, 0, 1, 0..10);
        poison(&p2, 6, 7, 6..16);
        let (back, _) = gather_fountain_pool(&[p1.path(), p2.path()]).unwrap();
        assert_eq!(back, m);
        let (back, _) = gather_fountain_pool(&[p2.path(), p1.path()]).unwrap();
        assert_eq!(back, m);
        for d in [full, p1, p2] {
            let _ = fs::remove_dir_all(&d);
        }
    }

    fn write_split_leading_vs_trailing(files: &[PathBuf], p1: &Path, p2: &Path) {
        copy_named(&files[0], p1, "000-s0.mana");
        forge_variant(&p1.join("000-s0.mana"), 1);
        copy_named(&files[1], p1, "000-s1a.mana");
        forge_variant(&p1.join("000-s1a.mana"), 2);
        copy_named(&files[1], p1, "000-s1b.mana");
        forge_variant(&p1.join("000-s1b.mana"), 3);
        for p in files.iter().skip(2) {
            fs::copy(p, p1.join(p.file_name().unwrap())).unwrap();
        }
        fs::copy(&files[0], p2.join(files[0].file_name().unwrap())).unwrap();
        fs::copy(&files[1], p2.join(files[1].file_name().unwrap())).unwrap();
        for (i, p) in files.iter().enumerate().skip(2) {
            for j in 0..15u8 {
                let name = format!("zzz-{i}-{j:02}.mana");
                copy_named(p, p2, &name);
                forge_variant(&p2.join(&name), j);
            }
        }
    }

    #[test]
    fn split_pool_leading_forgeries_rebuild_in_either_folder_order() {
        let m = fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fountain-v1/mark.sg1"),
        )
        .unwrap();
        for extra in [2u32, 10] {
            let full = scratch(&format!("sl-full-{extra}"));
            deluge_fountain(&m, &full, extra).unwrap();
            let files = rq_files(&full);
            let want = 6 + extra as usize;
            assert!(files.len() >= want, "{}", files.len());
            let p1 = scratch(&format!("sl-1-{extra}"));
            let p2 = scratch(&format!("sl-2-{extra}"));
            write_split_leading_vs_trailing(&files, &p1, &p2);
            let (back, _) = gather_fountain_pool(&[p1.path(), p2.path()]).unwrap();
            assert_eq!(back, m);
            let (back, _) = gather_fountain_pool(&[p2.path(), p1.path()]).unwrap();
            assert_eq!(back, m);
            for d in [full, p1, p2] {
                let _ = fs::remove_dir_all(&d);
            }
        }
    }

    fn write_single_leading_honest(files: &[PathBuf], dest: &Path, lead: usize) {
        for p in files {
            fs::copy(p, dest.join(p.file_name().unwrap())).unwrap();
        }
        for j in 0..lead {
            let name = format!("000-s0-{j:02}.mana");
            copy_named(&files[0], dest, &name);
            forge_variant(&dest.join(&name), j as u8);
        }
        for (i, p) in files.iter().enumerate().skip(1) {
            for j in 0..15u8 {
                let name = format!("zzz-{i}-{j:02}.mana");
                copy_named(p, dest, &name);
                forge_variant(&dest.join(&name), j);
            }
        }
    }

    #[test]
    fn single_symbol_honest_copy_behind_leading_forgeries_rebuilds() {
        let m = fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fountain-v1/mark.sg1"),
        )
        .unwrap();
        let full = scratch("slh-full");
        deluge_fountain(&m, &full, 10).unwrap();
        let files = rq_files(&full);
        assert!(files.len() >= 16, "{}", files.len());
        for lead in [2usize, 5, 15] {
            let folder = scratch(&format!("slh-{lead}"));
            write_single_leading_honest(&files, &folder, lead);
            let back = gather_fountain(&folder).unwrap();
            assert_eq!(back, m, "L={lead}");
            let _ = fs::remove_dir_all(&folder);
        }
        let _ = fs::remove_dir_all(&full);
    }

    fn mixed_rank(lens: &[usize], want: &[usize]) -> usize {
        mixed_copy_choices(lens, MAX_DECODE_ATTEMPTS)
            .iter()
            .position(|v| v == want)
            .unwrap_or(usize::MAX)
    }

    #[test]
    fn mixed_copy_choice_ranks_stay_inside_the_attempt_budget() {
        // Single-folder uniform pass uses 16 attempts, so mixed rank must be < 112.
        let trail16 = {
            let mut lens = vec![16usize; 16];
            lens[0] = 2;
            lens[1] = 3;
            lens
        };
        let trail36 = {
            let mut lens = vec![16usize; 36];
            lens[0] = 2;
            lens[1] = 3;
            lens
        };
        let mut want_pair = vec![0usize; 16];
        want_pair[0] = 1;
        want_pair[1] = 2;
        let rank_pair16 = mixed_rank(&trail16, &want_pair);
        let mut want_pair36 = vec![0usize; 36];
        want_pair36[0] = 1;
        want_pair36[1] = 2;
        let rank_pair36 = mixed_rank(&trail36, &want_pair36);

        let mut ranks_lead = Vec::new();
        for lead in [1usize, 2, 3, 5, 15] {
            let mut lens = vec![16usize; 16];
            lens[0] = lead + 1;
            let mut want = vec![0usize; 16];
            want[0] = lead;
            ranks_lead.push((lead, mixed_rank(&lens, &want)));
        }
        let mut lens36 = vec![16usize; 36];
        lens36[0] = 16;
        let mut want36 = vec![0usize; 36];
        want36[0] = 15;
        let rank_lead36 = mixed_rank(&lens36, &want36);

        // Last symbol at copy index 1, 36 duplicated symbols.
        let lens_last = vec![16usize; 36];
        let mut want_last = vec![0usize; 36];
        want_last[35] = 1;
        let rank_last = mixed_rank(&lens_last, &want_last);

        eprintln!(
            "mixed ranks: trail16 pair={rank_pair16} trail36 pair={rank_pair36} lead={ranks_lead:?} lead36 L=15 rank={rank_lead36} last-sym idx1={rank_last}"
        );
        assert!(rank_pair16 < 112, "trail16 pair rank {rank_pair16}");
        assert!(rank_pair36 < 112, "trail36 pair rank {rank_pair36}");
        for (lead, rank) in &ranks_lead {
            assert!(*rank < 112, "L={lead} rank {rank}");
        }
        assert!(rank_lead36 < 112, "36-symbol L=15 rank {rank_lead36}");
        assert!(rank_last < 112, "last symbol copy index 1 rank {rank_last}");
        // Stream B reaches (sym 0: 1, sym 1: 2) within a handful of mixed vectors.
        assert!(rank_pair16 < 12, "trail16 pair rank {rank_pair16}");
        assert!(rank_pair36 < 12, "trail36 pair rank {rank_pair36}");
        // Stream A reaches symbol 0 at copy index 15 within ~45 mixed vectors.
        assert!(
            ranks_lead.iter().any(|(l, r)| *l == 15 && *r < 50),
            "L=15 ranks {ranks_lead:?}"
        );
    }
}
