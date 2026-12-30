//! The head record of a combined-repair file, its copies, and how a reader finds a
//! trustworthy one.
//!
//! The record is 128 bytes: fields, then the SHA-256 of those fields. Each 4 KiB head slot
//! holds 32 copies of it; four slots sit at the start of the file and four at the end. A
//! reader takes every copy that passes its SHA-256; copies that pass but disagree make it
//! refuse. When no copy passes (dense bit rot can reach all of them) the bitwise majority
//! of every copy read is tried, and used only if its SHA-256 passes.

use super::shape::{Shape, BLOCK, END, SLOT, SLOTS_PER_END};
use crate::{Error, Result};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

/// First bytes of every head record.
///
/// Bytes 0..4 are the Tome magic (`SGDR`) and byte 4 is [`RESERVED_TOME_VERSION`]
/// (87, the ASCII `W` in `WRAP`). No Tome layout has used that version (Tomes use
/// 1..=5), so an older build reports an unknown Tome version and writes nothing.
/// This build checks the pair before it parses a Tome, so the two never trade places.
pub(crate) const MAGIC: [u8; 8] = *b"SGDRWRAP";
/// Tome version byte at index 4 of [`MAGIC`]. No Tome layout uses it (Tomes use 1..=5).
/// A file that starts with the Tome magic and this byte is a combined-repair file, so an
/// older build reports an unknown Tome version and writes nothing. A future Tome must
/// not use this value.
pub(crate) const RESERVED_TOME_VERSION: u8 = MAGIC[4];
/// Layout version written by this build.
pub(crate) const VERSION: u8 = 1;

/// True when `head` begins with this layout's marker: the leading magic and the reserved
/// Tome version at byte 4. A real Tome version (1..=5) does not match.
pub(crate) fn is_combined_prefix(head: &[u8]) -> bool {
    head.len() >= 5 && head[..4] == MAGIC[..4] && head[4] == RESERVED_TOME_VERSION
}
/// Bytes in one head record.
pub(crate) const REC_LEN: usize = 128;
/// Bytes covered by the record checksum.
const FIELDS: usize = 96;
/// Copies of the record in one slot.
const PER_SLOT: usize = SLOT / REC_LEN;

fn msg(s: impl Into<String>) -> Error {
    Error::Msg(s.into())
}

/// Everything a reader needs from the head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Head {
    /// Checked geometry.
    pub(crate) shape: Shape,
    /// Random id of this file; bound into every block checksum.
    pub(crate) file_id: [u8; 16],
    /// SHA-256 of the payload.
    pub(crate) payload_sha: [u8; 32],
    /// The seal mode the repair share was sized for (`None`: not recorded). Shown as the
    /// file's type; the pack's own parts are repair-free (Glyph).
    pub(crate) mode: Option<crate::Mode>,
}

/// Byte 10 of the record: the seal mode.
fn mode_byte(m: Option<crate::Mode>) -> u8 {
    match m {
        None => 0,
        Some(crate::Mode::Reflection) => 1,
        Some(crate::Mode::Seal) => 2,
        Some(crate::Mode::Glyph) => 3,
    }
}

/// The seal mode in byte 10, or `Err` for a value this layout does not define.
fn mode_of(b: u8) -> std::result::Result<Option<crate::Mode>, ()> {
    match b {
        0 => Ok(None),
        1 => Ok(Some(crate::Mode::Reflection)),
        2 => Ok(Some(crate::Mode::Seal)),
        3 => Ok(Some(crate::Mode::Glyph)),
        _ => Err(()),
    }
}

/// How the head was found.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeadFound {
    /// Copies read that did not pass their checksum (or could not be read).
    pub copies_damaged: u32,
    /// Copies in all slots of a file of this length.
    pub copies_total: u32,
    /// No copy passed; the head was rebuilt by bitwise majority of all copies.
    pub by_vote: bool,
}

/// What one record says.
enum Parsed {
    Head(Head),
    /// Valid record of a layout version this build does not read.
    Newer(u8),
    /// Valid record of this layout version whose seal-mode byte is not defined here.
    UnknownMode(u8),
    Bad,
}

/// Refusal for a head this build must not read. Checksum damage is not this: a record
/// that fails its checksum is [`Parsed::Bad`].
fn newer_sigil(detail: &str) -> Error {
    msg(format!(
        "made by a newer sigil ({detail}); update Sigil and try again; nothing was read"
    ))
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    let mut a = [0u8; 4];
    a.copy_from_slice(&b[at..at + 4]);
    u32::from_le_bytes(a)
}

impl Head {
    /// The 128-byte record.
    pub(crate) fn to_record(self) -> [u8; REC_LEN] {
        let s = &self.shape;
        let mut r = [0u8; REC_LEN];
        r[0..8].copy_from_slice(&MAGIC);
        r[8] = VERSION;
        r[9] = s.t;
        r[10] = mode_byte(self.mode);
        r[12..16].copy_from_slice(&(BLOCK as u32).to_le_bytes());
        r[16..20].copy_from_slice(&(SLOT as u32).to_le_bytes());
        r[20..24].copy_from_slice(&(SLOTS_PER_END as u32).to_le_bytes());
        r[24..32].copy_from_slice(&s.payload_len.to_le_bytes());
        r[32..48].copy_from_slice(&self.file_id);
        r[48..80].copy_from_slice(&self.payload_sha);
        r[80..84].copy_from_slice(&s.groups.to_le_bytes());
        r[84..88].copy_from_slice(&s.orig.to_le_bytes());
        r[88..92].copy_from_slice(&s.rec.to_le_bytes());
        let d = Sha256::digest(&r[..FIELDS]);
        r[FIELDS..].copy_from_slice(&d);
        r
    }

    /// One full head slot: the record repeated.
    pub(crate) fn to_slot(self) -> Vec<u8> {
        self.to_record().repeat(PER_SLOT)
    }

    fn parse(r: &[u8]) -> Parsed {
        if r.len() < REC_LEN || r[0..8] != MAGIC {
            return Parsed::Bad;
        }
        if Sha256::digest(&r[..FIELDS])[..] != r[FIELDS..REC_LEN] {
            return Parsed::Bad;
        }
        if r[8] != VERSION {
            return Parsed::Newer(r[8]);
        }
        // A seal mode this build does not know is a newer writer, same as a higher
        // layout version. A bad checksum never reaches here.
        let Ok(mode) = mode_of(r[10]) else {
            return Parsed::UnknownMode(r[10]);
        };
        let fixed_ok = r[11] == 0
            && u32_at(r, 12) == BLOCK as u32
            && u32_at(r, 16) == SLOT as u32
            && u32_at(r, 20) == SLOTS_PER_END as u32
            && r[92..96] == [0; 4];
        if !fixed_ok {
            return Parsed::Bad;
        }
        let mut pl = [0u8; 8];
        pl.copy_from_slice(&r[24..32]);
        let Ok(shape) = Shape::new(r[9], u64::from_le_bytes(pl), u32_at(r, 88)) else {
            return Parsed::Bad;
        };
        // Groups and word length follow from the payload length; a record that says
        // otherwise was not written by this layout.
        if shape.groups != u32_at(r, 80) || shape.orig != u32_at(r, 84) {
            return Parsed::Bad;
        }
        let mut file_id = [0u8; 16];
        file_id.copy_from_slice(&r[32..48]);
        let mut payload_sha = [0u8; 32];
        payload_sha.copy_from_slice(&r[48..80]);
        Parsed::Head(Head {
            shape,
            file_id,
            payload_sha,
            mode,
        })
    }
}

/// Read up to `buf.len()` bytes at `off`; returns how many were read (short at the end).
pub(crate) fn read_some_at(f: &mut (impl Read + Seek), off: u64, buf: &mut [u8]) -> usize {
    if f.seek(SeekFrom::Start(off)).is_err() {
        return 0;
    }
    let mut got = 0;
    while got < buf.len() {
        match f.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    got
}

/// Offsets of the head slots of a file of `len` bytes: four at the start, four ending at
/// `len` (and four ending where `stored` says the file should end, when that differs).
fn slot_offsets(len: u64, stored: Option<u64>) -> Vec<u64> {
    let mut v: Vec<u64> = (0..SLOTS_PER_END as u64).map(|i| i * SLOT as u64).collect();
    for end in [Some(len), stored].into_iter().flatten() {
        if end >= 2 * END {
            for i in 0..SLOTS_PER_END as u64 {
                let off = end - END + i * SLOT as u64;
                if !v.contains(&off) {
                    v.push(off);
                }
            }
        }
    }
    v
}

/// Copies collected from head slots.
#[derive(Default)]
struct Collect {
    records: Vec<Vec<u8>>,
    found: Option<Head>,
    newer: Option<u8>,
    unknown_mode: Option<u8>,
    damaged: u32,
}

impl Collect {
    fn scan(&mut self, f: &mut (impl Read + Seek), offs: &[u64]) -> Result<()> {
        let mut slot = vec![0u8; SLOT];
        for &off in offs {
            let got = read_some_at(f, off, &mut slot);
            for c in 0..PER_SLOT {
                if (c + 1) * REC_LEN > got {
                    self.damaged += 1;
                    continue;
                }
                let r = &slot[c * REC_LEN..(c + 1) * REC_LEN];
                self.records.push(r.to_vec());
                match Head::parse(r) {
                    Parsed::Head(h) => match self.found {
                        Some(prev) if prev != h => {
                            return Err(msg(
                                "combined repair: head copies disagree; refusing this file",
                            ))
                        }
                        _ => self.found = Some(h),
                    },
                    Parsed::Newer(v) => self.newer = Some(v),
                    Parsed::UnknownMode(b) => {
                        if self.unknown_mode.is_none() {
                            self.unknown_mode = Some(b);
                        }
                    }
                    Parsed::Bad => self.damaged += 1,
                }
            }
        }
        Ok(())
    }
}

/// Find the head of the combined-repair file `f` (`len` bytes). `Ok(None)` when no copy
/// is a combined-repair head at all; an error when copies disagree or name a newer layout.
pub(crate) fn locate(f: &mut File, len: u64) -> Result<Option<(Head, HeadFound)>> {
    locate_at(f, 0, len)
}

/// Like locate, for a combined-repair body of len bytes starting at base.
pub(crate) fn locate_at(
    f: &mut (impl Read + Seek),
    base: u64,
    len: u64,
) -> Result<Option<(Head, HeadFound)>> {
    let mut c = Collect::default();
    let at = |o: u64| base.saturating_add(o);
    let offs: Vec<u64> = slot_offsets(len, None).into_iter().map(at).collect();
    c.scan(f, &offs)?;
    let mut by_vote = false;
    if c.found.is_none() {
        if let Some(v) = c.newer {
            return Err(newer_sigil(&format!("combined repair layout version {v}")));
        }
        if let Some(b) = c.unknown_mode {
            return Err(newer_sigil(&format!("combined repair seal mode {b}")));
        }
        if let Some(Parsed::Head(h)) = majority(&c.records).as_deref().map(Head::parse) {
            by_vote = true;
            c.found = Some(h);
        }
    }
    let Some(head) = c.found else {
        return Ok(None);
    };
    // A file cut short or grown at the end still has its tail copies where it was written.
    let stored = head.shape.stored();
    let extra: Vec<u64> = slot_offsets(len, Some(stored))
        .into_iter()
        .map(at)
        .filter(|o| !offs.contains(o))
        .collect();
    if !by_vote {
        c.scan(f, &extra)?;
    }
    let total = (slot_offsets(stored, None).len() * PER_SLOT) as u32;
    Ok(Some((
        head,
        HeadFound {
            copies_damaged: c.damaged.min(total),
            copies_total: total,
            by_vote,
        },
    )))
}

/// Bitwise majority of `records` (a bit is set when more than half of the copies set it);
/// `None` with fewer than three copies.
fn majority(records: &[Vec<u8>]) -> Option<Vec<u8>> {
    if records.len() < 3 {
        return None;
    }
    let mut ones = vec![0u32; REC_LEN * 8];
    for r in records {
        for (i, &byte) in r.iter().enumerate().take(REC_LEN) {
            for bit in 0..8 {
                ones[i * 8 + bit] += u32::from(byte >> bit & 1);
            }
        }
    }
    let n = records.len() as u32;
    let mut out = vec![0u8; REC_LEN];
    for (i, byte) in out.iter_mut().enumerate() {
        for bit in 0..8 {
            if 2 * ones[i * 8 + bit] > n {
                *byte |= 1 << bit;
            }
        }
    }
    Some(out)
}

#[cfg(test)]
mod mode_tests {
    use super::*;

    fn head(mode: Option<crate::Mode>) -> Head {
        Head {
            shape: Shape::new(4, 100_000, 7).expect("shape"),
            file_id: [1; 16],
            payload_sha: [2; 32],
            mode,
        }
    }

    #[test]
    fn the_seal_mode_round_trips_and_unknown_values_are_refused() {
        use crate::Mode;
        for m in [
            None,
            Some(Mode::Reflection),
            Some(Mode::Seal),
            Some(Mode::Glyph),
        ] {
            let h = head(m);
            match Head::parse(&h.to_record()) {
                Parsed::Head(p) => assert_eq!(p, h),
                _ => panic!("{m:?} did not parse"),
            }
        }
        // A value the layout does not define is a newer sigil, not a bad checksum.
        for bad in [4u8, 0xFF] {
            let mut r = head(None).to_record();
            r[10] = bad;
            let d = Sha256::digest(&r[..FIELDS]);
            r[FIELDS..].copy_from_slice(&d);
            assert!(
                matches!(Head::parse(&r), Parsed::UnknownMode(m) if m == bad),
                "mode byte {bad}"
            );
        }
        // Byte 11 stays zero.
        let mut r = head(None).to_record();
        r[11] = 1;
        let d = Sha256::digest(&r[..FIELDS]);
        r[FIELDS..].copy_from_slice(&d);
        assert!(matches!(Head::parse(&r), Parsed::Bad));
    }

    /// Real Tome versions stay Tomes. The reserved version byte is the combined marker.
    #[test]
    fn real_tome_versions_are_not_combined_and_the_reserved_value_is() {
        assert_eq!(&MAGIC[..4], crate::folder::DIR_MAGIC);
        assert_eq!(MAGIC, *b"SGDRWRAP");
        assert_eq!(RESERVED_TOME_VERSION, 87);
        for v in 1u8..=5 {
            let mut b = [0u8; 8];
            b[..4].copy_from_slice(b"SGDR");
            b[4] = v;
            assert!(!is_combined_prefix(&b), "real Tome version {v}");
        }
        // The shortest prefix that is combined: magic plus the reserved version.
        let mut reserved = [0u8; 5];
        reserved[..4].copy_from_slice(b"SGDR");
        reserved[4] = RESERVED_TOME_VERSION;
        assert!(is_combined_prefix(&reserved));
        assert!(is_combined_prefix(b"SGDRWRAP"));
        for v in [0u8, 6, 86, 88, 255] {
            let mut b = [0u8; 5];
            b[..4].copy_from_slice(b"SGDR");
            b[4] = v;
            assert!(!is_combined_prefix(&b), "version {v} is not reserved");
        }
        // Shortest and most regular inputs that are not the marker.
        assert!(!is_combined_prefix(&[]));
        assert!(!is_combined_prefix(b"S"));
        assert!(!is_combined_prefix(b"SGDR"));
        assert!(!is_combined_prefix(&[0u8; 8]));
        assert!(!is_combined_prefix(&[0xff; 8]));
        assert!(!is_combined_prefix(&[0x57; 8]));
        assert!(!is_combined_prefix(b"SGSGSGSG"));
        assert!(!is_combined_prefix(b"SGTB\x57RAP"));
        assert!(!is_combined_prefix(b"SGCBWRAP"));
    }

    /// Every version byte, and a one-bit-off magic at every version.
    #[test]
    fn every_version_byte_is_classified_from_the_tome_magic() {
        for ver in 0u8..=255 {
            let mut b = *b"SGDR\x00????";
            b[4] = ver;
            assert_eq!(
                is_combined_prefix(&b),
                ver == RESERVED_TOME_VERSION,
                "SGDR version {ver}"
            );
            // One bit off the Tome magic (SGTB) is never combined, at any version.
            let mut near = *b"SGTB\x00????";
            near[4] = ver;
            assert!(!is_combined_prefix(&near), "near-miss version {ver}");
            if (1..=5).contains(&ver) {
                assert!(!is_combined_prefix(&b), "real Tome {ver}");
            }
        }
    }
}
