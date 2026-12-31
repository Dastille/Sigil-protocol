//! "What is this file?" — a short plain summary at the top of `sigil scry` / `sigil verify`.
//!
//! Everything here is read without a key and without a passphrase prompt, from bytes that are
//! already outside any lock: the Sigil label (header) and its spare copies, the key-wrap record
//! kinds (never their contents), the Tome version byte, a piece or mana packet's own header, and
//! a Codex folder's small text files. Nothing inside an encrypted body is read, so a locked
//! archive's name, size and padding are reported as hidden, never guessed.
//!
//! Every read is bounded: one window of at most [`PEEK_MAX`] bytes per place looked at, small
//! text files capped at [`TEXT_MAX`], and a `.sig` file capped at [`SIG_MAX`]. Damaged,
//! truncated or hostile input gives "unknown" fields, never a panic or an unbounded read.

use crate::header::{self, Header, HEADER_SIZE, KEYSTONE_COPIES};
use crate::{Mode, Result};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// Largest window read from one place in a file.
pub const PEEK_MAX: u64 = 1 << 20;
/// Largest Codex text file (CONTAINER, HEAD, CHART) read for the summary.
pub const TEXT_MAX: u64 = 16 << 20;
/// Largest `.sig` file read (a Sigil signature is 100 bytes).
pub const SIG_MAX: u64 = 4096;
/// Name a Tome's inside (its body star) carries in its label.
pub(crate) const TOME_BODY_NAME: &str = "folder.sgdr";
/// Largest piece body whose own checksum is checked.
const PIECE_BODY_MAX: u64 = 64 << 20;

/// What kind of Sigil thing a path is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum What {
    /// A single-file Sigil Archive (`.sg1`).
    Archive,
    /// A large-file Sigil Archive (many parts in one `.sg1`).
    LargeFile,
    /// A folder archive.
    Tome,
    /// A constellation (named list of files), as a folder or a card.
    Constellation,
    /// A constellation packed into one atlas bag (`.sga`).
    Atlas,
    /// A Codex folder holding a vault (versions of one file or folder).
    CodexVault,
    /// A Codex folder holding a segment log.
    CodexLog,
    /// One piece from `sigil scatter` / `sigil deluge`.
    Piece,
    /// One Channel mana packet.
    Mana,
}

impl What {
    /// Stable machine name used in `--json`.
    pub fn as_str(self) -> &'static str {
        match self {
            What::Archive => "archive",
            What::LargeFile => "large-file",
            What::Tome => "tome",
            What::Constellation => "constellation",
            What::Atlas => "atlas",
            What::CodexVault => "codex-vault",
            What::CodexLog => "codex-log",
            What::Piece => "piece",
            What::Mana => "mana",
        }
    }
}

/// How an archive is locked (Ward), read from record kinds only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lock {
    /// Not encrypted: anyone can open it.
    None,
    /// A passphrase (or a Talisman key file, which works as one).
    Passphrase,
    /// Encrypt-to: any of this many identity keys.
    Recipients(u32),
    /// Either the passphrase or any of this many identity keys.
    PassOrRecipients(u32),
    /// Encrypted, but the kind of key could not be read (damaged key-wrap copy).
    Locked,
    /// Could not tell.
    Unknown,
}

impl Lock {
    fn json(self) -> (&'static str, Option<bool>, Option<u32>) {
        match self {
            Lock::None => ("none", Some(false), None),
            Lock::Passphrase => ("passphrase", Some(true), None),
            Lock::Recipients(n) => ("encrypt-to", Some(true), Some(n)),
            Lock::PassOrRecipients(n) => ("passphrase-or-encrypt-to", Some(true), Some(n)),
            Lock::Locked => ("locked-kind-unknown", Some(true), None),
            Lock::Unknown => ("unknown", None, None),
        }
    }

    pub(crate) fn line(self) -> String {
        let keys = |n: u32| {
            if n == 1 {
                "1 key".to_string()
            } else {
                format!("{n} keys")
            }
        };
        match self {
            Lock::None => "no, anyone with the file can open it".into(),
            Lock::Passphrase => "yes, Ward with a passphrase (or a Talisman key file)".into(),
            Lock::Recipients(n) => format!("yes, Ward to identity keys (encrypt-to, {})", keys(n)),
            Lock::PassOrRecipients(n) => format!(
                "yes, Ward: the passphrase OR an identity key opens it (encrypt-to, {})",
                keys(n)
            ),
            Lock::Locked => "yes (which kind of key could not be read)".into(),
            Lock::Unknown => "unknown".into(),
        }
    }
}

/// Facts from one Sigil label (header), keyless.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Label {
    pub version: u8,
    pub mode: Mode,
    pub need: u32,
    pub total: u32,
    pub encrypted: bool,
    pub private_label: bool,
    pub compressed: bool,
    pub keystone: bool,
    pub ember: bool,
    pub covenant: bool,
    /// Name in the label; `None` when it is inside the lock.
    pub name: Option<String>,
    /// Original size; `None` when it is inside the lock.
    pub size: Option<u64>,
    pub lock: Lock,
    /// The label was read from a spare copy (the front one is damaged).
    pub from_spare: bool,
}

impl Label {
    fn from_header(h: &Header, window: &[u8], at: usize, from_spare: bool) -> Label {
        let lock = if !h.encrypted() {
            Lock::None
        } else {
            match at
                .checked_add(header::maps_len(h))
                .and_then(|o| crate::keys::read_sgto_at(window, o))
                .and_then(crate::keys::sgto_lock_kinds)
            {
                Some((0, true)) => Lock::Passphrase,
                Some((n, false)) if n > 0 => Lock::Recipients(n),
                Some((n, true)) => Lock::PassOrRecipients(n),
                Some(_) => Lock::Locked,
                // Older encrypted labels (v1/v2) without a key wrap use the passphrase Ward,
                // which is how `unseal` opens them too.
                None if !h.private_label() => Lock::Passphrase,
                None => Lock::Locked,
            }
        };
        let hidden = h.private_label();
        Label {
            version: h.version,
            mode: h.mode(),
            need: u32::from(h.k),
            total: u32::from(h.n),
            encrypted: h.encrypted(),
            private_label: hidden,
            compressed: h.compressed() && !hidden,
            keystone: h.keystone(),
            ember: h.ember(),
            covenant: h.vow(),
            name: (!hidden).then(|| h.name.clone()),
            size: (!hidden).then_some(h.orig_len),
            lock,
            from_spare,
        }
    }
}

/// Read the label at the start of `window` (or one of its Keystone spare copies).
pub fn label_in(window: &[u8]) -> Option<Label> {
    if let Ok(h) = header::read_header(window) {
        return Some(Label::from_header(&h, window, 0, false));
    }
    for slot in 1..=KEYSTONE_COPIES {
        let off = slot * HEADER_SIZE;
        let Some(copy) = window.get(off..) else {
            break;
        };
        if let Ok(h) = header::read_header(copy) {
            if h.keystone() {
                return Some(Label::from_header(&h, window, 0, true));
            }
        }
    }
    None
}

/// How far back from the end of a file the Keystone trailer is looked for.
const TRAILER_REACH: u64 = 64 * 1024;

/// The label of a single-file archive: the front copies, else the Keystone trailer near the
/// end (one bounded window). `front` is the window already read from the start.
fn file_label(path: &Path, front: &[u8]) -> Option<Label> {
    if let Some(l) = label_in(front) {
        return Some(l);
    }
    let mut f = File::open(path).ok()?;
    let size = f.metadata().ok()?.len();
    let start = size.saturating_sub(TRAILER_REACH);
    let tail = peek(&mut f, start, TRAILER_REACH)?;
    let last = tail.len().checked_sub(header::KEYSTONE_TRAILER_SIZE)?;
    (0..=last)
        .rev()
        .find_map(|i| header::try_parse_keystone_trailer_at(&tail, i))
        .map(|h| Label::from_header(&h, front, 0, true))
}

/// Read at most `max` bytes at `off`.
fn peek<R: Read + Seek>(f: &mut R, off: u64, max: u64) -> Option<Vec<u8>> {
    f.seek(SeekFrom::Start(off)).ok()?;
    let mut buf = Vec::new();
    f.by_ref().take(max).read_to_end(&mut buf).ok()?;
    Some(buf)
}

fn peek_path(path: &Path, max: u64) -> Option<Vec<u8>> {
    let mut f = File::open(path).ok()?;
    peek(&mut f, 0, max)
}

/// Bounded text read; `None` when missing, too big or not UTF-8.
fn read_text(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > TEXT_MAX {
        return None;
    }
    let f = File::open(path).ok()?;
    let mut s = String::new();
    f.take(TEXT_MAX).read_to_string(&mut s).ok()?;
    Some(s)
}

/// Sequential reader over the decoded bytes of a Tome with a combined-repair body.
struct Decoded {
    src: crate::packhead::FileSrc,
    pos: u64,
}

impl Read for Decoded {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use crate::packhead::Src;
        let left = self.src.size().saturating_sub(self.pos);
        let n = usize::try_from(left).map_or(buf.len(), |l| l.min(buf.len()));
        if n == 0 {
            return Ok(0);
        }
        self.src
            .read_at(self.pos, &mut buf[..n])
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl std::io::Seek for Decoded {
    fn seek(&mut self, p: std::io::SeekFrom) -> std::io::Result<u64> {
        use crate::packhead::Src;
        let (base, delta) = match p {
            std::io::SeekFrom::Start(n) => (n, 0),
            std::io::SeekFrom::Current(d) => (self.pos, d),
            std::io::SeekFrom::End(d) => (self.src.size(), d),
        };
        self.pos = base
            .checked_add_signed(delta)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid seek"))?;
        Ok(self.pos)
    }
}

/// The label of the star (or first part of a large-file star) at `off` in `f`.
fn star_label<R: Read + Seek>(
    f: &mut R,
    off: u64,
    depth: u8,
) -> Option<(Label, Option<LargeFacts>)> {
    let w = peek(f, off, PEEK_MAX)?;
    if w.get(0..4) == Some(&crate::work::WORK_MAGIC[..]) && depth == 0 {
        let mut r = std::io::Cursor::new(&w);
        let head = crate::work::read_head(&mut r).ok()?;
        let after = r.position();
        let mut lb = [0u8; 8];
        r.read_exact(&mut lb).ok()?;
        let first = off.checked_add(after)?.checked_add(8)?;
        let (label, _) = star_label(f, first, depth + 1)?;
        let hidden = crate::work::total_hidden(&head);
        let facts = LargeFacts {
            parts: head.stars,
            name: (!hidden && !head.name.is_empty()).then(|| head.name.clone()),
            size: (!hidden).then_some(head.orig_total),
        };
        return Some((label, Some(facts)));
    }
    label_in(&w).map(|l| (l, None))
}

/// Header facts of a large-file archive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LargeFacts {
    pub parts: u32,
    pub name: Option<String>,
    pub size: Option<u64>,
}

/// Is a file signed (a `.sig` beside it), and does the signature check out?
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Signed {
    /// No `.sig` file beside it.
    None,
    /// The signature matches the file bytes; the public key in the `.sig`.
    Valid([u8; 32]),
    /// A `.sig` is there but does not match (or is not a Sigil signature).
    Invalid(&'static str),
    /// Not a single file, or not looked at.
    NotChecked,
}

/// Check `<path>.sig` (bounded read; hashes `path` a window at a time).
pub fn signed(path: &Path) -> Signed {
    let mut p = path.as_os_str().to_os_string();
    p.push(".sig");
    let sigp = PathBuf::from(p);
    match std::fs::metadata(&sigp) {
        Err(_) => return Signed::None,
        Ok(m) if !m.is_file() || m.len() > SIG_MAX => {
            return Signed::Invalid("not a Sigil signature file")
        }
        Ok(_) => {}
    }
    let Some(b) = peek_path(&sigp, SIG_MAX) else {
        return Signed::Invalid("could not read the .sig file");
    };
    match crate::attest::check_sig_bytes(path, &b) {
        Ok(pk) => Signed::Valid(pk),
        Err(why) => Signed::Invalid(why),
    }
}

/// Facts about a Codex folder that `scry` itself does not open (vault, log).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CodexFacts {
    pub name: Option<String>,
    /// Vault: versions kept; log: entries written.
    pub count: Option<u64>,
    /// Vault: `file` or `folder`.
    pub vault_of: Option<&'static str>,
    /// Vault: remembered encrypt-to keys.
    pub recipients: Option<u64>,
    /// Log: signing key pinned in the manifest.
    pub signer: Option<[u8; 32]>,
    pub features: Vec<&'static str>,
}

/// Facts about one scatter/deluge piece.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PieceFacts {
    /// 1-based piece number.
    pub number: u32,
    pub total: u32,
    pub need: u32,
    pub label: Option<Label>,
    /// The piece's own checksum: `Some(true)` good, `Some(false)` damaged, `None` not checked.
    pub intact: Option<bool>,
}

/// Facts about one Channel mana packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManaFacts {
    pub info: crate::fountain::PacketInfo,
}

/// The whole summary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct About {
    pub what: What,
    pub label: Option<Label>,
    pub large: Option<LargeFacts>,
    /// Tome layout version byte (1 to 5).
    pub tome_version: Option<u8>,
    /// Files in a Tome or a constellation, when known.
    pub members: Option<u64>,
    pub codex: Option<CodexFacts>,
    pub piece: Option<PieceFacts>,
    pub mana: Option<ManaFacts>,
    pub signed: Signed,
    /// Plain status line, filled in by the caller from the checks it ran.
    pub status: Option<String>,
    /// How good or bad [`About::status`] is, for the card's color and symbol.
    pub tone: Tone,
    /// Intact pieces `scry` found (of the label's total), when it checked them.
    pub live: Option<u32>,
    /// Why a file that needs repair needs it, when that is worth saying in the lead
    /// (a large-file pack cut short).
    pub note: Option<String>,
    /// A Tome's files as `scry` already listed them: `(relative path, bytes)`.
    pub tome_files: Vec<(String, u64)>,
    /// Empty folders recorded in the Tome's file details, when readable without a key.
    pub tome_empty: Vec<String>,
    /// A constellation's list as `scry` already read it (card or atlas bag).
    pub sky: Option<SkyFacts>,
    /// Channel packet: `.mana` files in the same folder (counted, not opened).
    pub mana_beside: Option<u64>,
    /// A large file sealed with cross-chunk repair (pack version 3).
    pub cross_chunk: Option<CrossChunk>,
    /// A large file sealed with combined repair.
    pub combined: Option<crate::combined::CombinedFacts>,
}

/// Cross-chunk repair of a large file, as its repair section head says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrossChunk {
    /// The repair strength it was sealed with (Reflection or Seal).
    pub mode: Mode,
    /// Data slices per code word.
    pub data: u32,
    /// Repair slices per code word.
    pub parity: u32,
}

/// A constellation's list, as `scry` reports it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SkyFacts {
    pub title: String,
    /// `(where, name, size)`: where is `star` (own file found), `packed` (inside the
    /// card), `atlas` (inside the bag) or `MISSING`.
    pub stars: Vec<(String, String, String)>,
    /// Inner Tome lists peeked from found, unlocked stars (same order as `stars`).
    pub peeks: Vec<StarPeek>,
    /// Stars in the list.
    pub total: u64,
    /// Distinct contents among them (stars with the same content are stored once).
    pub unique: u64,
}

/// What a constellation-star peek produced for the default view.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum StarPeek {
    /// Not a readable Tome: a plain file, a locked or oversized star, or a failed peek.
    #[default]
    None,
    /// The star is a Tome and its list was read.
    Tome(TomePeek),
    /// The peek budget (star count or total bytes) was already spent, so this star was not opened.
    Capped,
}

/// A member's size in [`TomePeek::files`] when it has a Ward of its own: the size is inside
/// that lock, and `0` would be a false size.
pub const SIZE_UNKNOWN: u64 = u64::MAX;

/// A Tome's folder list, read without a key when that is possible.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TomePeek {
    /// Relative paths and sizes (`name` has no root folder; the pack does not store one).
    pub files: Vec<(String, u64)>,
    /// Empty folders from file details, when that block is readable.
    pub empty: Vec<String>,
    /// Member count (files), even when names are hidden.
    pub members: u64,
    /// True when the list is inside a lock and was not opened.
    pub hidden: bool,
}

impl SkyFacts {
    /// Parse the `constellation  title=..` / `star  <where>  <name>  <size>  <digest>` lines
    /// of a constellation report (at most `max` stars).
    pub fn from_report(text: &str, max: usize) -> Option<SkyFacts> {
        let mut f = SkyFacts::default();
        let head = text
            .lines()
            .find_map(|l| l.strip_prefix("constellation  "))?;
        for part in head.split("  ") {
            if let Some(v) = part.strip_prefix("title=") {
                f.title = v.to_string();
            } else if let Some(v) = part.strip_prefix("stars=") {
                f.total = v.parse().ok()?;
            } else if let Some(v) = part.strip_prefix("unique=") {
                f.unique = v.parse().ok()?;
            }
        }
        for l in text
            .lines()
            .filter_map(|l| l.strip_prefix("star  "))
            .take(max)
        {
            let Some((kind, rest)) = l.split_once("  ") else {
                continue;
            };
            let Some((rest, _digest)) = rest.rsplit_once("  ") else {
                continue;
            };
            let (name, size) = match rest.rsplit_once("  ") {
                Some((n, s)) => (n.to_string(), s.to_string()),
                None => (rest.to_string(), String::new()),
            };
            f.stars.push((kind.to_string(), name, size));
        }
        Some(f)
    }
}

/// How good or bad a status is. The card shows it as a symbol plus a word, and as a color
/// only on a terminal that wants color.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Tone {
    /// Healthy, or a piece / packet that checks out.
    Good,
    /// Opens, but needs repair; or damaged and repairable.
    Warn,
    /// Not recoverable from this copy, or a damaged piece / packet.
    Bad,
    /// Not checked here.
    #[default]
    Neutral,
}

impl About {
    fn new(what: What) -> About {
        About {
            what,
            label: None,
            large: None,
            tome_version: None,
            members: None,
            codex: None,
            piece: None,
            mana: None,
            signed: Signed::NotChecked,
            status: None,
            tone: Tone::Neutral,
            live: None,
            note: None,
            tome_files: Vec::new(),
            tome_empty: Vec::new(),
            sky: None,
            mana_beside: None,
            cross_chunk: None,
            combined: None,
        }
    }
}

/// Which Codex kind a folder is (`vault`, `log`, `constellation`, ...), from its CONTAINER.
pub fn codex_kind(dir: &Path) -> Option<String> {
    // A shared-file vault uses `sigil-container=2` / `layout=shared`. The
    // default manifest parser refuses that version so older paths do not
    // misread it; it is still a vault Codex.
    if crate::shared::is_shared_codex(dir) {
        return Some("vault".into());
    }
    let text = read_text(&dir.join("CONTAINER"))?;
    crate::container::Manifest::parse(&text)
        .ok()
        .map(|m| m.kind)
}

fn codex_facts(dir: &Path, kind: &str) -> CodexFacts {
    let mut c = CodexFacts::default();
    let manifest =
        read_text(&dir.join("CONTAINER")).and_then(|t| crate::container::Manifest::parse(&t).ok());
    if let Some(m) = &manifest {
        if !m.name.is_empty() {
            c.name = Some(m.name.clone());
        }
    }
    match kind {
        "vault" => {
            if crate::shared::is_shared_codex(dir) {
                if let Some(text) = read_text(&dir.join("CONTAINER")) {
                    for line in text.lines() {
                        if let Some(v) = line.trim().strip_prefix("name=") {
                            if !v.is_empty() {
                                c.name = Some(v.to_string());
                            }
                        }
                    }
                }
                if let Some(chart) = read_text(&dir.join(crate::shared::CHART_FILE)) {
                    let mut versions = 0u64;
                    for line in chart.lines() {
                        if line.starts_with("v ") {
                            versions += 1;
                        }
                    }
                    c.count = Some(versions);
                }
                c.vault_of = Some("folder");
            } else if let Some(chart) = read_text(&dir.join("CHART")) {
                let mut versions = 0u64;
                let mut to = 0u64;
                let mut folder = false;
                for line in chart.lines() {
                    if line.starts_with("version=") {
                        versions += 1;
                    } else if line == "kind=folder" {
                        folder = true;
                    } else if line.starts_with("to=") && line != "to=-" {
                        to += 1;
                    }
                }
                c.count = Some(versions);
                c.vault_of = Some(if folder { "folder" } else { "file" });
                c.recipients = Some(to);
            }
        }
        "log" => {
            if let Some(m) = &manifest {
                let on = |k: &str| m.extra.get(k).map(|v| v.trim() == "1").unwrap_or(false);
                c.signer = m.extra.get("signer").and_then(|h| {
                    let b = hex::decode(h.trim()).ok()?;
                    <[u8; 32]>::try_from(b.as_slice()).ok()
                });
                if on("privindex") {
                    c.features
                        .push("file names, sizes and hashes sealed (private index)");
                }
                if m.extra.contains_key("pad") {
                    c.features.push("new entries padded to hide exact sizes");
                }
                if on("segkeys") {
                    c.features.push("each entry has its own key");
                }
                if on("epoch") {
                    c.features.push("continues an earlier log (epoch)");
                }
            }
            if let Some(head) = read_text(&dir.join("HEAD")) {
                c.count = crate::seglog::Head::parse(&head).ok().map(|h| h.seq);
            }
            // Missing or unreadable HEAD is unknown, not "0 entries".
        }
        _ => {}
    }
    c
}

/// Identify `input` without a key. Never prompts, never decrypts.
pub fn about(input: &Path) -> Result<About> {
    let resolved = crate::container::sky_for_read(input);
    let path = resolved.as_path();
    if path.is_dir() {
        let kind = codex_kind(path);
        let mut a = match kind.as_deref() {
            Some("vault") => {
                let mut a = About::new(What::CodexVault);
                a.codex = Some(codex_facts(path, "vault"));
                a
            }
            Some("log") => {
                let mut a = About::new(What::CodexLog);
                a.codex = Some(codex_facts(path, "log"));
                a
            }
            _ => {
                let mut a = About::new(What::Constellation);
                a.codex = Some(codex_facts(path, "constellation"));
                if let Some(card) = crate::constellation::find_card(path) {
                    if let Some(w) = peek_path(&card, PEEK_MAX) {
                        a.label = label_in(&w);
                    }
                }
                a
            }
        };
        a.signed = Signed::NotChecked;
        return Ok(a);
    }
    let head = peek_path(path, PEEK_MAX).unwrap_or_default();
    let magic = head.get(0..4);
    let mut a = if magic == Some(&crate::pieces::PIECE_MAGIC[..]) {
        let mut a = About::new(What::Piece);
        a.piece = piece_facts(path);
        a
    } else if magic == Some(&crate::fountain::FT_MAGIC[..]) {
        let mut a = About::new(What::Mana);
        a.mana = crate::fountain::packet_info_path(path, PEEK_MAX).map(|info| ManaFacts { info });
        a
    } else if magic == Some(&crate::constellation::ATLAS_MAGIC[..]) {
        About::new(What::Atlas)
    } else if crate::combined::is_combined_file(path)
        || (magic != Some(&crate::folder::DIR_MAGIC[..])
            && crate::combined::wraps_pack(path).unwrap_or(true))
    {
        // The pack is read through the combined-repair view (repaired where damaged).
        // Checked before a Tome: a combined file starts with the Tome magic.
        let mut a = About::new(What::LargeFile);
        if let Ok(mut r) = crate::packhead::PackReader::open(path) {
            if let Some((l, large)) = star_label(&mut r, 0, 0) {
                a.label = Some(l);
                a.large = large;
            }
        }
        a.combined = crate::combined::peek(path);
        // The parts are repair-free (Glyph); the file's type is the mode its repair share
        // was sized for.
        if let (Some(l), Some(m)) = (a.label.as_mut(), a.combined.and_then(|c| c.mode)) {
            l.mode = m;
        }
        a
    } else if magic == Some(&crate::folder::DIR_MAGIC[..]) {
        let mut a = About::new(What::Tome);
        a.tome_version = head.get(4).copied();
        if let Ok(mut f) = File::open(path) {
            let star = match a.tome_version {
                Some(1) => {
                    // v1: count, then each member: u16 name length, name, u64 star length, star.
                    let nlen = head
                        .get(9..11)
                        .map(|b| u64::from(u16::from_le_bytes([b[0], b[1]])));
                    let n = head
                        .get(5..9)
                        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
                    a.members = n.map(u64::from);
                    match (n, nlen) {
                        (Some(n), Some(l)) if n > 0 => Some(11 + l + 8),
                        _ => None,
                    }
                }
                Some(v) if crate::folder::has_body(v) => {
                    a.members = head
                        .get(5..9)
                        .map(|b| u64::from(u32::from_le_bytes([b[0], b[1], b[2], b[3]])));
                    Some(crate::folder::SEALED_HEAD_LEN as u64)
                }
                _ => None,
            };
            if let Some(off) = star {
                a.combined = crate::combined::folder_peek(path);
                let label = if a.combined.is_some() {
                    crate::packhead::FileSrc::open(path).ok().and_then(|src| {
                        let mut decoded = Decoded { src, pos: 0 };
                        star_label(&mut decoded, off, 0)
                    })
                } else {
                    star_label(&mut f, off, 0)
                };
                if let Some((mut l, large)) = label {
                    if let Some(m) = a.combined.and_then(|c| c.mode) {
                        l.mode = m;
                    }
                    a.label = Some(l);
                    // A big Tome keeps its inside as a large-file archive (parts).
                    a.large = large;
                }
            }
        }
        a
    } else if magic == Some(&crate::work::WORK_MAGIC[..]) {
        let mut a = About::new(What::LargeFile);
        if let Ok(mut f) = File::open(path) {
            if let Some((l, large)) = star_label(&mut f, 0, 0) {
                a.label = Some(l);
                a.large = large;
            }
        }
        a.cross_chunk = crate::group_repair::peek(path);
        if let (Some(cc), Some(l)) = (a.cross_chunk, a.label.as_mut()) {
            // The parts carry no repair pieces of their own; the strength is the section's.
            l.mode = cc.mode;
        }
        a
    } else {
        let mut a = About::new(What::Archive);
        a.label = file_label(path, &head);
        if a.label.as_ref().is_some_and(|l| l.version > 0)
            && crate::constellation::is_constellation_mark(path)
        {
            a.what = What::Constellation;
        }
        a
    };
    if !matches!(a.what, What::Piece | What::Mana) {
        a.signed = signed(path);
    }
    Ok(a)
}

pub(crate) fn piece_facts(path: &Path) -> Option<PieceFacts> {
    let mut f = File::open(path).ok()?;
    let size = f.metadata().ok()?.len();
    let mut h = [0u8; 12];
    f.read_exact(&mut h).ok()?;
    if h[0..4] != crate::pieces::PIECE_MAGIC {
        return None;
    }
    let (index, n, k) = (h[5], h[6], h[7]);
    let map_len = u64::from(u32::from_le_bytes([h[8], h[9], h[10], h[11]]));
    let mut out = PieceFacts {
        number: u32::from(index) + 1,
        total: u32::from(n),
        need: u32::from(k),
        label: None,
        intact: None,
    };
    if map_len > PEEK_MAX || map_len.saturating_add(16) > size {
        return Some(out);
    }
    let map = peek(&mut f, 12, map_len)?;
    let parsed = header::read_header(&map).ok();
    out.label = label_in(&map);
    let mut lb = [0u8; 4];
    if f.read_exact(&mut lb).is_err() {
        out.intact = Some(false);
        return Some(out);
    }
    let body_len = u64::from(u32::from_le_bytes(lb));
    let at = 12 + map_len + 4;
    if at.saturating_add(body_len) != size {
        out.intact = Some(false);
        return Some(out);
    }
    if let Some(h) = parsed {
        if body_len <= PIECE_BODY_MAX {
            let mut body = Vec::new();
            if (&mut f).take(body_len).read_to_end(&mut body).is_ok() {
                out.intact = Some(crate::pieces::stride_intact(&h, &body));
            }
        }
    }
    Some(out)
}

pub(crate) fn style_name(m: Mode) -> &'static str {
    match m {
        Mode::Glyph => "Glyph",
        Mode::Reflection => "Reflection",
        Mode::Seal => "Seal",
    }
}

fn repair_line(l: &Label) -> String {
    let spare = l.total.saturating_sub(l.need);
    if spare == 0 {
        return format!(
            "none ({}: all {} pieces are needed, so any damage loses data)",
            style_name(l.mode),
            l.total
        );
    }
    let pct = (u64::from(spare) * 100 + u64::from(l.total) / 2) / u64::from(l.total.max(1));
    format!(
        "{}: any {} of its {} pieces rebuild it ({} spare, so it survives losing about {pct}%)",
        style_name(l.mode),
        l.need,
        l.total,
        spare
    )
}

fn label_features(l: &Label, out: &mut Vec<String>) {
    if l.compressed {
        out.push("compressed".into());
    }
    if l.keystone {
        out.push("spare label copies (Keystone)".into());
    }
    if l.ember {
        out.push("a label copy in every piece (Ember)".into());
    }
    if l.covenant {
        out.push("covenant attached".into());
    }
    if l.encrypted && !l.private_label {
        out.push("older lock: name and size are readable without the key".into());
    }
    if l.private_label {
        out.push("name and size hidden inside the lock".into());
        out.push("padding: hidden inside the lock (not visible without the key)".into());
    }
    if l.from_spare {
        out.push("front label damaged (read from a spare copy)".into());
    }
}

fn named(name: Option<&str>, size: Option<u64>, hidden: bool) -> String {
    let n = match name {
        Some(n) if n.len() >= 16 => {
            format!(" of {n} (the label keeps only the first 16 bytes of a name)")
        }
        Some(n) if !n.is_empty() => format!(" of {n}"),
        _ if hidden => "; name and size hidden inside the lock".to_string(),
        _ => String::new(),
    };
    match size {
        Some(s) => format!("{n}, {}", crate::pretty::human_bytes(s)),
        None => n,
    }
}

fn files_count(n: u64) -> String {
    if n == 1 {
        ", 1 file".into()
    } else {
        format!(", {n} files")
    }
}

pub(crate) fn tome_layout(v: Option<u8>) -> (&'static str, Option<&'static str>) {
    match v {
        Some(1) => (
            "old layout (folder list outside the repair data)",
            Some("no file details"),
        ),
        Some(2) => (
            "Warded (file names hidden inside the lock)",
            Some("no file details"),
        ),
        Some(3) => (
            "folder list inside the repair data",
            Some("no file details"),
        ),
        Some(4) => (
            "folder list inside the repair data",
            Some("file details kept (permissions, times, empty folders)"),
        ),
        Some(5) => (
            "Warded (file names hidden inside the lock)",
            Some("file details kept (permissions, times, empty folders)"),
        ),
        _ => ("unknown layout", None),
    }
}

/// `(label, value)` rows of the summary, in order.
pub fn rows(a: &About) -> Vec<(&'static str, String)> {
    let mut r: Vec<(&'static str, String)> = Vec::new();
    let mut features: Vec<String> = Vec::new();
    let l = a
        .label
        .as_ref()
        .or_else(|| a.piece.as_ref().and_then(|p| p.label.as_ref()));
    let hidden = l.is_some_and(|l| l.private_label);
    match a.what {
        What::Archive => {
            let style = l.map(|l| format!(" ({})", style_name(l.mode))).unwrap_or_default();
            let n = l
                .map(|l| named(l.name.as_deref(), l.size, hidden))
                .unwrap_or_else(|| " (its label could not be read)".into());
            let tome_body = l.and_then(|l| l.name.as_deref()) == Some(TOME_BODY_NAME);
            let hint = if tome_body {
                " (a Tome keeps its inside under that name: this may be a Tome whose head is damaged)"
            } else {
                ""
            };
            r.push(("What it is", format!("Sigil file{style}{n}{hint}")));
        }
        What::LargeFile => {
            let lf = a.large.as_ref();
            let n = lf
                .map(|f| named(f.name.as_deref(), f.size, f.name.is_none()))
                .unwrap_or_default();
            let parts = lf
                .map(|f| format!(", {}", crate::pretty::count(u64::from(f.parts), "part", "parts")))
                .unwrap_or_default();
            r.push(("What it is", format!("Sigil file (large file{parts}){n}")));
        }
        What::Tome => {
            let files = a.members.map(files_count).unwrap_or_default();
            r.push(("What it is", format!("Tome (folder){files}")));
            let (layout, details) = tome_layout(a.tome_version);
            features.push(layout.into());
            if let Some(d) = details {
                features.push(d.into());
            }
        }
        What::Constellation => {
            let name = a
                .codex
                .as_ref()
                .and_then(|c| c.name.as_deref())
                .map(|n| format!(" \"{n}\""))
                .unwrap_or_default();
            let files = a.members.map(files_count).unwrap_or_default();
            let codex = if a.codex.is_some() { "Codex: " } else { "" };
            r.push(("What it is", format!("{codex}constellation{name}{files}")));
        }
        What::Atlas => {
            let files = a.members.map(files_count).unwrap_or_default();
            r.push(("What it is", format!("Atlas bag (a constellation packed into one file){files}")));
        }
        What::CodexVault => {
            let c = a.codex.clone().unwrap_or_default();
            let of = c.vault_of.unwrap_or("file or folder");
            let name = c.name.map(|n| format!(" \"{n}\"")).unwrap_or_default();
            let count = match c.count {
                Some(1) => ", 1 version".to_string(),
                Some(n) => format!(", {n} versions"),
                None => String::new(),
            };
            r.push(("What it is", format!("Codex: vault of a {of}{name}{count}")));
            match c.recipients {
                Some(0) => r.push(("Locked", "new versions are not sealed to keys by default; each version keeps its own lock".into())),
                Some(n) => r.push(("Locked", format!("new versions are sealed to {}", crate::pretty::count(n, "remembered identity key", "remembered identity keys")))),
                None => {}
            }
        }
        What::CodexLog => {
            let c = a.codex.clone().unwrap_or_default();
            let name = c.name.map(|n| format!(" \"{n}\"")).unwrap_or_default();
            let count = match c.count {
                Some(1) => ", 1 entry".to_string(),
                Some(n) => format!(", {n} entries"),
                None => String::new(),
            };
            r.push(("What it is", format!("Codex: segment log{name}{count}")));
            r.push((
                "Signed",
                match c.signer {
                    Some(pk) => format!(
                        "yes, writes must be signed by key {} (not checked here: run `sigil log verify`)",
                        hex::encode(pk)
                    ),
                    None => "no (unsigned log)".into(),
                },
            ));
            features.extend(c.features.iter().map(|s| s.to_string()));
        }
        What::Piece => match &a.piece {
            Some(p) => {
                let of = p
                    .label
                    .as_ref()
                    .map(|l| named(l.name.as_deref(), l.size, l.private_label))
                    .unwrap_or_default();
                let which = if p.number <= p.total {
                    format!("piece {} of {}", p.number, p.total)
                } else {
                    format!("extra piece {} (Deluge)", p.number)
                };
                r.push((
                    "What it is",
                    format!("{which} of a Sigil file{of}; any {} pieces rebuild it with `sigil gather`", p.need),
                ));
            }
            None => r.push(("What it is", "one piece of a Sigil file (its header could not be read)".into())),
        },
        What::Mana => match &a.mana {
            Some(m) => r.push((
                "What it is",
                format!(
                    "one Channel mana packet of a Sigil file of {}; about {} {} (any ones; a few extra make it near-certain) rebuild it with `sigil gather`",
                    crate::pretty::human_bytes(m.info.archive_len),
                    m.info.source_symbols,
                    if m.info.source_symbols == 1 { "packet" } else { "packets" }
                ),
            )),
            None => r.push(("What it is", "one Channel mana packet (its header could not be read)".into())),
        },
    }
    if let Some(l) = l {
        if !matches!(a.what, What::CodexVault | What::CodexLog) {
            r.push(("Locked", l.lock.line()));
            if a.what != What::Piece {
                let open = if l.lock == Lock::None {
                    "yes"
                } else {
                    "no, the key is needed"
                };
                r.push(("Opens without a key", open.into()));
            }
        }
        if a.what == What::Constellation {
            // A card's own repair data is not the files' repair data.
        } else {
            let line = repair_line(l);
            let line = match (a.what, a.combined) {
                (What::LargeFile | What::Tome, Some(cf)) => cf.describe(),
                _ => line,
            };
            let line = match a.what {
                What::LargeFile if a.combined.is_some() => line,
                What::LargeFile => format!("each part: {line}"),
                What::Tome if a.large.is_some() && a.combined.is_none() => {
                    format!("each part: {line}")
                }
                What::Tome if a.tome_version == Some(1) => format!("each file: {line}"),
                _ => line,
            };
            if a.what != What::Piece {
                r.push(("Repair data", line));
            }
        }
        let before = features.len();
        label_features(l, &mut features);
        if a.what != What::Archive {
            // Padding is for single-file seals only, and a Tome's inside is named by Sigil
            // itself, so these two rows would only confuse here.
            let mut i = before;
            while i < features.len() {
                if features[i].starts_with("padding:") || features[i].starts_with("older lock:") {
                    features.remove(i);
                } else {
                    i += 1;
                }
            }
        }
    } else if matches!(a.what, What::Archive | What::LargeFile | What::Tome) {
        r.push(("Locked", "unknown (label unreadable)".into()));
    }
    match &a.signed {
        Signed::None => match crate::attest::trusted_signer() {
            Some(expected) => {
                r.push(("Signed", crate::Attestation::Missing { expected }.summary()))
            }
            None => r.push(("Signed", "no (no .sig file beside it)".into())),
        },
        Signed::Valid(pk) => r.push(("Signed", crate::attest::checked_signer(pk).summary())),
        Signed::Invalid(why) => r.push(("Signed", format!("signature does NOT match: {why}"))),
        Signed::NotChecked => {}
    }
    if let Some(p) = &a.piece {
        features.push(
            match p.intact {
                Some(true) => "this piece's checksum is good",
                Some(false) => "this piece is damaged",
                None => "this piece's checksum was not checked",
            }
            .into(),
        );
    }
    if !features.is_empty() {
        r.push(("Features", features.join("; ")));
    } else if matches!(a.what, What::Archive | What::LargeFile) {
        r.push(("Features", "none beyond the basics".into()));
    }
    if let Some(s) = &a.status {
        r.push(("Status", s.clone()));
    }
    r
}

/// The summary as aligned lines.
pub fn render(a: &About) -> String {
    let rows = rows(a);
    let w = rows.iter().map(|(k, _)| k.len()).max().unwrap_or(0) + 1;
    rows.iter()
        .map(|(k, v)| format!("{:<w$} {v}", format!("{k}:")))
        .collect::<Vec<_>>()
        .join("\n")
}

fn jstr(s: &str) -> String {
    crate::doctor::json_str(s)
}

/// The same facts as a JSON object (no leading comma).
pub fn to_json(a: &About) -> String {
    let mut o = format!("{{\"schema\":1,\"what\":\"{}\"", a.what.as_str());
    let l = a
        .label
        .as_ref()
        .or_else(|| a.piece.as_ref().and_then(|p| p.label.as_ref()));
    let style = l.map(|l| format!("\"{}\"", style_name(l.mode).to_lowercase()));
    o.push_str(&format!(
        ",\"style\":{}",
        style.unwrap_or_else(|| "null".into())
    ));
    // Only a single file's own label names it; a Tome's or a card's label names Sigil's own
    // inner file, which would mislead here.
    let (name, size) = match (a.what, l, &a.large) {
        (What::LargeFile, _, Some(f)) => (f.name.clone(), f.size),
        (What::Archive | What::Piece, Some(l), _) => (l.name.clone(), l.size),
        _ => (None, None),
    };
    o.push_str(&format!(
        ",\"name\":{},\"size\":{},\"name_hidden\":{}",
        name.as_deref().map(jstr).unwrap_or_else(|| "null".into()),
        size.map(|s| s.to_string()).unwrap_or_else(|| "null".into()),
        l.is_some_and(|l| l.private_label)
    ));
    match l {
        Some(l) => {
            let (kind, locked, n) = l.lock.json();
            o.push_str(&format!(
                ",\"locked\":{},\"lock\":\"{kind}\",\"recipients\":{},\"pieces\":{{\"need\":{},\"total\":{}}}",
                locked.map(|b| b.to_string()).unwrap_or_else(|| "null".into()),
                n.map(|n| n.to_string()).unwrap_or_else(|| "null".into()),
                l.need,
                l.total
            ));
        }
        None => {
            o.push_str(",\"locked\":null,\"lock\":\"unknown\",\"recipients\":null,\"pieces\":null")
        }
    }
    let (sig, key) = match &a.signed {
        Signed::None => ("none", None),
        Signed::Valid(pk) => ("valid", Some(hex::encode(pk))),
        Signed::Invalid(_) => ("invalid", None),
        Signed::NotChecked => ("not-checked", None),
    };
    o.push_str(&format!(
        ",\"signed\":\"{sig}\",\"signer\":{}",
        key.map(|k| format!("\"{k}\""))
            .unwrap_or_else(|| "null".into())
    ));
    if let Signed::Valid(pk) = &a.signed {
        o.push_str(&format!(
            ",\"signer_trusted\":{}",
            crate::attest::trusted_signer().as_ref() == Some(pk)
        ));
    }
    if let Some(v) = a.tome_version {
        o.push_str(&format!(",\"tome_layout\":{v}"));
    }
    if let Some(n) = a.members {
        o.push_str(&format!(",\"members\":{n}"));
    }
    if let Some(c) = &a.codex {
        o.push_str(&format!(
            ",\"codex\":{{\"name\":{},\"count\":{}}}",
            c.name.as_deref().map(jstr).unwrap_or_else(|| "null".into()),
            c.count
                .map(|n| n.to_string())
                .unwrap_or_else(|| "null".into())
        ));
    }
    if let Some(p) = &a.piece {
        // `complete` is always false here: this object is one piece, not the
        // whole Sigil. Additive field; number, total, need, and intact stay.
        o.push_str(&format!(
            ",\"piece\":{{\"number\":{},\"total\":{},\"need\":{},\"intact\":{},\"complete\":false}}",
            p.number,
            p.total,
            p.need,
            p.intact
                .map(|b| b.to_string())
                .unwrap_or_else(|| "null".into())
        ));
    }
    if let Some(m) = &a.mana {
        // `complete` is always false here: this object is one packet, not the
        // whole Sigil. Additive field; `archive_len` and `source_symbols` stay.
        o.push_str(&format!(
            ",\"mana\":{{\"archive_len\":{},\"source_symbols\":{},\"complete\":false}}",
            m.info.archive_len, m.info.source_symbols
        ));
    }
    let feats: Vec<String> = rows(a)
        .into_iter()
        .filter(|(k, _)| *k == "Features")
        .flat_map(|(_, v)| v.split("; ").map(jstr).collect::<Vec<_>>())
        .collect();
    o.push_str(&format!(",\"features\":[{}]", feats.join(",")));
    o.push_str(&format!(
        ",\"status\":{}}}",
        a.status
            .as_deref()
            .map(jstr)
            .unwrap_or_else(|| "null".into())
    ));
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn garbage_and_short_windows_never_panic() {
        assert!(label_in(&[]).is_none());
        assert!(label_in(b"SGIL").is_none());
        let mut junk = vec![0u8; 4096];
        junk[0..4].copy_from_slice(b"SGIL");
        assert!(label_in(&junk).is_none());
        for n in 0..700 {
            let w: Vec<u8> = (0..n).map(|i| (i * 31 + 7) as u8).collect();
            let _ = label_in(&w);
        }
    }

    #[test]
    fn repair_wording() {
        let mut l = Label {
            version: 2,
            mode: Mode::Reflection,
            need: 12,
            total: 16,
            encrypted: false,
            private_label: false,
            compressed: false,
            keystone: false,
            ember: false,
            covenant: false,
            name: None,
            size: None,
            lock: Lock::None,
            from_spare: false,
        };
        assert!(repair_line(&l).contains("any 12 of its 16 pieces"));
        assert!(repair_line(&l).contains("about 25%"));
        l.need = 16;
        l.mode = Mode::Glyph;
        assert!(repair_line(&l).starts_with("none (Glyph"));
    }
}
