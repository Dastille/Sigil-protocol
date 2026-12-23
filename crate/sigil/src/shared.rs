//! Shared-file vault: an opt-in folder-vault Codex layout that stores each distinct
//! file content once, however many versions use it.
//!
//! ```text
//! photos/                       the live folder (unchanged)
//! photos.sigil/                 shared-file vault Codex
//!   CONTAINER                   sigil-container=2 (or 3 when sealed to readers)
//!   SHARED                      version chart (text, below)
//!   lists/v1.sg1 v2.sg1 …       one sealed file list per version
//!   items/ab/<name>.sg1         each distinct file once (container 2: content SHA-256;
//!                               container 3: keyed name, sealed to that file's readers)
//! ```
//!
//! * Every item and list is an ordinary `.sg1` seal: any sigil opens one on its own.
//! * Items carry one extra repair piece (Reflection 12 of 17 instead of 12 of 16),
//!   because one item can be needed by many versions.
//! * The manifest says layout 2, or 3 when the vault is sealed to readers. A sigil that
//!   does not know the value refuses the Codex ("upgrade sigil") instead of misreading
//!   it. There is no `CHART`, so no default-layout code path treats it as an ordinary vault.
//! * `sigil vault track --shared` without `--to` writes container 2, byte for byte as
//!   before. `--to` writes container 3: items are encrypt-to seals, names are keyed.
//! * Reads are checked end to end: each item's bytes must hash to the fingerprint the
//!   list names, and the rebuilt folder must match the version's tree true-name before
//!   anything is written to the live folder or an export.
//! * Everything read from the Codex is bounded (bytes, counts, path length) and refused
//!   when a bound is crossed (fail closed). Symbolic links inside the Codex are refused.
//! * `sigil vault track --shared --to --identity` turns write rights on before the Codex
//!   is renamed into place. `--no-write-rights` is the opt-out (`write-rights=off` on
//!   `SHARED`). Container 2 (`track --shared` without `--to`) has no `ACCESS` by default.
//!   The signed list is the same `ACCESS` file as the default layout, plus a `rotate-key`
//!   entry that raises the name-key epoch. Every load checks the chart, the `to=` lines
//!   and each list file's hash against it. A vault without `ACCESS` reads and writes as
//!   before.
//!
//! See `docs/SHARED-VAULT.md`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::details::FileDetail;
use crate::keys::{Identity, PublicIdentity};
use crate::vault::{
    Chart, ChartKind, CommitReport, Drift, RestoreReport, RetentionPolicy, StatusReport,
    TrackReport, VersionEntry,
};
use crate::{hex32, sha256, sha256_path, Mode, Result};
use zeroize::Zeroizing;

/// `layout=` value in `CONTAINER` for this layout.
pub const LAYOUT: &str = "shared";
/// Manifest version that marks the shared-file layout (older sigil refuses it).
pub const CONTAINER_VERSION: u32 = 2;
/// Manifest version of a shared-file vault sealed to readers (`track --shared --to`).
///
/// A build that only knows [`CONTAINER_VERSION`] does not treat this as a shared vault,
/// and the default manifest parser refuses any version above 1, so nothing is written.
pub const SEALED_CONTAINER_VERSION: u32 = 3;
/// Version chart file inside the Codex.
pub const CHART_FILE: &str = "SHARED";
/// Folder of sealed version lists.
pub const LISTS_DIR: &str = "lists";
/// Folder of stored file contents, sharded by fingerprint.
pub const ITEMS_DIR: &str = "items";
/// Extra repair pieces on every stored item.
pub const EXTRA_REPAIR: u8 = 1;

const CHART_MAGIC: &str = "sigil-shared-vault=1";
const LIST_MAGIC: &str = "sigil-shared-list=1";
const LIST_MAGIC_V2: &str = "sigil-shared-list=2";
const TREE_MAGIC: &str = "sigil-tree=1";
/// HKDF-SHA256 salt (RFC 5869) for the name key's sub-keys. A fixed label, not secret.
const NAME_KEY_SALT: &[u8] = b"sigil-shared-name-v1";
/// First line of the reader-set digest (then one sorted X25519 hex key per line).
const READERS_LABEL: &str = "sigil-shared-readers=1\n";
/// Bytes of an item read to decide "locked". The header, its keystone copies and the
/// key wrap sit at the front; 64 KiB covers them. A short or damaged prefix is not locked.
const LOCK_PREFIX: u64 = 64 * 1024;

/// Largest `CONTAINER` read.
const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
/// Largest `SHARED` chart read.
pub const MAX_CHART_BYTES: u64 = 64 << 20;
/// Most versions one chart may list.
pub const MAX_VERSIONS: usize = 100_000;
/// Largest sealed version list read.
pub const MAX_LIST_SEAL_BYTES: u64 = 1 << 30;
/// Largest version list text.
pub const MAX_LIST_BYTES: usize = 512 << 20;
/// Most entries (files and empty folders) in one version.
pub const MAX_ENTRIES: usize = 5_000_000;
/// Longest stored relative path, in bytes.
pub const MAX_PATH_BYTES: usize = 4096;

fn err(s: impl Into<String>) -> crate::Error {
    crate::Error::Msg(s.into())
}

fn io(e: std::io::Error) -> crate::Error {
    crate::Error::Msg(e.to_string())
}

/// One version in the `SHARED` chart.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedVersion {
    /// Version number (1, 2, …).
    pub n: u32,
    /// Commit time, seconds since 1970 (UTC).
    pub time: u64,
    /// Tree true-name of the folder (same digest a default-layout folder vault records).
    pub tree: [u8; 32],
    /// Permissions digest of the folder (files and empty folders).
    pub modes: [u8; 32],
    /// Total file bytes.
    pub size: u64,
    /// Number of files.
    pub files: u64,
    /// SHA-256 of the version list text sealed in `lists/vN.sg1`.
    pub list: [u8; 32],
}

/// The `SHARED` chart of one Codex.
#[derive(Clone, Debug)]
pub struct SharedChart {
    /// The live folder.
    pub live: PathBuf,
    /// The Codex folder.
    pub dir: PathBuf,
    /// Current version.
    pub tip: u32,
    /// Every version, oldest first.
    pub versions: Vec<SharedVersion>,
    /// The signed `ACCESS` list and the rights it gives, already checked against this
    /// chart (`None`: the vault has no write rights).
    pub(crate) access: Option<(crate::access::Access, crate::access::Rights)>,
    /// Container 3: items and lists are sealed to readers. Container 2 is `false`.
    pub sealed: bool,
    /// Full readers (`SHARED` `to=` lines). Empty unless [`Self::sealed`].
    pub recipients: Vec<PublicIdentity>,
    /// `track --shared --to --no-write-rights`: the chart records that write rights
    /// were left off. Container 2 is never this.
    pub write_rights_off: bool,
}

/// One entry of a version list.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Entry {
    File {
        rel: String,
        /// SHA-256 of the file bytes.
        digest: [u8; 32],
        /// Container 3 item name. `None` in container 2, where the stored name is `digest`.
        item: Option<[u8; 32]>,
        size: u64,
        detail: FileDetail,
    },
    Folder {
        rel: String,
        detail: FileDetail,
    },
}

/// A version list after it has been opened and parsed. The name key, when present, is
/// wiped when this value is dropped.
struct OpenedList {
    entries: Vec<Entry>,
    version: u32,
    key: Option<Zeroizing<[u8; 32]>>,
    /// Plain tree true-name (container 3). The chart stores only the keyed form.
    real_tree: Option<[u8; 32]>,
    real_modes: Option<[u8; 32]>,
    /// Key epoch recorded in the list (`0` when the line is absent).
    epoch: u64,
}

/// What `export` wrote.
#[derive(Clone, Debug)]
pub struct ExportReport {
    /// Version exported.
    pub version: u32,
    /// Total file bytes in that version.
    pub size: u64,
    /// The standalone `.sg1` written.
    pub out: PathBuf,
}

// ---------------------------------------------------------------- bounded reading

/// Read a regular file (never a link or device) of at most `cap` bytes.
fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path).map_err(|e| err(format!("{}: {e}", shown(path))))?;
    if !meta.file_type().is_file() {
        return Err(err(format!("{} is not a regular file", shown(path))));
    }
    if meta.len() > cap {
        return Err(err(format!(
            "{} is larger than a shared-file vault allows ({} bytes, limit {cap})",
            shown(path),
            meta.len()
        )));
    }
    let f = fs::File::open(path).map_err(io)?;
    let mut out = Vec::new();
    // The file may grow after the size check: read at most cap + 1 bytes.
    f.take(cap.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(io)?;
    if out.len() as u64 > cap {
        return Err(err(format!(
            "{} grew past its limit while being read",
            shown(path)
        )));
    }
    Ok(out)
}

fn shown(p: &Path) -> String {
    crate::shown::name(&p.to_string_lossy())
}

/// Drop a `write-rights=off` line so [`crate::vault::access_start`] can turn rights on.
/// No such line is a no-op. Only a whole line equal to `write-rights=off` is removed, so
/// an unknown `...write-rights=off` key is left intact. The chart's signed fields are not
/// this line.
pub(crate) fn clear_write_rights_off(dir: &Path) -> Result<()> {
    let path = dir.join(CHART_FILE);
    let text = fs::read_to_string(&path).map_err(io)?;
    let mut changed = false;
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let body = line.strip_suffix('\n').unwrap_or(line);
        let body = body.strip_suffix('\r').unwrap_or(body);
        if body == "write-rights=off" {
            changed = true;
            continue;
        }
        out.push_str(line);
    }
    if !changed {
        return Ok(());
    }
    write_atomic(&path, out.as_bytes())
}

#[cfg(test)]
thread_local! {
    /// When set, [`start_rights_here`] fails so a test can check track cleanup.
    static FAIL_START_RIGHTS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Sign v1 (and only v1, at track) in a scratch Codex that has no `ACCESS` yet.
fn start_rights_here(c: &SharedChart, id: &Identity) -> Result<()> {
    #[cfg(test)]
    if FAIL_START_RIGHTS.with(|c| c.get()) {
        return Err(err("signing failed"));
    }
    let to = crate::access::recipients_digest(&c.recipients);
    let mut adopt = Vec::with_capacity(c.versions.len());
    for v in &c.versions {
        let file = sha256_path(&list_path(&c.dir, v.n))?;
        adopt.push(crate::access::SignedVersion {
            n: v.n,
            seal: signed_seal_name(v.n),
            digest: v.tree,
            size: v.size,
            time: v.time,
            modes: Some(v.modes),
            file,
            to,
        });
    }
    let (a, r) = crate::access::start(id, adopt)?;
    check_signed_chart(&r, c)?;
    crate::access::write(&c.dir, &a)?;
    Ok(())
}

/// Write `bytes` to `dest` through a sibling scratch file, flushed to disk, then renamed
/// over `dest` in one step.
fn write_atomic(dest: &Path, bytes: &[u8]) -> Result<()> {
    let part = crate::folder::scratch_beside(dest, "part");
    let res = (|| -> Result<()> {
        let mut f = fs::File::create(&part).map_err(io)?;
        f.write_all(bytes).map_err(io)?;
        f.sync_all().map_err(io)?;
        fs::rename(&part, dest).map_err(io)
    })();
    if res.is_err() {
        let _ = fs::remove_file(&part);
    }
    res
}

/// Move the finished file `part` to `out` without ever replacing a file at `out`: a hard
/// link fails when `out` exists. Where hard links are not available (some USB file
/// systems) it checks and renames, which leaves a very small window.
pub(crate) fn place_new(part: &Path, out: &Path) -> Result<()> {
    let taken = || {
        err(format!(
            "{} appeared meanwhile; nothing was written",
            shown(out)
        ))
    };
    match fs::hard_link(part, out) {
        Ok(()) => {
            let _ = fs::remove_file(part);
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(taken()),
        Err(_) => {
            if out.exists() {
                return Err(taken());
            }
            fs::rename(part, out).map_err(io)
        }
    }
}

// ---------------------------------------------------------------- detection

struct ManifestBits {
    version: Option<u32>,
    kind: Option<String>,
    layout: Option<String>,
}

fn read_manifest_bits(dir: &Path) -> Option<ManifestBits> {
    let raw = read_capped(
        &dir.join(crate::container::CONTAINER_FILE),
        MAX_MANIFEST_BYTES,
    )
    .ok()?;
    let text = String::from_utf8(raw).ok()?;
    let mut version = None;
    let mut kind = None;
    let mut layout = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            match k {
                "sigil-container" => version = v.trim().parse::<u32>().ok(),
                "kind" => kind = Some(v.to_string()),
                "layout" => layout = Some(v.to_string()),
                _ => {}
            }
        }
    }
    Some(ManifestBits {
        version,
        kind,
        layout,
    })
}

fn is_shared_bits(b: &ManifestBits) -> bool {
    matches!(
        b.version,
        Some(CONTAINER_VERSION | SEALED_CONTAINER_VERSION)
    ) && b.kind.as_deref() == Some("vault")
        && b.layout.as_deref() == Some(LAYOUT)
}

/// True when `dir` holds a shared-file vault manifest (container 2 or 3).
pub fn is_shared_codex(dir: &Path) -> bool {
    read_manifest_bits(dir).is_some_and(|b| is_shared_bits(&b))
}

/// True when `dir` is a shared-file vault sealed to readers (container 3).
pub fn is_sealed_codex(dir: &Path) -> bool {
    read_manifest_bits(dir).is_some_and(|b| {
        b.version == Some(SEALED_CONTAINER_VERSION)
            && b.kind.as_deref() == Some("vault")
            && b.layout.as_deref() == Some(LAYOUT)
    })
}

fn codex_dir_of(path: &Path) -> PathBuf {
    let p = if path.exists() {
        fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
    } else {
        path.to_path_buf()
    };
    if crate::container::has_suffix(&p) {
        p
    } else {
        crate::container::with_suffix(&p)
    }
}

/// Refuse a shared-file `CONTAINER` this build does not know. Known values (2 and 3)
/// and anything that is not `layout=shared` are left alone. Nothing is written.
pub fn reject_unknown(path: &Path) -> Result<()> {
    let Some(b) = read_manifest_bits(&codex_dir_of(path)) else {
        return Ok(());
    };
    if b.kind.as_deref() != Some("vault") || b.layout.as_deref() != Some(LAYOUT) {
        return Ok(());
    }
    match b.version {
        Some(CONTAINER_VERSION | SEALED_CONTAINER_VERSION) => Ok(()),
        Some(v) => Err(err(format!(
            "Codex layout {v} is newer than this sigil understands ({SEALED_CONTAINER_VERSION}); upgrade sigil"
        ))),
        None => Err(err(
            "Codex layout is newer than this sigil understands; upgrade sigil",
        )),
    }
}

/// The live folder and Codex for `path` (the live folder or its `name.sigil/`), when it is a
/// shared-file vault.
pub fn detect(path: &Path) -> Option<(PathBuf, PathBuf)> {
    let p = path.components().as_path().to_path_buf();
    let p = if p.exists() {
        fs::canonicalize(&p).unwrap_or(p)
    } else {
        p
    };
    if crate::container::has_suffix(&p) && is_shared_codex(&p) {
        let name = p.file_name()?.to_str()?;
        let stem = crate::container::strip_suffix(name);
        let live = p.parent().unwrap_or_else(|| Path::new(".")).join(stem);
        return Some((live, p));
    }
    let c = crate::container::with_suffix(&p);
    if is_shared_codex(&c) {
        return Some((p, c));
    }
    None
}

/// Refuse `what` on a shared-file vault (commands this layout does not offer yet).
///
/// A sealed vault (container 3) says "with readers", so a caller can tell the two apart.
/// Container 2 keeps the original sentence.
pub fn refuse_if_shared(path: &Path, what: &str) -> Result<()> {
    if let Some((_, dir)) = detect(path) {
        if is_sealed_codex(&dir) {
            return Err(err(format!(
                "{what} is not available for a shared-file vault with readers yet"
            )));
        }
        return Err(err(format!(
            "{what} is not available for a shared-file vault yet"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------- digests

/// Tree true-name from `(rel, size, digest)` triples in sorted order: the same value
/// `vault::tree_digest` computes by reading the files.
fn tree_digest_of(files: &[(&str, u64, [u8; 32])]) -> [u8; 32] {
    let mut manifest = format!("{TREE_MAGIC}\n");
    for (rel, size, d) in files {
        manifest.push_str(&format!("{rel}\0{size}\0{}\n", hex32(d)));
    }
    sha256(manifest.as_bytes())
}

/// Permissions digest from file then empty-folder modes: the same value
/// `vault::tree_modes_digest` computes.
fn modes_digest_of(entries: &[Entry]) -> [u8; 32] {
    let mut manifest = String::from("sigil-modes=1\n");
    for e in entries {
        if let Entry::File { rel, detail, .. } = e {
            manifest.push_str(&format!("{rel}\0{:o}\n", detail.mode));
        }
    }
    for e in entries {
        if let Entry::Folder { rel, detail } = e {
            manifest.push_str(&format!("{rel}/\0{:o}\n", detail.mode));
        }
    }
    sha256(manifest.as_bytes())
}

// ---------------------------------------------------------------- sealed names

/// HKDF-SHA256 (RFC 5869) sub-key of the name key. Wiped on drop.
fn subkey(k: &[u8; 32], info: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(NAME_KEY_SALT), k);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(info, &mut okm[..])
        .map_err(|_| err("HKDF expand failed"))?;
    Ok(okm)
}

/// HMAC-SHA256 of `data` under the sub-key named `info`.
fn hmac_named(k: &[u8; 32], info: &[u8], data: &[u8]) -> Result<[u8; 32]> {
    let sub = subkey(k, info)?;
    crate::privacy::keyed_fingerprint(&sub, data)
}

/// SHA-256 of a label line plus the sorted, deduplicated X25519 hex keys.
fn readerset_digest(readers: &[PublicIdentity]) -> [u8; 32] {
    let mut xs: Vec<[u8; 32]> = readers.iter().map(|r| r.x25519_pk).collect();
    xs.sort_unstable();
    xs.dedup();
    let mut s = String::from(READERS_LABEL);
    for x in xs {
        s.push_str(&hex32(&x));
        s.push('\n');
    }
    sha256(s.as_bytes())
}

/// Signed read scopes as public keys (the signing half is unused for wrapping).
fn scopes_of(c: &SharedChart) -> Vec<(String, PublicIdentity)> {
    if !c.sealed {
        return Vec::new();
    }
    let Some((_, rights)) = &c.access else {
        return Vec::new();
    };
    rights
        .readers
        .iter()
        .map(|(p, k)| {
            (
                p.clone(),
                PublicIdentity {
                    x25519_pk: *k,
                    ed25519_pk: [0u8; 32],
                },
            )
        })
        .collect()
}

fn readers_for_file(c: &SharedChart, rel: &str) -> Vec<PublicIdentity> {
    crate::folder::readers_of(rel, &c.recipients, &scopes_of(c))
}

/// Item name: HMAC(K_item, readerset digest || content SHA-256).
fn item_name(k: &[u8; 32], readers: &[PublicIdentity], content: &[u8; 32]) -> Result<[u8; 32]> {
    let rd = readerset_digest(readers);
    let mut msg = [0u8; 64];
    msg[..32].copy_from_slice(&rd);
    msg[32..].copy_from_slice(content);
    let sub = subkey(k, b"item name")?;
    crate::privacy::keyed_fingerprint(&sub, &msg)
}

fn stored_name(digest: &[u8; 32], item: Option<[u8; 32]>) -> [u8; 32] {
    item.unwrap_or(*digest)
}

fn dedup_ids(rs: &[PublicIdentity]) -> Vec<PublicIdentity> {
    let mut out: Vec<PublicIdentity> = Vec::with_capacity(rs.len());
    for r in rs {
        if !out.iter().any(|o| o.x25519_pk == r.x25519_pk) {
            out.push(r.clone());
        }
    }
    out
}

fn fresh_name_key() -> Result<Zeroizing<[u8; 32]>> {
    let mut k = Zeroizing::new([0u8; 32]);
    crate::getrandom(&mut k[..])?;
    Ok(k)
}

/// Signed reader removals plus `rotate-key` entries. Zero when write rights are off.
fn access_key_epoch(c: &SharedChart) -> u64 {
    c.access.as_ref().map(|(_, r)| r.key_epoch).unwrap_or(0)
}

/// The name key for a commit, and the epoch to record in the new list.
///
/// The first version draws a key. Later versions keep the tip list's key, unless the
/// signed list now holds more removals or `rotate-key` entries than that list's epoch:
/// then this commit draws a new key and every item is stored under a new name. Older
/// lists keep the key they were made with.
fn name_key_for(c: &SharedChart, signer: Option<&Identity>) -> Result<(Zeroizing<[u8; 32]>, u64)> {
    let epoch = access_key_epoch(c);
    if c.versions.is_empty() {
        return Ok((fresh_name_key()?, epoch));
    }
    let Some(id) = signer else {
        return Err(err(format!(
            "{} is a shared-file vault with readers: add --identity with a key that opens it; nothing was written",
            shown(&c.live)
        )));
    };
    let tip = version(c, Some(c.tip))?;
    let (list, _) = read_list_checked(c, tip, std::slice::from_ref(id))?;
    if epoch < list.epoch {
        return Err(err(format!(
            "version list for v{} names key epoch {} but the signed list has {epoch}; refusing",
            tip.n, list.epoch
        )));
    }
    if epoch > list.epoch {
        return Ok((fresh_name_key()?, epoch));
    }
    let key = list.key.ok_or_else(|| {
        err(format!(
            "version list for v{} has no name key; nothing was written",
            tip.n
        ))
    })?;
    Ok((key, epoch))
}

// ---------------------------------------------------------------- chart

fn parse_hex32(s: &str) -> Result<[u8; 32]> {
    let v = hex::decode(s).map_err(|_| err("SHARED chart: bad digest"))?;
    v.try_into()
        .map_err(|_| err("SHARED chart: bad digest length"))
}

fn render_chart(c: &SharedChart) -> String {
    let mut s = format!("{CHART_MAGIC}\ntip={}\n", c.tip);
    // `to=` lines exist only on a sealed chart, directly under `tip=`. A container-2
    // chart is the same bytes as before this field existed.
    if c.sealed {
        for r in &c.recipients {
            s.push_str("to=");
            s.push_str(&crate::vault::recipient_token(r));
            s.push('\n');
        }
        if c.write_rights_off {
            s.push_str("write-rights=off\n");
        }
    }
    for v in &c.versions {
        s.push_str(&format!(
            "v {} {} {} {} {} {} {}\n",
            v.n,
            v.time,
            hex32(&v.tree),
            hex32(&v.modes),
            v.size,
            v.files,
            hex32(&v.list)
        ));
    }
    s
}

/// Parse a `SHARED` chart. Unknown `key=value` lines are ignored (additive); anything else
/// that is not understood is refused.
fn parse_chart(text: &str, live: &Path, dir: &Path) -> Result<SharedChart> {
    let mut lines = text
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'));
    if lines.next().map(str::trim) != Some(CHART_MAGIC) {
        return Err(err(
            "SHARED chart: missing sigil-shared-vault=1 (not a shared-file vault chart)",
        ));
    }
    let mut tip = None;
    let mut versions: Vec<SharedVersion> = Vec::new();
    let mut recipients = Vec::new();
    let mut write_rights_off = false;
    let mut seen = HashSet::new();
    for line in lines {
        if let Some(rest) = line.strip_prefix("v ") {
            if versions.len() >= MAX_VERSIONS {
                return Err(err(format!(
                    "SHARED chart lists more than {MAX_VERSIONS} versions"
                )));
            }
            let f: Vec<&str> = rest.split(' ').collect();
            if f.len() != 7 {
                return Err(err("SHARED chart: malformed version line"));
            }
            let num = |s: &str| {
                s.parse::<u64>()
                    .map_err(|_| err("SHARED chart: bad number"))
            };
            let n =
                u32::try_from(num(f[0])?).map_err(|_| err("SHARED chart: bad version number"))?;
            if n == 0 || !seen.insert(n) {
                return Err(err(
                    "SHARED chart: version numbers must be unique and above 0",
                ));
            }
            versions.push(SharedVersion {
                n,
                time: num(f[1])?,
                tree: parse_hex32(f[2])?,
                modes: parse_hex32(f[3])?,
                size: num(f[4])?,
                files: num(f[5])?,
                list: parse_hex32(f[6])?,
            });
        } else if let Some(t) = line.strip_prefix("tip=") {
            tip = Some(
                t.trim()
                    .parse::<u32>()
                    .map_err(|_| err("SHARED chart: bad tip"))?,
            );
        } else if let Some(t) = line.strip_prefix("to=") {
            recipients.push(
                crate::vault::parse_recipient_token(t.trim())
                    .map_err(|_| err("SHARED chart: bad to= recipient"))?,
            );
        } else if line == "write-rights=off" {
            write_rights_off = true;
        } else if line.starts_with("write-rights=") {
            return Err(err("SHARED chart: bad write-rights="));
        } else if line.contains('=') {
            continue;
        } else {
            return Err(err("SHARED chart: line not understood"));
        }
    }
    let tip = tip.ok_or_else(|| err("SHARED chart: missing tip="))?;
    if !versions.iter().any(|v| v.n == tip) {
        return Err(err(
            "SHARED chart: the tip is not one of the listed versions",
        ));
    }
    Ok(SharedChart {
        live: live.to_path_buf(),
        dir: dir.to_path_buf(),
        tip,
        versions,
        access: None,
        // `load_at` sets this from the manifest. A chart parsed on its own is not sealed.
        sealed: false,
        recipients,
        write_rights_off,
    })
}

/// Whether a load may write a mended list back into the Codex.
#[derive(Clone, Copy)]
enum ListRepair {
    /// commit, restore, export, access: write a list that repairs to the signed bytes.
    Write,
    /// status and versions: report that the list is repairable and write nothing.
    Report,
}

/// Load the chart of the shared-file vault at `path` (live folder or Codex).
/// A damaged list that repairs to the signed bytes is written back.
pub fn load(path: &Path) -> Result<SharedChart> {
    load_with(path, ListRepair::Write)
}

/// Like [`load`], but a repairable list is reported and not written. Used by `status`
/// and `versions`.
fn load_readonly(path: &Path) -> Result<SharedChart> {
    load_with(path, ListRepair::Report)
}

fn load_with(path: &Path, repair: ListRepair) -> Result<SharedChart> {
    let (live, dir) =
        detect(path).ok_or_else(|| err(format!("{} is not a shared-file vault", shown(path))))?;
    load_at(&live, &dir, repair, true)
}

fn load_at(
    live: &Path,
    dir: &Path,
    repair: ListRepair,
    require_marker: bool,
) -> Result<SharedChart> {
    let raw = read_capped(&dir.join(CHART_FILE), MAX_CHART_BYTES)?;
    let text = String::from_utf8(raw).map_err(|_| err("SHARED chart is not UTF-8"))?;
    let mut c = parse_chart(&text, live, dir)?;
    c.sealed = is_sealed_codex(dir);
    if c.sealed {
        if c.recipients.is_empty() {
            return Err(err(
                "SHARED chart: a sealed shared-file vault needs a to= line; refusing",
            ));
        }
    } else {
        // Container 2 ignores `to=` lines, the same way it ignores any other new field.
        c.recipients.clear();
        c.write_rights_off = false;
    }
    c.access = signed_rights(&c).map_err(|e| err(format!("{}: {e}", shown(dir))))?;
    if c.sealed && c.access.is_some() {
        // ACCESS is authoritative. A leftover `write-rights=off` (crash between writing
        // ACCESS and dropping the line) does not turn rights off and is not printed.
        c.write_rights_off = false;
    }
    if require_marker && c.sealed && c.access.is_none() && !c.write_rights_off {
        return Err(err(
            "this sealed vault has no ACCESS list and was not made with --no-write-rights (the list was removed, or a change was cut short); refusing",
        ));
    }
    if let Some((_, rights)) = &c.access {
        if c.sealed {
            let signed_to = rights.versions.last().map(|v| v.to);
            if signed_to != Some(crate::access::recipients_digest(&c.recipients)) {
                return Err(err(
                    "the remembered recipients (SHARED to= lines) differ from the last signed version; refusing",
                ));
            }
        }
        ensure_signed_list_bytes(&c, repair)?;
    }
    Ok(c)
}

/// Every signed list file must hash to the signed record, or repair to those exact bytes.
/// A replaced list (a new seal, a forged epoch) does not repair back, so it is refused
/// before any command uses the vault. Nothing is decrypted. `repair` decides whether a
/// successful mend is written back.
fn ensure_signed_list_bytes(c: &SharedChart, repair: ListRepair) -> Result<()> {
    let Some((_, rights)) = &c.access else {
        return Ok(());
    };
    for v in &c.versions {
        let want = rights.version(v.n).map(|s| s.file).ok_or_else(|| {
            err(format!(
                "v{} is not signed by a writer of this vault; refusing",
                v.n
            ))
        })?;
        let p = list_path(&c.dir, v.n);
        let raw = read_capped(&p, MAX_LIST_SEAL_BYTES)
            .map_err(|e| err(format!("version list for v{}: {e}", v.n)))?;
        if sha256(&raw) == want {
            continue;
        }
        match crate::pieces::mend_bytes(&raw) {
            Ok(h) if sha256(&h) == want => match repair {
                ListRepair::Write => write_atomic(&p, &h)?,
                ListRepair::Report => {
                    return Err(err(format!(
                        "version list for v{} is repairable to the signed bytes; refusing",
                        v.n
                    )));
                }
            },
            _ => {
                return Err(err(format!(
                    "version list for v{} differs from the signed record (changed after signing, or damaged past repair); refusing",
                    v.n
                )))
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- write rights

/// Name a version's list has in the signed list: `vN.sg1` (it lives in `lists/`).
fn signed_seal_name(n: u32) -> String {
    format!("v{n}.sg1")
}

/// The chart's versions as the signed list sees them: the tree true-name is the contents
/// digest, the permissions digest is always present.
fn chart_view<'a>(c: &'a SharedChart, names: &'a [String]) -> Vec<crate::access::ChartVersion<'a>> {
    c.versions
        .iter()
        .zip(names)
        .map(|(v, name)| crate::access::ChartVersion {
            n: v.n,
            seal: name,
            digest: &v.tree,
            size: v.size,
            time: v.time,
            modes: Some(&v.modes),
        })
        .collect()
}

/// Check `chart` against the signed list `r`: every version signed by a writer, nothing
/// changed, removed or added, the tip the newest signed version.
fn check_signed_chart(r: &crate::access::Rights, c: &SharedChart) -> Result<()> {
    let names: Vec<String> = c.versions.iter().map(|v| signed_seal_name(v.n)).collect();
    crate::access::check_chart_named(r, &chart_view(c, &names), c.tip, CHART_FILE)
}

/// The Codex's signed list, replayed and checked against the chart; `None` when the vault
/// has no write rights. A list that is present but broken, forged or out of step with
/// the chart is an error (fail closed), never "no write rights".
fn signed_rights(
    c: &SharedChart,
) -> Result<Option<(crate::access::Access, crate::access::Rights)>> {
    let Some(a) = crate::access::load(&c.dir)? else {
        return Ok(None);
    };
    let r = crate::access::replay(&a)?;
    check_signed_chart(&r, c)?;
    Ok(Some((a, r)))
}

/// SHA-256 the signed list records for `lists/vN.sg1`; `None` without write rights.
fn signed_file(c: &SharedChart, n: u32) -> Result<Option<[u8; 32]>> {
    let Some((_, r)) = &c.access else {
        return Ok(None);
    };
    r.version(n).map(|v| Some(v.file)).ok_or_else(|| {
        err(format!(
            "v{n} is not signed by a writer of this vault; refusing"
        ))
    })
}

/// What a version holds, for the write-limit checks: each file's fingerprint and mode.
/// The same shape the default layout builds by opening a version.
fn held_of(entries: &[Entry]) -> crate::vault::Held {
    entries
        .iter()
        .filter_map(|e| match e {
            Entry::File {
                rel,
                digest,
                detail,
                ..
            } => Some((rel.clone(), Some((*digest, detail.mode)))),
            Entry::Folder { .. } => None,
        })
        .collect()
}

/// The list of version `v`, checked against the signed record when there is one.
///
/// A sealed chart must open a v2 list, and a container-2 chart a v1 list. For a sealed
/// vault the list's real tree and modes, keyed under the list's name key, must equal the
/// chart fields (that binds the name key to the chart, and so to the signed entries).
fn read_list_checked(
    c: &SharedChart,
    v: &SharedVersion,
    identities: &[Identity],
) -> Result<(OpenedList, bool)> {
    let (list, mended) = read_list(&c.dir, v, signed_file(c, v.n)?, identities)?;
    if c.sealed {
        if list.version != 2 {
            return Err(err(format!(
                "version list for v{} is not a sealed list (sigil-shared-list=2); refusing",
                v.n
            )));
        }
        let key = list
            .key
            .as_ref()
            .ok_or_else(|| err(format!("version list for v{} has no name key", v.n)))?;
        let real_tree = list
            .real_tree
            .ok_or_else(|| err(format!("version list for v{} has no tree", v.n)))?;
        let real_modes = list
            .real_modes
            .ok_or_else(|| err(format!("version list for v{} has no modes", v.n)))?;
        let mac_tree = hmac_named(key, b"tree", &real_tree)?;
        let mac_modes = hmac_named(key, b"modes", &real_modes)?;
        if mac_tree != v.tree || mac_modes != v.modes {
            return Err(err(format!(
                "version list for v{} does not match the SHARED chart; nothing was written",
                v.n
            )));
        }
        if let Some((_, rights)) = &c.access {
            let expect = rights.epoch_of(v.n).ok_or_else(|| {
                err(format!(
                    "v{} is not signed by a writer of this vault; refusing",
                    v.n
                ))
            })?;
            if list.epoch != expect {
                return Err(err(format!(
                    "version list for v{} names key epoch {} but the signed list has {expect}; refusing",
                    v.n, list.epoch
                )));
            }
        }
    } else if list.version != 1 {
        return Err(err(format!(
            "version list for v{} is not sigil-shared-list=1; refusing",
            v.n
        )));
    }
    Ok((list, mended))
}

/// Before version `n` is read: every version up to it signed by a writer limited to
/// paths, back to the last version by an unlimited writer, must change nothing outside
/// those paths compared with the version before it. Lists hold every file's fingerprint
/// and mode, so this needs no key and opens no file content.
fn check_limits_upto(c: &SharedChart, n: u32, then: &str, identities: &[Identity]) -> Result<()> {
    let Some((_, rights)) = &c.access else {
        return Ok(());
    };
    if rights.limited.is_empty() {
        return Ok(());
    }
    let mut ns: Vec<u32> = c.versions.iter().map(|v| v.n).filter(|v| *v <= n).collect();
    ns.sort_unstable();
    let Some(start) = ns.iter().rposition(|v| rights.limited_at(*v).is_none()) else {
        return Err(err(format!(
            "v{n} has no earlier version by an unlimited writer to check against{then}"
        )));
    };
    let held = |m: u32| -> Result<crate::vault::Held> {
        let v = version(c, Some(m))?;
        Ok(held_of(&read_list_checked(c, v, identities)?.0.entries))
    };
    let mut before = match ns.get(start + 1) {
        Some(_) => held(ns[start])?,
        None => return Ok(()),
    };
    for &m in &ns[start + 1..] {
        let after = held(m)?;
        let paths = rights.limited_at(m).unwrap_or(&[]);
        if let Some((rel, what)) = crate::vault::outside_change(&before, &after, paths) {
            return Err(err(format!(
                "v{m} was saved by a writer limited to paths but {} was {what}, outside them{then}",
                crate::shown::name(&rel)
            )));
        }
        before = after;
    }
    Ok(())
}

/// The write-limit check for `vault export`, `status`, `versions` and `restore` of a
/// shared-file vault (see [`crate::vault::check_limits`]). Nothing to do without limits.
pub fn check_limits(
    path: &Path,
    scope: crate::vault::LimitScope,
    then: &str,
    identities: &[Identity],
) -> Result<()> {
    check_limits_with(path, scope, then, identities, ListRepair::Write)
}

/// Like [`check_limits`], but a repairable list is reported and not written.
pub fn check_limits_readonly(
    path: &Path,
    scope: crate::vault::LimitScope,
    then: &str,
    identities: &[Identity],
) -> Result<()> {
    check_limits_with(path, scope, then, identities, ListRepair::Report)
}

fn check_limits_with(
    path: &Path,
    scope: crate::vault::LimitScope,
    then: &str,
    identities: &[Identity],
    repair: ListRepair,
) -> Result<()> {
    let c = load_with(path, repair)?;
    let Some((_, rights)) = &c.access else {
        return Ok(());
    };
    if rights.limited.is_empty() {
        return Ok(());
    }
    let mut ns: Vec<u32> = c.versions.iter().map(|v| v.n).collect();
    ns.sort_unstable();
    let ends: Vec<u32> = match scope {
        crate::vault::LimitScope::Upto(v) => vec![v.unwrap_or(c.tip)],
        // the last version of every run of versions by limited writers
        crate::vault::LimitScope::All => ns
            .iter()
            .enumerate()
            .filter(|(i, n)| {
                rights.limited_at(**n).is_some()
                    && ns
                        .get(i + 1)
                        .is_none_or(|m| rights.limited_at(*m).is_none())
            })
            .map(|(_, n)| *n)
            .collect(),
    };
    for n in ends {
        version(&c, Some(n))?;
        check_limits_upto(&c, n, then, identities)?;
    }
    Ok(())
}

/// The checked chart in the shape `vault access` works on: each version's seal is its
/// signed name (`vN.sg1`), the Codex is the vault folder. Refuses what [`load`] refuses.
pub fn access_chart(path: &Path) -> Result<Chart> {
    let c = load(path)?;
    let mut chart = to_chart(&c);
    for v in &mut chart.versions {
        v.seal = signed_seal_name(v.n);
    }
    Ok(chart)
}

/// For `vault access --start`: open every version's list (it must match the chart) and
/// return the SHA-256 of each `lists/vN.sg1`, as the first admin vouches for them.
pub(crate) fn list_files_to_vouch(
    path: &Path,
    identities: &[Identity],
) -> Result<Vec<(u32, [u8; 32])>> {
    let c = load(path)?;
    let mut out = Vec::with_capacity(c.versions.len());
    for v in &c.versions {
        read_list_checked(&c, v, identities)?;
        out.push((v.n, sha256_path(&list_path(&c.dir, v.n))?));
    }
    Ok(out)
}

/// A commit to a vault with write rights: the checked list and the writer that signs.
struct Gate<'a> {
    access: crate::access::Access,
    rights: crate::access::Rights,
    id: &'a Identity,
}

/// Runs before anything is written. `None` for a vault without write rights. Refuses
/// without a key, and when the key is not a writer.
fn write_gate<'a>(c: &SharedChart, signer: Option<&'a Identity>) -> Result<Option<Gate<'a>>> {
    let Some((access, rights)) = &c.access else {
        return Ok(None);
    };
    let name = shown(&c.live);
    let Some(id) = signer else {
        return Err(err(format!(
            "{name} has write rights: only its writers can add versions. Add --identity with a writer's key (.sgk); nothing was written"
        )));
    };
    let k = crate::access::signer_key(id);
    if !rights.writers.contains(&k) {
        return Err(err(format!(
            "key {} is not a writer of {name}; nothing was written. An admin can add it: sigil vault access {name} --add-writer KEY.pub",
            crate::access::short(&k)
        )));
    }
    // An unsigned edit of the SHARED `to=` lines must not decide who the next version
    // is sealed to. Container 2 has no `to=` lines, so this only runs when sealed.
    if c.sealed {
        let last = rights.versions.last().map(|v| v.to);
        if last != Some(crate::access::recipients_digest(&c.recipients)) {
            return Err(err(format!(
                "the remembered recipients of {name} (SHARED to= lines) differ from the last signed version; nothing was written"
            )));
        }
    }
    Ok(Some(Gate {
        access: access.clone(),
        rights: rights.clone(),
        id,
    }))
}

/// Sign the chart's new tip (its list file hashes to `file`) and write the list, then
/// the chart. On any failure the new list file is removed and the old signed list put
/// back, so the vault opens as before. Returns the signing key and the new head.
fn sign_and_write(c: &SharedChart, g: &Gate<'_>, file: [u8; 32]) -> Result<([u8; 32], [u8; 32])> {
    let list_file = list_path(&c.dir, c.tip);
    let res = (|| -> Result<[u8; 32]> {
        // Another commit since the gate ran would be overwritten: refuse instead.
        let now = crate::access::load(&c.dir)?
            .map(|a| a.entries.len())
            .unwrap_or(0);
        if now != g.access.entries.len() {
            return Err(err(
                "the vault's signed list changed during this commit; nothing was saved, try again",
            ));
        }
        let v = version(c, Some(c.tip))?;
        let sv = crate::access::SignedVersion {
            n: v.n,
            seal: signed_seal_name(v.n),
            digest: v.tree,
            size: v.size,
            time: v.time,
            modes: Some(v.modes),
            file,
            to: crate::access::recipients_digest(&c.recipients),
        };
        let (a, r) =
            crate::access::append(&g.access, &g.rights, crate::access::Op::Version(sv), g.id)?;
        check_signed_chart(&r, c)?;
        crate::access::write(&c.dir, &a)?;
        Ok(r.head())
    })();
    let head = match res {
        Ok(h) => h,
        Err(e) => {
            let _ = fs::remove_file(&list_file);
            return Err(e);
        }
    };
    if let Err(e) = write_atomic(&c.dir.join(CHART_FILE), render_chart(c).as_bytes()) {
        let _ = crate::access::write(&c.dir, &g.access);
        let _ = fs::remove_file(&list_file);
        return Err(e);
    }
    Ok((crate::access::signer_key(g.id), head))
}

fn version(c: &SharedChart, n: Option<u32>) -> Result<&SharedVersion> {
    let n = n.unwrap_or(c.tip);
    c.versions
        .iter()
        .find(|v| v.n == n)
        .ok_or_else(|| err(format!("no version v{n} in this vault")))
}

// ---------------------------------------------------------------- lists

fn escape(rel: &str) -> String {
    let mut s = String::with_capacity(rel.len());
    for ch in rel.chars() {
        match ch {
            '%' => s.push_str("%25"),
            '\n' => s.push_str("%0A"),
            '\r' => s.push_str("%0D"),
            c => s.push(c),
        }
    }
    s
}

fn unescape(s: &str) -> Result<String> {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        let code: String = it.by_ref().take(2).collect();
        match code.as_str() {
            "25" => out.push('%'),
            "0A" => out.push('\n'),
            "0D" => out.push('\r'),
            _ => return Err(err("version list: bad escape in a path")),
        }
    }
    Ok(out)
}

/// A stored path is acceptable: the Tome member-name rules, no `.`/`..`/absolute part,
/// and not longer than [`MAX_PATH_BYTES`].
fn path_ok(rel: &str) -> bool {
    !rel.is_empty() && rel.len() <= MAX_PATH_BYTES && crate::details::safe_folder(rel)
}

/// File and folder lines only (no magic, no name key).
fn render_body(entries: &[Entry], sealed: bool) -> String {
    let mut s = String::new();
    for e in entries {
        match e {
            Entry::File {
                rel,
                digest,
                item,
                size,
                detail,
            } => {
                if sealed {
                    let name = item.unwrap_or(*digest);
                    s.push_str(&format!(
                        "F {} {} {size} {:o} {} {} {}\n",
                        hex32(digest),
                        hex32(&name),
                        detail.mode,
                        detail.secs,
                        detail.nanos,
                        escape(rel)
                    ));
                } else {
                    s.push_str(&format!(
                        "F {} {size} {:o} {} {} {}\n",
                        hex32(digest),
                        detail.mode,
                        detail.secs,
                        detail.nanos,
                        escape(rel)
                    ));
                }
            }
            Entry::Folder { rel, detail } => s.push_str(&format!(
                "D {:o} {} {} {}\n",
                detail.mode,
                detail.secs,
                detail.nanos,
                escape(rel)
            )),
        }
    }
    s
}

fn render_list(entries: &[Entry]) -> String {
    let mut s = format!("{LIST_MAGIC}\n");
    s.push_str(&render_body(entries, false));
    s
}

/// Container-3 list text. The body is built first, then the name key is written into one
/// string of the exact size, so the key is never copied by a growing buffer.
fn render_sealed_list(
    key: &[u8; 32],
    tree: &[u8; 32],
    modes: &[u8; 32],
    epoch: u64,
    entries: &[Entry],
) -> Result<Zeroizing<String>> {
    let body = render_body(entries, true);
    let magic = format!("{LIST_MAGIC_V2}\n");
    let epoch_s = epoch.to_string();
    // key= + 64 hex + newline, and the same for tree= and modes=, then epoch=.
    let cap = magic.len()
        + (4 + 64 + 1)
        + (5 + 64 + 1)
        + (6 + 64 + 1)
        + ("epoch=".len() + epoch_s.len() + 1)
        + body.len();
    let mut s = Zeroizing::new(String::with_capacity(cap));
    s.push_str(&magic);
    s.push_str("key=");
    push_hex(&mut s, key);
    s.push('\n');
    s.push_str("tree=");
    push_hex(&mut s, tree);
    s.push('\n');
    s.push_str("modes=");
    push_hex(&mut s, modes);
    s.push('\n');
    s.push_str("epoch=");
    s.push_str(&epoch_s);
    s.push('\n');
    s.push_str(&body);
    if s.len() != cap {
        return Err(err("internal: sealed list was the wrong size"));
    }
    Ok(s)
}

/// Append the lowercase hex of `bytes` without allocating a second buffer.
fn push_hex(s: &mut String, bytes: &[u8; 32]) {
    const H: &[u8; 16] = b"0123456789abcdef";
    for b in bytes {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 0xf) as usize] as char);
    }
}

fn parse_hex_key(s: &str) -> Result<[u8; 32]> {
    let v = hex::decode(s).map_err(|_| err("version list: bad digest"))?;
    v.try_into()
        .map_err(|_| err("version list: bad digest length"))
}

/// `key=` decoded straight into a wiped 32-byte buffer. A short, long or non-hex value
/// is an error. The key is never held in a `Vec` or a plain array.
fn parse_name_key(s: &str) -> Result<Zeroizing<[u8; 32]>> {
    let mut k = Zeroizing::new([0u8; 32]);
    if hex::decode_to_slice(s, &mut k[..]).is_err() {
        return Err(err("version list: bad key="));
    }
    Ok(k)
}

/// Canonical decimal: digits only, no sign, no leading zero. Overflow is an error.
fn parse_epoch(s: &str) -> Result<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return Err(err("version list: bad epoch="));
    }
    s.parse::<u64>()
        .map_err(|_| err("version list: bad epoch="))
}

fn parse_list(text: &str) -> Result<OpenedList> {
    let mut lines = text.lines().peekable();
    let magic = lines.next().unwrap_or("");
    let version = if magic == LIST_MAGIC {
        1
    } else if magic == LIST_MAGIC_V2 {
        2
    } else {
        return Err(err("version list: missing sigil-shared-list=1"));
    };
    let bad = || err("version list: malformed line");
    let mut key = None;
    let mut real_tree = None;
    let mut real_modes = None;
    let mut epoch = 0u64;
    if version == 2 {
        let key_line = lines.next().unwrap_or("");
        let tree_line = lines.next().unwrap_or("");
        let modes_line = lines.next().unwrap_or("");
        let kh = key_line
            .strip_prefix("key=")
            .ok_or_else(|| err("version list: missing key="))?;
        let th = tree_line
            .strip_prefix("tree=")
            .ok_or_else(|| err("version list: missing tree="))?;
        let mh = modes_line
            .strip_prefix("modes=")
            .ok_or_else(|| err("version list: missing modes="))?;
        key = Some(parse_name_key(kh)?);
        real_tree = Some(parse_hex_key(th)?);
        real_modes = Some(parse_hex_key(mh)?);
        if let Some(line) = lines.peek().copied() {
            if let Some(rest) = line.strip_prefix("epoch=") {
                epoch = parse_epoch(rest)?;
                lines.next();
            }
        }
    }
    let mut out = Vec::new();
    let mut names = HashSet::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if out.len() >= MAX_ENTRIES {
            return Err(err(format!(
                "version list has more than {MAX_ENTRIES} entries"
            )));
        }
        let mode = |s: &str| u32::from_str_radix(s, 8).map_err(|_| bad());
        let secs = |s: &str| s.parse::<i64>().map_err(|_| bad());
        let nanos = |s: &str| s.parse::<u32>().map_err(|_| bad());
        let e = if let Some(rest) = line.strip_prefix("F ") {
            if version == 2 {
                let f: Vec<&str> = rest.splitn(7, ' ').collect();
                if f.len() != 7 {
                    return Err(bad());
                }
                let d = hex::decode(f[0]).map_err(|_| bad())?;
                let item = hex::decode(f[1]).map_err(|_| bad())?;
                Entry::File {
                    digest: d.try_into().map_err(|_| bad())?,
                    item: Some(item.try_into().map_err(|_| bad())?),
                    size: f[2].parse::<u64>().map_err(|_| bad())?,
                    detail: FileDetail {
                        mode: mode(f[3])?,
                        secs: secs(f[4])?,
                        nanos: nanos(f[5])?,
                    },
                    rel: unescape(f[6])?,
                }
            } else {
                let f: Vec<&str> = rest.splitn(6, ' ').collect();
                if f.len() != 6 {
                    return Err(bad());
                }
                let d = hex::decode(f[0]).map_err(|_| bad())?;
                Entry::File {
                    digest: d.try_into().map_err(|_| bad())?,
                    item: None,
                    size: f[1].parse::<u64>().map_err(|_| bad())?,
                    detail: FileDetail {
                        mode: mode(f[2])?,
                        secs: secs(f[3])?,
                        nanos: nanos(f[4])?,
                    },
                    rel: unescape(f[5])?,
                }
            }
        } else if let Some(rest) = line.strip_prefix("D ") {
            let f: Vec<&str> = rest.splitn(4, ' ').collect();
            if f.len() != 4 {
                return Err(bad());
            }
            Entry::Folder {
                detail: FileDetail {
                    mode: mode(f[0])?,
                    secs: secs(f[1])?,
                    nanos: nanos(f[2])?,
                },
                rel: unescape(f[3])?,
            }
        } else {
            return Err(bad());
        };
        let rel = match &e {
            Entry::File { rel, .. } | Entry::Folder { rel, .. } => rel,
        };
        if !path_ok(rel) {
            return Err(err("version list: a stored path is not safe to write"));
        }
        if !names.insert(rel.clone()) {
            return Err(err("version list: the same path is listed twice"));
        }
        out.push(e);
    }
    Ok(OpenedList {
        entries: out,
        version,
        key,
        real_tree,
        real_modes,
        epoch,
    })
}

fn list_path(dir: &Path, n: u32) -> PathBuf {
    dir.join(LISTS_DIR).join(format!("v{n}.sg1"))
}

/// Plaintext of one seal, wiped on drop, and the healed seal bytes when mend ran.
type OpenedSeal = (Zeroizing<Vec<u8>>, Option<Vec<u8>>);

/// Open a sealed object. A torn or damaged one is mended in memory; the healed bytes are
/// returned so the caller can store them only after its own fingerprint check passes.
///
/// Both plaintext buffers are wiped on drop: the first unseal, which is dropped when
/// mend runs, and the plaintext that is returned.
fn open_sealed(raw: Vec<u8>, identities: &[Identity]) -> Result<OpenedSeal> {
    let first = crate::unseal_ex_keys(&raw, None, &[], identities).map(Zeroizing::new);
    if !crate::work::star_torn(&raw) {
        if let Ok(plain) = first {
            return Ok((plain, None));
        }
    }
    match crate::pieces::mend_bytes(&raw) {
        Ok(healed) => {
            // Wipe the first plaintext before the second unseal allocates another.
            drop(first);
            let plain = Zeroizing::new(crate::unseal_ex_keys(&healed, None, &[], identities)?);
            Ok((plain, Some(healed)))
        }
        Err(e) => match first {
            Ok(plain) => Ok((plain, None)),
            Err(_) => Err(e),
        },
    }
}

/// Store a healed copy over a damaged one, after the content passed its fingerprint check.
fn keep_healed(path: &Path, healed: Option<Vec<u8>>) -> Result<bool> {
    match healed {
        Some(h) => {
            write_atomic(path, &h)?;
            Ok(true)
        }
        None => Ok(false),
    }
}

/// Open and check the list of version `v`. With `signed` (a vault with write rights) the
/// list file must hash to it as stored, or as rebuilt by repair (repair rebuilds the
/// same bytes); anything else is refused before the list is used.
fn read_list(
    dir: &Path,
    v: &SharedVersion,
    signed: Option<[u8; 32]>,
    identities: &[Identity],
) -> Result<(OpenedList, bool)> {
    let p = list_path(dir, v.n);
    let raw = read_capped(&p, MAX_LIST_SEAL_BYTES)
        .map_err(|e| err(format!("version list for v{}: {e}", v.n)))?;
    let as_signed = signed.is_some_and(|want| sha256(&raw) == want);
    // Damage the content check does not see (a repair piece) still changes the file's
    // hash: with a signed record, rebuild the file and accept it only when it comes back
    // as the signed bytes.
    let rebuilt = match signed {
        Some(want) if !as_signed => crate::pieces::mend_bytes(&raw)
            .ok()
            .filter(|h| sha256(h) == want),
        _ => None,
    };
    if signed.is_some() && !as_signed && rebuilt.is_none() {
        return Err(err(format!(
            "version list for v{} differs from the signed record (changed after signing, or damaged past repair); refusing",
            v.n
        )));
    }
    let (plain, healed) = match rebuilt {
        Some(h) => (
            Zeroizing::new(crate::unseal_ex_keys(&h, None, &[], identities)?),
            Some(h),
        ),
        None => open_sealed(raw, identities)
            .map_err(|e| err(format!("version list for v{} cannot be opened: {e}", v.n)))?,
    };
    // The list names every file and, when sealed, holds the name key. `plain` is wiped
    // on drop; parsing borrows it.
    // A list that hashes to its signed record is kept exactly as it is.
    let healed = if as_signed { None } else { healed };
    if plain.len() > MAX_LIST_BYTES {
        return Err(err(format!("version list for v{} is too large", v.n)));
    }
    if sha256(&plain) != v.list {
        return Err(err(format!(
            "version list for v{} does not match the SHARED chart; nothing was written",
            v.n
        )));
    }
    let mended = keep_healed(&p, healed)?;
    let text = std::str::from_utf8(&plain).map_err(|_| err("version list is not UTF-8"))?;
    Ok((parse_list(text)?, mended))
}

// ---------------------------------------------------------------- items

/// Path of the stored item for `digest`: `items/ab/<64 hex>.sg1`.
pub fn item_path(dir: &Path, digest: &[u8; 32]) -> PathBuf {
    let h = hex32(digest);
    dir.join(ITEMS_DIR).join(&h[..2]).join(format!("{h}.sg1"))
}

/// Largest stored item accepted for a file of `size` bytes (12 of 17 pieces is under
/// 1.5 times the size; headers and spares fit in the slack).
fn item_cap(size: u64) -> u64 {
    size.saturating_mul(2).saturating_add(16 << 20)
}

/// Cheap check that a stored item is in place. Container 2: the header names the same
/// fingerprint and length. Container 3: a regular encrypted file within the size bound
/// (the header holds a keyed fingerprint, not the plain digest; the list check still
/// refuses a bad item when it is opened).
fn item_present(path: &Path, digest: &[u8; 32], size: u64, sealed: bool) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.file_type().is_file() || meta.len() > item_cap(size) {
        return false;
    }
    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let mut head = vec![0u8; crate::header::HEADER_SIZE];
    if f.read_exact(&mut head).is_err() {
        return false;
    }
    match crate::header::read_header(&head) {
        Ok(h) if sealed => h.encrypted(),
        Ok(h) => h.digest == *digest && h.orig_len == size,
        Err(_) => false,
    }
}

/// Seal the live file `src` as the item for `digest` (streaming; one extra repair piece).
/// Refuses when the file changed after it was fingerprinted.
///
/// `recipients` empty is the container-2 seal (header digest is the plain SHA-256).
/// Otherwise the seal is encrypt-to those readers, and the check is a fresh hash and
/// length of the source: the header no longer carries the plain digest.
fn seal_item(
    src: &Path,
    dest: &Path,
    digest: &[u8; 32],
    size: u64,
    recipients: &[PublicIdentity],
) -> Result<()> {
    let parent = dest.parent().ok_or_else(|| err("bad item path"))?;
    fs::create_dir_all(parent).map_err(io)?;
    let part = crate::folder::scratch_beside(dest, "part");
    let guard = crate::folder::Scratch(part.clone());
    let opts = crate::privacy::SealOpts {
        extra_repair: EXTRA_REPAIR,
        ..Default::default()
    };
    let len = crate::seal_file_classic(
        src,
        &part,
        Mode::Reflection,
        None,
        "",
        "",
        &[],
        None,
        crate::DEFAULT_PIECE,
        &*crate::mds::default_backend(),
        recipients,
        &opts,
    )?;
    let changed = || {
        err(format!(
            "{} changed while it was being saved; nothing was committed (commit again)",
            shown(src)
        ))
    };
    let sealed = !recipients.is_empty();
    if sealed {
        let now = sha256_path(src)?;
        let now_len = fs::metadata(src).map_err(io)?.len();
        if len != size || now != *digest || now_len != size {
            return Err(changed());
        }
    } else if len != size || !item_present(&part, digest, size, false) {
        return Err(changed());
    }
    fs::File::open(&part)
        .and_then(|f| f.sync_all())
        .map_err(io)?;
    fs::rename(&part, dest).map_err(io)?;
    drop(guard);
    Ok(())
}

/// Items up to this size are opened in memory, so a repaired copy can be stored back.
/// Larger ones are streamed to the output a bounded window at a time.
const IN_MEMORY_MAX: u64 = 64 << 20;

/// Writer that hashes and counts what passes through it.
struct Hashing<'a, W: Write> {
    inner: &'a mut W,
    hash: sha2::Sha256,
    len: u64,
}

impl<W: Write> Write for Hashing<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        sha2::Digest::update(&mut self.hash, &buf[..n]);
        self.len += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Stream the item for `digest` into `out` (a fresh file in the stage), checking its
/// size and fingerprint. `Ok(false)`: the stored copy needs the in-memory repair path.
/// A failed check is an error; the stage is thrown away, so nothing reaches the live
/// folder or an export.
#[allow(clippy::too_many_arguments)]
fn stream_item<W: Write>(
    dir: &Path,
    name: &[u8; 32],
    digest: &[u8; 32],
    size: u64,
    rel: &str,
    out: &mut W,
    scratch: &Path,
    identities: &[Identity],
) -> Result<bool> {
    let p = item_path(dir, name);
    let missing = |e: String| {
        err(format!(
            "stored copy of {rel} is missing or unreadable ({e}); nothing was written"
        ))
    };
    let meta = fs::symlink_metadata(&p).map_err(|e| missing(e.to_string()))?;
    if !meta.file_type().is_file() {
        return Err(missing("not a regular file".into()));
    }
    if meta.len() > item_cap(size) {
        return Err(missing("larger than its limit".into()));
    }
    let mut w = Hashing {
        inner: out,
        hash: <sha2::Sha256 as sha2::Digest>::new(),
        len: 0,
    };
    match crate::unseal_file_classic_verified(&p, &mut w, None, &[], identities, scratch) {
        Ok(Some(_)) => {}
        Ok(None) | Err(_) => return Ok(false),
    }
    let got: [u8; 32] = sha2::Digest::finalize(w.hash).into();
    if w.len != size || got != *digest {
        return Err(err(format!(
            "stored copy of {rel} does not match its fingerprint; nothing was written"
        )));
    }
    Ok(true)
}

/// Read, check and return the bytes of the item for `digest`. A damaged item within its
/// repair budget is mended and the healed copy kept.
fn fetch_item(
    dir: &Path,
    name: &[u8; 32],
    digest: &[u8; 32],
    size: u64,
    rel: &str,
    identities: &[Identity],
) -> Result<(Zeroizing<Vec<u8>>, bool)> {
    let p = item_path(dir, name);
    let raw = read_capped(&p, item_cap(size)).map_err(|e| {
        err(format!(
            "stored copy of {rel} is missing or unreadable ({e}); nothing was written"
        ))
    })?;
    let (plain, healed) = open_sealed(raw, identities).map_err(|e| {
        err(format!(
            "stored copy of {rel} cannot be opened ({e}); nothing was written"
        ))
    })?;
    if plain.len() as u64 != size || sha256(&plain) != *digest {
        return Err(err(format!(
            "stored copy of {rel} does not match its fingerprint; nothing was written"
        )));
    }
    let mended = keep_healed(&p, healed)?;
    Ok((plain, mended))
}

// ---------------------------------------------------------------- track / commit

/// Start a shared-file vault for the live folder `path`: create `path.sigil/` and save v1.
/// The Codex is built in a hidden scratch folder and renamed into place at the end, so a
/// failure leaves nothing behind. Container 2 (no readers).
pub fn track(path: &Path) -> Result<TrackReport> {
    track_with(path, &[])
}

/// Like [`track`]. Empty `recipients` writes container 2, byte for byte as [`track`].
/// Any recipient writes container 3 with write rights left off (`write-rights=off` on
/// the chart): the explicit opt-out. [`track_with_rights`] is the sealed default.
pub fn track_with(path: &Path, recipients: &[PublicIdentity]) -> Result<TrackReport> {
    track_in(path, recipients, None)
}

/// Sealed shared-file vault with write rights on from the first byte of the Codex.
///
/// `id` is the first admin and writer and signs v1. `ACCESS` is written in the scratch
/// Codex before that folder is renamed into place, so a failure leaves no Codex.
/// `recipients` must be non-empty.
pub fn track_with_rights(
    path: &Path,
    recipients: &[PublicIdentity],
    id: &Identity,
) -> Result<TrackReport> {
    if recipients.is_empty() {
        return Err(err(
            "--identity on vault track is only for a sealed shared-file vault (--shared --to); nothing was written",
        ));
    }
    track_in(path, recipients, Some(id))
}

fn track_in(
    path: &Path,
    recipients: &[PublicIdentity],
    signer: Option<&Identity>,
) -> Result<TrackReport> {
    let live = fs::canonicalize(path).map_err(|e| err(format!("{}: {e}", shown(path))))?;
    if !live.is_dir() {
        return Err(err(
            "a shared-file vault keeps a folder; give a folder to track",
        ));
    }
    let dir = crate::container::with_suffix(&live);
    if dir.exists() || crate::vault::legacy_vault_dir_for(&live).exists() {
        return Err(err(format!(
            "already tracked ({} exists). Use `sigil vault commit` for a new version.",
            shown(&dir)
        )));
    }
    let name = live
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| err("the folder name is not valid UTF-8"))?
        .to_string();
    if name.contains('\n') || name.contains('\r') {
        return Err(err("the folder name contains a line break"));
    }
    let stage = crate::folder::scratch_beside(&dir, "track");
    let res = (|| -> Result<CommitReport> {
        fs::create_dir_all(stage.join(ITEMS_DIR)).map_err(io)?;
        fs::create_dir_all(stage.join(LISTS_DIR)).map_err(io)?;
        let recipients = dedup_ids(recipients);
        let sealed = !recipients.is_empty();
        let container = if sealed {
            SEALED_CONTAINER_VERSION
        } else {
            CONTAINER_VERSION
        };
        write_atomic(
            &stage.join(crate::container::CONTAINER_FILE),
            format!("sigil-container={container}\nkind=vault\nname={name}\nlayout={LAYOUT}\n")
                .as_bytes(),
        )?;
        let empty = SharedChart {
            live: live.clone(),
            dir: stage.clone(),
            tip: 0,
            versions: Vec::new(),
            access: None,
            sealed,
            recipients,
            write_rights_off: sealed && signer.is_none(),
        };
        let r = commit_into(&live, &stage, empty, true, signer)?;
        if let Some(id) = signer {
            // The scratch Codex has neither ACCESS nor write-rights=off until signing
            // finishes. The finished folder always has exactly one of the two.
            let c = load_at(&live, &stage, ListRepair::Write, false)?;
            start_rights_here(&c, id)?;
        }
        fs::rename(&stage, &dir).map_err(io)?;
        Ok(r)
    })();
    match res {
        Ok(r) => Ok(TrackReport {
            live,
            vault_dir: dir,
            version: r.version,
            digest: r.digest,
            size: r.size,
        }),
        Err(e) => {
            let _ = fs::remove_dir_all(&stage);
            Err(e)
        }
    }
}

/// Save the live folder as the next version (skips when it matches the tip, unless `force`).
pub fn commit(path: &Path, force: bool) -> Result<CommitReport> {
    commit_signed(path, force, None)
}

/// Like [`commit`]; `signer` signs the new version in a vault with write rights (it must
/// be a writer there, and a writer limited to paths may change only files under them, or
/// nothing is written). Ignored in a vault without write rights.
pub fn commit_signed(path: &Path, force: bool, signer: Option<&Identity>) -> Result<CommitReport> {
    let chart = load(path)?;
    let (live, dir) = (chart.live.clone(), chart.dir.clone());
    commit_into(&live, &dir, chart, force, signer)
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn commit_into(
    live: &Path,
    dir: &Path,
    mut chart: SharedChart,
    force: bool,
    signer: Option<&Identity>,
) -> Result<CommitReport> {
    if !live.is_dir() {
        return Err(err(format!("live folder {} is missing", shown(live))));
    }
    let gate = write_gate(&chart, signer)?;
    if dir.starts_with(live) {
        return Err(err("vault chart cannot live inside the tracked folder"));
    }
    let (files, empties) = crate::folder::tree_files_and_empties(live)?;
    if files.is_empty() {
        return Err(err(
            "folder is empty — a folder version needs at least one (non-dot) file",
        ));
    }
    if files.len() + empties.len() > MAX_ENTRIES {
        return Err(err(format!(
            "more than {MAX_ENTRIES} files and folders in one version"
        )));
    }
    let mut entries = Vec::with_capacity(files.len() + empties.len());
    let mut sources: HashMap<[u8; 32], (PathBuf, u64)> = HashMap::new();
    let mut total = 0u64;
    for (rel, p) in &files {
        if !path_ok(rel) {
            return Err(err(format!(
                "{} has a name a version list cannot hold",
                shown(p)
            )));
        }
        let meta = fs::metadata(p).map_err(io)?;
        let size = meta.len();
        let digest = sha256_path(p)?;
        total = total.saturating_add(size);
        sources.entry(digest).or_insert_with(|| (p.clone(), size));
        entries.push(Entry::File {
            rel: rel.clone(),
            digest,
            item: None,
            size,
            detail: FileDetail::of(&meta),
        });
    }
    for (rel, p) in &empties {
        if !path_ok(rel) {
            return Err(err(format!(
                "{} has a name a version list cannot hold",
                shown(p)
            )));
        }
        let meta = fs::metadata(p).map_err(io)?;
        entries.push(Entry::Folder {
            rel: rel.clone(),
            detail: FileDetail::of(&meta),
        });
    }
    let triples: Vec<(&str, u64, [u8; 32])> = entries
        .iter()
        .filter_map(|e| match e {
            Entry::File {
                rel, size, digest, ..
            } => Some((rel.as_str(), *size, *digest)),
            Entry::Folder { .. } => None,
        })
        .collect();
    let tree = tree_digest_of(&triples);
    let modes = modes_digest_of(&entries);
    // A sealed vault's chart stores keyed digests. The name key comes from the tip list
    // (or is drawn for the first version, and again when the key epoch moved) before
    // anything is written.
    let (name_key, list_epoch) = if chart.sealed {
        let (k, epoch) = name_key_for(&chart, signer)?;
        (Some(k), epoch)
    } else {
        (None, 0)
    };
    let (chart_tree, chart_modes) = if let Some(k) = &name_key {
        (
            hmac_named(k, b"tree", &tree)?,
            hmac_named(k, b"modes", &modes)?,
        )
    } else {
        (tree, modes)
    };
    if let Some(tip) = chart.versions.iter().find(|v| v.n == chart.tip) {
        if tip.tree == chart_tree && tip.modes == chart_modes && !force {
            return Ok(CommitReport {
                version: tip.n,
                digest: chart_tree,
                size: tip.size,
                skipped: true,
                note: None,
                signed_by: None,
                head: None,
            });
        }
    }
    let ids: &[Identity] = match signer {
        Some(id) => std::slice::from_ref(id),
        None => &[],
    };
    if let Some(g) = &gate {
        let paths = g.rights.limits_of(&crate::access::signer_key(g.id));
        if !paths.is_empty() && !crate::vault::skip_limit_check() {
            check_commit_within(&chart, &entries, &paths, ids)?;
        }
    }
    // One stored object per item name. Container 2 names an item by its content digest.
    // Container 3 names it by a keyed fingerprint of (readers, content), so the same
    // bytes with a different reader set are a different item.
    struct Job {
        src: PathBuf,
        size: u64,
        digest: [u8; 32],
        readers: Vec<PublicIdentity>,
    }
    let mut jobs: HashMap<[u8; 32], Job> = HashMap::new();
    if let Some(k) = &name_key {
        for e in &mut entries {
            if let Entry::File {
                rel,
                digest,
                item,
                size,
                ..
            } = e
            {
                let readers = readers_for_file(&chart, rel);
                let name = item_name(k, &readers, digest)?;
                *item = Some(name);
                let (src, _) = sources.get(digest).ok_or_else(|| err("missing source"))?;
                jobs.entry(name).or_insert_with(|| Job {
                    src: src.clone(),
                    size: *size,
                    digest: *digest,
                    readers: readers.clone(),
                });
            }
        }
    } else {
        for (digest, (src, size)) in &sources {
            jobs.insert(
                *digest,
                Job {
                    src: src.clone(),
                    size: *size,
                    digest: *digest,
                    readers: Vec::new(),
                },
            );
        }
    }
    // 1. Items that are not stored yet (or whose stored copy has no valid header).
    let mut order: Vec<[u8; 32]> = jobs.keys().copied().collect();
    order.sort();
    for name in &order {
        let job = &jobs[name];
        let dest = item_path(dir, name);
        if !item_present(&dest, &job.digest, job.size, chart.sealed) {
            seal_item(&job.src, &dest, &job.digest, job.size, &job.readers)?;
        }
    }
    // 2. The version list, 3. the chart. A crash before 3 leaves only unreferenced files.
    let next = chart
        .versions
        .iter()
        .map(|v| v.n)
        .max()
        .unwrap_or(0)
        .saturating_add(1);
    let (list_bytes, list_digest) = if let Some(k) = &name_key {
        let text = render_sealed_list(k, &tree, &modes, list_epoch, &entries)?;
        let digest = sha256(text.as_bytes());
        let readers = crate::folder::all_readers(&chart.recipients, &scopes_of(&chart));
        let bytes = crate::seal_kn_to(
            text.as_bytes(),
            Mode::Reflection,
            None,
            &format!("v{next}"),
            false,
            "",
            &[],
            None,
            crate::DEFAULT_PIECE,
            &readers,
        )?;
        (bytes, digest)
    } else {
        let text = render_list(&entries);
        let digest = sha256(text.as_bytes());
        let bytes = crate::seal(
            text.as_bytes(),
            Mode::Reflection,
            None,
            &format!("v{next}"),
            false,
        )?;
        (bytes, digest)
    };
    fs::create_dir_all(dir.join(LISTS_DIR)).map_err(io)?;
    write_atomic(&list_path(dir, next), &list_bytes)?;
    chart.versions.push(SharedVersion {
        n: next,
        time: now_unix(),
        tree: chart_tree,
        modes: chart_modes,
        size: total,
        files: files.len() as u64,
        list: list_digest,
    });
    chart.tip = next;
    let signed = match &gate {
        Some(g) => Some(sign_and_write(&chart, g, sha256(&list_bytes))?),
        None => {
            write_atomic(&dir.join(CHART_FILE), render_chart(&chart).as_bytes())?;
            None
        }
    };
    Ok(CommitReport {
        version: next,
        digest: chart_tree,
        size: total,
        skipped: false,
        note: None,
        signed_by: signed.map(|s| s.0),
        head: signed.map(|s| s.1),
    })
}

/// A writer limited to `paths` may commit only when every file outside them is exactly
/// as in the tip (none added, deleted, renamed, changed or given other permissions).
fn check_commit_within(
    c: &SharedChart,
    now: &[Entry],
    paths: &[String],
    identities: &[Identity],
) -> Result<()> {
    let tip = version(c, None)?;
    let before = held_of(&read_list_checked(c, tip, identities)?.0.entries);
    let only = paths
        .iter()
        .map(|p| crate::shown::name(p))
        .collect::<Vec<_>>()
        .join(", ");
    match crate::vault::outside_change(&before, &held_of(now), paths) {
        None => Ok(()),
        Some((rel, what)) => Err(err(format!(
            "{} {what}: outside your paths ({only}); nothing was written",
            crate::shown::name(&rel)
        ))),
    }
}

// ---------------------------------------------------------------- read side

/// True when the item's key wrap reads and none of `identities` opens it.
/// Damage, a missing file or an unencrypted item is not locked: the open that follows
/// reports the real failure.
fn file_is_locked(dir: &Path, name: &[u8; 32], identities: &[Identity]) -> bool {
    let p = item_path(dir, name);
    let Ok(meta) = fs::symlink_metadata(&p) else {
        return false;
    };
    if !meta.file_type().is_file() {
        return false;
    }
    let Ok(f) = fs::File::open(&p) else {
        return false;
    };
    let mut buf = Vec::new();
    if f.take(LOCK_PREFIX).read_to_end(&mut buf).is_err() || buf.is_empty() {
        return false;
    }
    crate::mount::no_identity_opens(&buf, identities)
}

/// Rebuild version `v` into the new folder `stage`.
///
/// `mine`: write only the files `identities` open, and return the locked paths. A full
/// restore (`mine` false) refuses before creating `stage` when any file is locked, then
/// checks the rebuilt folder against the list's real tree (the chart field, for container 2).
/// Returns `(mended objects, files written, locked paths)`.
fn build_tree(
    c: &SharedChart,
    v: &SharedVersion,
    stage: &Path,
    identities: &[Identity],
    mine: bool,
) -> Result<(usize, u32, Vec<String>)> {
    let dir = c.dir.as_path();
    let (list, list_mended) = read_list_checked(c, v, identities)?;
    let entries = &list.entries;
    let file_count = entries
        .iter()
        .filter(|e| matches!(e, Entry::File { .. }))
        .count() as u64;
    if file_count != v.files {
        return Err(err(format!(
            "version list for v{} holds {file_count} files but the SHARED chart says {}; nothing was written",
            v.n, v.files
        )));
    }
    let mut locked = Vec::new();
    if c.sealed {
        for e in entries {
            if let Entry::File {
                rel, digest, item, ..
            } = e
            {
                let name = stored_name(digest, *item);
                if file_is_locked(dir, &name, identities) {
                    locked.push(rel.clone());
                }
            }
        }
    }
    if !mine && !locked.is_empty() {
        let rest = locked.len() - 1;
        let more = if rest == 0 {
            String::new()
        } else {
            format!(" and {rest} more")
        };
        return Err(err(format!(
            "locked: {} (no key for this file){more}; nothing was written",
            crate::shown::name(&locked[0])
        )));
    }
    if mine && locked.len() as u64 == file_count {
        return Err(err(
            "no key opens a file in this version; nothing was written",
        ));
    }
    let mut mended = usize::from(list_mended);
    fs::create_dir(stage).map_err(io)?;
    // Keyed by the stored item name, never by the plain content digest: two paths with
    // the same bytes and different readers are different items, and a locked path is
    // never filled from another path.
    let mut written: HashMap<[u8; 32], PathBuf> = HashMap::new();
    let mut files_written = 0u32;
    for e in entries {
        match e {
            Entry::Folder { rel, .. } => {
                if !mine {
                    fs::create_dir_all(stage.join(rel)).map_err(io)?;
                }
            }
            Entry::File {
                rel,
                digest,
                item,
                size,
                ..
            } => {
                if locked.iter().any(|p| p == rel) {
                    continue;
                }
                let name = stored_name(digest, *item);
                let out = stage.join(rel);
                if let Some(parent) = out.parent() {
                    fs::create_dir_all(parent).map_err(io)?;
                }
                if let Some(first) = written.get(&name) {
                    fs::copy(first, &out).map_err(io)?;
                    files_written = files_written.saturating_add(1);
                    continue;
                }
                let mut f = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&out)
                    .map_err(io)?;
                if *size <= IN_MEMORY_MAX
                    || !stream_item(dir, &name, digest, *size, rel, &mut f, stage, identities)?
                {
                    let (bytes, m) = fetch_item(dir, &name, digest, *size, rel, identities)?;
                    mended += usize::from(m);
                    f.set_len(0).map_err(io)?;
                    f.seek(std::io::SeekFrom::Start(0)).map_err(io)?;
                    f.write_all(&bytes).map_err(io)?;
                }
                written.insert(name, out);
                files_written = files_written.saturating_add(1);
            }
        }
    }
    // Permissions and modified times, after every byte is in place.
    for e in entries {
        let (rel, detail) = match e {
            Entry::File { rel, detail, .. } | Entry::Folder { rel, detail } => (rel, detail),
        };
        let path = stage.join(rel);
        if path.exists() {
            apply_detail(&path, detail);
        }
    }
    if !mine {
        let (digest, _size, _n) = crate::vault::tree_digest(stage)?;
        let expect = list.real_tree.unwrap_or(v.tree);
        if digest != expect {
            return Err(err(format!(
                "rebuilt folder does not match the tree true-name of v{}; nothing was written",
                v.n
            )));
        }
    }
    Ok((mended, files_written, locked))
}

/// Apply stored permissions (only real permission bits) and the modified time, best effort.
fn apply_detail(path: &Path, d: &FileDetail) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if crate::details::has_mode(d.mode) {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(d.mode & 0o777));
        }
    }
    if let Some(t) = d.modified() {
        let f = fs::File::options()
            .write(true)
            .open(path)
            .or_else(|_| fs::File::open(path));
        if let Ok(f) = f {
            let _ = f.set_modified(t);
        }
    }
}

/// Drift of the live folder against the tip. A sealed vault needs [`status_keys`].
pub fn status(path: &Path) -> Result<StatusReport> {
    status_keys(path, &[])
}

/// Like [`status`]. For a sealed vault, `identities` open the tip list and the drift
/// check compares `HMAC(K_tree, live tree)` with the chart. The report carries those
/// keyed digests only. Container 2 ignores `identities` and reports the plain tree.
pub fn status_keys(path: &Path, identities: &[Identity]) -> Result<StatusReport> {
    let c = load_readonly(path)?;
    let tip = version(&c, None)?;
    let report = |drift: Drift, live_digest: Option<[u8; 32]>| StatusReport {
        live: c.live.clone(),
        vault_dir: c.dir.clone(),
        tip: c.tip,
        drift,
        live_digest,
        tip_digest: Some(tip.tree),
        tip_size: Some(tip.size),
        write_rights_off: c.write_rights_off,
    };
    if !list_path(&c.dir, tip.n).is_file() {
        return Ok(report(Drift::MissingSeal, None));
    }
    if !c.sealed {
        let live_digest = if c.live.is_dir() {
            Some(crate::vault::tree_digest(&c.live)?.0)
        } else {
            None
        };
        let drift = match live_digest {
            None => Drift::MissingLive,
            Some(d) if d == tip.tree => Drift::Match,
            Some(_) => Drift::Changed,
        };
        return Ok(report(drift, live_digest));
    }
    if identities.is_empty() {
        return Err(err(format!(
            "{} is a shared-file vault with readers: add --identity with a key that opens it",
            shown(&c.live)
        )));
    }
    let (list, _) = read_list_checked(&c, tip, identities)?;
    let key = list
        .key
        .as_ref()
        .ok_or_else(|| err(format!("version list for v{} has no name key", tip.n)))?;
    let live_digest = if c.live.is_dir() {
        let plain = crate::vault::tree_digest(&c.live)?.0;
        Some(hmac_named(key, b"tree", &plain)?)
    } else {
        None
    };
    let drift = match live_digest {
        None => Drift::MissingLive,
        Some(d) if d == tip.tree => Drift::Match,
        Some(_) => Drift::Changed,
    };
    Ok(report(drift, live_digest))
}

/// The version stack, in the shape `vault versions` prints.
pub fn versions(path: &Path) -> Result<Chart> {
    Ok(to_chart(&load_readonly(path)?))
}

fn to_chart(c: &SharedChart) -> Chart {
    Chart {
        live: c.live.clone(),
        vault_dir: c.dir.clone(),
        tip: c.tip,
        versions: c
            .versions
            .iter()
            .map(|v| VersionEntry {
                n: v.n,
                seal: format!("{LISTS_DIR}/v{}.sg1", v.n),
                digest: v.tree,
                size: v.size,
                time: v.time,
                modes: Some(v.modes),
            })
            .collect(),
        retention: RetentionPolicy::Full,
        kind: ChartKind::Folder,
        recipients: c.recipients.clone(),
        plain_ok: false,
        signed: c.access.is_some(),
        write_rights_off: c.write_rights_off,
    }
}

fn stage_beside(target: &Path, tag: &str) -> PathBuf {
    crate::folder::scratch_beside(target, tag)
}

/// Restore the tip (or `version`) over the live folder. Refuses when the live folder has
/// edits that match no saved version, unless `force`.
pub fn restore(path: &Path, version_n: Option<u32>, force: bool) -> Result<RestoreReport> {
    restore_keys(path, version_n, force, &[])
}

/// Like [`restore`]. In a vault with write rights, edits that match no saved version are
/// saved first only with a writer among `identities` (otherwise nothing is restored),
/// and the versions up to the one restored must pass the write-limit check.
pub fn restore_keys(
    path: &Path,
    version_n: Option<u32>,
    force: bool,
    identities: &[Identity],
) -> Result<RestoreReport> {
    let c = load(path)?;
    let v = version(&c, version_n)?.clone();
    check_limits_upto(&c, v.n, "; nothing was restored", identities)?;
    let live = c.live.clone();
    if live.exists() && !live.is_dir() {
        return Err(err(format!("live path {} is not a folder", shown(&live))));
    }
    let stage = stage_beside(&live, "sigil-restore");
    let res = (|| -> Result<(usize, Option<u32>)> {
        let (m, _, _) = build_tree(&c, &v, &stage, identities, false)?;
        // Only after the version rebuilt and checked: save edits that match no version.
        let saved_first = if force {
            None
        } else {
            save_unsaved(&live, &c, identities)?
        };
        crate::vault::sync_tree(&stage, &live)?;
        Ok((m, saved_first))
    })();
    let _ = fs::remove_dir_all(&stage);
    let (mended, saved_first) = res?;
    Ok(RestoreReport {
        version: v.n,
        digest: v.tree,
        size: v.size,
        path: live,
        mended: mended > 0,
        saved_first,
    })
}

/// When the live folder's files match no saved version, commit them as the next version
/// so a restore cannot lose them (as the default layout does). If that commit fails,
/// nothing is restored.
fn save_unsaved(live: &Path, c: &SharedChart, identities: &[Identity]) -> Result<Option<u32>> {
    if !live.is_dir() {
        return Ok(None);
    }
    let (d, _, files) = crate::vault::tree_digest(live)?;
    if files == 0 || version_holds_tree(c, d, identities)? {
        return Ok(None);
    }
    let signer = if let Some((_, r)) = &c.access {
        identities
            .iter()
            .find(|id| r.writers.contains(&crate::access::signer_key(id)))
    } else if c.sealed {
        identities.first()
    } else {
        None
    };
    let r = commit_into(live, &c.dir, c.clone(), false, signer).map_err(|e| {
        err(format!(
            "{} has unsaved edits and they could not be saved as a new version first ({e}); \
             nothing was restored. Save them with `sigil vault commit`, or add --force to discard them",
            shown(live)
        ))
    })?;
    Ok(Some(r.version))
}

/// True when some saved version's chart tree is `live_tree` (plain for container 2,
/// keyed under the name key for a sealed vault).
fn version_holds_tree(
    c: &SharedChart,
    live_tree: [u8; 32],
    identities: &[Identity],
) -> Result<bool> {
    if !c.sealed {
        return Ok(c.versions.iter().any(|x| x.tree == live_tree));
    }
    // Each version list carries the name key it was made with. After a rotation the
    // tip key does not open an older version's tree mac, so each list is checked with
    // its own key. A list this key cannot open is skipped; the tip must open.
    let tip = version(c, None)?;
    let mut matched = false;
    for v in &c.versions {
        let opened = read_list_checked(c, v, identities);
        let list = if v.n == tip.n {
            opened?.0
        } else {
            match opened {
                Ok((list, _)) => list,
                Err(_) => continue,
            }
        };
        let key = list
            .key
            .as_ref()
            .ok_or_else(|| err("sealed version list has no name key"))?;
        let keyed = hmac_named(key, b"tree", &live_tree)?;
        if v.tree == keyed {
            matched = true;
            break;
        }
    }
    Ok(matched)
}

/// Write the files of a sealed vault that `identities` open into `out` (a new folder).
/// Locked paths are listed and not written. A key that opens nothing writes nothing.
/// Container 2 is refused with the same sentence `vault restore --mine` has always used.
pub fn restore_mine(
    path: &Path,
    version_n: Option<u32>,
    identities: &[Identity],
    out: &Path,
) -> Result<(u32, u32, Vec<String>)> {
    let c = load(path)?;
    if !c.sealed {
        return Err(err(
            "vault restore --mine is not available for a shared-file vault yet",
        ));
    }
    if out.exists() {
        return Err(err(format!(
            "{} already exists; nothing was written",
            shown(out)
        )));
    }
    let v = version(&c, version_n)?.clone();
    check_limits_upto(&c, v.n, "; nothing was written", identities)?;
    let stage = stage_beside(out, "sigil-mine");
    let res = (|| -> Result<(u32, Vec<String>)> {
        let (_, n, locked) = build_tree(&c, &v, &stage, identities, true)?;
        fs::rename(&stage, out).map_err(io)?;
        Ok((n, locked))
    })();
    if res.is_err() {
        let _ = fs::remove_dir_all(&stage);
    }
    let (n, locked) = res?;
    Ok((v.n, n, locked))
}

/// Write version `version_n` (default: tip) as a standalone Tome `.sg1` at `out`, which any
/// sigil opens without the Codex. Never overwrites `out`. Refused for a sealed vault.
pub fn export(path: &Path, version_n: Option<u32>, out: &Path) -> Result<ExportReport> {
    let c = load(path)?;
    if c.sealed {
        return Err(err(
            "vault export is not available for a shared-file vault with readers yet",
        ));
    }
    let v = version(&c, version_n)?.clone();
    if out.exists() {
        return Err(err(format!(
            "{} already exists; nothing was written",
            shown(out)
        )));
    }
    check_limits_upto(&c, v.n, "; nothing was written", &[])?;
    let stage = stage_beside(out, "sigil-export");
    let part = crate::folder::scratch_beside(out, "part");
    let res = (|| -> Result<()> {
        build_tree(&c, &v, &stage, &[], false)?;
        crate::folder::inscribe_dir_to(
            &stage,
            &part,
            Mode::Reflection,
            None,
            "",
            &[],
            crate::DEFAULT_CHUNK,
            &[],
            &[],
        )?;
        place_new(&part, out)
    })();
    let _ = fs::remove_dir_all(&stage);
    if res.is_err() {
        let _ = fs::remove_file(&part);
    }
    res?;
    Ok(ExportReport {
        version: v.n,
        size: v.size,
        out: out.to_path_buf(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A changed build lets a writer limited to `photos` sign a version that changes
    /// another file: every reader refuses it before writing anything, with no key needed.
    #[test]
    fn forged_version_by_a_limited_writer_is_refused_on_read() {
        use crate::vault::{access_change, access_start, AccessChange, SKIP_LIMIT_CHECK};
        let d = crate::test_tmp::scratch("shared-limits-forged");
        let live = d.join("team");
        fs::create_dir_all(live.join("photos")).unwrap();
        fs::create_dir_all(live.join("docs")).unwrap();
        fs::write(live.join("photos/a.jpg"), b"a").unwrap();
        fs::write(live.join("docs/plan.md"), b"plan").unwrap();
        let alice = Identity::generate().unwrap();
        let bob = Identity::generate().unwrap();
        track(&live).unwrap();
        access_start(&live, &alice).unwrap();
        access_change(
            &live,
            &alice,
            &[AccessChange::LimitWriter("photos".into(), bob.public())],
        )
        .unwrap();
        fs::write(live.join("photos/a.jpg"), b"a2").unwrap();
        assert_eq!(commit_signed(&live, false, Some(&bob)).unwrap().version, 2);
        fs::write(live.join("docs/plan.md"), b"evil").unwrap();
        let e = commit_signed(&live, false, Some(&bob))
            .unwrap_err()
            .to_string();
        assert!(e.contains("outside your paths"), "{e}");
        SKIP_LIMIT_CHECK.with(|c| c.set(true));
        let n = commit_signed(&live, false, Some(&bob)).unwrap().version;
        SKIP_LIMIT_CHECK.with(|c| c.set(false));
        assert_eq!(n, 3);
        let codex = d.join("team.sigil");
        let before = fs::read(codex.join(CHART_FILE)).unwrap();
        let out = d.join("v3.sg1");
        for e in [
            restore(&live, Some(3), true).unwrap_err(),
            export(&live, Some(3), &out).unwrap_err(),
            check_limits(&live, crate::vault::LimitScope::All, "", &[]).unwrap_err(),
        ] {
            let e = e.to_string();
            assert!(
                e.contains(
                    "v3 was saved by a writer limited to paths but docs/plan.md was changed"
                ),
                "{e}"
            );
        }
        assert!(!out.exists());
        assert_eq!(fs::read(live.join("docs/plan.md")).unwrap(), b"evil");
        assert_eq!(fs::read(codex.join(CHART_FILE)).unwrap(), before);
        // Versions before the forged one still read.
        restore(&live, Some(2), true).unwrap();
        assert_eq!(fs::read(live.join("docs/plan.md")).unwrap(), b"plan");
    }

    #[test]
    fn escape_round_trips() {
        for s in ["a b", "100%", "x\ny", "r\rz", "%0A literal"] {
            assert_eq!(unescape(&escape(s)).unwrap(), s);
        }
        assert!(unescape("%zz").is_err());
    }

    #[test]
    fn list_refuses_hostile_paths_and_duplicates() {
        let d = "0".repeat(64);
        for bad in ["../x", "/etc/passwd", "a/./b", "a/../b", ""] {
            let t = format!("{LIST_MAGIC}\nF {d} 1 644 0 0 {}\n", escape(bad));
            assert!(parse_list(&t).is_err(), "{bad:?}");
        }
        let t = format!("{LIST_MAGIC}\nF {d} 1 644 0 0 a\nF {d} 1 644 0 0 a\n");
        assert!(parse_list(&t).is_err(), "duplicate");
        let long = "a".repeat(MAX_PATH_BYTES + 1);
        let t = format!("{LIST_MAGIC}\nF {d} 1 644 0 0 {long}\n");
        assert!(parse_list(&t).is_err(), "too long");
        let t = format!("{LIST_MAGIC}\nF {d} 1 644 0 0 ok name.txt\n");
        assert_eq!(parse_list(&t).unwrap().entries.len(), 1);
    }

    #[test]
    fn chart_refuses_malformed_and_round_trips() {
        let p = Path::new("/x");
        assert!(parse_chart("nope\n", p, p).is_err());
        assert!(
            parse_chart(&format!("{CHART_MAGIC}\ntip=1\n"), p, p).is_err(),
            "tip not listed"
        );
        let c = SharedChart {
            live: p.into(),
            dir: p.into(),
            tip: 2,
            versions: (1..=2)
                .map(|n| SharedVersion {
                    n,
                    time: 5,
                    tree: [n as u8; 32],
                    modes: [7; 32],
                    size: 10,
                    files: 1,
                    list: [9; 32],
                })
                .collect(),
            access: None,
            sealed: false,
            recipients: Vec::new(),
            write_rights_off: false,
        };
        let back = parse_chart(&render_chart(&c), p, p).unwrap();
        assert_eq!(back.versions, c.versions);
        assert_eq!(back.tip, 2);
        let dup = format!(
            "{}v 1 5 {} {} 10 1 {}\n",
            render_chart(&c),
            "00".repeat(32),
            "00".repeat(32),
            "00".repeat(32)
        );
        assert!(parse_chart(&dup, p, p).is_err(), "duplicate version");
        assert!(parse_chart(&format!("{}garbage\n", render_chart(&c)), p, p).is_err());
        assert!(
            parse_chart(&format!("{}future-key=1\n", render_chart(&c)), p, p).is_ok(),
            "additive key"
        );
    }

    #[test]
    fn extra_repair_adds_one_piece_and_still_opens() {
        let data: Vec<u8> = (0..300_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let opts = crate::privacy::SealOpts {
            extra_repair: 1,
            ..Default::default()
        };
        let one = crate::seal_kn_to_opts(
            &data,
            Mode::Reflection,
            None,
            "",
            false,
            "",
            &[],
            None,
            crate::DEFAULT_PIECE,
            &[],
            &opts,
        )
        .unwrap();
        let plain = crate::seal(&data, Mode::Reflection, None, "", false).unwrap();
        let h1 = crate::header::read_header(&one[..crate::header::HEADER_SIZE]).unwrap();
        let h0 = crate::header::read_header(&plain[..crate::header::HEADER_SIZE]).unwrap();
        assert_eq!((h0.k, h0.n), (12, 16));
        assert_eq!((h1.k, h1.n), (12, 17));
        assert_eq!(crate::unseal(&one, None).unwrap(), data);
    }

    fn put_file(
        tag: &str,
        name: &str,
        data: &[u8],
    ) -> (crate::test_tmp::Scratch, std::path::PathBuf) {
        let d = crate::test_tmp::scratch(tag);
        let live = d.join("box");
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join(name), data).unwrap();
        (d, live)
    }

    /// One-byte and all-zero inputs are real files, not "blank". They round-trip.
    #[test]
    fn sealed_edge_bytes_round_trip() {
        use crate::edge_inputs::{self as edge, Fill};
        let cases = [
            ("z0", edge::bytes(Fill::Zeros, 0, 1)),
            ("z1", edge::bytes(Fill::Zeros, 1, 1)),
            ("ff1", edge::bytes(Fill::Same, 1, 1)),
            ("r15", edge::bytes(Fill::Random, 15, 2)),
            ("r16", edge::bytes(Fill::Random, 16, 3)),
            ("r17", edge::bytes(Fill::Random, 17, 4)),
            ("alt32", edge::bytes(Fill::Alternating, 32, 5)),
            ("z64", edge::bytes(Fill::Zeros, 64, 6)),
        ];
        for (tag, data) in cases {
            let (_d, live) = put_file(&format!("sealed-edge-{tag}"), "f.bin", &data);
            let id = Identity::generate().unwrap();
            track_with(&live, &[id.public()]).unwrap();
            let out = live.parent().unwrap().join(format!("out-{tag}"));
            let (_v, n, locked) =
                restore_mine(&live, None, std::slice::from_ref(&id), &out).unwrap();
            assert!(locked.is_empty(), "{tag}");
            assert_eq!(n, 1, "{tag}");
            assert_eq!(fs::read(out.join("f.bin")).unwrap(), data, "{tag}");
            // A key in no reader set writes nothing.
            let other = Identity::generate().unwrap();
            let miss = live.parent().unwrap().join(format!("miss-{tag}"));
            assert!(restore_mine(&live, None, std::slice::from_ref(&other), &miss).is_err());
            assert!(!miss.exists(), "{tag}");
        }
    }

    #[test]
    fn sealed_damage_uses_edge_helpers_and_fails_closed() {
        use crate::edge_inputs::{self as edge, Fill};
        let data = edge::bytes(Fill::Random, 256, 9);
        let (d, live) = put_file("sealed-damage", "f.bin", &data);
        let id = Identity::generate().unwrap();
        track_with(&live, &[id.public()]).unwrap();
        let item = item_files_under(&d.join("box.sigil"))[0].clone();
        let raw = fs::read(&item).unwrap();
        let flipped = edge::flip_body_bits(&raw, &[0], 3);
        fs::write(&item, &flipped).unwrap();
        let _ = restore_keys(&live, None, true, std::slice::from_ref(&id));
        assert_eq!(fs::read(live.join("f.bin")).unwrap(), data, "bit flip");
        fs::write(&item, &raw[..raw.len() / 2]).unwrap();
        let _ = restore_keys(&live, None, true, std::slice::from_ref(&id));
        assert_eq!(
            fs::read(live.join("f.bin")).unwrap(),
            data,
            "truncated item"
        );
        // List marker: flipping the first byte must not yield different bytes.
        let list = d.join("box.sigil/lists/v1.sg1");
        let mut list_bytes = fs::read(&list).unwrap();
        list_bytes[0] ^= 0xff;
        fs::write(&list, &list_bytes).unwrap();
        let _ = restore_keys(&live, None, true, std::slice::from_ref(&id));
        assert_eq!(fs::read(live.join("f.bin")).unwrap(), data, "list marker");
    }

    #[test]
    fn container2_names_match_sha256_sealed_names_do_not() {
        use crate::edge_inputs::{self as edge, Fill};
        let data = edge::bytes(Fill::Counting, 40, 11);
        let digest = crate::sha256(&data);
        let (_d2, live2) = put_file("diff-c2", "f.bin", &data);
        track(&live2).unwrap();
        let names2 = item_files_under(&_d2.join("box.sigil"));
        assert_eq!(names2.len(), 1);
        assert_eq!(
            names2[0].file_stem().unwrap().to_str().unwrap(),
            hex32(&digest),
            "container 2 item name is the content hash"
        );
        let tree = crate::vault::tree_digest(&live2).unwrap().0;
        let id = Identity::generate().unwrap();
        let (_d3, live3) = put_file("diff-c3", "f.bin", &data);
        track_with(&live3, &[id.public()]).unwrap();
        let names3 = item_files_under(&_d3.join("box.sigil"));
        let stem = names3[0].file_stem().unwrap().to_str().unwrap().to_string();
        assert_ne!(stem, hex32(&digest));
        assert_ne!(stem, hex32(&tree));
        let raw = fs::read(&names3[0]).unwrap();
        let (h, ..) = crate::verify(&raw).unwrap();
        assert_ne!(h.digest, digest);
        assert_ne!(h.digest, tree);
        let shared = fs::read_to_string(_d3.join("box.sigil/SHARED")).unwrap();
        assert!(!shared.contains(&hex32(&digest)));
        assert!(!shared.contains(&hex32(&tree)));
        let out = _d3.join("back");
        restore_mine(&live3, None, std::slice::from_ref(&id), &out).unwrap();
        assert_eq!(fs::read(out.join("f.bin")).unwrap(), data);
        // Same bytes through container 2.
        let back2 = _d2.join("back");
        restore(&live2, None, true).unwrap();
        assert_eq!(fs::read(live2.join("f.bin")).unwrap(), data);
        let _ = back2;
    }

    #[test]
    fn sealed_chart_without_readers_is_refused() {
        let (d, live) = put_file("sealed-noto", "f.bin", b"x");
        track_with(&live, &[Identity::generate().unwrap().public()]).unwrap();
        let chart = d.join("box.sigil/SHARED");
        let text = fs::read_to_string(&chart).unwrap();
        let stripped: String = text
            .lines()
            .filter(|l| !l.starts_with("to="))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        fs::write(&chart, stripped).unwrap();
        let e = load(&live).unwrap_err().to_string();
        assert!(e.contains("to="), "{e}");
    }

    #[test]
    fn unknown_container_version_is_refused() {
        let (_d, live) = put_file("sealed-v4", "f.bin", b"x");
        track(&live).unwrap();
        let c = live.parent().unwrap().join("box.sigil/CONTAINER");
        let text = fs::read_to_string(&c)
            .unwrap()
            .replace("sigil-container=2", "sigil-container=4");
        fs::write(&c, text).unwrap();
        let e = reject_unknown(&live).unwrap_err().to_string();
        assert!(e.contains("newer") && e.contains("upgrade sigil"), "{e}");
        let before = fs::read(live.join("f.bin")).unwrap();
        assert!(restore(&live, None, true).is_err());
        assert_eq!(fs::read(live.join("f.bin")).unwrap(), before);
    }

    fn leftover_track_stage(parent: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for e in fs::read_dir(parent).unwrap() {
            let p = e.unwrap().path();
            let name = p.file_name().unwrap().to_string_lossy();
            if name.starts_with(".box.sigil.") {
                out.push(p);
            }
        }
        out
    }

    /// Drop only a whole `write-rights=off` line. A longer unknown key that ends with
    /// those bytes must stay intact.
    #[test]
    fn clear_write_rights_off_drops_only_the_whole_line() {
        let d = crate::test_tmp::scratch("clear-wr");
        let dir = d.join("box.sigil");
        fs::create_dir_all(&dir).unwrap();
        let digest = "00".repeat(32);
        // The unknown line sits immediately before a kept line, then the real opt-out.
        // A substring replace of `write-rights=off\n` would eat the tail of the unknown
        // line and splice `keep-me=1` onto `x-`.
        let text = format!(
            "{CHART_MAGIC}\ntip=1\nx-write-rights=off\nkeep-me=1\nwrite-rights=off\nv 1 5 {digest} {digest} 1 1 {digest}\n"
        );
        fs::write(dir.join(CHART_FILE), &text).unwrap();
        clear_write_rights_off(&dir).unwrap();
        let got = fs::read_to_string(dir.join(CHART_FILE)).unwrap();
        assert!(
            got.lines().any(|l| l == "x-write-rights=off"),
            "unknown line was spliced: {got:?}"
        );
        assert!(
            got.lines().any(|l| l == "keep-me=1"),
            "next line was spliced: {got:?}"
        );
        assert!(
            !got.lines().any(|l| l == "write-rights=off"),
            "opt-out line remained: {got:?}"
        );
        parse_chart(&got, Path::new("/x"), &dir).unwrap();
    }

    /// Chart `write-rights=` edge values: empty chart, one byte, empty value, wrong case.
    #[test]
    fn write_rights_line_edge_inputs() {
        let p = Path::new("/x");
        assert!(parse_chart("", p, p).is_err());
        assert!(parse_chart("x", p, p).is_err());
        let digest = "11".repeat(32);
        let base = format!("{CHART_MAGIC}\ntip=1\nv 1 5 {digest} {digest} 1 1 {digest}\n");
        assert!(parse_chart(&base, p, p).is_ok());
        for bad in [
            "write-rights=",
            "write-rights=OFF",
            "write-rights=on",
            "write-rights=off ",
            "write-rights=Off",
        ] {
            let t = format!("{CHART_MAGIC}\ntip=1\n{bad}\nv 1 5 {digest} {digest} 1 1 {digest}\n");
            let e = parse_chart(&t, p, p).unwrap_err().to_string();
            assert!(e.contains("bad write-rights="), "{bad:?}: {e}");
        }
        let off = format!(
            "{CHART_MAGIC}\ntip=1\nwrite-rights=off\nv 1 5 {digest} {digest} 1 1 {digest}\n"
        );
        assert!(parse_chart(&off, p, p).unwrap().write_rights_off);
        // A 1-byte body is not a chart. All-zero and tiny inputs fail closed.
        assert!(parse_chart("\0", p, p).is_err());
        assert!(parse_chart(&"0".repeat(16), p, p).is_err());
    }

    /// Signing failure after the scratch Codex exists leaves no `box.sigil` and no stage.
    #[test]
    fn signing_failure_leaves_no_codex_or_stage() {
        let (_d, live) = put_file("sign-fail", "f.bin", b"x");
        let id = Identity::generate().unwrap();
        FAIL_START_RIGHTS.with(|c| c.set(true));
        let e = track_with_rights(&live, &[id.public()], &id)
            .unwrap_err()
            .to_string();
        FAIL_START_RIGHTS.with(|c| c.set(false));
        assert!(e.contains("signing failed"), "{e}");
        let parent = live.parent().unwrap();
        assert!(!parent.join("box.sigil").exists(), "{e}");
        assert!(
            leftover_track_stage(parent).is_empty(),
            "stage left: {:?}",
            leftover_track_stage(parent)
        );
        assert_eq!(fs::read(live.join("f.bin")).unwrap(), b"x");
    }

    /// ACCESS plus a leftover opt-out line: ACCESS is enforced and the off flag is clear.
    #[test]
    fn load_treats_access_as_authoritative_when_opt_out_line_remains() {
        let (d, live) = put_file("both-present-unit", "f.bin", b"x");
        let id = Identity::generate().unwrap();
        track_with_rights(&live, &[id.public()], &id).unwrap();
        let chart = d.join("box.sigil/SHARED");
        let mut text = fs::read_to_string(&chart).unwrap();
        let at = text.find("to=").expect("to=");
        let line_end = text[at..].find('\n').unwrap() + at + 1;
        text.insert_str(line_end, "write-rights=off\n");
        fs::write(&chart, text).unwrap();
        let c = load(&live).unwrap();
        assert!(c.access.is_some());
        assert!(!c.write_rights_off);
        status_keys(&live, std::slice::from_ref(&id)).unwrap();
    }

    /// A sealed vault with neither ACCESS nor `write-rights=off` is refused.
    #[test]
    fn sealed_neither_marker_is_refused() {
        let (d, live) = put_file("neither-marker", "f.bin", b"x");
        let id = Identity::generate().unwrap();
        track_with_rights(&live, &[id.public()], &id).unwrap();
        fs::remove_file(d.join("box.sigil/ACCESS")).unwrap();
        let e = load(&live).unwrap_err().to_string();
        assert!(
            e.contains("no ACCESS list") && e.contains("--no-write-rights"),
            "{e}"
        );
    }

    fn item_files_under(codex: &Path) -> Vec<PathBuf> {
        let mut v = Vec::new();
        fn walk(d: &Path, out: &mut Vec<PathBuf>) {
            let Ok(rd) = fs::read_dir(d) else { return };
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p.extension().and_then(|s| s.to_str()) == Some("sg1") {
                    out.push(p);
                }
            }
        }
        walk(&codex.join("items"), &mut v);
        v.sort();
        v
    }

    fn list_text(path: &std::path::Path, id: &Identity) -> String {
        let raw = fs::read(path).unwrap();
        let plain = crate::unseal_ex_keys(&raw, None, &[], std::slice::from_ref(id)).unwrap();
        String::from_utf8(plain).unwrap()
    }

    fn codex_bytes(root: &std::path::Path) -> u64 {
        fn walk(d: &std::path::Path, n: &mut u64) {
            let Ok(rd) = fs::read_dir(d) else { return };
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk(&p, n);
                } else if let Ok(m) = fs::metadata(&p) {
                    *n += m.len();
                }
            }
        }
        let mut n = 0;
        walk(root, &mut n);
        n
    }

    /// `key=` is decoded straight into a fixed buffer. A short, long or non-hex value
    /// is an error, never a panic, and the error names the field.
    #[test]
    fn sealed_list_rejects_bad_key_without_panic() {
        let good = "ab".repeat(32);
        let head = format!("{LIST_MAGIC_V2}\nkey={{}}\ntree={good}\nmodes={good}\n");
        for bad in [
            "",
            "a",
            "aa",
            "zz",
            &"gg".repeat(32),
            &"ab".repeat(31),
            &"ab".repeat(33),
        ] {
            let text = head.replace("{}", bad);
            match parse_list(&text) {
                Err(e) => {
                    let err = e.to_string();
                    assert!(err.contains("bad key="), "{bad}: {err}");
                }
                Ok(_) => panic!("{bad} was accepted"),
            }
        }
        let ok = head.replace("{}", &good);
        assert!(parse_list(&ok).is_ok(), "64 hex digits is a key");
        // 32 zero bytes is a real key. It is all one byte, and it is not rejected.
        let zeros = "00".repeat(32);
        match parse_list(&head.replace("{}", &zeros)) {
            Ok(v) => assert!(v.key.as_ref().is_some_and(|k| k.iter().all(|b| *b == 0))),
            Err(e) => panic!("all-zero key: {e}"),
        }
        // A round-1 list has no epoch line: that is epoch 0. A canonical epoch=0 is
        // accepted. A non-canonical number is refused.
        let with_epoch = format!("{ok}epoch=0\n");
        let parsed = match parse_list(&with_epoch) {
            Ok(v) => v,
            Err(e) => panic!("epoch=0: {e}"),
        };
        assert_eq!(parsed.epoch, 0);
        let bare = match parse_list(&ok) {
            Ok(v) => v,
            Err(e) => panic!("no epoch line: {e}"),
        };
        assert_eq!(bare.epoch, 0);
        for bad in ["", "-1", "+1", "01", "1.0", "x"] {
            let text = format!("{ok}epoch={bad}\n");
            assert!(parse_list(&text).is_err(), "epoch={bad}");
        }
    }

    /// Default restore names the first locked file and, when more are locked, how many.
    #[test]
    fn default_restore_locked_message_omits_zero_more() {
        let d = crate::test_tmp::scratch("locked-msg");
        let live = d.join("box");
        fs::create_dir_all(live.join("photos")).unwrap();
        fs::write(live.join("photos/a.txt"), b"photo").unwrap();
        fs::write(live.join("readme.txt"), b"hello").unwrap();
        let admin = Identity::generate().unwrap();
        let bob = Identity::generate().unwrap();
        track_with(&live, &[admin.public()]).unwrap();
        crate::vault::access_start(&live, &admin).unwrap();
        crate::vault::access_change(
            &live,
            &admin,
            &[crate::vault::AccessChange::AddReader(
                "photos".into(),
                bob.public(),
            )],
        )
        .unwrap();
        commit_signed(&live, true, Some(&admin)).unwrap();
        let before = fs::read(live.join("readme.txt")).unwrap();
        let e = restore_keys(&live, None, true, std::slice::from_ref(&bob))
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("locked: readme.txt (no key for this file); nothing was written"),
            "{e}"
        );
        assert!(!e.contains("more"), "{e}");
        assert_eq!(fs::read(live.join("readme.txt")).unwrap(), before);
        fs::create_dir_all(live.join("docs")).unwrap();
        fs::write(live.join("docs/n.txt"), b"note").unwrap();
        commit_signed(&live, false, Some(&admin)).unwrap();
        let e = restore_keys(&live, None, true, std::slice::from_ref(&bob))
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("(no key for this file) and 1 more; nothing was written"),
            "{e}"
        );
        assert_eq!(fs::read(live.join("readme.txt")).unwrap(), before);
    }

    /// One signed removal draws a new name key. The old key cannot name the new items,
    /// and the files whose readers did not change are stored again. Old items stay.
    #[test]
    fn name_key_rotates_on_signed_remove() {
        let d = crate::test_tmp::scratch("rotate-remove");
        let live = d.join("box");
        fs::create_dir_all(live.join("photos")).unwrap();
        fs::write(live.join("photos/a.txt"), b"photo-a").unwrap();
        fs::write(live.join("readme.txt"), b"hello").unwrap();
        let admin = Identity::generate().unwrap();
        let bob = Identity::generate().unwrap();
        track_with(&live, &[admin.public()]).unwrap();
        crate::vault::access_start(&live, &admin).unwrap();
        crate::vault::access_change(
            &live,
            &admin,
            &[crate::vault::AccessChange::AddReader(
                "photos".into(),
                bob.public(),
            )],
        )
        .unwrap();
        commit_signed(&live, true, Some(&admin)).unwrap();
        let codex = d.join("box.sigil");
        let v2 = list_text(&codex.join("lists/v2.sg1"), &admin);
        let key_v2 = name_key_line(&v2);
        let readme_v2 = item_of(&v2, "readme.txt");
        let bytes_before = codex_bytes(&codex);
        let items_before = item_files_under(&codex);
        crate::vault::access_change(
            &live,
            &admin,
            &[crate::vault::AccessChange::RemoveReader(
                "photos".into(),
                bob.public(),
            )],
        )
        .unwrap();
        let t0 = std::time::Instant::now();
        commit_signed(&live, true, Some(&admin)).unwrap();
        let dt = t0.elapsed();
        let bytes_after = codex_bytes(&codex);
        let v3 = list_text(&codex.join("lists/v3.sg1"), &admin);
        let key_v3 = name_key_line(&v3);
        assert!(key_v2 != key_v3, "name key was not rotated");
        assert!(
            v3.contains("\nepoch=1\n") || v3.starts_with("epoch=1\n"),
            "new list epoch: {v3}"
        );
        let raw3 = fs::read(codex.join("lists/v3.sg1")).unwrap();
        assert!(
            crate::unseal_ex_keys(&raw3, None, &[], std::slice::from_ref(&bob)).is_err(),
            "removed reader opened the new list"
        );
        let raw2 = fs::read(codex.join("lists/v2.sg1")).unwrap();
        assert!(crate::unseal_ex_keys(&raw2, None, &[], std::slice::from_ref(&bob)).is_ok());
        let readme_v3 = item_of(&v3, "readme.txt");
        assert_ne!(
            readme_v2, readme_v3,
            "a file whose readers did not change kept its item name"
        );
        for p in &items_before {
            assert!(p.exists(), "old item was removed: {}", p.display());
        }
        let c = load(&live).unwrap();
        let (list, _) = read_list_checked(
            &c,
            version(&c, Some(3)).unwrap(),
            std::slice::from_ref(&admin),
        )
        .unwrap();
        for e in &list.entries {
            if let Entry::File {
                rel, digest, item, ..
            } = e
            {
                let readers = readers_for_file(&c, rel);
                let old = item_name(&key_v2, &readers, digest).unwrap();
                assert_ne!(Some(old), *item, "{rel} still named by the old key");
                let new = item_name(&key_v3, &readers, digest).unwrap();
                assert_eq!(Some(new), *item, "{rel}");
            }
        }
        let out_old = d.join("old");
        let (_v, n, locked) =
            restore_mine(&live, Some(2), std::slice::from_ref(&admin), &out_old).unwrap();
        assert!(locked.is_empty());
        assert_eq!(n, 2);
        assert_eq!(fs::read(out_old.join("readme.txt")).unwrap(), b"hello");
        assert_eq!(fs::read(out_old.join("photos/a.txt")).unwrap(), b"photo-a");
        let out_new = d.join("new");
        let (_v, n, locked) =
            restore_mine(&live, Some(3), std::slice::from_ref(&admin), &out_new).unwrap();
        assert!(locked.is_empty());
        assert_eq!(n, 2);
        assert_eq!(fs::read(out_new.join("readme.txt")).unwrap(), b"hello");
        eprintln!(
            "rotating commit: {:?}  codex bytes {bytes_before} -> {bytes_after}",
            dt
        );
        assert!(
            bytes_after > bytes_before,
            "re-store did not grow the Codex"
        );
    }

    /// Two commits with no reader removal keep the name key and do not store items again.
    #[test]
    fn plain_commits_keep_the_name_key() {
        let d = crate::test_tmp::scratch("plain-key");
        let live = d.join("box");
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join("a.txt"), b"one").unwrap();
        fs::write(live.join("b.txt"), b"two").unwrap();
        let admin = Identity::generate().unwrap();
        track_with(&live, &[admin.public()]).unwrap();
        crate::vault::access_start(&live, &admin).unwrap();
        let codex = d.join("box.sigil");
        let items = item_files_under(&codex);
        let snap: Vec<Vec<u8>> = items.iter().map(|p| fs::read(p).unwrap()).collect();
        let k1 = name_key_line(&list_text(&codex.join("lists/v1.sg1"), &admin));
        commit_signed(&live, true, Some(&admin)).unwrap();
        let k2 = name_key_line(&list_text(&codex.join("lists/v2.sg1"), &admin));
        assert_eq!(k1, k2, "plain commit rotated the name key");
        commit_signed(&live, true, Some(&admin)).unwrap();
        let k3 = name_key_line(&list_text(&codex.join("lists/v3.sg1"), &admin));
        assert_eq!(k1, k3, "second plain commit rotated the name key");
        let after = item_files_under(&codex);
        assert_eq!(after.len(), snap.len(), "plain commits stored items again");
        for (p, bytes) in after.iter().zip(snap) {
            assert_eq!(fs::read(p).unwrap(), bytes, "{}", p.display());
        }
    }

    /// A list resealed with a different epoch, and a SHARED line updated to match that
    /// plaintext, is still refused: the signed file hash does not move.
    #[test]
    fn forged_epoch_list_and_chart_are_refused() {
        let (d, live) = put_file("forged-epoch", "f.bin", b"epoch");
        let admin = Identity::generate().unwrap();
        track_with(&live, &[admin.public()]).unwrap();
        crate::vault::access_start(&live, &admin).unwrap();
        let codex = d.join("box.sigil");
        let list_path = codex.join("lists/v1.sg1");
        let mut text = list_text(&list_path, &admin);
        if let Some(at) = text.find("epoch=") {
            let end = text[at..].find('\n').unwrap() + at;
            text.replace_range(at..end, "epoch=9");
        } else {
            text.push_str("epoch=9\n");
        }
        let sealed = crate::seal_kn_to(
            text.as_bytes(),
            Mode::Reflection,
            None,
            "v1",
            false,
            "",
            &[],
            None,
            crate::DEFAULT_PIECE,
            &[admin.public()],
        )
        .unwrap();
        fs::write(&list_path, &sealed).unwrap();
        let digest = hex32(&sha256(text.as_bytes()));
        let chart_path = codex.join(CHART_FILE);
        let chart = fs::read_to_string(&chart_path).unwrap();
        let mut out = String::new();
        for line in chart.lines() {
            if let Some(rest) = line.strip_prefix("v ") {
                let mut f: Vec<&str> = rest.split(' ').collect();
                assert_eq!(f.len(), 7);
                f[6] = &digest;
                out.push_str("v ");
                out.push_str(&f.join(" "));
            } else {
                out.push_str(line);
            }
            out.push('\n');
        }
        fs::write(&chart_path, &out).unwrap();
        let live_before = fs::read(live.join("f.bin")).unwrap();
        assert!(versions(&live).is_err(), "versions accepted a forged list");
        assert!(status_keys(&live, std::slice::from_ref(&admin)).is_err());
        assert!(restore_keys(&live, None, true, std::slice::from_ref(&admin)).is_err());
        assert_eq!(fs::read(live.join("f.bin")).unwrap(), live_before);
    }

    fn name_key_line(text: &str) -> [u8; 32] {
        let line = text.lines().find(|l| l.starts_with("key=")).unwrap();
        let mut k = [0u8; 32];
        hex::decode_to_slice(&line[4..], &mut k).unwrap();
        k
    }

    fn item_of(text: &str, rel: &str) -> String {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("F ") {
                let f: Vec<&str> = rest.splitn(7, ' ').collect();
                if f.len() == 7 && f[6] == rel {
                    return f[1].to_string();
                }
            }
        }
        panic!("no item for {rel}");
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(24))]
        #[test]
        fn sealed_key_line_never_panics(
            s in proptest::string::string_regex("[ -~]{0,80}").unwrap()
        ) {
            let good = "00".repeat(32);
            let text = format!("{LIST_MAGIC_V2}\nkey={s}\ntree={good}\nmodes={good}\n");
            let parsed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| parse_list(&text)));
            let parsed = parsed.expect("parser panicked on key=");
            let hex_ok = s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
            assert_eq!(parsed.is_ok(), hex_ok, "{s:?}");
        }
    }
}

#[cfg(test)]
proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(6))]
    #[test]
    fn sealed_proptest_round_trip(
        data in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..48usize)
    ) {
        let d = crate::test_tmp::scratch("sealed-prop");
        let live = d.join("box");
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join("f.bin"), &data).unwrap();
        let id = crate::keys::Identity::generate().unwrap();
        crate::shared::track_with(&live, &[id.public()]).unwrap();
        let out = d.join("out");
        crate::shared::restore_mine(&live, None, std::slice::from_ref(&id), &out).unwrap();
        assert_eq!(fs::read(out.join("f.bin")).unwrap(), data);
    }
}
