//! Shared-file vault: an opt-in folder-vault Codex layout that stores each distinct
//! file content once, however many versions use it.
//!
//! ```text
//! photos/                       the live folder (unchanged)
//! photos.sigil/                 shared-file vault Codex
//!   CONTAINER                   sigil-container=2, kind=vault, layout=shared
//!   SHARED                      version chart (text, below)
//!   lists/v1.sg1 v2.sg1 …       one sealed file list per version
//!   items/ab/<sha256>.sg1       each distinct file content, sealed once
//! ```
//!
//! * Every item and list is an ordinary `.sg1` seal: any sigil opens one on its own.
//! * Items carry one extra repair piece (Reflection 12 of 17 instead of 12 of 16),
//!   because one item can be needed by many versions.
//! * The manifest says layout 2, so a sigil that does not know this layout refuses the
//!   Codex ("upgrade sigil") instead of misreading it. There is no `CHART`, so no
//!   default-layout code path treats it as an ordinary vault.
//! * Reads are checked end to end: each item's bytes must hash to the fingerprint the
//!   list names, and the rebuilt folder must match the version's tree true-name before
//!   anything is written to the live folder or an export.
//! * Everything read from the Codex is bounded (bytes, counts, path length) and refused
//!   when a bound is crossed (fail closed). Symbolic links inside the Codex are refused.
//! * Write rights (`sigil vault access`) work as in the default layout: the same signed
//!   `ACCESS` list sits beside `SHARED`, each version entry signs the `SHARED` line and the
//!   SHA-256 of `lists/vN.sg1`, and every load checks the chart against it. No file of the
//!   layout changes; a vault without `ACCESS` reads and writes exactly as before.
//!
//! See `docs/SHARED-VAULT.md`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::details::FileDetail;
use crate::keys::Identity;
use crate::vault::{
    Chart, ChartKind, CommitReport, Drift, RestoreReport, RetentionPolicy, StatusReport,
    TrackReport, VersionEntry,
};
use crate::{hex32, sha256, sha256_path, Mode, Result};

/// `layout=` value in `CONTAINER` for this layout.
pub const LAYOUT: &str = "shared";
/// Manifest version that marks the shared-file layout (older sigil refuses it).
pub const CONTAINER_VERSION: u32 = 2;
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
const TREE_MAGIC: &str = "sigil-tree=1";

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
}

/// One entry of a version list.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Entry {
    File {
        rel: String,
        digest: [u8; 32],
        size: u64,
        detail: FileDetail,
    },
    Folder {
        rel: String,
        detail: FileDetail,
    },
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

/// True when `dir` holds a shared-file vault manifest.
pub fn is_shared_codex(dir: &Path) -> bool {
    let Ok(raw) = read_capped(
        &dir.join(crate::container::CONTAINER_FILE),
        MAX_MANIFEST_BYTES,
    ) else {
        return false;
    };
    let Ok(text) = String::from_utf8(raw) else {
        return false;
    };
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
    version == Some(CONTAINER_VERSION)
        && kind.as_deref() == Some("vault")
        && layout.as_deref() == Some(LAYOUT)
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
pub fn refuse_if_shared(path: &Path, what: &str) -> Result<()> {
    if detect(path).is_some() {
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

// ---------------------------------------------------------------- chart

fn parse_hex32(s: &str) -> Result<[u8; 32]> {
    let v = hex::decode(s).map_err(|_| err("SHARED chart: bad digest"))?;
    v.try_into()
        .map_err(|_| err("SHARED chart: bad digest length"))
}

fn render_chart(c: &SharedChart) -> String {
    let mut s = format!("{CHART_MAGIC}\ntip={}\n", c.tip);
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
    })
}

/// Load the chart of the shared-file vault at `path` (live folder or Codex).
pub fn load(path: &Path) -> Result<SharedChart> {
    let (live, dir) =
        detect(path).ok_or_else(|| err(format!("{} is not a shared-file vault", shown(path))))?;
    load_at(&live, &dir)
}

fn load_at(live: &Path, dir: &Path) -> Result<SharedChart> {
    let raw = read_capped(&dir.join(CHART_FILE), MAX_CHART_BYTES)?;
    let text = String::from_utf8(raw).map_err(|_| err("SHARED chart is not UTF-8"))?;
    let mut c = parse_chart(&text, live, dir)?;
    c.access = signed_rights(&c).map_err(|e| err(format!("{}: {e}", shown(dir))))?;
    Ok(c)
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
fn read_list_checked(c: &SharedChart, v: &SharedVersion) -> Result<(Vec<Entry>, bool)> {
    read_list(&c.dir, v, signed_file(c, v.n)?)
}

/// Before version `n` is read: every version up to it signed by a writer limited to
/// paths, back to the last version by an unlimited writer, must change nothing outside
/// those paths compared with the version before it. Lists hold every file's fingerprint
/// and mode, so this needs no key and opens no file content.
fn check_limits_upto(c: &SharedChart, n: u32, then: &str) -> Result<()> {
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
        Ok(held_of(&read_list_checked(c, v)?.0))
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
pub fn check_limits(path: &Path, scope: crate::vault::LimitScope, then: &str) -> Result<()> {
    let c = load(path)?;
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
        check_limits_upto(&c, n, then)?;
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
pub(crate) fn list_files_to_vouch(path: &Path) -> Result<Vec<(u32, [u8; 32])>> {
    let c = load(path)?;
    let mut out = Vec::with_capacity(c.versions.len());
    for v in &c.versions {
        read_list(&c.dir, v, None)?;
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
            to: crate::access::recipients_digest(&[]),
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

fn render_list(entries: &[Entry]) -> String {
    let mut s = format!("{LIST_MAGIC}\n");
    for e in entries {
        match e {
            Entry::File {
                rel,
                digest,
                size,
                detail,
            } => s.push_str(&format!(
                "F {} {size} {:o} {} {} {}\n",
                hex32(digest),
                detail.mode,
                detail.secs,
                detail.nanos,
                escape(rel)
            )),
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

fn parse_list(text: &str) -> Result<Vec<Entry>> {
    let mut lines = text.lines();
    if lines.next() != Some(LIST_MAGIC) {
        return Err(err("version list: missing sigil-shared-list=1"));
    }
    let bad = || err("version list: malformed line");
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
            let f: Vec<&str> = rest.splitn(6, ' ').collect();
            if f.len() != 6 {
                return Err(bad());
            }
            let d = hex::decode(f[0]).map_err(|_| bad())?;
            Entry::File {
                digest: d.try_into().map_err(|_| bad())?,
                size: f[1].parse::<u64>().map_err(|_| bad())?,
                detail: FileDetail {
                    mode: mode(f[2])?,
                    secs: secs(f[3])?,
                    nanos: nanos(f[4])?,
                },
                rel: unescape(f[5])?,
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
    Ok(out)
}

fn list_path(dir: &Path, n: u32) -> PathBuf {
    dir.join(LISTS_DIR).join(format!("v{n}.sg1"))
}

/// Open a sealed object. A torn or damaged one is mended in memory; the healed bytes are
/// returned so the caller can store them only after its own fingerprint check passes.
fn open_sealed(raw: Vec<u8>) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
    match crate::unseal_ex_keys(&raw, None, &[], &[]) {
        Ok(plain) if !crate::work::star_torn(&raw) => Ok((plain, None)),
        opened => match crate::pieces::mend_bytes(&raw) {
            Ok(healed) => {
                let plain = crate::unseal_ex_keys(&healed, None, &[], &[])?;
                Ok((plain, Some(healed)))
            }
            Err(e) => match opened {
                Ok(plain) => Ok((plain, None)),
                Err(_) => Err(e),
            },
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
) -> Result<(Vec<Entry>, bool)> {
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
        Some(h) => (crate::unseal_ex_keys(&h, None, &[], &[])?, Some(h)),
        None => open_sealed(raw)
            .map_err(|e| err(format!("version list for v{} cannot be opened: {e}", v.n)))?,
    };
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
    let text = String::from_utf8(plain).map_err(|_| err("version list is not UTF-8"))?;
    Ok((parse_list(&text)?, mended))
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

/// Cheap check that a stored item is in place for `digest`: a regular file within its
/// size bound whose header names the same fingerprint and length.
fn item_present(path: &Path, digest: &[u8; 32], size: u64) -> bool {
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
        Ok(h) => h.digest == *digest && h.orig_len == size,
        Err(_) => false,
    }
}

/// Seal the live file `src` as the item for `digest` (streaming; one extra repair piece).
/// Refuses when the file changed after it was fingerprinted.
fn seal_item(src: &Path, dest: &Path, digest: &[u8; 32], size: u64) -> Result<()> {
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
        &[],
        &opts,
    )?;
    let changed = || {
        err(format!(
            "{} changed while it was being saved; nothing was committed (commit again)",
            shown(src)
        ))
    };
    if len != size || !item_present(&part, digest, size) {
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
fn stream_item<W: Write>(
    dir: &Path,
    digest: &[u8; 32],
    size: u64,
    rel: &str,
    out: &mut W,
    scratch: &Path,
) -> Result<bool> {
    let p = item_path(dir, digest);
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
    match crate::unseal_file_classic_verified(&p, &mut w, None, &[], &[], scratch) {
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
fn fetch_item(dir: &Path, digest: &[u8; 32], size: u64, rel: &str) -> Result<(Vec<u8>, bool)> {
    let p = item_path(dir, digest);
    let raw = read_capped(&p, item_cap(size)).map_err(|e| {
        err(format!(
            "stored copy of {rel} is missing or unreadable ({e}); nothing was written"
        ))
    })?;
    let (plain, healed) = open_sealed(raw).map_err(|e| {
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
/// failure leaves nothing behind.
pub fn track(path: &Path) -> Result<TrackReport> {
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
        write_atomic(
            &stage.join(crate::container::CONTAINER_FILE),
            format!(
                "sigil-container={CONTAINER_VERSION}\nkind=vault\nname={name}\nlayout={LAYOUT}\n"
            )
            .as_bytes(),
        )?;
        let empty = SharedChart {
            live: live.clone(),
            dir: stage.clone(),
            tip: 0,
            versions: Vec::new(),
            access: None,
        };
        let r = commit_into(&live, &stage, empty, true, None)?;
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
    if let Some(tip) = chart.versions.iter().find(|v| v.n == chart.tip) {
        if tip.tree == tree && tip.modes == modes && !force {
            return Ok(CommitReport {
                version: tip.n,
                digest: tree,
                size: tip.size,
                skipped: true,
                note: None,
                signed_by: None,
                head: None,
            });
        }
    }
    if let Some(g) = &gate {
        let paths = g.rights.limits_of(&crate::access::signer_key(g.id));
        if !paths.is_empty() && !crate::vault::skip_limit_check() {
            check_commit_within(&chart, &entries, &paths)?;
        }
    }
    // 1. Items that are not stored yet (or whose stored copy has no valid header).
    let mut order: Vec<&[u8; 32]> = sources.keys().collect();
    order.sort();
    for d in order {
        let (src, size) = &sources[d];
        let dest = item_path(dir, d);
        if !item_present(&dest, d, *size) {
            seal_item(src, &dest, d, *size)?;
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
    let text = render_list(&entries);
    let list_digest = sha256(text.as_bytes());
    let sealed = crate::seal(
        text.as_bytes(),
        Mode::Reflection,
        None,
        &format!("v{next}"),
        false,
    )?;
    fs::create_dir_all(dir.join(LISTS_DIR)).map_err(io)?;
    write_atomic(&list_path(dir, next), &sealed)?;
    chart.versions.push(SharedVersion {
        n: next,
        time: now_unix(),
        tree,
        modes,
        size: total,
        files: files.len() as u64,
        list: list_digest,
    });
    chart.tip = next;
    let signed = match &gate {
        Some(g) => Some(sign_and_write(&chart, g, sha256(&sealed))?),
        None => {
            write_atomic(&dir.join(CHART_FILE), render_chart(&chart).as_bytes())?;
            None
        }
    };
    Ok(CommitReport {
        version: next,
        digest: tree,
        size: total,
        skipped: false,
        note: None,
        signed_by: signed.map(|s| s.0),
        head: signed.map(|s| s.1),
    })
}

/// A writer limited to `paths` may commit only when every file outside them is exactly
/// as in the tip (none added, deleted, renamed, changed or given other permissions).
fn check_commit_within(c: &SharedChart, now: &[Entry], paths: &[String]) -> Result<()> {
    let tip = version(c, None)?;
    let before = held_of(&read_list_checked(c, tip)?.0);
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

/// Rebuild version `v` into the new folder `stage` and check it against the chart.
/// Returns how many stored objects were mended on the way.
fn build_tree(c: &SharedChart, v: &SharedVersion, stage: &Path) -> Result<usize> {
    let dir = c.dir.as_path();
    let (entries, list_mended) = read_list_checked(c, v)?;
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
    let mut mended = usize::from(list_mended);
    fs::create_dir(stage).map_err(io)?;
    let mut written: HashMap<[u8; 32], PathBuf> = HashMap::new();
    for e in &entries {
        match e {
            Entry::Folder { rel, .. } => {
                fs::create_dir_all(stage.join(rel)).map_err(io)?;
            }
            Entry::File {
                rel, digest, size, ..
            } => {
                let out = stage.join(rel);
                if let Some(parent) = out.parent() {
                    fs::create_dir_all(parent).map_err(io)?;
                }
                if let Some(first) = written.get(digest) {
                    fs::copy(first, &out).map_err(io)?;
                    continue;
                }
                let mut f = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&out)
                    .map_err(io)?;
                if *size <= IN_MEMORY_MAX || !stream_item(dir, digest, *size, rel, &mut f, stage)? {
                    let (bytes, m) = fetch_item(dir, digest, *size, rel)?;
                    mended += usize::from(m);
                    f.set_len(0).map_err(io)?;
                    f.seek(std::io::SeekFrom::Start(0)).map_err(io)?;
                    f.write_all(&bytes).map_err(io)?;
                }
                written.insert(*digest, out);
            }
        }
    }
    // Permissions and modified times, after every byte is in place.
    for e in &entries {
        let (rel, detail) = match e {
            Entry::File { rel, detail, .. } | Entry::Folder { rel, detail } => (rel, detail),
        };
        apply_detail(&stage.join(rel), detail);
    }
    let (digest, _size, _n) = crate::vault::tree_digest(stage)?;
    if digest != v.tree {
        return Err(err(format!(
            "rebuilt folder does not match the tree true-name of v{}; nothing was written",
            v.n
        )));
    }
    Ok(mended)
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

/// Drift of the live folder against the tip.
pub fn status(path: &Path) -> Result<StatusReport> {
    let c = load(path)?;
    let tip = version(&c, None)?;
    let drift_of = |d: Option<[u8; 32]>| match d {
        None => Drift::MissingLive,
        Some(d) if d == tip.tree => Drift::Match,
        Some(_) => Drift::Changed,
    };
    let live_digest = if c.live.is_dir() {
        Some(crate::vault::tree_digest(&c.live)?.0)
    } else {
        None
    };
    let drift = if !list_path(&c.dir, tip.n).is_file() {
        Drift::MissingSeal
    } else {
        drift_of(live_digest)
    };
    Ok(StatusReport {
        live: c.live.clone(),
        vault_dir: c.dir.clone(),
        tip: c.tip,
        drift,
        live_digest,
        tip_digest: Some(tip.tree),
        tip_size: Some(tip.size),
    })
}

/// The version stack, in the shape `vault versions` prints.
pub fn versions(path: &Path) -> Result<Chart> {
    Ok(to_chart(&load(path)?))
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
        recipients: Vec::new(),
        plain_ok: false,
        signed: c.access.is_some(),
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
    check_limits_upto(&c, v.n, "; nothing was restored")?;
    let live = c.live.clone();
    if live.exists() && !live.is_dir() {
        return Err(err(format!("live path {} is not a folder", shown(&live))));
    }
    let stage = stage_beside(&live, "sigil-restore");
    let res = (|| -> Result<(usize, Option<u32>)> {
        let m = build_tree(&c, &v, &stage)?;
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
    if files == 0 || c.versions.iter().any(|x| x.tree == d) {
        return Ok(None);
    }
    let signer = c.access.as_ref().and_then(|(_, r)| {
        identities
            .iter()
            .find(|id| r.writers.contains(&crate::access::signer_key(id)))
    });
    let r = commit_into(live, &c.dir, c.clone(), false, signer).map_err(|e| {
        err(format!(
            "{} has unsaved edits and they could not be saved as a new version first ({e}); \
             nothing was restored. Save them with `sigil vault commit`, or add --force to discard them",
            shown(live)
        ))
    })?;
    Ok(Some(r.version))
}

/// Write version `version_n` (default: tip) as a standalone Tome `.sg1` at `out`, which any
/// sigil opens without the Codex. Never overwrites `out`.
pub fn export(path: &Path, version_n: Option<u32>, out: &Path) -> Result<ExportReport> {
    let c = load(path)?;
    let v = version(&c, version_n)?.clone();
    if out.exists() {
        return Err(err(format!(
            "{} already exists; nothing was written",
            shown(out)
        )));
    }
    check_limits_upto(&c, v.n, "; nothing was written")?;
    let stage = stage_beside(out, "sigil-export");
    let part = crate::folder::scratch_beside(out, "part");
    let res = (|| -> Result<()> {
        build_tree(&c, &v, &stage)?;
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
            check_limits(&live, crate::vault::LimitScope::All, "").unwrap_err(),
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
        assert_eq!(parse_list(&t).unwrap().len(), 1);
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
}
