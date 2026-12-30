//! Vault: version tip + drift detect for a live path.
//!
//! Each tracked file gets a Codex `<live>.sigil/` holding a `CHART`
//! index and immutable version seals `versions/vN.sg1`. An older
//! `<live>.sgv/` sidecar still opens and keeps being used until `sigil tidy`.
//! New Inscribe = new version entry; tip moves. History is never rewritten
//! inside one seal.
//!
//! Retention: **full** (default, keep all seals) or **light** (newest N hot;
//! older seals archive to a cold kit before leaving the chart). See
//! `docs/VAULT-RETENTION.md`.
//!
//! Folder vaults (`vault track DIR`): same chart, but each `vN.sg1` is an
//! ordinary SGDR folder pack and the CHART carries an additive `kind=folder`
//! line. The version digest is a **tree true-name** (SHA-256 over a sorted
//! `rel\0size\0sha256` manifest); it lives only in CHART — the SGDR layout
//! is unchanged. Tip model: the chart's tip seal is the durable truth; the
//! live directory (or a `--writable` export tree) is a working copy that
//! commit reads from and restore writes to. See `docs/VAULT-MOUNT-NEST.md`.
//!
//! Remembered recipients: `track --to` / `commit --to` write additive `to=<x25519>.<ed25519>`
//! CHART lines (public keys only). Later commits — including `commit --from-export` — reuse
//! them when no `--to` is given, so an encrypt-to vault never silently goes plain. See
//! `docs/VAULT-RECIPIENTS.md`.

use crate::folder::{inscribe_dir_to, is_dir_pack, tree_files, unseal_dir_mend_keys};
use crate::header::locate_header;
use crate::keys::{Identity, PublicIdentity};
use crate::pieces::mend_bytes_ex;
use crate::{
    hex32, seal_kn_to, sha256, sha256_path, unseal_ex_keys, Mode, Result, DEFAULT_CHUNK,
    DEFAULT_PIECE,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const CHART_NAME: &str = "CHART";
pub const VAULT_SUFFIX: &str = ".sgv";
const CHART_MAGIC: &str = "sigil-vault=1";
/// Sidecar left in a `--export-dir --writable` tree (no passphrases).
pub const DIRTY_NAME: &str = ".sigil-dirty";
const DIRTY_MAGIC: &str = "sigil-dirty=1";
const TREE_MAGIC: &str = "sigil-tree=1";

/// What a vault's live path is: one regular file, or a directory (SGDR versions).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ChartKind {
    /// Live is a regular file; each `vN.sg1` is a single-file mark (default; legacy charts).
    #[default]
    Single,
    /// Live is a directory; each `vN.sg1` is an SGDR folder pack. CHART line `kind=folder`.
    Folder,
}

impl ChartKind {
    pub fn label(self) -> &'static str {
        match self {
            ChartKind::Single => "single",
            ChartKind::Folder => "folder",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Drift {
    /// Live SHA-256 matches tip true-name.
    Match,
    /// Live present but digest differs from tip.
    Changed,
    /// Tip seal file missing from the chart dir.
    MissingSeal,
    /// Live path gone (chart still there).
    MissingLive,
    /// No Codex (or older `.sgv`) chart for this path.
    MissingVault,
}

impl StatusReport {
    /// As JSON for `sigil vault status --json`.
    pub fn to_json(&self) -> String {
        let q = |p: &Path| crate::doctor::json_str(&p.display().to_string());
        let h = |d: Option<[u8; 32]>| {
            d.map_or("null".to_string(), |d| format!("\"{}\"", hex::encode(d)))
        };
        format!(
            "{{\"live\":{},\"vault_dir\":{},\"tip\":{},\"drift\":\"{}\",\"live_sha256\":{},\"tip_sha256\":{},\"tip_size\":{}}}",
            q(&self.live),
            q(&self.vault_dir),
            self.tip,
            self.drift.label(),
            h(self.live_digest),
            h(self.tip_digest),
            self.tip_size.map_or("null".to_string(), |n| n.to_string())
        )
    }
}

impl Chart {
    /// As JSON for `sigil vault versions --json`: public recipient keys are counted, not listed.
    pub fn to_json(&self) -> String {
        let q = |s: &str| crate::doctor::json_str(s);
        let v: Vec<String> = self
            .versions
            .iter()
            .map(|e| {
                format!(
                    "{{\"n\":{},\"seal\":{},\"sha256\":\"{}\",\"size\":{},\"time\":{}}}",
                    e.n,
                    q(&e.seal),
                    hex::encode(e.digest),
                    e.size,
                    e.time
                )
            })
            .collect();
        format!(
            "{{\"live\":{},\"vault_dir\":{},\"tip\":{},\"versions\":[{}],\"recipients\":{}}}",
            q(&self.live.display().to_string()),
            q(&self.vault_dir.display().to_string()),
            self.tip,
            v.join(","),
            self.recipients.len()
        )
    }
}

impl Drift {
    pub fn label(self) -> &'static str {
        match self {
            Drift::Match => "match",
            Drift::Changed => "changed",
            Drift::MissingSeal => "missing-seal",
            Drift::MissingLive => "missing-live",
            Drift::MissingVault => "missing-vault",
        }
    }
}

#[derive(Clone, Debug)]
pub struct VersionEntry {
    pub n: u32,
    pub seal: String,
    pub digest: [u8; 32],
    pub size: u64,
    pub time: u64,
    /// Folder versions with file details: digest of every file's permissions and the
    /// empty folders ([`tree_modes_digest`]). `None` for single files, older charts and
    /// versions written in the older Tome layout.
    pub modes: Option<[u8; 32]>,
}

/// How many version seals stay hot in the chart.
///
/// **Full** (default): keep every version — like a Bitcoin full node.
/// **Light**: keep only the newest `keep` versions hot; older seals should
/// move to a cold kit (`--cold`) before leaving the chart — like a pruned node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum RetentionPolicy {
    #[default]
    Full,
    Light {
        keep: u32,
    },
}

impl RetentionPolicy {
    pub fn label(self) -> &'static str {
        match self {
            RetentionPolicy::Full => "full",
            RetentionPolicy::Light { .. } => "light",
        }
    }

    pub fn keep(self) -> Option<u32> {
        match self {
            RetentionPolicy::Full => None,
            RetentionPolicy::Light { keep } => Some(keep),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Chart {
    pub live: PathBuf,
    pub vault_dir: PathBuf,
    pub tip: u32,
    pub versions: Vec<VersionEntry>,
    pub retention: RetentionPolicy,
    /// `single` (default; no CHART line) or `folder` (`kind=folder`).
    pub kind: ChartKind,
    /// Remembered encrypt-to recipients (`to=` lines). New versions are sealed to
    /// these when commit gets no explicit `--to`. Empty = none remembered (plain charts
    /// stay byte-identical). Public keys only — never secrets or passphrases.
    pub recipients: Vec<PublicIdentity>,
    /// `to=-`: owner explicitly chose plain (non encrypt-to) future versions.
    pub plain_ok: bool,
    /// The vault has write rights (a signed `ACCESS` list beside the CHART), and the
    /// CHART matched it when loaded. See [`crate::access`].
    pub signed: bool,
    /// Sealed shared-file vault tracked with `--no-write-rights`. False for every other
    /// vault, so their status and version text is unchanged.
    pub write_rights_off: bool,
}

#[derive(Clone, Debug)]
pub struct TrackReport {
    pub live: PathBuf,
    pub vault_dir: PathBuf,
    pub version: u32,
    pub digest: [u8; 32],
    pub size: u64,
}

#[derive(Clone, Debug)]
pub struct StatusReport {
    pub live: PathBuf,
    pub vault_dir: PathBuf,
    pub tip: u32,
    pub drift: Drift,
    pub live_digest: Option<[u8; 32]>,
    pub tip_digest: Option<[u8; 32]>,
    pub tip_size: Option<u64>,
    /// Sealed shared-file vault tracked with `--no-write-rights`.
    pub write_rights_off: bool,
}

#[derive(Clone, Debug)]
pub struct CommitReport {
    pub version: u32,
    pub digest: [u8; 32],
    pub size: u64,
    pub skipped: bool,
    /// Optional human note (e.g. folder live dir left untouched because it had local edits).
    pub note: Option<String>,
    /// Vault with write rights: the writer key that signed this version.
    pub signed_by: Option<[u8; 32]>,
    /// Vault with write rights: the signed list's new head (pin it to check later).
    pub head: Option<[u8; 32]>,
}

#[derive(Clone, Debug)]
pub struct RestoreReport {
    pub version: u32,
    pub digest: [u8; 32],
    pub size: u64,
    pub path: PathBuf,
    pub mended: bool,
    /// Single-file vault: the live file had edits that matched no saved version, so
    /// they were committed as this new version before the restore replaced the file.
    pub saved_first: Option<u32>,
}

#[derive(Clone, Debug)]
pub struct PruneReport {
    pub removed: Vec<u32>,
    pub kept: u32,
    pub tip: u32,
    /// Cold kit root used when pruning (if any).
    pub cold_dir: Option<PathBuf>,
}

/// Metadata written beside a writable export tree (never stores passphrases).
#[derive(Clone, Debug)]
pub struct DirtyMeta {
    /// User input path used for mount (live / `.sgv` / bare `.sg1`).
    pub source: PathBuf,
    /// Durable seal path that was exported (tip `.sg1` or bare mark).
    pub seal: PathBuf,
    /// Vault-tracked live file, when known.
    pub live: Option<PathBuf>,
    /// True when export came from a vault tip.
    pub vault: bool,
    /// `single` (one payload file) or `folder` (SGDR pack → folder vault re-seal).
    pub kind: String,
}

impl DirtyMeta {
    pub fn write(&self, export_root: &Path) -> Result<()> {
        let mut body = format!("{DIRTY_MAGIC}\n");
        body.push_str(&format!("source={}\n", self.source.display()));
        body.push_str(&format!("seal={}\n", self.seal.display()));
        if let Some(live) = &self.live {
            body.push_str(&format!("live={}\n", live.display()));
        }
        body.push_str(&format!("vault={}\n", if self.vault { 1 } else { 0 }));
        body.push_str(&format!("kind={}\n", self.kind));
        body.push_str("writable=1\n");
        fs::write(export_root.join(DIRTY_NAME), body).map_err(|e| crate::Error::Msg(e.to_string()))
    }

    pub fn read(export_root: &Path) -> Result<Self> {
        let path = export_root.join(DIRTY_NAME);
        let text = fs::read_to_string(&path).map_err(|e| {
            crate::Error::Msg(format!(
                "no {} in {} ({e}) — export with `sigil mount … --export-dir DIR --writable`",
                DIRTY_NAME,
                export_root.display()
            ))
        })?;
        let mut source = None;
        let mut seal = None;
        let mut live = None;
        let mut vault = false;
        let mut kind = "single".to_string();
        let mut saw = false;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line == DIRTY_MAGIC {
                saw = true;
                continue;
            }
            if let Some(rest) = line.strip_prefix("source=") {
                source = Some(PathBuf::from(rest));
            } else if let Some(rest) = line.strip_prefix("seal=") {
                seal = Some(PathBuf::from(rest));
            } else if let Some(rest) = line.strip_prefix("live=") {
                if !rest.is_empty() {
                    live = Some(PathBuf::from(rest));
                }
            } else if let Some(rest) = line.strip_prefix("vault=") {
                vault = rest == "1" || rest.eq_ignore_ascii_case("true");
            } else if let Some(rest) = line.strip_prefix("kind=") {
                kind = rest.to_string();
            }
        }
        if !saw {
            return Err(crate::Error::Msg(format!(
                "bad {}: missing {DIRTY_MAGIC}",
                path.display()
            )));
        }
        Ok(DirtyMeta {
            source: source
                .ok_or_else(|| crate::Error::Msg("dirty sidecar missing source=".into()))?,
            seal: seal.ok_or_else(|| crate::Error::Msg("dirty sidecar missing seal=".into()))?,
            live,
            vault,
            kind,
        })
    }
}

/// Build dirty-sidecar fields for a mount/export of `input` resolving to `seal`.
pub fn dirty_meta_for(input: &Path, seal: &Path, prefer_vault: bool) -> Result<DirtyMeta> {
    let source = if input.exists() {
        fs::canonicalize(input).unwrap_or_else(|_| input.to_path_buf())
    } else {
        input.to_path_buf()
    };
    let seal = if seal.exists() {
        fs::canonicalize(seal).unwrap_or_else(|_| seal.to_path_buf())
    } else {
        seal.to_path_buf()
    };
    let kind = if is_dir_pack(&seal) {
        "folder".to_string()
    } else {
        "single".to_string()
    };
    let name = input.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let mut vault = prefer_vault
        || is_chart_dir_name(name) && Path::new(input).join(CHART_NAME).is_file()
        || name.ends_with(VAULT_SUFFIX);
    let mut live = None;
    if vault || vault_dir_for(input).join(CHART_NAME).is_file() {
        vault = true;
        let (l, _) = resolve_paths(input)?;
        live = Some(if l.exists() {
            fs::canonicalize(&l).unwrap_or(l)
        } else {
            l
        });
    } else if vault_dir_for(&source).join(CHART_NAME).is_file() {
        // Bare .sg1 that happens to sit next to a vault? Prefer tip path live when seal is tip.
        vault = true;
        let (l, _) = resolve_paths(&source)?;
        live = Some(l);
    }
    // If seal lives inside a `.sgv` chart dir, treat as vault tip.
    if !vault {
        if let Some(parent) = seal.parent() {
            let pname = parent.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let container_parent = if pname == crate::container::VERSIONS_DIR {
                parent
                    .parent()
                    .filter(|g| is_container_vault_dir(g) && g.join(CHART_NAME).is_file())
            } else {
                None
            };
            let chart_dir = if pname.ends_with(VAULT_SUFFIX) && parent.join(CHART_NAME).is_file() {
                Some(parent)
            } else {
                container_parent
            };
            if let Some(parent) = chart_dir {
                vault = true;
                let (l, _) = resolve_paths(parent)?;
                live = Some(if l.exists() {
                    fs::canonicalize(&l).unwrap_or(l)
                } else {
                    l
                });
            }
        }
    }
    Ok(DirtyMeta {
        source,
        seal,
        live,
        vault,
        kind,
    })
}

/// Old sidecar chart dir for a live path: `notes.txt` → `notes.txt.sgv/`.
pub fn legacy_vault_dir_for(live: &Path) -> PathBuf {
    // `photos/` and `photos` name the same live dir → `photos.sgv` (not `photos/.sgv`).
    let live = live.components().as_path();
    let mut s = live.as_os_str().to_os_string();
    s.push(VAULT_SUFFIX);
    PathBuf::from(s)
}

/// Chart dir for a live path. An existing tidy container `notes.txt.sigil/` wins,
/// then an old `notes.txt.sgv/` sidecar (still read forever); a path tracked for the
/// first time gets the container.
pub fn vault_dir_for(live: &Path) -> PathBuf {
    let c = crate::container::with_suffix(live);
    if c.join(CHART_NAME).is_file() {
        return c;
    }
    let old = legacy_vault_dir_for(live);
    if old.join(CHART_NAME).is_file() {
        return old;
    }
    c
}

/// True when this chart dir uses the container layout (`*.sigil`, seals under `versions/`).
pub fn is_container_vault_dir(vault_dir: &Path) -> bool {
    crate::container::has_suffix(vault_dir)
}

/// Where version seal `seal` (e.g. `v3.sg1`) lives inside a chart dir.
pub fn seal_path_in(vault_dir: &Path, seal: &str) -> PathBuf {
    if is_container_vault_dir(vault_dir) {
        vault_dir.join(crate::container::VERSIONS_DIR).join(seal)
    } else {
        vault_dir.join(seal)
    }
}

/// Path of version `n`'s seal for a live path / chart dir (either layout).
/// Test-only helper: production code resolves seal paths via `seal_path_in`.
#[cfg(test)]
pub fn version_seal_path(path: &Path, n: u32) -> Result<PathBuf> {
    let (_l, vault_dir) = resolve_paths(path)?;
    Ok(seal_path_in(&vault_dir, &seal_name(n)))
}

fn prepare_vault_dir(vault_dir: &Path, live: &Path) -> Result<()> {
    if is_container_vault_dir(vault_dir) {
        let name = live.file_name().and_then(|n| n.to_str()).unwrap_or("live");
        crate::container::ensure(vault_dir, "vault", name)?;
        fs::create_dir_all(vault_dir.join(crate::container::VERSIONS_DIR))
            .map_err(|e| crate::Error::Msg(e.to_string()))?;
    } else {
        fs::create_dir_all(vault_dir).map_err(|e| crate::Error::Msg(e.to_string()))?;
    }
    Ok(())
}

fn is_chart_dir_name(name: &str) -> bool {
    name.ends_with(VAULT_SUFFIX)
        || (name.ends_with(crate::container::CONTAINER_SUFFIX) && name.len() > 6)
}

/// Resolve a user path that may be the live file or the `.sgv` dir.
pub fn resolve_paths(path: &Path) -> Result<(PathBuf, PathBuf)> {
    let path = if path.exists() {
        fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
    } else {
        path.to_path_buf()
    };
    if path.is_dir()
        && path
            .file_name()
            .and_then(|n| n.to_str())
            .map(is_chart_dir_name)
            .unwrap_or(false)
        && (path.join(CHART_NAME).is_file()
            || path.extension().map(|e| e == "sgv").unwrap_or(false))
    {
        let live = live_from_vault_dir(&path)?;
        return Ok((live, path));
    }
    if path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| {
            n.ends_with(VAULT_SUFFIX)
                || (n.ends_with(crate::container::CONTAINER_SUFFIX)
                    && path.join(CHART_NAME).is_file())
        })
        .unwrap_or(false)
    {
        let live = live_from_vault_dir(&path)?;
        return Ok((live, path));
    }
    let vault = vault_dir_for(&path);
    Ok((path, vault))
}

fn live_from_vault_dir(vault: &Path) -> Result<PathBuf> {
    let name = vault
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| crate::Error::Msg("bad vault path".into()))?;
    let stem = name
        .strip_suffix(VAULT_SUFFIX)
        .or_else(|| name.strip_suffix(crate::container::CONTAINER_SUFFIX))
        .ok_or_else(|| {
            crate::Error::Msg(format!("vault dir must end with {VAULT_SUFFIX} or .sigil"))
        })?;
    Ok(vault.parent().unwrap_or_else(|| Path::new(".")).join(stem))
}

fn seal_name(n: u32) -> String {
    format!("v{n}.sg1")
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn parse_hex32(s: &str) -> Result<[u8; 32]> {
    let raw = hex::decode(s).map_err(|e| crate::Error::Msg(format!("bad digest hex: {e}")))?;
    if raw.len() != 32 {
        return Err(crate::Error::Msg(format!(
            "digest must be 32 bytes, got {}",
            raw.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn write_chart(chart: &Chart) -> Result<()> {
    fs::create_dir_all(&chart.vault_dir).map_err(|e| crate::Error::Msg(e.to_string()))?;
    let live_name = chart
        .live
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("live");
    let mut body = format!("{CHART_MAGIC}\nlive={live_name}\ntip={}\n", chart.tip);
    // Additive: single-file charts stay byte-identical to pre-folder CHARTs.
    if chart.kind == ChartKind::Folder {
        body.push_str("kind=folder\n");
    }
    match chart.retention {
        RetentionPolicy::Full => {
            body.push_str("retention=full\n");
        }
        RetentionPolicy::Light { keep } => {
            body.push_str(&format!("retention=light\nkeep={keep}\n"));
        }
    }
    // Additive: only vaults that use encrypt-to carry `to=` lines.
    for r in &chart.recipients {
        body.push_str(&format!("to={}\n", recipient_token(r)));
    }
    if chart.recipients.is_empty() && chart.plain_ok {
        body.push_str("to=-\n");
    }
    for v in &chart.versions {
        body.push_str(&format!(
            "version={} seal={} digest={} size={} time={}",
            v.n,
            v.seal,
            hex32(&v.digest),
            v.size,
            v.time
        ));
        // Additive: older builds ignore an unknown key on a version line.
        if let Some(m) = &v.modes {
            body.push_str(&format!(" modes={}", hex32(m)));
        }
        body.push('\n');
    }
    fs::write(chart.vault_dir.join(CHART_NAME), body).map_err(|e| crate::Error::Msg(e.to_string()))
}

/// Load chart from a vault dir (must contain CHART). In a vault with write rights the
/// CHART must match the signed `ACCESS` list (every version signed by a writer, nothing
/// changed, removed or added); otherwise this refuses and names the version.
pub fn load_chart(vault_dir: &Path) -> Result<Chart> {
    let mut chart = load_chart_unchecked(vault_dir)?;
    if access_rights(&chart)?.is_some() {
        chart.signed = true;
    }
    Ok(chart)
}

fn chart_versions(chart: &Chart) -> Vec<crate::access::ChartVersion<'_>> {
    chart
        .versions
        .iter()
        .map(|v| crate::access::ChartVersion {
            n: v.n,
            seal: &v.seal,
            digest: &v.digest,
            size: v.size,
            time: v.time,
            modes: v.modes.as_ref(),
        })
        .collect()
}

/// A vault's signed list and the rights it gives, checked against `chart`. `None` for a
/// vault without write rights. Any mismatch is an error naming the vault and the version.
pub fn access_rights(
    chart: &Chart,
) -> Result<Option<(crate::access::Access, crate::access::Rights)>> {
    let named = |e: crate::Error| {
        crate::Error::Msg(format!(
            "{}: {e}",
            crate::shown::name(&chart.vault_dir.to_string_lossy())
        ))
    };
    let Some(a) = crate::access::load(&chart.vault_dir).map_err(named)? else {
        return Ok(None);
    };
    let r = crate::access::replay(&a).map_err(named)?;
    crate::access::check_chart(&r, &chart_versions(chart), chart.tip).map_err(named)?;
    Ok(Some((a, r)))
}

fn load_chart_unchecked(vault_dir: &Path) -> Result<Chart> {
    let text = fs::read_to_string(vault_dir.join(CHART_NAME))
        .map_err(|e| crate::Error::Msg(format!("read CHART: {e}")))?;
    let mut tip = 0u32;
    let mut live_name: Option<String> = None;
    let mut versions = Vec::new();
    let mut saw_magic = false;
    let mut retention_kind: Option<String> = None;
    let mut retention_keep: Option<u32> = None;
    let mut kind = ChartKind::Single;
    let mut recipients: Vec<PublicIdentity> = Vec::new();
    let mut plain_ok = false;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == CHART_MAGIC {
            saw_magic = true;
            continue;
        }
        if let Some(rest) = line.strip_prefix("live=") {
            live_name = Some(rest.to_string());
        } else if let Some(rest) = line.strip_prefix("tip=") {
            tip = rest
                .parse()
                .map_err(|_| crate::Error::Msg(format!("bad tip: {rest}")))?;
        } else if let Some(rest) = line.strip_prefix("kind=") {
            kind = match rest.trim() {
                "folder" => ChartKind::Folder,
                _ => ChartKind::Single,
            };
        } else if let Some(rest) = line.strip_prefix("to=") {
            if rest.trim() == "-" {
                plain_ok = true;
            } else {
                let r = parse_recipient_token(rest.trim())?;
                if !recipients.iter().any(|x| x.x25519_pk == r.x25519_pk) {
                    recipients.push(r);
                }
            }
        } else if let Some(rest) = line.strip_prefix("retention=") {
            retention_kind = Some(rest.trim().to_ascii_lowercase());
        } else if let Some(rest) = line.strip_prefix("keep=") {
            // Chart-level light keep=N (not a version= line field).
            retention_keep = Some(
                rest.parse()
                    .map_err(|_| crate::Error::Msg(format!("bad keep: {rest}")))?,
            );
        } else if let Some(rest) = line.strip_prefix("version=") {
            // version=N seal=vN.sg1 digest=… size=… time=…
            let mut n = 0u32;
            let mut seal = String::new();
            let mut digest = None;
            let mut size = 0u64;
            let mut time = 0u64;
            let mut modes = None;
            // First token is the version number (no key) after "version="
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.is_empty() {
                return Err(crate::Error::Msg("empty version line".into()));
            }
            // Either "N seal=…" or key=value pairs; first field may be bare N
            let mut idx = 0;
            if !parts[0].contains('=') {
                n = parts[0]
                    .parse()
                    .map_err(|_| crate::Error::Msg(format!("bad version number: {}", parts[0])))?;
                idx = 1;
            }
            for p in &parts[idx..] {
                if let Some((k, v)) = p.split_once('=') {
                    match k {
                        "version" => {
                            n = v.parse().map_err(|_| {
                                crate::Error::Msg(format!("bad version number: {v}"))
                            })?;
                        }
                        "seal" => seal = v.to_string(),
                        "digest" => digest = Some(parse_hex32(v)?),
                        "modes" => modes = Some(parse_hex32(v)?),
                        "size" => {
                            size = v
                                .parse()
                                .map_err(|_| crate::Error::Msg(format!("bad size: {v}")))?
                        }
                        "time" => {
                            time = v
                                .parse()
                                .map_err(|_| crate::Error::Msg(format!("bad time: {v}")))?
                        }
                        _ => {}
                    }
                }
            }
            if seal.is_empty() {
                seal = seal_name(n);
            }
            let digest = digest
                .ok_or_else(|| crate::Error::Msg(format!("version {n} missing digest in CHART")))?;
            versions.push(VersionEntry {
                n,
                seal,
                digest,
                size,
                time,
                modes,
            });
        }
    }
    if !saw_magic && !text.starts_with(CHART_MAGIC) {
        // tolerate missing magic only if we got versions; otherwise refuse
        if versions.is_empty() {
            return Err(crate::Error::Msg(
                "not a sigil vault CHART (missing sigil-vault=1)".into(),
            ));
        }
    }
    versions.sort_by_key(|v| v.n);
    let live = if let Some(name) = live_name {
        vault_dir
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(name)
    } else {
        live_from_vault_dir(vault_dir)?
    };
    if tip == 0 {
        tip = versions.last().map(|v| v.n).unwrap_or(0);
    }
    let retention = match retention_kind.as_deref() {
        None | Some("full") => RetentionPolicy::Full,
        Some("light") => {
            let keep = retention_keep.unwrap_or(1);
            if keep == 0 {
                return Err(crate::Error::Msg(
                    "CHART retention=light needs keep≥1".into(),
                ));
            }
            RetentionPolicy::Light { keep }
        }
        Some(other) => {
            // Unknown retention value: tolerate as full (extras stay forward-compat).
            let _ = other;
            RetentionPolicy::Full
        }
    };
    Ok(Chart {
        live,
        vault_dir: vault_dir.to_path_buf(),
        tip,
        versions,
        retention,
        kind,
        plain_ok: plain_ok && recipients.is_empty(),
        recipients,
        signed: false,
        write_rights_off: false,
    })
}

/// CHART token for one recipient: `<x25519 hex>.<ed25519 hex>` (public halves only).
pub(crate) fn recipient_token(r: &PublicIdentity) -> String {
    format!("{}.{}", hex::encode(r.x25519_pk), hex::encode(r.ed25519_pk))
}

pub(crate) fn parse_recipient_token(s: &str) -> Result<PublicIdentity> {
    let (x, e) = s.split_once('.').unwrap_or((s, ""));
    let x =
        parse_hex32(x).map_err(|_| crate::Error::Msg(format!("bad CHART to= recipient: {s}")))?;
    let e = if e.is_empty() {
        [0u8; 32]
    } else {
        parse_hex32(e).map_err(|_| crate::Error::Msg(format!("bad CHART to= recipient: {s}")))?
    };
    Ok(PublicIdentity {
        x25519_pk: x,
        ed25519_pk: e,
    })
}

fn dedup_recipients(rs: &[PublicIdentity]) -> Vec<PublicIdentity> {
    let mut out: Vec<PublicIdentity> = Vec::new();
    for r in rs {
        if !out.iter().any(|x| x.x25519_pk == r.x25519_pk) {
            out.push(r.clone());
        }
    }
    out
}

/// True when a single-file seal carries an SGTO block with at least one X25519 wrap.
fn seal_is_encrypt_to(raw: &[u8]) -> bool {
    let Ok((h, _, _)) = locate_header(raw) else {
        return false;
    };
    if !h.encrypted() {
        return false;
    }
    match crate::header::sgto_slice(&h, raw) {
        Some(b) => crate::keys::sgto_has_recipients(&b),
        None => false,
    }
}

/// Recipients a new version should be sealed to.
///
/// Explicit `--to` wins and replaces the remembered set. Otherwise the remembered set
/// is reused. Legacy guard: a chart with nothing remembered whose single-file tip is
/// encrypt-to refuses to commit plain unless the owner ran `vault recipients --clear`.
fn effective_recipients(chart: &Chart, explicit: &[PublicIdentity]) -> Result<Vec<PublicIdentity>> {
    if !explicit.is_empty() {
        return Ok(dedup_recipients(explicit));
    }
    if !chart.recipients.is_empty() || chart.plain_ok {
        return Ok(chart.recipients.clone());
    }
    if chart.kind == ChartKind::Single {
        if let Ok(e) = entry_by_n(chart, chart.tip) {
            if let Ok(raw) = fs::read(seal_path_in(&chart.vault_dir, &e.seal)) {
                if seal_is_encrypt_to(&raw) {
                    return Err(crate::Error::Msg(format!(
                        "tip v{} is encrypt-to but this chart has no remembered recipients \
                         (tracked before remembered --to). Pass --to again once (it will be \
                         remembered), or `sigil vault recipients {} --clear` to go plain on purpose",
                        chart.tip,
                        chart.live.display()
                    )));
                }
            }
        }
    }
    Ok(Vec::new())
}

fn entry_by_n(chart: &Chart, n: u32) -> Result<&VersionEntry> {
    chart
        .versions
        .iter()
        .find(|v| v.n == n)
        .ok_or_else(|| crate::Error::Msg(format!("version v{n} not in CHART")))
}

/// Path to the tip version seal (`vN.sg1`) for a live file or `.sgv` chart dir.
pub fn tip_seal_path(path: &Path) -> Result<(PathBuf, u32)> {
    crate::shared::refuse_if_shared(path, "this command")?;
    let (_live, vault_dir) = resolve_paths(path)?;
    if !vault_dir.join(CHART_NAME).is_file() {
        return Err(crate::Error::Msg(format!(
            "not tracked (no {}). Run `sigil vault track` first.",
            vault_dir.display()
        )));
    }
    let chart = load_chart(&vault_dir)?;
    let entry = entry_by_n(&chart, chart.tip)?;
    let seal = seal_path_in(&chart.vault_dir, &entry.seal);
    if !seal.is_file() {
        return Err(crate::Error::Msg(format!(
            "missing tip seal {} for v{}",
            seal.display(),
            chart.tip
        )));
    }
    check_signed_seal(&chart, entry, &seal)?;
    Ok((seal, chart.tip))
}

/// SHA-256 of what `sigil mend` would rebuild from a damaged seal (written to a scratch
/// file beside it, then removed). `None` when it cannot be mended. Nothing is decrypted.
fn mended_hash(seal: &Path) -> Option<[u8; 32]> {
    let tmp = crate::folder::scratch_beside(seal, "check");
    let mended = if crate::folder::is_sealed_dir_pack(seal) {
        crate::folder::mend_sealed_dir(seal, &tmp, true).is_ok()
    } else if crate::folder::is_plain_dir_pack(seal) {
        crate::folder::mend_plain_dir(seal, &tmp, true).is_ok()
    } else if crate::work::is_work_pack(seal) {
        crate::work::mend_pack_path(seal, &tmp, true).is_ok()
    } else {
        fs::read(seal)
            .ok()
            .and_then(|raw| mend_bytes_ex(&raw, true).ok())
            .is_some_and(|(healed, _)| fs::write(&tmp, healed).is_ok())
    };
    let h = if mended {
        crate::sha256_path(&tmp).ok()
    } else {
        None
    };
    let _ = fs::remove_file(&tmp);
    h
}

/// In a vault with write rights, a version's seal file must be the one its writer signed,
/// or repair to it (repair rebuilds the same bytes). Nothing to check without write rights.
fn check_signed_seal(chart: &Chart, entry: &VersionEntry, seal: &Path) -> Result<()> {
    if !chart.signed {
        return Ok(());
    }
    let Some((_, r)) = access_rights(chart)? else {
        return Err(crate::Error::Msg(
            "the vault's signed list disappeared while reading; refusing".into(),
        ));
    };
    let want = r
        .version(entry.n)
        .map(|v| v.file)
        .ok_or_else(|| crate::Error::Msg(format!("v{} is not signed; refusing", entry.n)))?;
    if crate::sha256_path(seal)? == want {
        return Ok(());
    }
    if mended_hash(seal) == Some(want) {
        return Ok(());
    }
    Err(crate::Error::Msg(format!(
        "v{}: the seal file is not the one its writer signed (replaced, or damaged beyond \
         repair); refusing",
        entry.n
    )))
}

/// The one read-scope path of a single-file vault: the live file's own name. A live
/// file whose name is not a plain UTF-8 name has no scope path (refused).
fn single_scope_name(live: &Path) -> Result<String> {
    live.file_name()
        .and_then(|n| n.to_str())
        .filter(|n| crate::access::scope_path_ok(n))
        .map(str::to_string)
        .ok_or_else(|| {
            crate::Error::Msg(
                "this file's name is not a plain name, so it cannot have read scopes; nothing was changed"
                    .into(),
            )
        })
}

/// Keys a new single-file version is sealed to: `recipients`, plus every reader whose
/// scope is the live file's own name (no key twice). A scope whose name no longer
/// matches the live file (renamed) gives that key nothing from this version on.
fn single_version_keys(
    chart: &Chart,
    recipients: &[PublicIdentity],
) -> Result<Vec<PublicIdentity>> {
    let mut out = recipients.to_vec();
    let readers = read_scopes(chart)?;
    if readers.is_empty() {
        return Ok(out);
    }
    let Ok(own) = single_scope_name(&chart.live) else {
        return Ok(out);
    };
    for (p, k) in readers {
        if p == own && !out.iter().any(|o| o.x25519_pk == k.x25519_pk) {
            out.push(k);
        }
    }
    Ok(out)
}

/// The read scopes in force in a vault's signed list, as recipients per path (empty for a
/// vault without a signed list, or without scopes).
fn read_scopes(chart: &Chart) -> Result<Vec<(String, PublicIdentity)>> {
    Ok(access_rights(chart)?
        .map(|(_, r)| {
            r.readers
                .into_iter()
                .map(|(p, k)| {
                    (
                        p,
                        PublicIdentity {
                            x25519_pk: k,
                            ed25519_pk: [0u8; 32],
                        },
                    )
                })
                .collect()
        })
        .unwrap_or_default())
}

/// What one side of a write-limit check holds: path -> (contents hash, mode) when the
/// key opened it, `None` when the file is there but locked for this key.
pub(crate) type Held = std::collections::BTreeMap<String, Option<([u8; 32], u32)>>;

#[cfg(test)]
thread_local! {
    /// Test only: commit without the write-limit check, as a changed build could.
    pub(crate) static SKIP_LIMIT_CHECK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub(crate) fn skip_limit_check() -> bool {
    #[cfg(test)]
    {
        SKIP_LIMIT_CHECK.with(|c| c.get())
    }
    #[cfg(not(test))]
    {
        false
    }
}

fn held_in_dir(dir: &Path, into: &mut Held) -> Result<()> {
    for (rel, path) in tree_files(dir)? {
        let meta = fs::metadata(&path).map_err(|e| crate::Error::Msg(e.to_string()))?;
        let mode = crate::details::FileDetail::of(&meta).mode;
        into.insert(rel, Some((sha256_path(&path)?, mode)));
    }
    Ok(())
}

/// Open version `n` with the keys given into a scratch folder beside the live folder
/// (where a restore stages its files too; removed again) and list what it holds.
fn held_in_version(
    chart: &Chart,
    n: u32,
    pass: Option<&str>,
    identities: &[Identity],
    wards: &[(String, String)],
) -> Result<Held> {
    let entry = entry_by_n(chart, n)?;
    let seal = seal_path_in(&chart.vault_dir, &entry.seal);
    check_signed_seal(chart, entry, &seal)?;
    let parent = chart.live.parent().unwrap_or_else(|| Path::new("."));
    let scratch = parent.join(format!(
        ".{}.sigil-check-v{n}-{}-{}",
        chart
            .live
            .file_name()
            .and_then(|f| f.to_str())
            .unwrap_or("live"),
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let res = (|| {
        let (_, locked, _) = crate::folder::unseal_dir_mine(
            &seal,
            &scratch,
            pass,
            &[],
            &[],
            wards,
            identities,
            crate::details::RestoreOpts {
                exact_modes: true,
                replace: false,
            },
        )?;
        let mut h = Held::new();
        if scratch.is_dir() {
            held_in_dir(&scratch, &mut h)?;
        }
        for l in locked {
            h.insert(l, None);
        }
        Ok(h)
    })();
    let _ = fs::remove_dir_all(&scratch);
    res
}

/// The first file outside `paths` that differs between `before` and `after`: (path,
/// what happened). "unknown" when this key cannot open it on one side.
pub(crate) fn outside_change(
    before: &Held,
    after: &Held,
    paths: &[String],
) -> Option<(String, &'static str)> {
    let mut names: Vec<&String> = before.keys().chain(after.keys()).collect();
    names.sort();
    names.dedup();
    for rel in names {
        if paths.iter().any(|p| crate::folder::covers(p, rel)) {
            continue;
        }
        let what = match (before.get(rel), after.get(rel)) {
            (None, Some(_)) => "added",
            (Some(_), None) => "deleted",
            (Some(Some(a)), Some(Some(b))) if a.0 != b.0 => "changed",
            (Some(Some(a)), Some(Some(b))) if a.1 != b.1 => "given other permissions",
            (Some(Some(_)), Some(Some(_))) | (Some(None), Some(None)) => continue,
            _ => "unknown",
        };
        return Some((rel.clone(), what));
    }
    None
}

/// A writer limited to `paths` may commit only when every file outside them is exactly
/// as in the tip (none added, deleted, renamed, changed or given other permissions).
/// The tip is opened with the writer's key; a file outside its paths that the key cannot
/// open cannot be checked, so the commit is refused.
fn check_commit_within(
    chart: &Chart,
    src: &Path,
    paths: &[String],
    pass: Option<&str>,
    wards: &[(String, String)],
    id: &Identity,
) -> Result<()> {
    let tip = held_in_version(chart, chart.tip, pass, std::slice::from_ref(id), wards)
        .map_err(|e| {
            crate::Error::Msg(format!(
                "your key is limited to paths and could not open v{} to check what changed ({e}); nothing was written",
                chart.tip
            ))
        })?;
    let mut now = Held::new();
    held_in_dir(src, &mut now)?;
    let only = paths
        .iter()
        .map(|p| crate::shown::name(p))
        .collect::<Vec<_>>()
        .join(", ");
    match outside_change(&tip, &now, paths) {
        None => Ok(()),
        Some((rel, "unknown")) => Err(crate::Error::Msg(format!(
            "{} is outside your paths ({only}) and your key cannot open it in v{} to check it; nothing was written",
            crate::shown::name(&rel),
            chart.tip
        ))),
        Some((rel, what)) => Err(crate::Error::Msg(format!(
            "{} {what}: outside your paths ({only}); nothing was written",
            crate::shown::name(&rel)
        ))),
    }
}

/// Before version `n` is read: every version up to it signed by a writer limited to
/// paths, back to the last version signed by an unlimited writer, must change nothing
/// outside those paths compared with the version before it. Checked on the files
/// themselves, opened with the reader's keys. A version that changed a file outside,
/// or a file this key cannot check, refuses the read.
fn check_write_limits(
    chart: &Chart,
    n: u32,
    pass: Option<&str>,
    identities: &[Identity],
    wards: &[(String, String)],
) -> Result<()> {
    check_write_limits_then(chart, n, pass, identities, wards, "; nothing was restored")
}

fn check_write_limits_then(
    chart: &Chart,
    n: u32,
    pass: Option<&str>,
    identities: &[Identity],
    wards: &[(String, String)],
    then: &str,
) -> Result<()> {
    let Some((_, rights)) = access_rights(chart)? else {
        return Ok(());
    };
    if rights.limited.is_empty() {
        return Ok(());
    }
    let mut ns: Vec<u32> = chart
        .versions
        .iter()
        .map(|v| v.n)
        .filter(|v| *v <= n)
        .collect();
    ns.sort_unstable();
    let Some(start) = ns.iter().rposition(|v| rights.limited_at(*v).is_none()) else {
        return Err(crate::Error::Msg(format!(
            "v{n} has no earlier version by an unlimited writer to check against"
        )));
    };
    if start + 1 == ns.len() {
        return Ok(());
    }
    let mut before = held_in_version(chart, ns[start], pass, identities, wards)
        .map_err(|e| unchecked(ns[start + 1], &e, then))?;
    for &m in &ns[start + 1..] {
        let after = held_in_version(chart, m, pass, identities, wards)
            .map_err(|e| unchecked(m, &e, then))?;
        let paths = rights.limited_at(m).unwrap_or(&[]);
        if let Some((rel, what)) = outside_change(&before, &after, paths) {
            let rel = crate::shown::name(&rel);
            return Err(crate::Error::Msg(if what == "unknown" {
                format!(
                    "v{m} was saved by a writer limited to paths, and this key cannot check {rel} in it{then}"
                )
            } else {
                format!(
                    "v{m} was saved by a writer limited to paths but {rel} was {what}, outside them{then}"
                )
            }));
        }
        before = after;
    }
    Ok(())
}

fn unchecked(m: u32, e: &crate::Error, then: &str) -> crate::Error {
    crate::Error::Msg(format!(
        "v{m} was saved by a writer limited to paths, and it cannot be checked with the keys given ({e}); add --identity with a key that reads the vault{then}"
    ))
}

/// Which versions [`check_limits`] covers.
#[derive(Clone, Copy, Debug)]
pub enum LimitScope {
    /// Version `n`, or the tip (what export, mount and status hand out or describe).
    Upto(Option<u32>),
    /// Every version (what `vault versions` lists).
    All,
}

/// The write-limit check of `vault restore`, for other commands (`vault export`, `mount
/// --vault`, `status`, `versions`): every version in `scope` saved by a writer limited to
/// paths must change nothing outside them, opened with the keys given. `then` ends the
/// refusal ("; nothing was written"). Nothing to do for a vault without write limits.
pub fn check_limits(
    path: &Path,
    scope: LimitScope,
    pass: Option<&str>,
    identities: &[Identity],
    wards: &[(String, String)],
    then: &str,
) -> Result<()> {
    crate::shared::reject_unknown(path)?;
    if crate::shared::detect(path).is_some() {
        return crate::shared::check_limits(path, scope, then, identities);
    }
    check_limits_default(path, scope, pass, identities, wards, then)
}

/// Like [`check_limits`], but a shared-file vault reports a repairable list and writes
/// nothing. Used by `vault status` and `vault versions`.
pub fn check_limits_readonly(
    path: &Path,
    scope: LimitScope,
    pass: Option<&str>,
    identities: &[Identity],
    wards: &[(String, String)],
    then: &str,
) -> Result<()> {
    crate::shared::reject_unknown(path)?;
    if crate::shared::detect(path).is_some() {
        return crate::shared::check_limits_readonly(path, scope, then, identities);
    }
    check_limits_default(path, scope, pass, identities, wards, then)
}

fn check_limits_default(
    path: &Path,
    scope: LimitScope,
    pass: Option<&str>,
    identities: &[Identity],
    wards: &[(String, String)],
    then: &str,
) -> Result<()> {
    let (_live, vault_dir) = resolve_paths(path)?;
    if !vault_dir.join(CHART_NAME).is_file() {
        return Ok(());
    }
    let chart = load_chart(&vault_dir)?;
    if chart.kind != ChartKind::Folder {
        return Ok(());
    }
    let Some((_, rights)) = access_rights(&chart)? else {
        return Ok(());
    };
    if rights.limited.is_empty() {
        return Ok(());
    }
    let mut ns: Vec<u32> = chart.versions.iter().map(|v| v.n).collect();
    ns.sort_unstable();
    let ends: Vec<u32> = match scope {
        LimitScope::Upto(v) => vec![v.unwrap_or(chart.tip)],
        // the last version of every run of versions by limited writers
        LimitScope::All => ns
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
        entry_by_n(&chart, n)?;
        check_write_limits_then(&chart, n, pass, identities, wards, then)?;
    }
    Ok(())
}

/// Open only the files of a folder vault version that `identities` (or `pass`) can open
/// (`sigil vault restore --mine -o DIR`). Writes them into `out` (a new folder; the live
/// folder is not touched) and returns the version and the paths left locked. The vault's
/// signed list and the seal file's signed hash are checked first, as for every read; a
/// key that opens none of the files, or any damage or swapped file, writes nothing.
pub fn restore_mine(
    path: &Path,
    version: Option<u32>,
    pass: Option<&str>,
    identities: &[Identity],
    wards: &[(String, String)],
    out: &Path,
) -> Result<(u32, u32, Vec<String>)> {
    crate::shared::reject_unknown(path)?;
    if shared_is_sealed(path) {
        if pass.is_some() || !wards.is_empty() {
            return Err(crate::Error::Msg(
                "vault restore --mine is not available for a shared-file vault with readers yet"
                    .into(),
            ));
        }
        return crate::shared::restore_mine(path, version, identities, out);
    }
    crate::shared::refuse_if_shared(path, "vault restore --mine")?;
    let (_live, vault_dir) = resolve_paths(path)?;
    if !vault_dir.join(CHART_NAME).is_file() {
        return Err(crate::Error::Msg(format!(
            "not tracked (no {})",
            vault_dir.display()
        )));
    }
    let chart = load_chart(&vault_dir)?;
    if chart.kind != ChartKind::Folder {
        return Err(crate::Error::Msg(
            "--mine is for a folder vault; this is a single-file vault".into(),
        ));
    }
    let n = version.unwrap_or(chart.tip);
    let entry = entry_by_n(&chart, n)?.clone();
    let seal_path = seal_path_in(&chart.vault_dir, &entry.seal);
    if !seal_path.is_file() {
        return Err(crate::Error::Msg(format!(
            "missing seal {} for v{n}",
            seal_path.display()
        )));
    }
    check_signed_seal(&chart, &entry, &seal_path)?;
    check_write_limits(&chart, n, pass, identities, wards)?;
    let (got, locked, _note) = crate::folder::unseal_dir_mine(
        &seal_path,
        out,
        pass,
        &[],
        &[],
        wards,
        identities,
        crate::details::RestoreOpts::default(),
    )?;
    Ok((n, got, locked))
}

fn payload_name(live: &Path) -> String {
    live.file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file")
        .chars()
        .take(16)
        .collect()
}

/// Start tracking a live file: create a Codex (`<live>.sigil/`), seal v1, set tip.
/// An existing `.sgv/` sidecar is reused until `sigil tidy`.
/// Optional `recipients` (`--to`) wrap the version seal with SGTO; passphrase Ward still works alone.
pub fn track(
    live: &Path,
    mode: Mode,
    pass: Option<&str>,
    recipients: &[PublicIdentity],
) -> Result<TrackReport> {
    track_ex(live, mode, pass, recipients, &[])
}

/// Like [`track`]; a **directory** live path becomes a folder vault (SGDR versions).
/// `wards` (`--ward rel=pass`) apply per-file passphrases inside folder versions.
pub fn track_ex(
    live: &Path,
    mode: Mode,
    pass: Option<&str>,
    recipients: &[PublicIdentity],
    wards: &[(String, String)],
) -> Result<TrackReport> {
    if crate::shared::detect(live).is_some() {
        return Err(crate::Error::Msg(
            "already tracked as a shared-file vault. Use `sigil vault commit` for a new version."
                .into(),
        ));
    }
    if live.is_dir() {
        return track_dir(live, mode, pass, recipients, wards);
    }
    if !live.is_file() {
        return Err(crate::Error::Msg(format!(
            "vault track needs a regular file or a directory (got {})",
            live.display()
        )));
    }
    let (live, vault_dir) = resolve_paths(live)?;
    if vault_dir.join(CHART_NAME).is_file() {
        return Err(crate::Error::Msg(format!(
            "already tracked ({} exists). Use `sigil vault commit` for a new version.",
            vault_dir.join(CHART_NAME).display()
        )));
    }
    let data = fs::read(&live).map_err(|e| crate::Error::Msg(e.to_string()))?;
    let digest = sha256(&data);
    let size = data.len() as u64;
    let name = payload_name(&live);
    let sg1 = seal_version(&data, mode, pass, &name, recipients)?;
    prepare_vault_dir(&vault_dir, &live)?;
    let seal_file = seal_name(1);
    fs::write(seal_path_in(&vault_dir, &seal_file), &sg1)
        .map_err(|e| crate::Error::Msg(e.to_string()))?;
    let chart = Chart {
        live: live.clone(),
        vault_dir: vault_dir.clone(),
        tip: 1,
        versions: vec![VersionEntry {
            n: 1,
            seal: seal_file,
            digest,
            size,
            time: now_unix(),
            modes: None,
        }],
        retention: RetentionPolicy::Full,
        kind: ChartKind::Single,
        recipients: dedup_recipients(recipients),
        plain_ok: false,
        signed: false,
        write_rights_off: false,
    };
    write_chart(&chart)?;
    Ok(TrackReport {
        live,
        vault_dir,
        version: 1,
        digest,
        size,
    })
}

/// Why a folder vault locked only by per-file wards is refused (names would show).
const VAULT_WARD_ONLY_REFUSED: &str = "a folder vault locked only with --ward would show every file name and size to anyone: add --pass (or --to) as well; the wards still lock their files";

fn track_dir(
    live: &Path,
    mode: Mode,
    pass: Option<&str>,
    recipients: &[PublicIdentity],
    wards: &[(String, String)],
) -> Result<TrackReport> {
    // Refuse before the vault directory is created, so nothing is left behind.
    if !wards.is_empty() && pass.is_none() && recipients.is_empty() {
        return Err(crate::Error::Msg(VAULT_WARD_ONLY_REFUSED.into()));
    }
    let (live, vault_dir) = resolve_paths(live)?;
    if vault_dir.join(CHART_NAME).is_file() {
        return Err(crate::Error::Msg(format!(
            "already tracked ({} exists). Use `sigil vault commit` for a new version.",
            vault_dir.join(CHART_NAME).display()
        )));
    }
    if vault_dir.starts_with(&live) {
        return Err(crate::Error::Msg(
            "vault chart cannot live inside the tracked folder".into(),
        ));
    }
    let (digest, size, _n) = tree_digest(&live)?;
    let modes = version_modes(&live)?;
    prepare_vault_dir(&vault_dir, &live)?;
    let seal_file = seal_name(1);
    seal_tree_version(
        &live,
        &seal_path_in(&vault_dir, &seal_file),
        mode,
        pass,
        recipients,
        wards,
        &[],
    )?;
    let chart = Chart {
        live: live.clone(),
        vault_dir: vault_dir.clone(),
        tip: 1,
        versions: vec![VersionEntry {
            n: 1,
            seal: seal_file,
            digest,
            size,
            time: now_unix(),
            modes,
        }],
        retention: RetentionPolicy::Full,
        kind: ChartKind::Folder,
        recipients: dedup_recipients(recipients),
        plain_ok: false,
        signed: false,
        write_rights_off: false,
    };
    write_chart(&chart)?;
    Ok(TrackReport {
        live,
        vault_dir,
        version: 1,
        digest,
        size,
    })
}

/// Tree true-name of a directory: SHA-256 over `sigil-tree=1` + sorted
/// `rel\0size\0sha256hex\n` lines (dotfiles skipped — same set folder Inscribe packs).
/// Returns `(digest, total_bytes, file_count)`.
pub fn tree_digest(dir: &Path) -> Result<([u8; 32], u64, u32)> {
    let files = tree_files(dir)?;
    let mut manifest = format!("{TREE_MAGIC}\n");
    let mut total = 0u64;
    for (rel, path) in &files {
        let size = path
            .metadata()
            .map_err(|e| crate::Error::Msg(e.to_string()))?
            .len();
        total += size;
        manifest.push_str(&format!("{rel}\0{size}\0{}\n", hex32(&sha256_path(path)?)));
    }
    Ok((sha256(manifest.as_bytes()), total, files.len() as u32))
}

/// Permissions true-name of a directory: SHA-256 over `sigil-modes=1` + sorted
/// `rel\0mode\n` lines for the files [`tree_digest`] covers, then `rel/\0mode\n` for
/// each empty folder. A permission change (`chmod`) or a new or removed empty folder
/// changes it; contents and modified times do not. Windows has no mode bits (one fixed value).
pub fn tree_modes_digest(dir: &Path) -> Result<[u8; 32]> {
    let (files, empties) = crate::folder::tree_files_and_empties(dir)?;
    let mut manifest = String::from("sigil-modes=1\n");
    for (rel, path) in files.iter().chain(empties.iter()) {
        let meta = fs::metadata(path).map_err(|e| crate::Error::Msg(e.to_string()))?;
        let d = crate::details::FileDetail::of(&meta);
        let slash = if meta.is_dir() { "/" } else { "" };
        manifest.push_str(&format!("{rel}{slash}\0{:o}\n", d.mode));
    }
    Ok(sha256(manifest.as_bytes()))
}

/// The permissions digest a new folder version records: `None` when versions are
/// written in the older Tome layout (no file details are stored then).
fn version_modes(dir: &Path) -> Result<Option<[u8; 32]>> {
    if crate::folder::old_layout_requested()? {
        return Ok(None);
    }
    tree_modes_digest(dir).map(Some)
}

/// Seal `src` as an SGDR pack at `out` (written via `.part` + rename; never overwrites).
fn seal_tree_version(
    src: &Path,
    out: &Path,
    mode: Mode,
    pass: Option<&str>,
    recipients: &[PublicIdentity],
    wards: &[(String, String)],
    readers: &[(String, PublicIdentity)],
) -> Result<()> {
    if out.exists() {
        return Err(crate::Error::Msg(format!(
            "refusing to overwrite existing version seal {}",
            out.display()
        )));
    }
    let mut part = out.as_os_str().to_os_string();
    part.push(".part");
    let part = PathBuf::from(part);
    let res = if readers.is_empty() {
        inscribe_dir_to(
            src,
            &part,
            mode,
            pass,
            "",
            &[],
            DEFAULT_CHUNK,
            wards,
            recipients,
        )
    } else {
        // A read scope whose path no longer matches any file gives nothing this version.
        let rels: Vec<String> = tree_files(src)?.into_iter().map(|(r, _)| r).collect();
        let live: Vec<(String, PublicIdentity)> = readers
            .iter()
            .filter(|(p, _)| rels.iter().any(|r| crate::folder::covers(p, r)))
            .cloned()
            .collect();
        crate::folder::inscribe_dir_for(
            src,
            &part,
            mode,
            pass,
            "",
            &[],
            DEFAULT_CHUNK,
            wards,
            recipients,
            &live,
            crate::folder::TreeOpts::default(),
        )
    };
    match res {
        Ok(_) => fs::rename(&part, out).map_err(|e| crate::Error::Msg(e.to_string())),
        Err(e) => {
            let _ = fs::remove_file(&part);
            Err(match e {
                crate::Error::Msg(m) if m == "folder is empty" => crate::Error::Msg(
                    "folder is empty — a folder version needs at least one (non-dot) file".into(),
                ),
                crate::Error::Msg(m) if m == crate::folder::WARD_ONLY_REFUSED => {
                    crate::Error::Msg(VAULT_WARD_ONLY_REFUSED.into())
                }
                other => other,
            })
        }
    }
}

/// Make `dst` mirror `src` (non-dot files): copy every file (with its permissions and
/// modified time), create the empty folders of `src`, delete files absent from `src`,
/// drop dirs left empty. Dotfiles in `dst` are never touched.
pub(crate) fn sync_tree(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst).map_err(|e| crate::Error::Msg(e.to_string()))?;
    let (src_files, src_empties) = crate::folder::tree_files_and_empties(src)?;
    let keep: std::collections::HashSet<&str> = src_files.iter().map(|(r, _)| r.as_str()).collect();
    for (rel, path) in &src_files {
        let out = dst.join(rel);
        if let Some(parent) = out.parent() {
            fs::create_dir_all(parent).map_err(|e| crate::Error::Msg(e.to_string()))?;
        }
        if out.exists() {
            let _ = fs::remove_file(&out);
        }
        fs::copy(path, &out).map_err(|e| crate::Error::Msg(format!("copy {rel}: {e}")))?;
        // `fs::copy` keeps the permissions; keep the modified time too (best effort).
        if let Ok(t) = fs::metadata(path).and_then(|m| m.modified()) {
            // A read-only file cannot be opened for writing; on Unix its owner can still
            // set the time through a read handle.
            let f = fs::File::options()
                .write(true)
                .open(&out)
                .or_else(|_| fs::File::open(&out));
            if let Ok(f) = f {
                let _ = f.set_modified(t);
            }
        }
    }
    for (rel, path) in tree_files(dst)? {
        if keep.contains(rel.as_str()) {
            continue;
        }
        fs::remove_file(&path).map_err(|e| crate::Error::Msg(format!("remove {rel}: {e}")))?;
        let mut cur = path.parent().map(|p| p.to_path_buf());
        while let Some(d) = cur {
            if d == dst || !d.starts_with(dst) || fs::remove_dir(&d).is_err() {
                break;
            }
            cur = d.parent().map(|p| p.to_path_buf());
        }
    }
    // After the removals, which drop folders left empty: a stored empty folder stays.
    for (rel, _) in &src_empties {
        fs::create_dir_all(dst.join(rel))
            .map_err(|e| crate::Error::Msg(format!("folder {rel}: {e}")))?;
    }
    Ok(())
}

fn seal_version(
    data: &[u8],
    mode: Mode,
    pass: Option<&str>,
    name: &str,
    recipients: &[PublicIdentity],
) -> Result<Vec<u8>> {
    seal_kn_to(
        data,
        mode,
        pass,
        name,
        false,
        "",
        &[],
        None,
        DEFAULT_PIECE,
        recipients,
    )
}

/// Drift of live vs tip true-name.
pub fn status(path: &Path) -> Result<StatusReport> {
    status_keys(path, &[])
}

/// Like [`status`]. A sealed shared-file vault opens its tip list with `identities` and
/// reports only keyed digests. Other vaults ignore `identities`.
pub fn status_keys(path: &Path, identities: &[Identity]) -> Result<StatusReport> {
    crate::shared::reject_unknown(path)?;
    if crate::shared::detect(path).is_some() {
        return crate::shared::status_keys(path, identities);
    }
    let (live, vault_dir) = resolve_paths(path)?;
    if !vault_dir.join(CHART_NAME).is_file() {
        return Ok(StatusReport {
            live,
            vault_dir,
            tip: 0,
            drift: Drift::MissingVault,
            live_digest: None,
            tip_digest: None,
            tip_size: None,
            write_rights_off: false,
        });
    }
    let chart = load_chart(&vault_dir)?;
    let tip_n = chart.tip;
    let tip_entry = match entry_by_n(&chart, tip_n) {
        Ok(e) => e.clone(),
        Err(_) => {
            return Ok(StatusReport {
                live: chart.live,
                vault_dir: chart.vault_dir,
                tip: tip_n,
                drift: Drift::MissingSeal,
                live_digest: None,
                tip_digest: None,
                tip_size: None,
                write_rights_off: false,
            });
        }
    };
    let seal_path = seal_path_in(&chart.vault_dir, &tip_entry.seal);
    if !seal_path.is_file() {
        return Ok(StatusReport {
            live: chart.live,
            vault_dir: chart.vault_dir,
            tip: tip_n,
            drift: Drift::MissingSeal,
            live_digest: None,
            tip_digest: Some(tip_entry.digest),
            tip_size: Some(tip_entry.size),
            write_rights_off: false,
        });
    }
    let live_present = match chart.kind {
        ChartKind::Single => live.is_file(),
        ChartKind::Folder => live.is_dir(),
    };
    if !live_present {
        return Ok(StatusReport {
            live: chart.live,
            vault_dir: chart.vault_dir,
            tip: tip_n,
            drift: Drift::MissingLive,
            live_digest: None,
            tip_digest: Some(tip_entry.digest),
            tip_size: Some(tip_entry.size),
            write_rights_off: false,
        });
    }
    let live_digest = match chart.kind {
        ChartKind::Single => sha256_path(&live)?,
        ChartKind::Folder => tree_digest(&live)?.0,
    };
    let drift = if live_digest == tip_entry.digest {
        Drift::Match
    } else {
        Drift::Changed
    };
    Ok(StatusReport {
        live: chart.live,
        vault_dir: chart.vault_dir,
        tip: tip_n,
        drift,
        live_digest: Some(live_digest),
        tip_digest: Some(tip_entry.digest),
        tip_size: Some(tip_entry.size),
        write_rights_off: false,
    })
}

/// Re-seal live into the next version (tip moves). Skips if match unless `force`.
/// Optional `recipients` (`--to`) apply SGTO on the new version seal.
pub fn commit(
    path: &Path,
    mode: Mode,
    pass: Option<&str>,
    force: bool,
    recipients: &[PublicIdentity],
) -> Result<CommitReport> {
    commit_ex(path, mode, pass, force, recipients, &[])
}

/// Like [`commit`], with per-file `wards` for folder vaults.
pub fn commit_ex(
    path: &Path,
    mode: Mode,
    pass: Option<&str>,
    force: bool,
    recipients: &[PublicIdentity],
    wards: &[(String, String)],
) -> Result<CommitReport> {
    commit_signed(path, mode, pass, force, recipients, wards, None)
}

/// Like [`commit_ex`]; `signer` signs the new version in a vault with write rights (it
/// must be a writer there, or nothing is written). Ignored in a vault without them.
pub fn commit_signed(
    path: &Path,
    mode: Mode,
    pass: Option<&str>,
    force: bool,
    recipients: &[PublicIdentity],
    wards: &[(String, String)],
    signer: Option<&Identity>,
) -> Result<CommitReport> {
    crate::shared::reject_unknown(path)?;
    if crate::shared::detect(path).is_some() {
        if shared_is_sealed(path) && (pass.is_some() || !recipients.is_empty() || !wards.is_empty())
        {
            return Err(crate::Error::Msg(
                "--pass, --to and --ward are not available for a shared-file vault with readers yet"
                    .into(),
            ));
        }
        shared_options_ok(mode, pass, recipients, wards)?;
        return crate::shared::commit_signed(path, force, signer);
    }
    let (live, vault_dir) = resolve_paths(path)?;
    if !vault_dir.join(CHART_NAME).is_file() {
        return Err(crate::Error::Msg(format!(
            "not tracked (no {}). Run `sigil vault track` first.",
            vault_dir.display()
        )));
    }
    if load_chart(&vault_dir)?.kind == ChartKind::Folder {
        if !live.is_dir() {
            return Err(crate::Error::Msg(format!(
                "live folder missing: {} (restore a version, or recreate the folder)",
                live.display()
            )));
        }
        return commit_tree(
            &live, &live, &vault_dir, mode, pass, force, recipients, wards, signer,
        );
    }
    if !live.is_file() {
        return Err(crate::Error::Msg(format!(
            "live file missing: {} (restore a version, or recreate the file)",
            live.display()
        )));
    }
    let data = fs::read(&live).map_err(|e| crate::Error::Msg(e.to_string()))?;
    commit_bytes(
        &live, &vault_dir, &data, mode, pass, force, recipients, signer,
    )
}

// Justification: as `commit_tree` below; `signer` is the optional writer key.
#[allow(clippy::too_many_arguments)]
fn commit_bytes(
    live: &Path,
    vault_dir: &Path,
    data: &[u8],
    mode: Mode,
    pass: Option<&str>,
    force: bool,
    recipients: &[PublicIdentity],
    signer: Option<&Identity>,
) -> Result<CommitReport> {
    let mut chart = load_chart(vault_dir)?;
    chart.live = live.to_path_buf();
    let gate = write_gate(&chart, signer, recipients)?;
    let digest = sha256(data);
    if let Ok(tip) = entry_by_n(&chart, chart.tip) {
        if tip.digest == digest && !force {
            return Ok(CommitReport {
                version: chart.tip,
                digest,
                size: tip.size,
                skipped: true,
                note: None,
                signed_by: None,
                head: None,
            });
        }
    }
    let recipients = effective_recipients(&chart, recipients)?;
    let next = chart.versions.iter().map(|v| v.n).max().unwrap_or(0) + 1;
    let name = payload_name(live);
    let sealed_to = single_version_keys(&chart, &recipients)?;
    let sg1 = seal_version(data, mode, pass, &name, &sealed_to)?;
    if !recipients.is_empty() {
        chart.plain_ok = false;
    }
    chart.recipients = recipients;
    let seal_file = seal_name(next);
    let seal_path = seal_path_in(vault_dir, &seal_file);
    fs::write(&seal_path, &sg1).map_err(|e| crate::Error::Msg(e.to_string()))?;
    let size = data.len() as u64;
    chart.versions.push(VersionEntry {
        n: next,
        seal: seal_file,
        digest,
        size,
        time: now_unix(),
        modes: None,
    });
    chart.tip = next;
    let signed = sign_and_write(&chart, gate, &seal_path, sha256(&sg1))?;
    Ok(CommitReport {
        version: next,
        digest,
        size,
        skipped: false,
        note: None,
        signed_by: signed.map(|s| s.0),
        head: signed.map(|s| s.1),
    })
}

/// True when the Codex holds an `ACCESS` entry of any kind (even a broken one).
fn access_file_present(vault_dir: &Path) -> bool {
    fs::symlink_metadata(vault_dir.join(crate::access::ACCESS_NAME)).is_ok()
}

/// Commands that would drop signed versions are refused in a vault with write rights: the
/// signed list names every version, and the write-limit check opens the version before
/// each one saved by a limited writer, so a dropped version would make the vault
/// unreadable or unverifiable.
fn refuse_if_access(vault_dir: &Path, what: &str) -> Result<()> {
    if access_file_present(vault_dir) {
        return Err(crate::Error::Msg(format!(
            "{what} is not available for a vault with write rights: readers check every \
             signed version, so none can be dropped; nothing was changed. To start smaller, \
             export the tip (sigil vault export) and keep it in a new vault"
        )));
    }
    Ok(())
}

/// A commit to a vault with write rights: the checked list, and the writer that signs.
struct Gate<'a> {
    access: crate::access::Access,
    rights: crate::access::Rights,
    id: &'a Identity,
}

/// Runs before anything is written. `None` for a vault without write rights. Refuses when
/// no key is given, when the key is not a writer, or when the remembered recipients were
/// changed since the last signed version and no `--to` names them again (an unsigned edit
/// of the CHART `to=` lines must not decide who a writer's next version is sealed to).
fn write_gate<'a>(
    chart: &Chart,
    signer: Option<&'a Identity>,
    explicit_to: &[PublicIdentity],
) -> Result<Option<Gate<'a>>> {
    let Some((access, rights)) = access_rights(chart)? else {
        return Ok(None);
    };
    let name = crate::shown::name(&chart.live.to_string_lossy());
    let Some(id) = signer else {
        return Err(crate::Error::Msg(format!(
            "{name} has write rights: only its writers can add versions. Add --identity with a writer's key (.sgk); nothing was written"
        )));
    };
    let k = crate::access::signer_key(id);
    if !rights.writers.contains(&k) {
        return Err(crate::Error::Msg(format!(
            "key {} is not a writer of {name}; nothing was written. An admin can add it: sigil vault access {name} --add-writer KEY.pub",
            crate::access::short(&k)
        )));
    }
    if chart.kind != ChartKind::Folder && !rights.limits_of(&k).is_empty() {
        return Err(crate::Error::Msg(format!(
            "key {} is limited to paths, which only a folder vault has; nothing was written",
            crate::access::short(&k)
        )));
    }
    if explicit_to.is_empty() {
        let last = rights.versions.last().map(|v| v.to);
        if last != Some(crate::access::recipients_digest(&chart.recipients)) {
            return Err(crate::Error::Msg(format!(
                "the remembered recipients of {name} (CHART to= lines) differ from the last signed version; nothing was written. Name them again with --to"
            )));
        }
    }
    Ok(Some(Gate { access, rights, id }))
}

/// The first of `identities` that is a writer of this vault (for saving unsaved edits).
fn writer_among<'a>(chart: &Chart, identities: &'a [Identity]) -> Option<&'a Identity> {
    let (_, r) = access_rights(chart).ok().flatten()?;
    identities
        .iter()
        .find(|id| r.writers.contains(&crate::access::signer_key(id)))
}

/// Finish a commit: in a vault with write rights, sign the new tip version and write the
/// list, then the CHART; otherwise just the CHART. If a write fails, the new seal is
/// removed and the old list put back, so the vault still opens as before. Returns the
/// signing key and the new head.
fn sign_and_write(
    chart: &Chart,
    gate: Option<Gate<'_>>,
    seal_path: &Path,
    file: [u8; 32],
) -> Result<Option<([u8; 32], [u8; 32])>> {
    let Some(g) = gate else {
        write_chart(chart)?;
        return Ok(None);
    };
    let res = (|| -> Result<[u8; 32]> {
        // Another commit since the gate ran would be overwritten: refuse instead.
        let now = crate::access::load(&chart.vault_dir)?
            .map(|a| a.entries.len())
            .unwrap_or(0);
        if now != g.access.entries.len() {
            return Err(crate::Error::Msg(
                "the vault's signed list changed during this commit; nothing was saved, try again"
                    .into(),
            ));
        }
        let v = entry_by_n(chart, chart.tip)?;
        let sv = crate::access::SignedVersion {
            n: v.n,
            seal: v.seal.clone(),
            digest: v.digest,
            size: v.size,
            time: v.time,
            modes: v.modes,
            file,
            to: crate::access::recipients_digest(&chart.recipients),
        };
        let (a, r) =
            crate::access::append(&g.access, &g.rights, crate::access::Op::Version(sv), g.id)?;
        crate::access::check_chart(&r, &chart_versions(chart), chart.tip)?;
        crate::access::write(&chart.vault_dir, &a)?;
        Ok(r.head())
    })();
    let head = match res {
        Ok(h) => h,
        Err(e) => {
            let _ = fs::remove_file(seal_path);
            return Err(e);
        }
    };
    if let Err(e) = write_chart(chart) {
        let _ = crate::access::write(&chart.vault_dir, &g.access);
        let _ = fs::remove_file(seal_path);
        return Err(e);
    }
    Ok(Some((crate::access::signer_key(g.id), head)))
}

/// Seal directory `src` as the next folder-vault version (SGDR); tip moves.
/// `src` is the live dir (ordinary commit) or a dirty export tree.
// Justification: each parameter is an independent user-facing seal option threaded
// straight from the CLI (mode, passphrase, covenant, geas, chunking, wards, recipients...).
// Bundling them into an options struct is a public-API refactor tracked separately;
// this PR keeps signatures stable.
#[allow(clippy::too_many_arguments)]
fn commit_tree(
    src: &Path,
    live: &Path,
    vault_dir: &Path,
    mode: Mode,
    pass: Option<&str>,
    force: bool,
    recipients: &[PublicIdentity],
    wards: &[(String, String)],
    signer: Option<&Identity>,
) -> Result<CommitReport> {
    let mut chart = load_chart(vault_dir)?;
    if chart.kind != ChartKind::Folder {
        return Err(crate::Error::Msg(
            "vault chart is a single-file vault, not a folder vault".into(),
        ));
    }
    chart.live = live.to_path_buf();
    let gate = write_gate(&chart, signer, recipients)?;
    let (digest, size, _n) = tree_digest(src)?;
    let modes = version_modes(src)?;
    if let Ok(tip) = entry_by_n(&chart, chart.tip) {
        // A permission-only change (same contents, new modes or empty folders) is a new
        // version too. Modified times alone are not: each version is a whole Tome, and
        // a re-saved or touched file would cost a full copy. A tip without a permissions
        // digest (an older chart) gets one new version that records them.
        if tip.digest == digest && tip.modes == modes && !force {
            return Ok(CommitReport {
                version: chart.tip,
                digest,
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
        if !paths.is_empty() && !skip_limit_check() {
            check_commit_within(&chart, src, &paths, pass, wards, g.id)?;
        }
    }
    let recipients = effective_recipients(&chart, recipients)?;
    let next = chart.versions.iter().map(|v| v.n).max().unwrap_or(0) + 1;
    let seal_file = seal_name(next);
    let seal_path = seal_path_in(vault_dir, &seal_file);
    let readers = read_scopes(&chart)?;
    seal_tree_version(src, &seal_path, mode, pass, &recipients, wards, &readers)?;
    if !recipients.is_empty() {
        chart.plain_ok = false;
    }
    chart.recipients = recipients;
    chart.versions.push(VersionEntry {
        n: next,
        seal: seal_file,
        digest,
        size,
        time: now_unix(),
        modes,
    });
    chart.tip = next;
    let file = if gate.is_some() {
        crate::sha256_path(&seal_path)?
    } else {
        [0u8; 32]
    };
    let signed = sign_and_write(&chart, gate, &seal_path, file)?;
    Ok(CommitReport {
        version: next,
        digest,
        size,
        skipped: false,
        note: None,
        signed_by: signed.map(|s| s.0),
        head: signed.map(|s| s.1),
    })
}

/// Re-seal cleartext from a writable `--export-dir` tree into the next vault version.
///
/// Requires `.sigil-dirty` sidecar (from `mount … --writable`).
///
/// - **Single-file** vault tip: on success the live file is updated to the committed bytes.
/// - **Folder** vault tip (SGDR): the export tree is sealed as a new SGDR version. The live
///   directory is synced (adds / edits / deletes) only when it was clean (matched a hot
///   version) or missing; otherwise it is left untouched and `note` says so.
///
/// Old seals stay immutable either way.
pub fn commit_from_export(
    export_dir: &Path,
    mode: Mode,
    pass: Option<&str>,
    force: bool,
    recipients: &[PublicIdentity],
) -> Result<CommitReport> {
    commit_from_export_ex(export_dir, mode, pass, force, recipients, &[])
}

/// Like [`commit_from_export`], with per-file `wards` for folder re-seal.
pub fn commit_from_export_ex(
    export_dir: &Path,
    mode: Mode,
    pass: Option<&str>,
    force: bool,
    recipients: &[PublicIdentity],
    wards: &[(String, String)],
) -> Result<CommitReport> {
    commit_from_export_signed(export_dir, mode, pass, force, recipients, wards, None)
}

/// Like [`commit_from_export_ex`]; `signer` signs the new version in a vault with write
/// rights (it must be a writer there, or nothing is written).
pub fn commit_from_export_signed(
    export_dir: &Path,
    mode: Mode,
    pass: Option<&str>,
    force: bool,
    recipients: &[PublicIdentity],
    wards: &[(String, String)],
    signer: Option<&Identity>,
) -> Result<CommitReport> {
    if !export_dir.is_dir() {
        return Err(crate::Error::Msg(format!(
            "export dir not found: {}",
            export_dir.display()
        )));
    }
    let meta = DirtyMeta::read(export_dir)?;
    if meta.kind == "folder" || is_dir_pack(&meta.seal) {
        return commit_folder_from_export(
            export_dir, &meta, mode, pass, force, recipients, wards, signer,
        );
    }
    if !meta.vault {
        return Err(crate::Error::Msg(
            "export is not vault-tracked; `sigil vault track` the live file first, then mount --vault --writable".into(),
        ));
    }
    let live = meta
        .live
        .clone()
        .ok_or_else(|| crate::Error::Msg("dirty sidecar missing live= for vault export".into()))?;
    let (_resolved_live, vault_dir) = resolve_paths(&live)?;
    if !vault_dir.join(CHART_NAME).is_file() {
        return Err(crate::Error::Msg(format!(
            "not tracked (no {}). Run `sigil vault track` first.",
            vault_dir.display()
        )));
    }
    let data = read_export_payload(export_dir)?;
    let report = commit_bytes(
        &live, &vault_dir, &data, mode, pass, force, recipients, signer,
    )?;
    if !report.skipped {
        if let Some(parent) = live.parent() {
            fs::create_dir_all(parent).map_err(|e| crate::Error::Msg(e.to_string()))?;
        }
        fs::write(&live, &data).map_err(|e| crate::Error::Msg(e.to_string()))?;
    }
    Ok(report)
}

// Justification: as `commit_tree`; `signer` is the optional writer key.
#[allow(clippy::too_many_arguments)]
fn commit_folder_from_export(
    export_dir: &Path,
    meta: &DirtyMeta,
    mode: Mode,
    pass: Option<&str>,
    force: bool,
    recipients: &[PublicIdentity],
    wards: &[(String, String)],
    signer: Option<&Identity>,
) -> Result<CommitReport> {
    let not_vault = || {
        crate::Error::Msg(
            "folder export is not from a folder vault — `sigil vault track DIR` then \
             `mount DIR … --vault --export-dir … --writable`, or pack the edited tree as a new \
             mark with `sigil inscribe EXPORT -o new.sg1`"
                .into(),
        )
    };
    if !meta.vault {
        return Err(not_vault());
    }
    let live = meta.live.clone().ok_or_else(not_vault)?;
    let (_l, vault_dir) = resolve_paths(&live)?;
    if !vault_dir.join(CHART_NAME).is_file() {
        return Err(crate::Error::Msg(format!(
            "not tracked (no {}). Run `sigil vault track` first.",
            vault_dir.display()
        )));
    }
    let chart = load_chart(&vault_dir)?;
    if chart.kind != ChartKind::Folder {
        return Err(not_vault());
    }
    let export_abs = fs::canonicalize(export_dir).unwrap_or_else(|_| export_dir.to_path_buf());
    if export_abs.starts_with(&live) || live.starts_with(&export_abs) {
        return Err(crate::Error::Msg(
            "export dir must not be inside the live folder (or contain it)".into(),
        ));
    }
    // Was the live working copy clean (matches some hot version) before we commit?
    let live_clean = if live.is_dir() {
        let d = tree_digest(&live)?.0;
        chart.versions.iter().any(|v| v.digest == d)
    } else {
        !live.exists()
    };
    let mut report = commit_tree(
        export_dir, &live, &vault_dir, mode, pass, force, recipients, wards, signer,
    )?;
    if !report.skipped {
        if live_clean {
            sync_tree(export_dir, &live)?;
        } else {
            report.note = Some(format!(
                "live folder {} has uncommitted edits — left untouched (tip v{} holds the export; \
                 `vault restore --force` to replace live)",
                live.display(),
                report.version
            ));
        }
    }
    Ok(report)
}

/// Collect the single cleartext payload from a dirty export (ignores `.sigil-dirty`).
fn read_export_payload(export_dir: &Path) -> Result<Vec<u8>> {
    let mut files = Vec::new();
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
        for ent in fs::read_dir(dir).map_err(|e| crate::Error::Msg(e.to_string()))? {
            let ent = ent.map_err(|e| crate::Error::Msg(e.to_string()))?;
            let p = ent.path();
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name == DIRTY_NAME || name.starts_with('.') {
                continue;
            }
            if p.is_dir() {
                walk(&p, out)?;
            } else if p.is_file() {
                out.push(p);
            }
        }
        Ok(())
    }
    walk(export_dir, &mut files)?;
    if files.is_empty() {
        return Err(crate::Error::Msg(format!(
            "no cleartext files in export {}",
            export_dir.display()
        )));
    }
    if files.len() != 1 {
        return Err(crate::Error::Msg(format!(
            "single-file dirty export must contain exactly one cleartext file (found {} under {}); folder vault tips re-seal via commit --from-export / commit_folder_from_export",
            files.len(),
            export_dir.display()
        )));
    }
    fs::read(&files[0]).map_err(|e| crate::Error::Msg(e.to_string()))
}

/// List versions from the chart (full retention).
pub fn list_versions(path: &Path) -> Result<Chart> {
    crate::shared::reject_unknown(path)?;
    if crate::shared::detect(path).is_some() {
        return crate::shared::versions(path);
    }
    let (_live, vault_dir) = resolve_paths(path)?;
    if !vault_dir.join(CHART_NAME).is_file() {
        return Err(crate::Error::Msg(format!(
            "not tracked (no {})",
            vault_dir.display()
        )));
    }
    load_chart(&vault_dir)
}

/// Restore tip (or `version`) over the live path. Mends a torn seal first if needed.
/// `identities` (`--identity`) unwrap encrypt-to CEKs when present.
pub fn restore(
    path: &Path,
    version: Option<u32>,
    pass: Option<&str>,
    identities: &[Identity],
) -> Result<RestoreReport> {
    restore_ex(path, version, pass, identities, &[], false)
}

/// Like [`restore`], with per-file `wards` and `force`.
///
/// Folder restore mirrors the version into the live dir (adds / overwrites / deletes
/// non-dot files). When the live dir's files match no saved version, they are first
/// committed as a new version (see [`save_unsaved_tree`]), unless `force`.
///
/// Single-file restore: when the live file matches no saved version (unsaved edits), it
/// first commits the live file as a new version (Reflection, the vault's remembered
/// recipients, and `pass` when given), so nothing is lost, and reports it in
/// [`RestoreReport::saved_first`]. If that commit fails, nothing is restored. `force`
/// skips the commit and discards the edits. The live file is replaced in one step (a
/// finished file renamed into place), never written over in place.
pub fn restore_ex(
    path: &Path,
    version: Option<u32>,
    pass: Option<&str>,
    identities: &[Identity],
    wards: &[(String, String)],
    force: bool,
) -> Result<RestoreReport> {
    crate::shared::reject_unknown(path)?;
    if crate::shared::detect(path).is_some() {
        if pass.is_some() || !wards.is_empty() {
            if shared_is_sealed(path) {
                return Err(crate::Error::Msg(
                    "--pass and --ward are not available for a shared-file vault with readers yet"
                        .into(),
                ));
            }
            return Err(crate::Error::Msg(
                "a shared-file vault cannot be locked yet (no --pass, --to or --ward); use a vault in the default layout for locked versions".into(),
            ));
        }
        return crate::shared::restore_keys(path, version, force, identities);
    }
    let (live, vault_dir) = resolve_paths(path)?;
    if !vault_dir.join(CHART_NAME).is_file() {
        return Err(crate::Error::Msg(format!(
            "not tracked (no {})",
            vault_dir.display()
        )));
    }
    let chart = load_chart(&vault_dir)?;
    let n = version.unwrap_or(chart.tip);
    let entry = entry_by_n(&chart, n)?.clone();
    let seal_path = seal_path_in(&chart.vault_dir, &entry.seal);
    if !seal_path.is_file() {
        return Err(crate::Error::Msg(format!(
            "missing seal {} for v{n}",
            seal_path.display()
        )));
    }
    if chart.kind == ChartKind::Folder {
        return restore_tree(
            &chart, &entry, &seal_path, &live, pass, identities, wards, force,
        );
    }
    let raw = fs::read(&seal_path).map_err(|e| crate::Error::Msg(e.to_string()))?;
    let mut mended = false;
    // Unseal may still succeed within Seal budget while shards remain torn.
    // Mend + persist whenever unseal fails, or verify shows a damaged mark.
    let seal_bytes = match unseal_ex_keys(&raw, pass, &[], identities) {
        Ok(_) if !mark_torn(&raw) => raw,
        // Same deeper / soft-salvage mend as `sigil mend` (not hard-only `mend_bytes`).
        // A tip with CRC-good shards below `need` can still be restored when the
        // deeper repair recovers gold; refusing here contradicted `sigil mend`.
        opened => match mend_bytes_ex(&raw, true) {
            Ok((healed, _)) => {
                // Persist only a healed mark that opens; atomic so a crash can't tear v{n}.
                unseal_ex_keys(&healed, pass, &[], identities)?;
                write_seal_atomic(&seal_path, &healed)?;
                mended = true;
                healed
            }
            // Opened within budget but couldn't be re-sealed clean: restore from it as-is.
            Err(_) if opened.is_ok() => raw,
            Err(e) => return Err(e),
        },
    };
    let (plain, meta) = crate::unseal_meta_keys(&seal_bytes, pass, &[], identities)?;
    let digest = sha256(&plain);
    if digest != entry.digest && chart.signed {
        // With write rights the signed digest is the only one that counts.
        return Err(crate::Error::Msg(format!(
            "v{n}: restored bytes do not match the signed digest (the seal was replaced); nothing was restored"
        )));
    }
    if digest != entry.digest {
        // Prefer the seal's own true-name if chart drifted; still refuse a mismatch. A v3
        // encrypted seal keeps it inside the ciphertext (its label holds a keyed fingerprint).
        let (h, _, _) = locate_header(&seal_bytes)?;
        let true_name = meta.map(|m| m.digest).unwrap_or(h.digest);
        if digest != true_name {
            return Err(crate::Error::Msg(
                "restored bytes do not match seal true-name".into(),
            ));
        }
    }
    let saved_first = if force {
        None
    } else {
        save_unsaved_edits(&live, &vault_dir, &chart, pass, identities)?
    };
    if let Some(parent) = live.parent() {
        fs::create_dir_all(parent).map_err(|e| crate::Error::Msg(e.to_string()))?;
    }
    let mut outs = crate::out_guard::Outputs::new(&[&seal_path], true);
    let work = outs.add(&live)?;
    fs::write(&work, &plain).map_err(|e| crate::Error::Msg(e.to_string()))?;
    outs.place()?;
    Ok(RestoreReport {
        version: n,
        digest,
        size: plain.len() as u64,
        path: live,
        mended,
        saved_first,
    })
}

// Justification: each parameter is an independent user-facing seal option threaded
// straight from the CLI (mode, passphrase, covenant, geas, chunking, wards, recipients...).
// Bundling them into an options struct is a public-API refactor tracked separately;
// this PR keeps signatures stable.
#[allow(clippy::too_many_arguments)]
fn restore_tree(
    chart: &Chart,
    entry: &VersionEntry,
    seal_path: &Path,
    live: &Path,
    pass: Option<&str>,
    identities: &[Identity],
    wards: &[(String, String)],
    force: bool,
) -> Result<RestoreReport> {
    if live.exists() && !live.is_dir() {
        return Err(crate::Error::Msg(format!(
            "folder vault live path is not a directory: {}",
            live.display()
        )));
    }
    check_write_limits(chart, entry.n, pass, identities, wards)?;
    let parent = live.parent().unwrap_or_else(|| Path::new("."));
    let stage = parent.join(format!(
        ".{}.sigil-restore-{}-{}",
        live.file_name().and_then(|n| n.to_str()).unwrap_or("live"),
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let result = (|| -> Result<([u8; 32], u64, bool, Option<u32>)> {
        // WORK/SGWK members heal chunk-by-chunk. Persist the healed pack only after
        // the restored tree matches the chart true-name, and atomically.
        let (_n, healed) =
            unseal_dir_mend_keys(seal_path, &stage, pass, &[], &[], wards, identities)?;
        let (digest, size, _n) = tree_digest(&stage)?;
        if digest != entry.digest {
            return Err(crate::Error::Msg(format!(
                "restored tree does not match CHART tree true-name for v{}",
                entry.n
            )));
        }
        let mended = if let Some(pack) = healed {
            write_seal_atomic(seal_path, &pack)?;
            true
        } else {
            false
        };
        // Only once the version has opened with the keys given (so a locked vault's
        // edits are saved locked too): save edits that match no version, then replace.
        let saved_first = if force {
            None
        } else {
            save_unsaved_tree(live, chart, pass, wards, identities)?
        };
        sync_tree(&stage, live)?;
        Ok((digest, size, mended, saved_first))
    })();
    let _ = fs::remove_dir_all(&stage);
    let (digest, size, mended, saved_first) = result?;
    Ok(RestoreReport {
        version: entry.n,
        digest,
        size,
        path: live.to_path_buf(),
        mended,
        saved_first,
    })
}

/// Folder vault: when the live folder's files match no saved version (unsaved edits),
/// commit them as the next version so a restore cannot lose them, as
/// [`save_unsaved_edits`] does for a single file (Reflection, the vault's remembered
/// recipients, `pass` and `wards` when given). Returns that version number. If the
/// commit fails, nothing is restored.
fn save_unsaved_tree(
    live: &Path,
    chart: &Chart,
    pass: Option<&str>,
    wards: &[(String, String)],
    identities: &[Identity],
) -> Result<Option<u32>> {
    if !live.is_dir() {
        return Ok(None);
    }
    // A folder with no files (only empty folders or dotfiles, which a restore never
    // touches) has nothing to lose.
    let (d, _, files) = tree_digest(live)?;
    if files == 0 || chart.versions.iter().any(|v| v.digest == d) {
        return Ok(None);
    }
    let r = commit_tree(
        live,
        live,
        &chart.vault_dir,
        Mode::Reflection,
        pass,
        false,
        &[],
        wards,
        writer_among(chart, identities),
    )
    .map_err(|e| {
        crate::Error::Msg(format!(
            "{} has unsaved edits and they could not be saved as a new version first ({e}); \
             nothing was restored. Save them with `sigil vault commit`, or add --force to discard them",
            crate::shown::name(&live.to_string_lossy())
        ))
    })?;
    Ok(Some(r.version))
}

/// Single-file vault: when `live` is a file whose bytes match no saved version, commit
/// it as the next version so a restore cannot lose it. Returns that version number.
/// The file is read into memory once, as `vault commit` does. A live path that is a
/// symbolic link or anything other than a regular file is refused (nothing restored).
fn save_unsaved_edits(
    live: &Path,
    vault_dir: &Path,
    chart: &Chart,
    pass: Option<&str>,
    identities: &[Identity],
) -> Result<Option<u32>> {
    let Ok(meta) = fs::symlink_metadata(live) else {
        return Ok(None);
    };
    if !meta.is_file() {
        return Err(crate::Error::Msg(format!(
            "live path {} is not a regular file; nothing was restored",
            crate::shown::name(&live.to_string_lossy())
        )));
    }
    let data = fs::read(live).map_err(|e| crate::Error::Msg(e.to_string()))?;
    let digest = sha256(&data);
    if chart.versions.iter().any(|v| v.digest == digest) {
        return Ok(None);
    }
    let r = commit_bytes(
        live,
        vault_dir,
        &data,
        Mode::Reflection,
        pass,
        false,
        &[],
        writer_among(chart, identities),
    )
        .map_err(|e| {
            crate::Error::Msg(format!(
                "{} has unsaved edits and they could not be saved as a new version first ({e}); \
                 nothing was restored. Save them with `sigil vault commit`, or add --force to discard them",
                crate::shown::name(&live.to_string_lossy())
            ))
        })?;
    Ok(Some(r.version))
}

/// True when a classic `.sg1` still opens within mend budget but shards/Merkle
/// (or its primary header) are damaged.
fn mark_torn(raw: &[u8]) -> bool {
    crate::work::star_torn(raw)
}

/// Replace a version seal via temp file + rename (never a half-written v{n}).
fn write_seal_atomic(seal_path: &Path, bytes: &[u8]) -> Result<()> {
    let mut tmp = seal_path.as_os_str().to_os_string();
    tmp.push(".mend-part");
    let tmp = PathBuf::from(tmp);
    fs::write(&tmp, bytes).map_err(|e| crate::Error::Msg(e.to_string()))?;
    fs::rename(&tmp, seal_path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        crate::Error::Msg(e.to_string())
    })
}

/// Drop old version seals, keeping the newest `keep` (and always the tip).
///
/// Under **light** retention, seals that would leave the chart must go to
/// `--cold DIR` first (kit place when possible, else a plain `.sg1` copy),
/// unless `--force-drop` is set. **Full** retention with an explicit keep
/// still allows drop-without-cold (legacy); pass `--cold` to archive anyway.
pub fn prune(path: &Path, keep: u32) -> Result<PruneReport> {
    prune_with(path, keep, None, false)
}

/// Like [`prune`], with optional cold-kit handoff and force-drop escape hatch.
pub fn prune_with(
    path: &Path,
    keep: u32,
    cold: Option<&Path>,
    force_drop: bool,
) -> Result<PruneReport> {
    crate::shared::refuse_if_shared(path, "vault prune")?;
    if keep == 0 {
        return Err(crate::Error::Msg("--keep must be ≥ 1".into()));
    }
    let (_live, vault_dir) = resolve_paths(path)?;
    refuse_if_access(&vault_dir, "vault prune")?;
    let mut chart = load_chart(&vault_dir)?;
    chart.versions.sort_by_key(|v| v.n);
    let tip = chart.tip;
    let mut removed = Vec::new();
    let cold_owned = cold.map(|p| p.to_path_buf());
    if chart.versions.len() <= keep as usize {
        return Ok(PruneReport {
            removed,
            kept: chart.versions.len() as u32,
            tip,
            cold_dir: cold_owned,
        });
    }
    let cutoff = chart.versions.len() - keep as usize;
    let dropping: Vec<VersionEntry> = chart
        .versions
        .iter()
        .enumerate()
        .filter(|(i, v)| *i < cutoff && v.n != tip)
        .map(|(_, v)| v.clone())
        .collect();
    if !dropping.is_empty() {
        let is_light = matches!(chart.retention, RetentionPolicy::Light { .. });
        if is_light && cold.is_none() && !force_drop {
            return Err(crate::Error::Msg(
                "light retention prune would drop version seals — pass --cold DIR                  (Frost Rune placement or a plain copy) or --force-drop to discard without a cold folder"
                    .into(),
            ));
        }
        if let Some(cold_root) = cold {
            fs::create_dir_all(cold_root).map_err(|e| crate::Error::Msg(e.to_string()))?;
            for v in &dropping {
                cold_archive_version(&chart.vault_dir, v, cold_root)?;
            }
        }
    }
    let mut kept_entries = Vec::new();
    let mut gone_files = Vec::new();
    for (i, v) in chart.versions.iter().enumerate() {
        if i < cutoff && v.n != tip {
            gone_files.push(seal_path_in(&chart.vault_dir, &v.seal));
            removed.push(v.n);
        } else {
            kept_entries.push(v.clone());
        }
    }
    chart.versions = kept_entries;
    // Chart first, files after: a crash leaves an orphan seal (`sigil gc` reclaims it),
    // never a chart entry whose seal is gone.
    write_chart(&chart)?;
    for p in gone_files {
        let _ = fs::remove_file(&p);
    }
    Ok(PruneReport {
        removed,
        kept: chart.versions.len() as u32,
        tip,
        cold_dir: cold_owned,
    })
}

#[derive(Clone, Debug)]
pub struct RemoveVersionReport {
    pub removed: u32,
    pub tip: u32,
    /// Versions still in the chart afterwards.
    pub remaining: u32,
    /// Where the seal was archived first (if it was).
    pub cold_dir: Option<PathBuf>,
    pub dry_run: bool,
}

/// `<container>/cold` for a vault that lives in a `name.sigil/` container.
pub fn cold_here(path: &Path) -> Result<PathBuf> {
    crate::shared::refuse_if_shared(path, "--cold-here")?;
    let (_live, vault_dir) = resolve_paths(path)?;
    if !is_container_vault_dir(&vault_dir) {
        return Err(crate::Error::Msg(
            "--cold-here needs a Codex (`name.sigil/` folder); run `sigil tidy` first, or pass --cold DIR".into(),
        ));
    }
    Ok(vault_dir.join(crate::container::COLD_DIR))
}

/// Remove one named version from the chart and delete its seal.
///
/// Policy: the **tip** can never be removed (commit a newer version first), nor the only
/// version. Under **light** retention the seal must go to a cold kit (`cold`) first, or be
/// discarded on purpose with `force_drop`; under **full** retention an explicit remove is
/// allowed (add `cold` to archive anyway). The chart is rewritten before the seal file is
/// deleted, so a crash leaves an orphan for `sigil gc`, never a dangling chart entry.
pub fn remove_version(
    path: &Path,
    n: u32,
    cold: Option<&Path>,
    force_drop: bool,
    dry_run: bool,
) -> Result<RemoveVersionReport> {
    crate::shared::refuse_if_shared(path, "vault remove")?;
    let (_live, vault_dir) = resolve_paths(path)?;
    refuse_if_access(&vault_dir, "vault remove")?;
    let mut chart = load_chart(&vault_dir)?;
    let entry = entry_by_n(&chart, n)?.clone();
    if n == chart.tip {
        return Err(crate::Error::Msg(format!(
            "v{n} is the tip and cannot be removed; commit a newer version first"
        )));
    }
    if chart.versions.len() <= 1 {
        return Err(crate::Error::Msg(
            "refusing to remove the only version".into(),
        ));
    }
    if matches!(chart.retention, RetentionPolicy::Light { .. }) && cold.is_none() && !force_drop {
        return Err(crate::Error::Msg(
            "light retention: removing a version needs --cold DIR (or --cold-here) to keep a cold folder (Frost Rune), or --force-drop to discard it"
                .into(),
        ));
    }
    let report = RemoveVersionReport {
        removed: n,
        tip: chart.tip,
        remaining: chart.versions.len() as u32 - 1,
        cold_dir: cold.map(|p| p.to_path_buf()),
        dry_run,
    };
    if dry_run {
        return Ok(report);
    }
    if let Some(cold_root) = cold {
        fs::create_dir_all(cold_root).map_err(|e| crate::Error::Msg(e.to_string()))?;
        cold_archive_version(&chart.vault_dir, &entry, cold_root)?;
    }
    chart.versions.retain(|v| v.n != n);
    write_chart(&chart)?;
    let _ = fs::remove_file(seal_path_in(&chart.vault_dir, &entry.seal));
    Ok(report)
}

/// Place a version seal into `cold_root/vN/` via kit place when safe; else copy the `.sg1`.
fn cold_archive_version(vault_dir: &Path, entry: &VersionEntry, cold_root: &Path) -> Result<()> {
    let seal_path = seal_path_in(vault_dir, &entry.seal);
    let bytes = fs::read(&seal_path).map_err(|e| {
        crate::Error::Msg(format!(
            "read seal {} for the cold copy: {e}",
            seal_path.display()
        ))
    })?;
    let dest = cold_root.join(format!("v{}", entry.n));
    fs::create_dir_all(&dest).map_err(|e| crate::Error::Msg(e.to_string()))?;
    // Kit place is single-star: on an SGDR folder pack `locate_header` would find only
    // the first inner star and archive that alone. Folder versions go cold as a plain copy.
    let placed = if bytes.starts_with(&crate::folder::DIR_MAGIC) {
        Err(crate::Error::Msg(
            "Tome (Frost Rune place is single-star only)".into(),
        ))
    } else {
        crate::kit::place(&bytes, &dest, crate::kit::DEFAULT_DRIVES)
    };
    match placed {
        Ok(_) => Ok(()),
        Err(kit_err) => {
            // Glyph (no repair budget) or Reflection with too few drives: keep the mark as a file.
            let archive_name = if entry.seal.is_empty() {
                seal_name(entry.n)
            } else {
                entry.seal.clone()
            };
            fs::write(dest.join(&archive_name), &bytes).map_err(|e| {
                crate::Error::Msg(format!(
                    "cold plain copy to {}: {e} (`sigil frost place` also failed: {kit_err})",
                    dest.display()
                ))
            })?;
            let note = format!(
                "sigil-cold-archive=1\nkind=plain-sg1\nseal={archive_name}\nkit_error={kit_err}\n"
            );
            let _ = fs::write(dest.join("ARCHIVE"), note);
            Ok(())
        }
    }
}

/// Read retention policy from a live path / Codex / older `.sgv`.
pub fn get_retention(path: &Path) -> Result<RetentionPolicy> {
    crate::shared::refuse_if_shared(path, "vault retention")?;
    let (_live, vault_dir) = resolve_paths(path)?;
    if !vault_dir.join(CHART_NAME).is_file() {
        return Err(crate::Error::Msg(format!(
            "not tracked (no {}). Run `sigil vault track` first.",
            vault_dir.display()
        )));
    }
    Ok(load_chart(&vault_dir)?.retention)
}

/// Set chart retention (`full` or `light` with keep≥1) and rewrite CHART.
pub fn set_retention(path: &Path, policy: RetentionPolicy) -> Result<RetentionPolicy> {
    crate::shared::refuse_if_shared(path, "vault retention")?;
    if let RetentionPolicy::Light { keep } = policy {
        if keep == 0 {
            return Err(crate::Error::Msg("light --keep must be ≥ 1".into()));
        }
    }
    let (_live, vault_dir) = resolve_paths(path)?;
    if !vault_dir.join(CHART_NAME).is_file() {
        return Err(crate::Error::Msg(format!(
            "not tracked (no {}). Run `sigil vault track` first.",
            vault_dir.display()
        )));
    }
    if matches!(policy, RetentionPolicy::Light { .. }) {
        refuse_if_access(&vault_dir, "light retention")?;
    }
    let mut chart = load_chart(&vault_dir)?;
    chart.retention = policy;
    write_chart(&chart)?;
    Ok(policy)
}

/// Remembered encrypt-to recipients for a vault (public keys only).
pub fn get_recipients(path: &Path) -> Result<Vec<PublicIdentity>> {
    if crate::shared::detect(path).is_some() {
        return Ok(Vec::new());
    }
    let (_live, vault_dir) = resolve_paths(path)?;
    if !vault_dir.join(CHART_NAME).is_file() {
        return Err(crate::Error::Msg(format!(
            "not tracked (no {}). Run `sigil vault track` first.",
            vault_dir.display()
        )));
    }
    Ok(load_chart(&vault_dir)?.recipients)
}

/// Replace remembered recipients (empty `recipients` = `--clear`: future versions go
/// plain on purpose). Existing version seals are never rewritten.
pub fn set_recipients(path: &Path, recipients: &[PublicIdentity]) -> Result<Vec<PublicIdentity>> {
    crate::shared::refuse_if_shared(path, "vault recipients")?;
    let (_live, vault_dir) = resolve_paths(path)?;
    if !vault_dir.join(CHART_NAME).is_file() {
        return Err(crate::Error::Msg(format!(
            "not tracked (no {}). Run `sigil vault track` first.",
            vault_dir.display()
        )));
    }
    if access_file_present(&vault_dir) {
        return Err(crate::Error::Msg(
            "this vault has write rights: choose recipients on a signed commit instead \
             (sigil vault commit PATH --to KEY.pub --identity WRITER.sgk); nothing was changed"
                .into(),
        ));
    }
    let mut chart = load_chart(&vault_dir)?;
    chart.recipients = dedup_recipients(recipients);
    chart.plain_ok = chart.recipients.is_empty();
    write_chart(&chart)?;
    Ok(chart.recipients)
}

/// One line per recipient: short hint (as in SGTO) + X25519 public key.
pub fn format_recipients(rs: &[PublicIdentity]) -> String {
    if rs.is_empty() {
        return "encrypt-to: none remembered (new versions are not encrypt-to)\n".into();
    }
    let mut out = format!(
        "encrypt-to: {} remembered recipient{}\n",
        rs.len(),
        if rs.len() == 1 { "" } else { "s" }
    );
    for r in rs {
        out.push_str(&format!(
            "  hint={}  x25519={}\n",
            hex::encode(r.hint()),
            hex::encode(r.x25519_pk)
        ));
    }
    out
}

pub fn format_retention(policy: RetentionPolicy) -> String {
    match policy {
        RetentionPolicy::Full => "retention=full (keep all version seals in the chart)".into(),
        RetentionPolicy::Light { keep } => format!(
            "retention=light keep={keep} (newest {keep} hot; older need --cold before prune)"
        ),
    }
}

/// Keep count to apply after a successful commit: explicit `--keep`, else light policy, else none.
pub fn commit_prune_keep(chart: &Chart, keep_override: Option<u32>) -> Option<u32> {
    if let Some(k) = keep_override {
        return Some(k);
    }
    chart.retention.keep()
}

/// After a non-skipped commit, prune when light policy (or explicit keep) says so.
pub fn maybe_prune_after_commit(
    path: &Path,
    keep_override: Option<u32>,
    cold: Option<&Path>,
    force_drop: bool,
) -> Result<Option<PruneReport>> {
    if crate::shared::detect(path).is_some() {
        if keep_override.is_some() || cold.is_some() || force_drop {
            return Err(crate::Error::Msg(
                "--keep, --cold and --force-drop are not available for a shared-file vault yet"
                    .into(),
            ));
        }
        return Ok(None);
    }
    let (_live, vault_dir) = resolve_paths(path)?;
    let chart = load_chart(&vault_dir)?;
    let Some(keep) = commit_prune_keep(&chart, keep_override) else {
        return Ok(None);
    };
    Ok(Some(prune_with(path, keep, cold, force_drop)?))
}

fn shared_is_sealed(path: &Path) -> bool {
    crate::shared::detect(path).is_some_and(|(_, dir)| crate::shared::is_sealed_codex(&dir))
}

/// Options a shared-file vault cannot take yet: locking (`--pass`, `--to`, `--ward`) and
/// modes other than Reflection. `track --shared --to` does not use this: `--to` there
/// opts into the sealed layout.
fn shared_options_ok(
    mode: Mode,
    pass: Option<&str>,
    recipients: &[PublicIdentity],
    wards: &[(String, String)],
) -> Result<()> {
    if pass.is_some() || !recipients.is_empty() || !wards.is_empty() {
        return Err(crate::Error::Msg(
            "a shared-file vault cannot be locked yet (no --pass, --to or --ward); use a vault in the default layout for locked versions".into(),
        ));
    }
    if mode != Mode::Reflection {
        return Err(crate::Error::Msg(
            "a shared-file vault stores Reflection seals only (leave out --mode)".into(),
        ));
    }
    Ok(())
}

/// Start a shared-file vault for the folder `live` (opt-in layout; see `docs/SHARED-VAULT.md`).
fn track_shared_checked(
    live: &Path,
    mode: Mode,
    pass: Option<&str>,
    recipients: &[PublicIdentity],
    wards: &[(String, String)],
) -> Result<()> {
    crate::shared::reject_unknown(live)?;
    if pass.is_some() || !wards.is_empty() {
        let msg = if !recipients.is_empty() {
            "--pass and --ward are not available for a shared-file vault with readers yet"
        } else {
            "a shared-file vault cannot be locked yet (no --pass, --to or --ward); use a vault in the default layout for locked versions"
        };
        return Err(crate::Error::Msg(msg.into()));
    }
    if mode != Mode::Reflection {
        return Err(crate::Error::Msg(
            "a shared-file vault stores Reflection seals only (leave out --mode)".into(),
        ));
    }
    if vault_dir_for(live).join(CHART_NAME).is_file() {
        return Err(crate::Error::Msg(format!(
            "already tracked in the default layout ({}); the layout of an existing vault does not change",
            vault_dir_for(live).display()
        )));
    }
    Ok(())
}

pub fn track_shared(
    live: &Path,
    mode: Mode,
    pass: Option<&str>,
    recipients: &[PublicIdentity],
    wards: &[(String, String)],
) -> Result<TrackReport> {
    track_shared_checked(live, mode, pass, recipients, wards)?;
    crate::shared::track_with(live, recipients)
}

/// Like [`track_shared`] for a sealed vault, with `id` the first admin and writer.
/// Write rights are signed before the Codex is renamed into place.
pub fn track_shared_rights(
    live: &Path,
    mode: Mode,
    pass: Option<&str>,
    recipients: &[PublicIdentity],
    wards: &[(String, String)],
    id: &crate::keys::Identity,
) -> Result<TrackReport> {
    track_shared_checked(live, mode, pass, recipients, wards)?;
    crate::shared::track_with_rights(live, recipients, id)
}

/// Write one version (default: tip) as a standalone `.sg1` at `out`, which opens without
/// the vault. Default layout: a byte copy of that version's seal. Shared-file layout: a
/// new Tome built from the checked items. Never overwrites `out`.
pub fn export(
    path: &Path,
    version: Option<u32>,
    out: &Path,
) -> Result<crate::shared::ExportReport> {
    crate::shared::reject_unknown(path)?;
    if crate::shared::detect(path).is_some() {
        return crate::shared::export(path, version, out);
    }
    let (_live, vault_dir) = resolve_paths(path)?;
    if !vault_dir.join(CHART_NAME).is_file() {
        return Err(crate::Error::Msg(format!(
            "not tracked (no {})",
            vault_dir.display()
        )));
    }
    let chart = load_chart(&vault_dir)?;
    let entry = entry_by_n(&chart, version.unwrap_or(chart.tip))?.clone();
    let seal = seal_path_in(&vault_dir, &entry.seal);
    check_signed_seal(&chart, &entry, &seal)?;
    if out.exists() {
        return Err(crate::Error::Msg(format!(
            "{} already exists; nothing was written",
            out.display()
        )));
    }
    let part = crate::folder::scratch_beside(out, "part");
    let res = fs::copy(&seal, &part)
        .map_err(|e| crate::Error::Msg(format!("copy v{}: {e}", entry.n)))
        .and_then(|_| crate::shared::place_new(&part, out));
    if res.is_err() {
        let _ = fs::remove_file(&part);
    }
    res?;
    Ok(crate::shared::ExportReport {
        version: entry.n,
        size: entry.size,
        out: out.to_path_buf(),
    })
}

/// What `sigil vault access` reports about a vault's write rights.
#[derive(Clone, Debug)]
pub struct AccessReport {
    /// The live file or folder.
    pub live: PathBuf,
    /// Write rights are on (the vault has a signed list).
    pub on: bool,
    /// Keys that may add versions.
    pub writers: Vec<[u8; 32]>,
    /// Keys that may change rights.
    pub admins: Vec<[u8; 32]>,
    /// Signed versions.
    pub versions: usize,
    /// Entries in the signed list.
    pub entries: usize,
    /// Hash of the newest entry; pin it to check for cutting or rollback later.
    pub head: Option<[u8; 32]>,
    /// Result of the `--pin` check.
    pub pin: crate::access::PinCheck,
    /// Read scopes in force: (path, X25519 key).
    pub readers: Vec<(String, [u8; 32])>,
    /// Write limits in force: (path, Ed25519 writer key).
    pub limits: Vec<(String, [u8; 32])>,
}

/// A change to who holds which right (signed by an admin).
#[derive(Clone, Debug)]
pub enum AccessChange {
    /// Let this key add versions.
    AddWriter(PublicIdentity),
    /// Let this key change rights.
    AddAdmin(PublicIdentity),
    /// Take every right away from this key.
    Remove(PublicIdentity),
    /// Let this key read the files under this path, in versions saved from now on.
    AddReader(String, PublicIdentity),
    /// Take that read scope away (for versions saved from now on).
    RemoveReader(String, PublicIdentity),
    /// Limit this writer to the files under this path (repeat for more paths).
    LimitWriter(String, PublicIdentity),
    /// Take one path limit away (not the last one).
    UnlimitWriter(String, PublicIdentity),
    /// Retire the sealed vault's name key. The next commit draws a new one.
    RotateKey,
}

fn scopes_json(list: &[(String, [u8; 32])]) -> String {
    list.iter()
        .map(|(p, k)| {
            format!(
                "{{\"path\":{},\"key\":\"{}\"}}",
                crate::doctor::json_str(p),
                hex32(k)
            )
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn checked_chart(path: &Path) -> Result<Chart> {
    crate::shared::reject_unknown(path)?;
    if crate::shared::detect(path).is_some() {
        return crate::shared::access_chart(path);
    }
    let (_live, vault_dir) = resolve_paths(path)?;
    if !vault_dir.join(CHART_NAME).is_file() {
        return Err(crate::Error::Msg(format!(
            "not tracked (no {}). Run `sigil vault track` first.",
            vault_dir.display()
        )));
    }
    load_chart(&vault_dir)
}

fn report_of(
    chart: &Chart,
    r: Option<&crate::access::Rights>,
    entries: usize,
    pin: crate::access::PinCheck,
) -> AccessReport {
    AccessReport {
        live: chart.live.clone(),
        on: r.is_some(),
        writers: r.map(|r| r.writers.clone()).unwrap_or_default(),
        admins: r.map(|r| r.admins.clone()).unwrap_or_default(),
        versions: r.map_or(0, |r| r.versions.len()),
        entries,
        head: r.map(|r| r.head()),
        pin,
        readers: r.map(|r| r.readers.clone()).unwrap_or_default(),
        limits: r.map(|r| r.limits.clone()).unwrap_or_default(),
    }
}

/// Check a vault's write rights: every entry of the signed list, every version against the
/// CHART, and (with `pin`) that the list still holds a head pinned earlier. Errors name the
/// entry or version. A `pin` on a vault with no signed list is an error (the list is gone).
pub fn access_report(path: &Path, pin: Option<&str>) -> Result<AccessReport> {
    let chart = checked_chart(path)?;
    match access_rights(&chart)? {
        None => {
            if pin.is_some() {
                return Err(crate::Error::Msg(
                    "the pinned head cannot be found: this vault has no signed list (write \
                     rights were never on, or the list was removed); refusing"
                        .into(),
                ));
            }
            Ok(report_of(
                &chart,
                None,
                0,
                crate::access::PinCheck::NotCheckable,
            ))
        }
        Some((a, r)) => {
            let p = crate::access::check_pin(&r, pin)?;
            Ok(report_of(&chart, Some(&r), a.entries.len(), p))
        }
    }
}

/// The signed record of chart version `v`, whose seal file hashes to `file`.
fn signed_version_of(
    v: &VersionEntry,
    file: [u8; 32],
    to: [u8; 32],
) -> crate::access::SignedVersion {
    crate::access::SignedVersion {
        n: v.n,
        seal: v.seal.clone(),
        digest: v.digest,
        size: v.size,
        time: v.time,
        modes: v.modes,
        file,
        to,
    }
}

/// Turn write rights on: `id` becomes the first admin and writer, and signs every version
/// already in the vault (vouching for them). Refused for a vault that already has them,
/// light retention, a version whose seal file is missing, or (shared-file layout) a
/// version whose list does not open or does not match the chart.
pub fn access_start(path: &Path, id: &Identity) -> Result<AccessReport> {
    let chart = checked_chart(path)?;
    if access_file_present(&chart.vault_dir) {
        return Err(crate::Error::Msg(
            "write rights are already on for this vault; nothing was changed".into(),
        ));
    }
    if matches!(chart.retention, RetentionPolicy::Light { .. }) {
        return Err(crate::Error::Msg(
            "write rights need full retention for now (sigil vault retention PATH --full); \
             nothing was changed"
                .into(),
        ));
    }
    let to = crate::access::recipients_digest(&chart.recipients);
    let mut adopt = Vec::with_capacity(chart.versions.len());
    if crate::shared::is_shared_codex(&chart.vault_dir) {
        // Shared-file layout: each version is its list `lists/vN.sg1` (which names every
        // stored item by fingerprint); each list must open and match the chart first.
        let files = crate::shared::list_files_to_vouch(path, std::slice::from_ref(id))?;
        let same = files.len() == chart.versions.len()
            && files
                .iter()
                .zip(&chart.versions)
                .all(|((n, _), v)| *n == v.n);
        if !same {
            return Err(crate::Error::Msg(
                "the SHARED chart changed while write rights were being turned on; nothing was changed"
                    .into(),
            ));
        }
        for (v, (_, file)) in chart.versions.iter().zip(files) {
            adopt.push(signed_version_of(v, file, to));
        }
    } else {
        for v in &chart.versions {
            let seal = seal_path_in(&chart.vault_dir, &v.seal);
            if v.seal != seal_name(v.n) || !seal.is_file() {
                return Err(crate::Error::Msg(format!(
                    "v{}: seal file {} is missing; nothing was changed",
                    v.n, v.seal
                )));
            }
            adopt.push(signed_version_of(v, crate::sha256_path(&seal)?, to));
        }
    }
    let (a, r) = crate::access::start(id, adopt)?;
    crate::access::check_chart(&r, &chart_versions(&chart), chart.tip)?;
    crate::access::write(&chart.vault_dir, &a)?;
    if crate::shared::is_shared_codex(&chart.vault_dir) {
        // ACCESS is written first. A crash after that write leaves both markers;
        // load treats ACCESS as authoritative until the line is dropped.
        crate::shared::clear_write_rights_off(&chart.vault_dir)?;
    }
    Ok(report_of(
        &chart,
        Some(&r),
        a.entries.len(),
        crate::access::PinCheck::Same,
    ))
}

fn signing_half(p: &PublicIdentity) -> Result<[u8; 32]> {
    if p.ed25519_pk == [0u8; 32] {
        return Err(crate::Error::Msg(
            "that key has no signing half (a bare encryption key): it cannot hold write or \
             admin rights. Use its .pub or .sgk file; nothing was changed"
                .into(),
        ));
    }
    if !crate::access::key_ok(&p.ed25519_pk) {
        return Err(crate::Error::Msg(
            "that key's signing half is not a usable Ed25519 key; nothing was changed".into(),
        ));
    }
    Ok(p.ed25519_pk)
}

/// Change who holds which right, signed by `id`, which must be an admin. All changes are
/// checked first and written together, or none is.
pub fn access_change(path: &Path, id: &Identity, changes: &[AccessChange]) -> Result<AccessReport> {
    use crate::access::Op;
    let chart = checked_chart(path)?;
    let Some((mut a, mut r)) = access_rights(&chart)? else {
        return Err(crate::Error::Msg(
            "this vault has no write rights yet; turn them on first: sigil vault access PATH \
             --start --identity YOUR.sgk"
                .into(),
        ));
    };
    let shared = crate::shared::is_shared_codex(&chart.vault_dir);
    let sealed = crate::shared::is_sealed_codex(&chart.vault_dir);
    let me = crate::access::signer_key(id);
    if !r.admins.contains(&me) {
        return Err(crate::Error::Msg(format!(
            "key {} is not an admin of this vault; nothing was changed",
            crate::access::short(&me)
        )));
    }
    for c in changes {
        let ops = match c {
            // `--add-writer K` with `--limit-writer P=K` for a key that is not a writer:
            // the limit entry adds it, so the list never holds it unlimited.
            AccessChange::AddWriter(p)
                if changes.iter().any(|c| {
                    matches!(c, AccessChange::LimitWriter(_, l) if l.ed25519_pk == p.ed25519_pk)
                }) && !r.writers.contains(&signing_half(p)?) =>
            {
                Vec::new()
            }
            AccessChange::AddWriter(p) => vec![Op::AddWriter(signing_half(p)?)],
            AccessChange::AddAdmin(p) => vec![Op::AddAdmin(signing_half(p)?)],
            AccessChange::Remove(p) => {
                let k = signing_half(p)?;
                let mut v = Vec::new();
                if r.writers.contains(&k) {
                    v.push(Op::RemoveWriter(k));
                }
                if r.admins.contains(&k) {
                    v.push(Op::RemoveAdmin(k));
                }
                if v.is_empty() {
                    return Err(crate::Error::Msg(format!(
                        "key {} holds no right in this vault; nothing was changed",
                        crate::access::short(&k)
                    )));
                }
                v
            }
            AccessChange::AddReader(..) | AccessChange::RemoveReader(..) if shared && !sealed => {
                return Err(crate::Error::Msg(
                    "read scopes are not available for a shared-file vault yet; nothing was changed"
                        .into(),
                ));
            }
            AccessChange::AddReader(p, k) => {
                let p = p.trim().trim_start_matches("./").trim_end_matches('/');
                if chart.recipients.is_empty() {
                    return Err(crate::Error::Msg(
                        "read scopes need a vault sealed to its owners (--to); nothing was changed"
                            .into(),
                    ));
                }
                if !crate::access::scope_path_ok(p) {
                    return Err(crate::Error::Msg(format!(
                        "--add-reader {}: not a plain path inside the folder; nothing was changed",
                        crate::shown::name(p)
                    )));
                }
                if chart.kind == ChartKind::Single {
                    // One file, one path: its own name. The key reads the whole file.
                    let own = single_scope_name(&chart.live)?;
                    if p != own {
                        return Err(crate::Error::Msg(format!(
                            "--add-reader {}: a single-file vault has one path, {}; nothing was changed",
                            crate::shown::name(p),
                            crate::shown::name(&own)
                        )));
                    }
                } else {
                    let rels: Vec<String> = tree_files(&chart.live)?
                        .into_iter()
                        .map(|(r, _)| r)
                        .collect();
                    if !rels.iter().any(|r| crate::folder::covers(p, r)) {
                        return Err(crate::Error::Msg(format!(
                            "--add-reader {}: no file in the folder is under that path; nothing was changed",
                            crate::shown::name(p)
                        )));
                    }
                }
                vec![Op::AddReader(k.x25519_pk, p.to_string())]
            }
            AccessChange::RemoveReader(p, k) => {
                let p = p.trim().trim_start_matches("./").trim_end_matches('/');
                vec![Op::RemoveReader(k.x25519_pk, p.to_string())]
            }
            AccessChange::LimitWriter(p, k) => {
                let p = p.trim().trim_start_matches("./").trim_end_matches('/');
                if chart.kind != ChartKind::Folder {
                    return Err(crate::Error::Msg(
                        "write limits are for a folder vault; nothing was changed".into(),
                    ));
                }
                if !crate::access::scope_path_ok(p) {
                    return Err(crate::Error::Msg(format!(
                        "--limit-writer {}: not a plain path inside the folder; nothing was changed",
                        crate::shown::name(p)
                    )));
                }
                let rels: Vec<String> = tree_files(&chart.live)?
                    .into_iter()
                    .map(|(r, _)| r)
                    .collect();
                if !rels.iter().any(|r| crate::folder::covers(p, r)) {
                    return Err(crate::Error::Msg(format!(
                        "--limit-writer {}: no file in the folder is under that path; nothing was changed",
                        crate::shown::name(p)
                    )));
                }
                vec![Op::LimitWriter(signing_half(k)?, p.to_string())]
            }
            AccessChange::UnlimitWriter(p, k) => {
                let p = p.trim().trim_start_matches("./").trim_end_matches('/');
                vec![Op::UnlimitWriter(signing_half(k)?, p.to_string())]
            }
            AccessChange::RotateKey => {
                if !sealed {
                    return Err(crate::Error::Msg(
                        "--rotate-key is only for a sealed shared-file vault; nothing was changed"
                            .into(),
                    ));
                }
                vec![Op::RotateKey]
            }
        };
        for op in ops {
            let (na, nr) = crate::access::append(&a, &r, op, id)
                .map_err(|e| crate::Error::Msg(format!("{e}; nothing was changed")))?;
            a = na;
            r = nr;
        }
    }
    crate::access::check_chart(&r, &chart_versions(&chart), chart.tip)?;
    crate::access::write(&chart.vault_dir, &a)?;
    Ok(report_of(
        &chart,
        Some(&r),
        a.entries.len(),
        crate::access::PinCheck::Same,
    ))
}

/// The `sigil vault access` view: only facts about this vault.
pub fn format_access(r: &AccessReport) -> String {
    let name = crate::shown::name(&r.live.to_string_lossy());
    if !r.on {
        return format!(
            "SIGIL · Codex  {name}\n  write rights  off (anyone who can change the folder can add versions)\n"
        );
    }
    let keys = |ks: &[[u8; 32]]| {
        ks.iter()
            .map(crate::access::short)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut s = format!("SIGIL · Codex  {name}\n  write rights  on\n");
    s.push_str(&format!(
        "  writers       {}  {}\n",
        r.writers.len(),
        keys(&r.writers)
    ));
    s.push_str(&format!(
        "  admins        {}  {}\n",
        r.admins.len(),
        keys(&r.admins)
    ));
    s.push_str(&format!(
        "  versions      {} signed by writers, none unsigned\n",
        r.versions
    ));
    for (p, k) in &r.limits {
        s.push_str(&format!(
            "  writer only   {}  {}\n",
            crate::access::short(k),
            crate::shown::name(p)
        ));
    }
    for (p, k) in &r.readers {
        s.push_str(&format!(
            "  reader        {}  {}\n",
            crate::access::short(k),
            crate::shown::name(p)
        ));
    }
    if let Some(h) = r.head {
        s.push_str(&format!("  head          {}\n", hex32(&h)));
    }
    s.push_str(
        match r.pin {
            crate::access::PinCheck::NotCheckable => {
                "  cut short     not checkable (keep the head; check with --pin HEAD)\n".to_string()
            }
            crate::access::PinCheck::Same => {
                "  cut short     no (holds the pinned head)\n".to_string()
            }
            crate::access::PinCheck::Ahead(n) => format!(
                "  cut short     no (holds the pinned head, {n} newer entr{})\n",
                if n == 1 { "y" } else { "ies" }
            ),
        }
        .as_str(),
    );
    s
}

impl AccessReport {
    /// As JSON for `sigil vault access --json`.
    pub fn to_json(&self) -> String {
        let ks = |ks: &[[u8; 32]]| {
            ks.iter()
                .map(|k| format!("\"{}\"", hex32(k)))
                .collect::<Vec<_>>()
                .join(",")
        };
        let pin = match self.pin {
            crate::access::PinCheck::NotCheckable => "\"not-checkable\"".to_string(),
            crate::access::PinCheck::Same => "\"same\"".to_string(),
            crate::access::PinCheck::Ahead(n) => format!("\"ahead\",\"pin_newer\":{n}"),
        };
        format!(
            "{{\"live\":{},\"write_rights\":{},\"writers\":[{}],\"admins\":[{}],\"versions\":{},\"entries\":{},\"head\":{},\"pin\":{},\"readers\":[{}],\"write_limits\":[{}]}}",
            crate::doctor::json_str(&self.live.display().to_string()),
            self.on,
            ks(&self.writers),
            ks(&self.admins),
            self.versions,
            self.entries,
            self.head.map_or("null".to_string(), |h| format!("\"{}\"", hex32(&h))),
            pin,
            scopes_json(&self.readers),
            scopes_json(&self.limits)
        )
    }
}

fn write_rights_off_note(off: bool) -> &'static str {
    if off {
        "  write-rights=off"
    } else {
        ""
    }
}

pub fn format_status(s: &StatusReport) -> String {
    let tip_d = s
        .tip_digest
        .map(|d| hex32(&d)[..12].to_string())
        .unwrap_or_else(|| "-".into());
    let live_d = s
        .live_digest
        .map(|d| hex32(&d)[..12].to_string())
        .unwrap_or_else(|| "-".into());
    format!(
        "vault {}  tip=v{}  drift={}  live={}  tip_digest={}  live_digest={}{}",
        s.live.display(),
        s.tip,
        s.drift.label(),
        s.live.display(),
        tip_d,
        live_d,
        write_rights_off_note(s.write_rights_off)
    )
}

/// Default `vault status` line: the live name, tip and drift only. Full paths and
/// digests stay behind `--details`.
pub fn format_status_brief(s: &StatusReport) -> String {
    let name = s
        .live
        .file_name()
        .unwrap_or_else(|| s.live.as_os_str())
        .to_string_lossy();
    format!(
        "vault {name}  tip=v{}  drift={}{}",
        s.tip,
        s.drift.label(),
        write_rights_off_note(s.write_rights_off)
    )
}

pub fn format_versions(chart: &Chart) -> String {
    let ret = match chart.retention {
        RetentionPolicy::Full => "full".to_string(),
        RetentionPolicy::Light { keep } => format!("light keep={keep}"),
    };
    let kind = if chart.kind == ChartKind::Folder {
        "  kind=folder"
    } else {
        ""
    };
    let mut out = format!(
        "vault {}  tip=v{}  versions={}  retention={}{}{}\n",
        chart.live.display(),
        chart.tip,
        chart.versions.len(),
        ret,
        kind,
        write_rights_off_note(chart.write_rights_off)
    );
    for v in &chart.versions {
        let mark = if v.n == chart.tip { " *" } else { "" };
        out.push_str(&format!(
            "  v{}  {}  {} bytes  digest={}{}\n",
            v.n,
            v.seal,
            v.size,
            &hex32(&v.digest)[..12],
            mark
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::folder::unseal_dir_only_keys;
    use crate::Mode;

    fn tmpdir(tag: &str) -> crate::test_tmp::Scratch {
        crate::test_tmp::scratch(tag)
    }

    #[test]
    fn brief_status_is_the_name_tip_and_drift_only() {
        let s = StatusReport {
            live: PathBuf::from("/tmp/secret-dir/notes.txt"),
            vault_dir: PathBuf::from("/tmp/secret-dir/notes.txt.sigil"),
            tip: 2,
            drift: Drift::Changed,
            live_digest: Some([0xab; 32]),
            tip_digest: Some([0xcd; 32]),
            tip_size: Some(12),
            write_rights_off: false,
        };
        let brief = format_status_brief(&s);
        assert_eq!(brief, "vault notes.txt  tip=v2  drift=changed");
        assert!(!brief.contains("/tmp"));
        assert!(!brief.contains("digest"));
        let full = format_status(&s);
        assert!(full.contains("/tmp/secret-dir/notes.txt"));
        assert!(full.contains("tip_digest=") && full.contains("live_digest="));
    }

    #[test]
    fn track_status_commit_restore_roundtrip() {
        let dir = tmpdir("round");
        let live = dir.join("notes.txt");
        fs::write(&live, b"hello vault v1").unwrap();

        let t = track(&live, Mode::Glyph, None, &[]).unwrap();
        assert_eq!(t.version, 1);
        assert!(vault_dir_for(&live).join(CHART_NAME).is_file());

        let st = status(&live).unwrap();
        assert_eq!(st.drift, Drift::Match);
        assert_eq!(st.tip, 1);

        fs::write(&live, b"hello vault v2 changed").unwrap();
        let st2 = status(&live).unwrap();
        assert_eq!(st2.drift, Drift::Changed);

        let c = commit(&live, Mode::Glyph, None, false, &[]).unwrap();
        assert!(!c.skipped);
        assert_eq!(c.version, 2);
        assert_eq!(status(&live).unwrap().drift, Drift::Match);

        // Restore v1 over live
        let r = restore(&live, Some(1), None, &[]).unwrap();
        assert_eq!(r.version, 1);
        assert_eq!(fs::read(&live).unwrap(), b"hello vault v1");
        assert_eq!(status(&live).unwrap().drift, Drift::Changed);

        // Commit again → v3
        let c3 = commit(&live, Mode::Glyph, None, false, &[]).unwrap();
        assert_eq!(c3.version, 3);

        let chart = list_versions(&live).unwrap();
        assert_eq!(chart.tip, 3);
        assert_eq!(chart.versions.len(), 3);

        // skip commit when match
        let skip = commit(&live, Mode::Glyph, None, false, &[]).unwrap();
        assert!(skip.skipped);
        assert_eq!(skip.version, 3);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_live_and_prune() {
        let dir = tmpdir("miss");
        let live = dir.join("doc.bin");
        fs::write(&live, b"aaa").unwrap();
        track(&live, Mode::Glyph, None, &[]).unwrap();
        fs::write(&live, b"bbb").unwrap();
        commit(&live, Mode::Glyph, None, false, &[]).unwrap();
        fs::write(&live, b"ccc").unwrap();
        commit(&live, Mode::Glyph, None, false, &[]).unwrap();

        fs::remove_file(&live).unwrap();
        assert_eq!(status(&live).unwrap().drift, Drift::MissingLive);

        restore(&live, Some(1), None, &[]).unwrap();
        assert_eq!(fs::read(&live).unwrap(), b"aaa");

        let p = prune(&live, 2).unwrap();
        assert!(p.removed.contains(&1));
        assert_eq!(p.kept, 2);
        assert!(list_versions(&live)
            .unwrap()
            .versions
            .iter()
            .all(|v| v.n != 1));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_mends_torn_seal() {
        let dir = tmpdir("mend");
        let live = dir.join("x.dat");
        fs::write(&live, b"mend-me-please-0123456789abcdef").unwrap();
        track(&live, Mode::Seal, None, &[]).unwrap();
        let chart = list_versions(&live).unwrap();
        let seal_path = seal_path_in(&chart.vault_dir, &chart.versions[0].seal);
        let mut bytes = fs::read(&seal_path).unwrap();
        // Smash one shard past Keystone/header (byte 200 is still inside keystone copies).
        let (h, prefix, _) = locate_header(&bytes).unwrap();
        let stride = crate::header::shard_stride(&h);
        assert!(prefix + stride <= bytes.len());
        bytes[prefix..prefix + stride].fill(0);
        bytes[prefix] = 3;
        fs::write(&seal_path, &bytes).unwrap();
        assert!(mark_torn(&fs::read(&seal_path).unwrap()));
        fs::write(&live, b"garbage").unwrap();
        let r = restore(&live, Some(1), None, &[]).unwrap();
        assert_eq!(fs::read(&live).unwrap(), b"mend-me-please-0123456789abcdef");
        assert_eq!(r.digest, sha256(b"mend-me-please-0123456789abcdef"));
        assert!(r.mended, "single-file restore should mend a torn Seal mark");
        // On-disk seal healed (Merkle clean).
        let healed = fs::read(&seal_path).unwrap();
        let (_, merkle_ok, _, _, _) = crate::verify(&healed).unwrap();
        assert!(merkle_ok);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Bit-rot that leaves fewer than `need` CRC-good shards: hard `mend_bytes`
    /// refuses, `sigil mend` (soft) recovers, and `vault restore` must do the same.
    #[test]
    fn restore_uses_deeper_mend_when_live_below_need() {
        let dir = tmpdir("mend-deep");
        let live = dir.join("photo.bin");
        let mut x = 0xC0FFEEu64 | 1;
        let gold: Vec<u8> = (0..80_000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect();
        fs::write(&live, &gold).unwrap();
        track(&live, Mode::Seal, None, &[]).unwrap();
        let chart = list_versions(&live).unwrap();
        let seal_path = seal_path_in(&chart.vault_dir, &chart.versions[0].seal);
        let bytes = fs::read(&seal_path).unwrap();
        let h = locate_header(&bytes).unwrap().0;
        let stride = crate::header::shard_stride(&h);
        let prefix = crate::header::body_prefix(&h);
        let lead = if h.ember() { crate::HEADER_SIZE } else { 0 }
            + if h.vow() { crate::header::VOW_SIZE } else { 0 };
        let sl = h.shard_len as usize;
        let mut torn = bytes.clone();
        // Wipe 8 shards (Seal need 8) and corrupt CRC trailers on two more
        // so hard live < need, matching `mend_soft_salvages_crc_trailer_bitrot`.
        for i in 0..8usize {
            let off = prefix + i * stride;
            torn[off..off + stride].fill(0);
            torn[off] = 3;
        }
        for i in [8usize, 9] {
            let crc_off = prefix + i * stride + lead + sl;
            if crc_off < torn.len() {
                torn[crc_off] ^= 0xff;
            }
        }
        fs::write(&seal_path, &torn).unwrap();
        assert!(
            crate::pieces::mend_bytes(&torn).is_err(),
            "hard mend must refuse so this is the deep path"
        );
        assert!(crate::pieces::mend_bytes_ex(&torn, true).is_ok());
        fs::write(&live, b"garbage").unwrap();
        let r = restore_ex(&live, Some(1), None, &[], &[], true).unwrap();
        assert_eq!(fs::read(&live).unwrap(), gold);
        assert_eq!(r.digest, sha256(&gold));
        assert!(r.mended);
        let healed = fs::read(&seal_path).unwrap();
        let (_, merkle_ok, _, _, _) = crate::verify(&healed).unwrap();
        assert!(merkle_ok);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn folder_vault_records_permission_changes_but_not_touches() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmpdir("fold-modes");
        let live = dir.join("proj");
        write_tree(&live, &[("run.sh", b"#!/bin/sh\n"), ("notes.txt", b"n")]);
        fs::set_permissions(live.join("run.sh"), fs::Permissions::from_mode(0o644)).unwrap();
        track(&live, Mode::Glyph, None, &[]).unwrap();
        assert!(
            commit(&live, Mode::Glyph, None, false, &[])
                .unwrap()
                .skipped
        );
        // chmod only: a new version.
        fs::set_permissions(live.join("run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        let c = commit(&live, Mode::Glyph, None, false, &[]).unwrap();
        assert!(!c.skipped);
        assert_eq!(c.version, 2);
        // A new empty folder only: a new version.
        fs::create_dir_all(live.join("build/out")).unwrap();
        let c = commit(&live, Mode::Glyph, None, false, &[]).unwrap();
        assert_eq!((c.skipped, c.version), (false, 3));
        // A modified time only: no new version (each version is a whole Tome).
        let f = fs::File::options()
            .write(true)
            .open(live.join("notes.txt"))
            .unwrap();
        f.set_modified(UNIX_EPOCH + std::time::Duration::from_secs(1_000_000))
            .unwrap();
        drop(f);
        assert!(
            commit(&live, Mode::Glyph, None, false, &[])
                .unwrap()
                .skipped
        );
        // The chart keeps the permissions digest; restoring v1 brings 0644 back,
        // v2 brings 0755 back, and v3 the empty folder.
        let chart = list_versions(&live).unwrap();
        assert!(chart.versions.iter().all(|v| v.modes.is_some()));
        restore_ex(&live, Some(1), None, &[], &[], true).unwrap();
        let m = fs::metadata(live.join("run.sh"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(m & 0o100, 0, "{m:o}");
        // A file in the live copy of a stored empty folder is removed, the folder kept;
        // a read-only file still gets its stored modified time.
        fs::write(live.join("build/out/stray.txt"), b"x").unwrap();
        fs::set_permissions(live.join("notes.txt"), fs::Permissions::from_mode(0o444)).unwrap();
        restore_ex(&live, Some(3), None, &[], &[], true).unwrap();
        assert!(!live.join("build/out/stray.txt").exists());
        let m = fs::metadata(live.join("run.sh"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(m & 0o100, 0o100, "{m:o}");
        assert!(live.join("build/out").is_dir());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn folder_versions_are_protected_tomes_and_old_versions_still_restore() {
        let dir = tmpdir("fold-v3");
        let live = dir.join("docs");
        let v1_files: &[(&str, &[u8])] = &[("a.txt", b"first-a"), ("sub/b.txt", b"first-b")];
        write_tree(&live, v1_files);
        // Version 1 in the older layout (as written before Tome v3).
        crate::folder::test_layout::old(|| track(&live, Mode::Seal, None, &[])).unwrap();
        let p1 = version_seal_path(&live, 1).unwrap();
        assert_eq!(&fs::read(&p1).unwrap()[..5], b"SGDR\x01");
        // Version 2 by default: protected plain Tome (v3).
        fs::write(live.join("a.txt"), b"second-a").unwrap();
        fs::write(live.join("c.txt"), b"second-c").unwrap();
        commit(&live, Mode::Reflection, None, false, &[]).unwrap();
        let p2 = version_seal_path(&live, 2).unwrap();
        assert_eq!(&fs::read(&p2).unwrap()[..5], b"SGDR\x04");
        // Version 3 with a key: Warded (v2).
        fs::write(live.join("a.txt"), b"third-a").unwrap();
        commit(&live, Mode::Seal, Some("vault-pass"), false, &[]).unwrap();
        let p3 = version_seal_path(&live, 3).unwrap();
        assert_eq!(&fs::read(&p3).unwrap()[..5], b"SGDR\x05");
        let want2 = vec![
            ("a.txt".to_string(), b"second-a".to_vec()),
            ("c.txt".to_string(), b"second-c".to_vec()),
            ("sub/b.txt".to_string(), b"first-b".to_vec()),
        ];
        restore(&live, Some(1), None, &[]).unwrap();
        assert_eq!(
            tree_map(&live),
            vec![
                ("a.txt".to_string(), b"first-a".to_vec()),
                ("sub/b.txt".to_string(), b"first-b".to_vec()),
            ]
        );
        restore(&live, Some(2), None, &[]).unwrap();
        assert_eq!(tree_map(&live), want2);
        restore(&live, Some(3), Some("vault-pass"), &[]).unwrap();
        assert_eq!(tree_map(&live)[0].1, b"third-a".to_vec());
        // A damaged v3 version: restore mends its body and gives the exact tree.
        let mut raw = fs::read(&p2).unwrap();
        let (h, prefix, _) = locate_header(&raw[17..]).unwrap();
        let stride = crate::header::shard_stride(&h);
        let at = 17 + prefix;
        raw[at..at + stride].fill(0);
        raw[at] = 3;
        fs::write(&p2, &raw).unwrap();
        let r = restore(&live, Some(2), None, &[]).unwrap();
        assert!(r.mended, "restore of a damaged v3 version reports mended");
        assert_eq!(tree_map(&live), want2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn folder_restore_mends_torn_inner_star() {
        let dir = tmpdir("fold-mend");
        let live = dir.join("photos");
        write_tree(
            &live,
            &[
                ("a.txt", b"mend-folder-a-0123456789abcdef-AAAAAAAA"),
                ("b.txt", b"mend-folder-b-0123456789abcdef-BBBBBBBB"),
                ("sub/c.txt", b"mend-folder-c-0123456789abcdef-CCCCCCCC"),
            ],
        );
        crate::folder::test_layout::old(|| track(&live, Mode::Seal, None, &[])).unwrap();
        let v1 = version_seal_path(&live, 1).unwrap();
        let mut bytes = fs::read(&v1).unwrap();
        // Smash one shard inside the first classic inner star (past Keystone/header).
        assert!(bytes.len() >= 9 && &bytes[0..4] == b"SGDR");
        let mut off = 9usize;
        let nlen = u16::from_le_bytes(bytes[off..off + 2].try_into().unwrap()) as usize;
        off += 2 + nlen;
        let slen = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap()) as usize;
        off += 8; // start of first star
        let star = &bytes[off..off + slen];
        let (h, prefix, _) = locate_header(star).unwrap();
        let stride = crate::header::shard_stride(&h);
        assert!(
            prefix + stride <= slen,
            "inner star too short (slen={slen} prefix={prefix} stride={stride})"
        );
        let smash = off + prefix;
        bytes[smash..smash + stride].fill(0);
        bytes[smash] = 3;
        fs::write(&v1, &bytes).unwrap();
        let torn = fs::read(&v1).unwrap();

        // Trash live so restore must rebuild from the torn tip seal.
        fs::remove_dir_all(&live).unwrap();
        let r = restore(&live, Some(1), None, &[]).unwrap();
        assert!(r.mended, "folder restore should report mended");
        assert_eq!(
            tree_map(&live),
            vec![
                (
                    "a.txt".into(),
                    b"mend-folder-a-0123456789abcdef-AAAAAAAA".to_vec()
                ),
                (
                    "b.txt".into(),
                    b"mend-folder-b-0123456789abcdef-BBBBBBBB".to_vec()
                ),
                (
                    "sub/c.txt".into(),
                    b"mend-folder-c-0123456789abcdef-CCCCCCCC".to_vec()
                ),
            ]
        );
        // On-disk version seal is healed.
        let healed = fs::read(&v1).unwrap();
        assert_ne!(healed, torn);
        let open = dir.join("open-healed");
        unseal_dir_only_keys(&v1, &open, None, &[], &[], &[], &[]).unwrap();
        assert_eq!(
            tree_map(&open),
            vec![
                (
                    "a.txt".into(),
                    b"mend-folder-a-0123456789abcdef-AAAAAAAA".to_vec()
                ),
                (
                    "b.txt".into(),
                    b"mend-folder-b-0123456789abcdef-BBBBBBBB".to_vec()
                ),
                (
                    "sub/c.txt".into(),
                    b"mend-folder-c-0123456789abcdef-CCCCCCCC".to_vec()
                ),
            ]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// (rel, star_start, star_end) for each SGDR member.
    fn sgdr_members(pack: &[u8]) -> Vec<(String, usize, usize)> {
        assert_eq!(&pack[0..4], b"SGDR");
        let n = u32::from_le_bytes(pack[5..9].try_into().unwrap());
        let mut off = 9usize;
        let mut v = Vec::new();
        for _ in 0..n {
            let nlen = u16::from_le_bytes(pack[off..off + 2].try_into().unwrap()) as usize;
            off += 2;
            let name = String::from_utf8(pack[off..off + nlen].to_vec()).unwrap();
            off += nlen;
            let slen = u64::from_le_bytes(pack[off..off + 8].try_into().unwrap()) as usize;
            off += 8;
            v.push((name, off, off + slen));
            off += slen;
        }
        v
    }

    /// (start, end) of WORK chunk stars, absolute in `pack`, for a member at `m0..m1`.
    fn work_star_spans(pack: &[u8], m0: usize, m1: usize) -> Vec<(usize, usize)> {
        let member = &pack[m0..m1];
        assert_eq!(&member[0..4], b"SGWK");
        // head: magic4 ver1 chunk4 orig8 nlen1 name stars4 [overture4 if v2]
        let nlen = member[17] as usize;
        let mut off = 18 + nlen;
        let stars = u32::from_le_bytes(member[off..off + 4].try_into().unwrap());
        off += 4;
        if member[4] == 2 {
            off += 4;
        }
        let mut v = Vec::new();
        for _ in 0..stars {
            let len = u64::from_le_bytes(member[off..off + 8].try_into().unwrap()) as usize;
            off += 8;
            v.push((m0 + off, m0 + off + len));
            off += len;
        }
        v
    }

    fn smash(pack: &mut [u8], a: usize, b: usize, shard: usize) {
        let (h, prefix, _) = locate_header(&pack[a..b]).unwrap();
        let stride = crate::header::shard_stride(&h);
        let s = a + prefix + shard * stride;
        pack[s..s + stride].fill(0);
        pack[s] = 3;
    }

    fn pseudo(n: usize, seed: u64) -> Vec<u8> {
        let mut x = seed | 1;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    #[test]
    fn folder_restore_mends_torn_work_member_chunks() {
        let dir = tmpdir("fold-work-mend");
        let live = dir.join("media");
        // > DEFAULT_CHUNK (4 MiB) → WORK/SGWK member with 2 chunk stars.
        let big = pseudo(DEFAULT_CHUNK as usize + 300 * 1024, 7);
        let small = b"small-classic-member-0123456789abcdef".to_vec();
        write_tree(&live, &[("big.bin", &big), ("notes/small.txt", &small)]);
        let id = Identity::generate().unwrap();
        crate::folder::with_folder_repair(crate::folder::FolderRepair::Standard, || {
            track_ex(&live, Mode::Reflection, None, &[id.public()], &[])
        })
        .unwrap();
        let v1 = version_seal_path(&live, 1).unwrap();
        let clean = fs::read(&v1).unwrap();
        // Encrypted folder versions are sealed directories (SGDR v2): one encrypted
        // body (here a WORK pack, the folder is > 4 MiB) carries the repair data.
        assert_eq!(
            &clean[0..5],
            b"SGDR\x05",
            "encrypt-to folder pack hides names"
        );
        assert!(!clean.windows(9).any(|w| w == b"small.txt"), "name leaked");
        let (b0, b1) = (17usize, clean.len());
        let stars = work_star_spans(&clean, b0, b1);
        assert!(stars.len() >= 2, "expected a multi-chunk WORK body");

        let mut torn = clean.clone();
        smash(&mut torn, stars[0].0, stars[0].1, 0); // chunk 0: one shard
        smash(&mut torn, stars[1].0, stars[1].1, 1); // chunk 1: another shard
        fs::write(&v1, &torn).unwrap();

        fs::remove_dir_all(&live).unwrap();
        let ids = [id.clone()];
        assert!(
            restore(&live, Some(1), None, &[]).is_err(),
            "encrypt-to needs the identity"
        );
        assert_eq!(
            fs::read(&v1).unwrap(),
            torn,
            "failed restore must not rewrite the seal"
        );
        let r = restore(&live, Some(1), None, &ids).unwrap();
        assert!(r.mended, "WORK chunk mend should report mended");
        assert_eq!(
            tree_map(&live),
            vec![
                ("big.bin".into(), big.clone()),
                ("notes/small.txt".into(), small.clone())
            ]
        );
        // Version seal healed in place: same size/layout, every star clean.
        let healed = fs::read(&v1).unwrap();
        assert_eq!(healed.len(), clean.len());
        for (a, b) in work_star_spans(&healed, b0, b1) {
            assert!(!crate::work::star_torn(&healed[a..b]));
        }
        assert!(!PathBuf::from(format!(
            "{}.mend-part",
            version_seal_path(&live, 1).unwrap().display()
        ))
        .exists());
        // Second restore is clean (no mend), and the healed pack opens directly.
        fs::remove_dir_all(&live).unwrap();
        let r2 = restore(&live, Some(1), None, &ids).unwrap();
        assert!(!r2.mended);
        let open = dir.join("open");
        unseal_dir_only_keys(&v1, &open, None, &[], &[], &[], &ids).unwrap();
        assert_eq!(fs::read(open.join("big.bin")).unwrap(), big);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn folder_restore_mends_combined_folder_body() {
        let dir = tmpdir("fold-work-mend");
        let live = dir.join("media");
        // > DEFAULT_CHUNK (4 MiB) → WORK/SGWK member with 2 chunk stars.
        let big = pseudo(DEFAULT_CHUNK as usize + 300 * 1024, 7);
        let small = b"small-classic-member-0123456789abcdef".to_vec();
        write_tree(&live, &[("big.bin", &big), ("notes/small.txt", &small)]);
        let id = Identity::generate().unwrap();
        track_ex(&live, Mode::Reflection, None, &[id.public()], &[]).unwrap();
        let v1 = version_seal_path(&live, 1).unwrap();
        let clean = fs::read(&v1).unwrap();
        // Encrypted folder versions are sealed directories (SGDR v2): one encrypted
        // body (here a WORK pack, the folder is > 4 MiB) carries the repair data.
        assert_eq!(
            &clean[0..5],
            b"SGDR\x05",
            "encrypt-to folder pack hides names"
        );
        assert!(!clean.windows(9).any(|w| w == b"small.txt"), "name leaked");
        assert!(crate::combined::is_combined_prefix(&clean[17..]));
        let mut torn = clean.clone();
        // Two damaged blocks in different places.
        let first = 17 + 16 * 1024 + 512 * 3;
        let second = 17 + 16 * 1024 + 512 * 2000;
        torn[first + 20] ^= 0x40;
        torn[second..second + 512].fill(0xff);
        fs::write(&v1, &torn).unwrap();

        fs::remove_dir_all(&live).unwrap();
        let ids = [id.clone()];
        assert!(
            restore(&live, Some(1), None, &[]).is_err(),
            "encrypt-to needs the identity"
        );
        assert_eq!(
            fs::read(&v1).unwrap(),
            torn,
            "failed restore must not rewrite the seal"
        );
        let r = restore(&live, Some(1), None, &ids).unwrap();
        assert!(r.mended, "WORK chunk mend should report mended");
        assert_eq!(
            tree_map(&live),
            vec![
                ("big.bin".into(), big.clone()),
                ("notes/small.txt".into(), small.clone())
            ]
        );
        // Version seal healed in place and still combined.
        let healed = fs::read(&v1).unwrap();
        assert_eq!(healed.len(), clean.len());
        assert_eq!(&healed[..17], &clean[..17]);
        assert!(crate::combined::is_combined_prefix(&healed[17..]));
        let src = crate::packhead::FileSrc::open(&v1).unwrap();
        assert!(src.group_findings().unwrap().is_none());
        src.check_combined_folder().unwrap();
        assert!(!PathBuf::from(format!(
            "{}.mend-part",
            version_seal_path(&live, 1).unwrap().display()
        ))
        .exists());
        // Second restore is clean (no mend), and the healed pack opens directly.
        fs::remove_dir_all(&live).unwrap();
        let r2 = restore(&live, Some(1), None, &ids).unwrap();
        assert!(!r2.mended);
        let open = dir.join("open");
        unseal_dir_only_keys(&v1, &open, None, &[], &[], &[], &ids).unwrap();
        assert_eq!(fs::read(open.join("big.bin")).unwrap(), big);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn folder_restore_refuses_unmendable_work_member_without_rewrite() {
        let dir = tmpdir("fold-work-refuse");
        let live = dir.join("media");
        let big = pseudo(DEFAULT_CHUNK as usize + 100 * 1024, 11);
        write_tree(&live, &[("big.bin", &big)]);
        crate::folder::test_layout::old(|| track(&live, Mode::Reflection, None, &[])).unwrap();
        let v1 = version_seal_path(&live, 1).unwrap();
        let mut torn = fs::read(&v1).unwrap();
        let (_, b0, b1) = sgdr_members(&torn)[0].clone();
        let stars = work_star_spans(&torn, b0, b1);
        let (h, _, _) = locate_header(&torn[stars[1].0..stars[1].1]).unwrap();
        for s in 0..=(h.n - h.k) as usize {
            smash(&mut torn, stars[1].0, stars[1].1, s);
        }
        fs::write(&v1, &torn).unwrap();
        fs::remove_dir_all(&live).unwrap();
        let e = restore(&live, Some(1), None, &[])
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("big.bin") && e.contains("part 2"), "{e}");
        assert_eq!(fs::read(&v1).unwrap(), torn);
        assert!(!live.exists() || tree_map(&live).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn track_commit_encrypt_to_roundtrip() {
        let dir = tmpdir("enc");
        let live = dir.join("secret.txt");
        fs::write(&live, b"vault-encrypt-v1").unwrap();
        let alice = crate::Identity::generate().unwrap();
        let t = track(&live, Mode::Glyph, None, &[alice.public()]).unwrap();
        assert_eq!(t.version, 1);
        let tip = tip_seal_path(&live).unwrap().0;
        let raw = fs::read(&tip).unwrap();
        // Needs identity (or would need pass) to open
        assert!(crate::unseal_ex_keys(&raw, None, &[], &[]).is_err());
        assert_eq!(
            crate::unseal_ex_keys(&raw, None, &[], std::slice::from_ref(&alice)).unwrap(),
            b"vault-encrypt-v1"
        );

        fs::write(&live, b"vault-encrypt-v2").unwrap();
        let c = commit(&live, Mode::Glyph, None, false, &[alice.public()]).unwrap();
        assert_eq!(c.version, 2);
        let tip2 = tip_seal_path(&live).unwrap().0;
        assert_eq!(
            crate::unseal_ex_keys(
                &fs::read(&tip2).unwrap(),
                None,
                &[],
                std::slice::from_ref(&alice)
            )
            .unwrap(),
            b"vault-encrypt-v2"
        );

        fs::write(&live, b"garbage").unwrap();
        let r = restore(&live, Some(1), None, &[alice]).unwrap();
        assert_eq!(r.version, 1);
        assert_eq!(fs::read(&live).unwrap(), b"vault-encrypt-v1");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn commit_from_export_advances_tip() {
        let dir = tmpdir("from-exp");
        let live = dir.join("notes.txt");
        fs::write(&live, b"export-v1").unwrap();
        track(&live, Mode::Glyph, None, &[]).unwrap();
        let tip = tip_seal_path(&live).unwrap().0;

        let export = dir.join("dirty");
        fs::create_dir_all(&export).unwrap();
        // Simulate writable export payload + sidecar
        fs::write(export.join("notes.txt"), b"export-v1").unwrap();
        let meta = DirtyMeta {
            source: live.clone(),
            seal: tip.clone(),
            live: Some(live.clone()),
            vault: true,
            kind: "single".into(),
        };
        meta.write(&export).unwrap();

        // No change → skip
        let skip = commit_from_export(&export, Mode::Glyph, None, false, &[]).unwrap();
        assert!(skip.skipped);
        assert_eq!(skip.version, 1);

        fs::write(export.join("notes.txt"), b"export-v2-edited").unwrap();
        let c = commit_from_export(&export, Mode::Glyph, None, false, &[]).unwrap();
        assert!(!c.skipped);
        assert_eq!(c.version, 2);
        assert_eq!(fs::read(&live).unwrap(), b"export-v2-edited");
        assert_eq!(status(&live).unwrap().drift, Drift::Match);
        assert_eq!(list_versions(&live).unwrap().tip, 2);
        // Old tip seal still present
        assert!(dir.join("notes.txt.sigil/versions/v1.sg1").is_file());
        assert!(dir.join("notes.txt.sigil/versions/v2.sg1").is_file());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn commit_from_export_bare_folder_needs_vault() {
        let dir = tmpdir("folder-bare");
        let export = dir.join("dirty");
        fs::create_dir_all(&export).unwrap();
        fs::write(export.join("a.txt"), b"a").unwrap();
        let meta = DirtyMeta {
            source: dir.join("tree.sg1"),
            seal: dir.join("tree.sg1"),
            live: None,
            vault: false,
            kind: "folder".into(),
        };
        meta.write(&export).unwrap();
        let err = commit_from_export(&export, Mode::Glyph, None, false, &[]).unwrap_err();
        assert!(err.to_string().contains("not from a folder vault"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    /// A changed build lets a writer limited to `photos` sign versions that change other
    /// files: every reader that can check refuses them, before writing anything.
    #[test]
    fn forged_versions_by_a_limited_writer_are_refused_on_read() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmpdir("limits-forged");
        let live = dir.join("team");
        write_tree(
            &live,
            &[
                ("photos/a.jpg", b"a"),
                ("docs/plan.md", b"plan"),
                ("notes.txt", b"n"),
            ],
        );
        let alice = Identity::generate().unwrap();
        let bob = Identity::generate().unwrap();
        let kim = Identity::generate().unwrap();
        track(&live, Mode::Glyph, None, &[alice.public(), bob.public()]).unwrap();
        access_start(&live, &alice).unwrap();
        access_change(
            &live,
            &alice,
            &[
                AccessChange::AddWriter(bob.public()),
                AccessChange::LimitWriter("photos".into(), bob.public()),
                AccessChange::AddReader("docs".into(), kim.public()),
            ],
        )
        .unwrap();
        fs::write(live.join("notes.txt"), b"n2").unwrap();
        commit_signed(&live, Mode::Glyph, None, false, &[], &[], Some(&alice)).unwrap(); // v2
        let commit_bob = || commit_signed(&live, Mode::Glyph, None, false, &[], &[], Some(&bob));
        // In scope: allowed, and reads fine.
        fs::write(live.join("photos/a.jpg"), b"a2").unwrap();
        assert_eq!(commit_bob().unwrap().version, 3);
        restore_ex(&live, None, None, std::slice::from_ref(&alice), &[], true).unwrap();
        type Edit = Box<dyn Fn(&Path)>;
        let edits: Vec<(&str, Edit)> = vec![
            (
                "was changed",
                Box::new(|l| fs::write(l.join("docs/plan.md"), b"evil").unwrap()),
            ),
            (
                "was added",
                Box::new(|l| fs::write(l.join("docs/new.md"), b"x").unwrap()),
            ),
            (
                "was deleted",
                Box::new(|l| fs::remove_file(l.join("notes.txt")).unwrap()),
            ),
            (
                "notes.txt was deleted",
                Box::new(|l| fs::rename(l.join("notes.txt"), l.join("photos/notes.txt")).unwrap()),
            ),
            (
                "other permissions",
                Box::new(|l| {
                    fs::set_permissions(l.join("notes.txt"), fs::Permissions::from_mode(0o755))
                        .unwrap()
                }),
            ),
        ];
        let mut last_good = 3;
        for (want, edit) in edits {
            restore_ex(
                &live,
                Some(last_good),
                None,
                std::slice::from_ref(&alice),
                &[],
                true,
            )
            .unwrap();
            edit(&live);
            // The honest build refuses the commit...
            let e = commit_bob().unwrap_err().to_string();
            assert!(e.contains("outside your paths"), "{e}");
            // ...a changed one signs it.
            SKIP_LIMIT_CHECK.with(|c| c.set(true));
            let n = commit_bob().unwrap().version;
            SKIP_LIMIT_CHECK.with(|c| c.set(false));
            let before = fs::read(live.join("photos/a.jpg")).unwrap();
            let out = dir.join(format!("mine-{n}"));
            let e = restore_ex(
                &live,
                Some(n),
                None,
                std::slice::from_ref(&alice),
                &[],
                true,
            )
            .unwrap_err()
            .to_string();
            assert!(
                e.contains(&format!("v{n} was saved by a writer limited")) && e.contains(want),
                "{e}"
            );
            assert_eq!(fs::read(live.join("photos/a.jpg")).unwrap(), before);
            let e = restore_mine(
                &live,
                Some(n),
                None,
                std::slice::from_ref(&alice),
                &[],
                &out,
            )
            .unwrap_err()
            .to_string();
            assert!(e.contains("limited"), "{e}");
            assert!(!out.exists());
            // export (that version), status and mount (the tip: it is n now), versions (all)
            let a1 = std::slice::from_ref(&alice);
            for scope in [
                LimitScope::Upto(Some(n)),
                LimitScope::Upto(None),
                LimitScope::All,
            ] {
                let e = check_limits(&live, scope, None, a1, &[], "; nothing was written")
                    .unwrap_err()
                    .to_string();
                // `All` names the first forged version of the vault
                let named = matches!(scope, LimitScope::All) || e.contains(want);
                assert!(
                    named && e.ends_with("; nothing was written"),
                    "{e:?} want {want:?}"
                );
            }
            match crate::mount::VaultFs::open_keys(&live, None, &[], true, a1) {
                Ok(_) => panic!("mount opened a forged tip"),
                Err(e) => assert!(e.to_string().contains("nothing was mounted"), "{e}"),
            }
            // An admin's next version is trusted for its whole tree again.
            restore_ex(
                &live,
                Some(last_good),
                None,
                std::slice::from_ref(&alice),
                &[],
                true,
            )
            .unwrap();
            fs::write(live.join("notes.txt"), format!("fixed {n}")).unwrap();
            last_good = commit_signed(&live, Mode::Glyph, None, true, &[], &[], Some(&alice))
                .unwrap()
                .version;
            restore_ex(&live, None, None, std::slice::from_ref(&alice), &[], true).unwrap();
            // the forged version stays refused
            assert!(restore_ex(
                &live,
                Some(n),
                None,
                std::slice::from_ref(&alice),
                &[],
                true
            )
            .is_err());
            let a1 = std::slice::from_ref(&alice);
            check_limits(&live, LimitScope::Upto(None), None, a1, &[], "").unwrap();
            assert!(crate::mount::VaultFs::open_keys(&live, None, &[], true, a1).is_ok());
            assert!(check_limits(&live, LimitScope::All, None, a1, &[], "").is_err());
            assert!(check_limits(&live, LimitScope::Upto(Some(n)), None, a1, &[], "").is_err());
            check_limits(&live, LimitScope::Upto(Some(n - 1)), None, a1, &[], "").unwrap();
        }
        // A reader of docs only: a forged change to docs is refused for it too.
        restore_ex(
            &live,
            Some(last_good),
            None,
            std::slice::from_ref(&alice),
            &[],
            true,
        )
        .unwrap();
        fs::write(live.join("docs/plan.md"), b"evil").unwrap();
        SKIP_LIMIT_CHECK.with(|c| c.set(true));
        let n = commit_bob().unwrap().version;
        SKIP_LIMIT_CHECK.with(|c| c.set(false));
        let out = dir.join("kim");
        let e = restore_mine(&live, Some(n), None, std::slice::from_ref(&kim), &[], &out)
            .unwrap_err()
            .to_string();
        assert!(e.contains("docs/plan.md was changed"), "{e}");
        assert!(!out.exists());
    }

    fn write_tree(root: &Path, files: &[(&str, &[u8])]) {
        for (rel, data) in files {
            let p = root.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, data).unwrap();
        }
    }

    fn tree_map(root: &Path) -> Vec<(String, Vec<u8>)> {
        tree_files(root)
            .unwrap()
            .into_iter()
            .map(|(r, p)| (r, fs::read(p).unwrap()))
            .collect()
    }

    fn export_writable(live: &Path, dest: &Path, identities: &[Identity]) {
        let vfs = crate::mount::VaultFs::open_keys(live, None, &[], true, identities).unwrap();
        let meta = dirty_meta_for(live, vfs.seal_path(), true).unwrap();
        assert!(meta.vault);
        assert_eq!(meta.kind, "folder");
        vfs.export_dir_ex(dest, true, Some(&meta)).unwrap();
    }

    #[test]
    fn vault_dir_for_ignores_trailing_slash() {
        assert_eq!(
            legacy_vault_dir_for(Path::new("photos/")),
            PathBuf::from("photos.sgv")
        );
        assert_eq!(
            vault_dir_for(Path::new("photos/")),
            PathBuf::from("photos.sigil")
        );
        assert_eq!(
            legacy_vault_dir_for(Path::new("/a/photos")),
            PathBuf::from("/a/photos.sgv")
        );
    }

    #[test]
    fn folder_vault_track_commit_restore() {
        let dir = tmpdir("fold-round");
        let live = dir.join("photos");
        write_tree(
            &live,
            &[
                ("a.txt", b"alpha"),
                ("b.txt", b"bravo"),
                ("sub/c.txt", b"charlie"),
            ],
        );
        let t = track(&live, Mode::Glyph, None, &[]).unwrap();
        assert_eq!(t.version, 1);
        let vdir = vault_dir_for(&live);
        let chart_txt = fs::read_to_string(vdir.join(CHART_NAME)).unwrap();
        assert!(chart_txt.contains("kind=folder"), "{chart_txt}");
        // v1 is an ordinary SGDR pack — plain folder unseal opens it.
        assert!(is_dir_pack(&seal_path_in(&vdir, "v1.sg1")));
        assert!(
            vdir.join("versions/v1.sg1").is_file()
                && vdir.join(crate::container::CONTAINER_FILE).is_file()
        );
        assert_eq!(status(&live).unwrap().drift, Drift::Match);

        // Dotfiles are not part of the tree (same rule as folder Inscribe).
        fs::write(live.join(".DS_Store"), b"junk").unwrap();
        assert_eq!(status(&live).unwrap().drift, Drift::Match);

        fs::write(live.join("a.txt"), b"alpha-2").unwrap();
        fs::remove_file(live.join("b.txt")).unwrap();
        assert_eq!(status(&live).unwrap().drift, Drift::Changed);
        let c = commit(&live, Mode::Glyph, None, false, &[]).unwrap();
        assert_eq!((c.version, c.skipped), (2, false));
        assert!(
            commit(&live, Mode::Glyph, None, false, &[])
                .unwrap()
                .skipped
        );

        // Restore v1: b.txt back, a.txt old bytes; dotfile untouched.
        let r = restore(&live, Some(1), None, &[]).unwrap();
        assert_eq!(r.version, 1);
        assert_eq!(
            tree_map(&live),
            vec![
                ("a.txt".into(), b"alpha".to_vec()),
                ("b.txt".into(), b"bravo".to_vec()),
                ("sub/c.txt".into(), b"charlie".to_vec()),
            ]
        );
        assert!(live.join(".DS_Store").is_file());
        // Back to tip v2: b.txt removed again.
        restore(&live, None, None, &[]).unwrap();
        assert!(!live.join("b.txt").exists());
        assert_eq!(status(&live).unwrap().drift, Drift::Match);

        // Missing live folder → restore recreates it.
        fs::remove_dir_all(&live).unwrap();
        assert_eq!(status(&live).unwrap().drift, Drift::MissingLive);
        restore(&live, None, None, &[]).unwrap();
        assert_eq!(status(&live).unwrap().drift, Drift::Match);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn folder_export_keeps_file_details_and_an_untouched_export_skips() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmpdir("fold-export-details");
        let live = dir.join("proj");
        write_tree(&live, &[("run.sh", b"#!/bin/sh\n"), ("secret.txt", b"s")]);
        fs::set_permissions(live.join("run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(live.join("secret.txt"), fs::Permissions::from_mode(0o600)).unwrap();
        fs::create_dir_all(live.join("empty")).unwrap();
        let f = fs::File::open(live.join("secret.txt")).unwrap();
        f.set_modified(UNIX_EPOCH + std::time::Duration::from_secs(1_500_000_000))
            .unwrap();
        drop(f);
        track(&live, Mode::Glyph, None, &[]).unwrap();
        let export = dir.join("dirty");
        export_writable(&live, &export, &[]);
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&export.join("run.sh")) & 0o100, 0o100);
        assert_eq!(mode(&export.join("secret.txt")), 0o600);
        assert!(export.join("empty").is_dir());
        let t = fs::metadata(export.join("secret.txt"))
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(
            t,
            UNIX_EPOCH + std::time::Duration::from_secs(1_500_000_000)
        );
        // Nothing changed: no new version (permissions and empty folders match the tip).
        let skip = commit_from_export(&export, Mode::Glyph, None, false, &[]).unwrap();
        assert!(skip.skipped);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn folder_export_reseal_edit_add_delete() {
        let dir = tmpdir("fold-export");
        let live = dir.join("docs");
        write_tree(
            &live,
            &[
                ("keep.txt", b"keep"),
                ("edit.txt", b"before"),
                ("gone/old.txt", b"old"),
            ],
        );
        track(&live, Mode::Reflection, None, &[]).unwrap();
        let v1 = version_seal_path(&live, 1).unwrap();
        let v1_sha = sha256_path(&v1).unwrap();

        let export = dir.join("dirty");
        export_writable(&live, &export, &[]);
        assert!(export.join(DIRTY_NAME).is_file());

        // Untouched export → skip (no new version).
        let skip = commit_from_export(&export, Mode::Reflection, None, false, &[]).unwrap();
        assert!(skip.skipped);

        fs::write(export.join("edit.txt"), b"after").unwrap();
        write_tree(&export, &[("new/added.txt", b"added")]);
        fs::remove_file(export.join("gone/old.txt")).unwrap();
        let c = commit_from_export(&export, Mode::Reflection, None, false, &[]).unwrap();
        assert_eq!((c.version, c.skipped), (2, false));
        assert!(c.note.is_none(), "{:?}", c.note);

        let want = vec![
            ("edit.txt".to_string(), b"after".to_vec()),
            ("keep.txt".to_string(), b"keep".to_vec()),
            ("new/added.txt".to_string(), b"added".to_vec()),
        ];
        // Live synced (clean before) and tip matches.
        assert_eq!(tree_map(&live), want);
        // `gone/` is left empty in the export, and empty folders are kept with file details.
        assert!(live.join("gone").is_dir());
        assert!(!live.join("gone/old.txt").exists());
        assert_eq!(status(&live).unwrap().drift, Drift::Match);
        assert_eq!(list_versions(&live).unwrap().tip, 2);

        // New tip is a plain SGDR pack; open it with ordinary folder unseal.
        let out2 = dir.join("open-v2");
        unseal_dir_only_keys(
            &tip_seal_path(&live).unwrap().0,
            &out2,
            None,
            &[],
            &[],
            &[],
            &[],
        )
        .unwrap();
        assert_eq!(tree_map(&out2), want);
        // v1 immutable and still opens.
        assert_eq!(sha256_path(&v1).unwrap(), v1_sha);
        let out1 = dir.join("open-v1");
        unseal_dir_only_keys(&v1, &out1, None, &[], &[], &[], &[]).unwrap();
        assert_eq!(fs::read(out1.join("gone/old.txt")).unwrap(), b"old");
        assert_eq!(fs::read(out1.join("edit.txt")).unwrap(), b"before");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn folder_export_leaves_dirty_live_untouched() {
        let dir = tmpdir("fold-dirty-live");
        let live = dir.join("proj");
        write_tree(&live, &[("x.txt", b"x1")]);
        track(&live, Mode::Glyph, None, &[]).unwrap();
        let export = dir.join("dirty");
        export_writable(&live, &export, &[]);
        fs::write(export.join("x.txt"), b"x-from-export").unwrap();
        // Local uncommitted edit in live.
        fs::write(live.join("local.txt"), b"mine").unwrap();
        let c = commit_from_export(&export, Mode::Glyph, None, false, &[]).unwrap();
        assert_eq!(c.version, 2);
        assert!(c.note.as_deref().unwrap_or("").contains("left untouched"));
        assert_eq!(fs::read(live.join("x.txt")).unwrap(), b"x1");
        assert!(live.join("local.txt").is_file());
        assert_eq!(status(&live).unwrap().drift, Drift::Changed);

        // Restore never eats local edits: they are saved as v3 first, then v2 is restored.
        let r = restore(&live, Some(2), None, &[]).unwrap();
        assert_eq!((r.version, r.saved_first), (2, Some(3)));
        assert_eq!(
            tree_map(&live),
            vec![("x.txt".into(), b"x-from-export".to_vec())]
        );
        let r = restore(&live, Some(3), None, &[]).unwrap();
        assert_eq!(r.saved_first, None);
        assert_eq!(
            tree_map(&live),
            vec![
                ("local.txt".into(), b"mine".to_vec()),
                ("x.txt".into(), b"x1".to_vec())
            ]
        );
        // --force discards them on purpose.
        fs::write(live.join("local.txt"), b"scratch").unwrap();
        let r = restore_ex(&live, Some(2), None, &[], &[], true).unwrap();
        assert_eq!(r.saved_first, None);
        assert_eq!(
            tree_map(&live),
            vec![("x.txt".into(), b"x-from-export".to_vec())]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn folder_reseal_keeps_encrypt_to_pass_and_ward() {
        let dir = tmpdir("fold-keys");
        let live = dir.join("sec");
        write_tree(&live, &[("a.txt", b"aaa"), ("p/b.txt", b"bbb")]);
        let alice = crate::Identity::generate().unwrap();
        track(&live, Mode::Glyph, None, &[alice.public()]).unwrap();
        let v1 = tip_seal_path(&live).unwrap().0;
        assert!(unseal_dir_only_keys(&v1, &dir.join("noid"), None, &[], &[], &[], &[]).is_err());

        let export = dir.join("dirty");
        export_writable(&live, &export, std::slice::from_ref(&alice));
        fs::write(export.join("a.txt"), b"aaa-2").unwrap();
        let wards = vec![("p/b.txt".to_string(), "room".to_string())];
        let c = commit_from_export_ex(
            &export,
            Mode::Glyph,
            Some("house"),
            false,
            &[alice.public()],
            &wards,
        )
        .unwrap();
        assert_eq!(c.version, 2);
        let v2 = tip_seal_path(&live).unwrap().0;
        // Identity alone opens a.txt (encrypt-to); p/b.txt needs its ward pass or identity.
        let o = dir.join("o-id");
        unseal_dir_only_keys(&v2, &o, None, &[], &[], &[], std::slice::from_ref(&alice)).unwrap();
        assert_eq!(fs::read(o.join("a.txt")).unwrap(), b"aaa-2");
        // Passphrase path: house for a.txt, room for p/b.txt.
        let o2 = dir.join("o-pass");
        unseal_dir_only_keys(&v2, &o2, Some("house"), &[], &[], &wards, &[]).unwrap();
        assert_eq!(fs::read(o2.join("p/b.txt")).unwrap(), b"bbb");
        // Wrong ward for p/b.txt fails.
        let o3 = dir.join("o-bad");
        assert!(unseal_dir_only_keys(&v2, &o3, Some("house"), &[], &[], &[], &[]).is_err());

        // Restore older v1 with identity (live synced from export, matches v2 → clean).
        restore_ex(&live, Some(1), None, &[alice], &[], false).unwrap();
        assert_eq!(fs::read(live.join("a.txt")).unwrap(), b"aaa");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn folder_light_retention_prunes_to_cold() {
        let dir = tmpdir("fold-light");
        let live = dir.join("t");
        write_tree(&live, &[("f.txt", b"1")]);
        track(&live, Mode::Seal, None, &[]).unwrap();
        let v1_sha = sha256_path(&version_seal_path(&live, 1).unwrap()).unwrap();
        set_retention(&live, RetentionPolicy::Light { keep: 1 }).unwrap();
        let export = dir.join("dirty");
        export_writable(&live, &export, &[]);
        fs::write(export.join("f.txt"), b"2").unwrap();
        commit_from_export(&export, Mode::Seal, None, false, &[]).unwrap();
        // Same retention hooks as ordinary commit.
        assert!(maybe_prune_after_commit(&live, None, None, false).is_err());
        let cold = dir.join("cold");
        let p = maybe_prune_after_commit(&live, None, Some(&cold), false)
            .unwrap()
            .unwrap();
        assert_eq!(p.removed, vec![1]);
        assert!(cold.join("v1").is_dir());
        assert!(!version_seal_path(&live, 1).unwrap().exists());
        // Whole SGDR version archived (not just its first inner star).
        let archived = cold.join("v1").join("v1.sg1");
        assert_eq!(sha256_path(&archived).unwrap(), v1_sha);
        assert!(cold.join("v1").join("ARCHIVE").is_file());
        assert!(!crate::kit::is_kit_dir(&cold.join("v1")));
        let o = dir.join("o-cold");
        unseal_dir_only_keys(&archived, &o, None, &[], &[], &[], &[]).unwrap();
        assert_eq!(fs::read(o.join("f.txt")).unwrap(), b"1");
        assert_eq!(list_versions(&live).unwrap().tip, 2);
        assert_eq!(fs::read(live.join("f.txt")).unwrap(), b"2");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn retention_full_default_and_set_light() {
        let dir = tmpdir("ret-default");
        let live = dir.join("doc.txt");
        fs::write(&live, b"v1").unwrap();
        track(&live, Mode::Glyph, None, &[]).unwrap();
        assert_eq!(get_retention(&live).unwrap(), RetentionPolicy::Full);
        // CHART without retention= still loads as full
        let chart_path = vault_dir_for(&live).join(CHART_NAME);
        let raw = fs::read_to_string(&chart_path).unwrap();
        assert!(raw.contains("retention=full"), "{raw}");

        set_retention(&live, RetentionPolicy::Light { keep: 2 }).unwrap();
        assert_eq!(
            get_retention(&live).unwrap(),
            RetentionPolicy::Light { keep: 2 }
        );
        let raw2 = fs::read_to_string(&chart_path).unwrap();
        assert!(raw2.contains("retention=light"), "{raw2}");
        assert!(raw2.contains("keep=2"), "{raw2}");

        set_retention(&live, RetentionPolicy::Full).unwrap();
        assert_eq!(get_retention(&live).unwrap(), RetentionPolicy::Full);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn light_auto_prune_after_commit_with_cold() {
        let dir = tmpdir("ret-light-cold");
        let live = dir.join("notes.txt");
        fs::write(&live, b"alpha").unwrap();
        track(&live, Mode::Seal, None, &[]).unwrap();
        set_retention(&live, RetentionPolicy::Light { keep: 2 }).unwrap();

        fs::write(&live, b"bravo").unwrap();
        assert!(!commit(&live, Mode::Seal, None, false, &[]).unwrap().skipped);
        fs::write(&live, b"charlie").unwrap();
        assert!(!commit(&live, Mode::Seal, None, false, &[]).unwrap().skipped);
        fs::write(&live, b"delta").unwrap();
        assert!(!commit(&live, Mode::Seal, None, false, &[]).unwrap().skipped);

        // 4 versions hot until prune — light policy alone does not prune inside commit()
        assert_eq!(list_versions(&live).unwrap().versions.len(), 4);

        let cold = dir.join("cold-kit");
        let p = maybe_prune_after_commit(&live, None, Some(&cold), false)
            .unwrap()
            .expect("light should prune");
        assert_eq!(p.kept, 2);
        assert!(p.removed.contains(&1) && p.removed.contains(&2));
        assert_eq!(list_versions(&live).unwrap().versions.len(), 2);
        // tip still v4; restore works
        assert_eq!(list_versions(&live).unwrap().tip, 4);
        assert!(cold.join("v1").is_dir());
        assert!(cold.join("v2").is_dir());
        // Seal → kit place should leave KIT under cold/v1
        assert!(
            crate::kit::is_kit_dir(&cold.join("v1")) || cold.join("v1").join("v1.sg1").is_file(),
            "cold/v1 should be kit or plain file"
        );
        assert!(!version_seal_path(&live, 1).unwrap().is_file());
        assert!(version_seal_path(&live, 3).unwrap().is_file());
        assert!(version_seal_path(&live, 4).unwrap().is_file());

        restore(&live, Some(3), None, &[]).unwrap();
        assert_eq!(fs::read(&live).unwrap(), b"charlie");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn light_prune_requires_cold_or_force_drop() {
        let dir = tmpdir("ret-force");
        let live = dir.join("x.bin");
        fs::write(&live, b"1").unwrap();
        track(&live, Mode::Glyph, None, &[]).unwrap();
        set_retention(&live, RetentionPolicy::Light { keep: 1 }).unwrap();
        fs::write(&live, b"2").unwrap();
        commit(&live, Mode::Glyph, None, false, &[]).unwrap();
        fs::write(&live, b"3").unwrap();
        commit(&live, Mode::Glyph, None, false, &[]).unwrap();

        let err = prune_with(&live, 1, None, false).unwrap_err();
        assert!(
            err.to_string().contains("--cold") || err.to_string().contains("force-drop"),
            "{err}"
        );
        assert_eq!(list_versions(&live).unwrap().versions.len(), 3);

        let p = prune_with(&live, 1, None, true).unwrap();
        assert_eq!(p.kept, 1);
        assert!(p.removed.len() >= 2);
        assert_eq!(list_versions(&live).unwrap().tip, 3);
        // Glyph cold path: plain copy when --cold used
        let cold = dir.join("cold");
        fs::write(&live, b"4").unwrap();
        commit(&live, Mode::Glyph, None, false, &[]).unwrap();
        // now tip=4, hot has tip only if we pruned to 1 — need another version
        fs::write(&live, b"5").unwrap();
        commit(&live, Mode::Glyph, None, false, &[]).unwrap();
        set_retention(&live, RetentionPolicy::Light { keep: 1 }).unwrap();
        let p2 = prune_with(&live, 1, Some(&cold), false).unwrap();
        assert!(!p2.removed.is_empty());
        let archived = cold
            .read_dir()
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().is_dir())
            .count();
        assert!(archived >= 1, "expected cold/vN dirs");
        // Glyph → plain .sg1 archive
        let any_plain = cold.read_dir().unwrap().filter_map(|e| e.ok()).any(|e| {
            let p = e.path();
            p.is_dir()
                && (p.join("ARCHIVE").is_file()
                    || p.join("v1.sg1").is_file()
                    || p.join(format!("{}.sg1", e.file_name().to_string_lossy()))
                        .is_file()
                    || fs::read_dir(&p)
                        .ok()
                        .map(|rd| {
                            rd.filter_map(|x| x.ok())
                                .any(|x| x.path().extension().map(|e| e == "sg1").unwrap_or(false))
                        })
                        .unwrap_or(false))
        });
        assert!(any_plain || crate::kit::is_kit_dir(&cold.join(format!("v{}", p2.removed[0]))));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn full_prune_still_drops_without_cold() {
        let dir = tmpdir("ret-full-prune");
        let live = dir.join("f.txt");
        fs::write(&live, b"a").unwrap();
        track(&live, Mode::Glyph, None, &[]).unwrap();
        assert_eq!(get_retention(&live).unwrap(), RetentionPolicy::Full);
        for (i, b) in [(2u8, b"b" as &[u8]), (3, b"c"), (4, b"d")] {
            let _ = i;
            fs::write(&live, b).unwrap();
            commit(&live, Mode::Glyph, None, false, &[]).unwrap();
        }
        let p = prune(&live, 2).unwrap();
        assert_eq!(p.kept, 2);
        assert!(p.removed.contains(&1));
        assert!(maybe_prune_after_commit(&live, None, None, false)
            .unwrap()
            .is_none());
        let _ = fs::remove_dir_all(&dir);
    }
}
