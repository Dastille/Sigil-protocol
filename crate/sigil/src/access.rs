//! Write rights for a vault, by signature (roadmap step 11, Tier A). Opt-in.
//!
//! A vault with write rights keeps a signed list, `ACCESS`, beside its `CHART`. The list
//! starts with the key that turned write rights on (the first admin and writer); every
//! later entry is signed with Ed25519 by a key that held the needed right at that point:
//!
//! * `add-writer` / `remove-writer` / `add-admin` / `remove-admin`: signed by an admin.
//! * `version`: one saved version (its number, seal file name, contents digest, size, time,
//!   permissions digest, the SHA-256 of the seal file and of the remembered recipients),
//!   signed by a writer.
//!
//! Each entry signs the vault id, its own position and the SHA-256 of the entry before it,
//! so an entry cannot be changed, removed from the middle, reordered or copied into another
//! vault without every reader noticing. The domain string is `sigil-vault-access-v1`.
//! Only vetted parts are used: Ed25519 (`ed25519-dalek`, strict verification) and SHA-256.
//!
//! What this does **not** do: it does not stop anyone reading (every key the versions are
//! sealed to still reads every version), and it cannot stop someone who can write the
//! folder from deleting it, rolling it back or replacing the whole list with one of their
//! own. Cutting versions off the end, rolling back and replacing are caught only against a
//! head the reader pinned earlier ([`PinCheck`]); without a pin they are "not checkable".
//!
//! A shared-file vault keeps the same list beside its `SHARED` chart (see `shared.rs`); a
//! version entry there names `lists/vN.sg1` as `vN.sg1` and its tree digest as the contents
//! digest.
//!
//! The `CHART` format is unchanged, and so is every `.sg1`. A vault without `ACCESS` reads
//! and writes exactly as before. An older sigil ignores `ACCESS` (it neither checks nor
//! updates it), so a version it adds to a vault with write rights is refused by every
//! current reader. See `docs/ACCESS-RIGHTS.md`.

use crate::keys::{Identity, PublicIdentity};
use crate::{hex32, sha256, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::fs;
use std::io::Write;
use std::path::Path;

/// File name of the signed list inside a Codex (`name.sigil/ACCESS`).
pub const ACCESS_NAME: &str = "ACCESS";
const MAGIC: &str = "sigil-access=1";
const DOMAIN: &str = "sigil-vault-access-v1";
const TO_DOMAIN: &str = "sigil-vault-to-v1";
/// Largest `ACCESS` file read (bytes). Larger files are refused, not read.
pub const MAX_ACCESS_BYTES: u64 = 32 * 1024 * 1024;
/// Most entries in one list. A longer list is refused.
pub const MAX_ENTRIES: usize = 100_000;
/// Most keys holding one right (writers, or admins) at any point.
pub const MAX_KEYS: usize = 256;
/// Most read scopes (path and key pairs) in force at any point.
pub const MAX_READERS: usize = 4096;
/// Longest read-scope path (bytes).
pub const MAX_SCOPE_PATH: usize = 200;

/// A read-scope path in its one accepted form: a relative path inside the folder, parts
/// separated by `/`, no empty, `.` or `..` part, no `\`, no control character, at most
/// [`MAX_SCOPE_PATH`] bytes.
pub fn scope_path_ok(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= MAX_SCOPE_PATH
        && !p.contains('\\')
        && !p.chars().any(char::is_control)
        && p.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
}
/// Longest entry line (bytes). A real line is under 600.
const MAX_LINE: usize = 1024;

/// An Ed25519 public key (32 bytes).
pub type Key = [u8; 32];

fn err(m: impl Into<String>) -> crate::Error {
    crate::Error::Msg(m.into())
}

/// Short, readable form of a key for messages: its first 16 hex digits.
pub fn short(k: &Key) -> String {
    hex32(k)[..16].to_string()
}

/// One saved version, as signed by the writer that made it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedVersion {
    /// Version number (`vN`).
    pub n: u32,
    /// Seal file name; always `vN.sg1`.
    pub seal: String,
    /// Contents digest as on the `CHART` line (file SHA-256, or folder tree digest).
    pub digest: Key,
    /// Size as on the `CHART` line.
    pub size: u64,
    /// Time (Unix seconds) as on the `CHART` line.
    pub time: u64,
    /// Folder permissions digest as on the `CHART` line, if any.
    pub modes: Option<Key>,
    /// SHA-256 of the seal file's bytes when it was saved.
    pub file: Key,
    /// [`recipients_digest`] of the recipients the version was sealed to.
    pub to: Key,
}

/// What one entry does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    /// First entry: the signer becomes the first admin and writer.
    Start,
    /// An admin lets this key add versions.
    AddWriter(Key),
    /// An admin takes the write right away from this key.
    RemoveWriter(Key),
    /// An admin lets this key change who holds rights.
    AddAdmin(Key),
    /// An admin takes the admin right away from this key.
    RemoveAdmin(Key),
    /// A writer saved this version.
    Version(SignedVersion),
    /// An admin lets this encryption key (X25519) read the files under this path in
    /// versions saved from now on.
    AddReader(Key, String),
    /// An admin takes that read scope away (for versions saved from now on).
    RemoveReader(Key, String),
    /// An admin limits this writer (Ed25519) to the files under this path; a writer with
    /// limits may change only files under one of its paths. A key that is not a writer yet
    /// becomes one, limited from this entry on.
    LimitWriter(Key, String),
    /// An admin takes one path limit away (never the last: that would widen the writer).
    UnlimitWriter(Key, String),
    /// An admin retires the sealed vault's name key. The next commit draws a new one.
    /// The entry has no fields of its own; it only raises the key epoch.
    RotateKey,
}

impl Op {
    fn name(&self) -> &'static str {
        match self {
            Op::Start => "start",
            Op::AddWriter(_) => "add-writer",
            Op::RemoveWriter(_) => "remove-writer",
            Op::AddAdmin(_) => "add-admin",
            Op::RemoveAdmin(_) => "remove-admin",
            Op::Version(_) => "version",
            Op::AddReader(..) => "add-reader",
            Op::RemoveReader(..) => "remove-reader",
            Op::LimitWriter(..) => "limit-writer",
            Op::UnlimitWriter(..) => "unlimit-writer",
            Op::RotateKey => "rotate-key",
        }
    }

    fn fields(&self) -> String {
        match self {
            Op::Start => String::new(),
            Op::AddWriter(k) | Op::RemoveWriter(k) | Op::AddAdmin(k) | Op::RemoveAdmin(k) => {
                format!(" key={}", hex32(k))
            }
            Op::Version(v) => format!(
                " version={} seal={} digest={} size={} time={} modes={} file={} to={}",
                v.n,
                v.seal,
                hex32(&v.digest),
                v.size,
                v.time,
                v.modes.as_ref().map_or_else(|| "-".to_string(), hex32),
                hex32(&v.file),
                hex32(&v.to)
            ),
            Op::AddReader(k, p)
            | Op::RemoveReader(k, p)
            | Op::LimitWriter(k, p)
            | Op::UnlimitWriter(k, p) => {
                format!(" key={} path={}", hex32(k), hex::encode(p.as_bytes()))
            }
            Op::RotateKey => String::new(),
        }
    }
}

/// One signed entry of the list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Position, from 1.
    pub seq: u64,
    /// What it does.
    pub op: Op,
    /// The Ed25519 key that signed it.
    pub by: Key,
    /// SHA-256 of the previous entry's line (all zero for the first).
    pub prev: Key,
    /// Ed25519 signature over [`Entry::message`].
    pub sig: [u8; 64],
}

impl Entry {
    fn body(&self) -> String {
        format!(
            "entry={} op={}{} by={} prev={}",
            self.seq,
            self.op.name(),
            self.op.fields(),
            hex32(&self.by),
            hex32(&self.prev)
        )
    }

    /// The entry as one line of the `ACCESS` file (no newline).
    pub fn line(&self) -> String {
        format!("{} sig={}", self.body(), hex::encode(self.sig))
    }

    /// The bytes that are signed: domain, vault id, then the line without its signature.
    pub fn message(&self, vault_id: &Key) -> Vec<u8> {
        format!("{DOMAIN}\nvault={}\n{}\n", hex32(vault_id), self.body()).into_bytes()
    }

    /// SHA-256 of the line: the next entry's `prev`, and the head when it is the last.
    pub fn hash(&self) -> Key {
        sha256(self.line().as_bytes())
    }
}

/// A parsed `ACCESS` file (not yet checked: see [`replay`]).
#[derive(Clone, Debug)]
pub struct Access {
    /// Random id fixed when write rights were turned on.
    pub vault_id: Key,
    /// The entries in file order.
    pub entries: Vec<Entry>,
}

impl Access {
    /// The file's text.
    pub fn to_text(&self) -> String {
        let mut s = format!("{MAGIC}\nvault-id={}\n", hex32(&self.vault_id));
        for e in &self.entries {
            s.push_str(&e.line());
            s.push('\n');
        }
        s
    }
}

/// Who holds which right after replaying the whole list, and what it vouches for.
#[derive(Clone, Debug)]
pub struct Rights {
    /// The vault id.
    pub vault_id: Key,
    /// Keys that may add versions now.
    pub writers: Vec<Key>,
    /// Keys that may change rights now.
    pub admins: Vec<Key>,
    /// Every signed version, oldest first.
    pub versions: Vec<SignedVersion>,
    /// Hash of every entry, in order; the last one is the head.
    pub hashes: Vec<Key>,
    /// Read scopes now in force: (path, X25519 key), in the order they were added.
    pub readers: Vec<(String, Key)>,
    /// Write limits now in force: (path, Ed25519 writer key), in the order they were added.
    pub limits: Vec<(String, Key)>,
    /// Every version signed by a writer that had limits then: (version, its paths then).
    pub limited: Vec<(u32, Vec<String>)>,
    /// Signed reader removals plus `rotate-key` entries so far. A sealed shared-file
    /// vault draws a new name key when this is higher than the tip list's epoch.
    pub key_epoch: u64,
    /// Key epoch in force when each version was signed: `(version, epoch)`.
    pub version_epochs: Vec<(u32, u64)>,
}

impl Rights {
    /// Hash of the newest entry: pin it to detect later cutting or rollback.
    pub fn head(&self) -> Key {
        self.hashes.last().copied().unwrap_or([0u8; 32])
    }

    /// The paths `key` is limited to now (empty: not limited).
    pub fn limits_of(&self, key: &Key) -> Vec<String> {
        paths_of(&self.limits, key)
    }

    /// The paths version `n`'s writer was limited to when it signed it (`None`: not limited).
    pub fn limited_at(&self, n: u32) -> Option<&[String]> {
        self.limited
            .iter()
            .find(|(v, _)| *v == n)
            .map(|(_, p)| p.as_slice())
    }

    /// The signed record of version `n`.
    pub fn version(&self, n: u32) -> Option<&SignedVersion> {
        self.versions.iter().find(|v| v.n == n)
    }

    /// Key epoch in force when version `n` was signed.
    pub fn epoch_of(&self, n: u32) -> Option<u64> {
        self.version_epochs
            .iter()
            .find(|(v, _)| *v == n)
            .map(|(_, e)| *e)
    }
}

fn paths_of(list: &[(String, Key)], key: &Key) -> Vec<String> {
    list.iter()
        .filter(|(_, k)| k == key)
        .map(|(p, _)| p.clone())
        .collect()
}

fn parse_key(s: &str, what: &str) -> Result<Key> {
    if s.len() != 64 {
        return Err(err(format!("{what} must be 64 hex digits")));
    }
    let raw = hex::decode(s).map_err(|_| err(format!("{what} is not hex")))?;
    let mut k = [0u8; 32];
    k.copy_from_slice(&raw);
    Ok(k)
}

fn parse_entry(line: &str) -> Result<Entry> {
    if line.len() > MAX_LINE {
        return Err(err("entry line too long"));
    }
    let mut toks = line.split(' ');
    let mut field = |name: &str| -> Result<&str> {
        let t = toks.next().ok_or_else(|| err(format!("missing {name}=")))?;
        t.strip_prefix(name)
            .and_then(|r| r.strip_prefix('='))
            .ok_or_else(|| err(format!("expected {name}=")))
    };
    let seq: u64 = field("entry")?
        .parse()
        .map_err(|_| err("bad entry number"))?;
    let opname = field("op")?.to_string();
    let op = match opname.as_str() {
        "start" => Op::Start,
        "add-writer" => Op::AddWriter(parse_key(field("key")?, "key")?),
        "remove-writer" => Op::RemoveWriter(parse_key(field("key")?, "key")?),
        "add-admin" => Op::AddAdmin(parse_key(field("key")?, "key")?),
        "remove-admin" => Op::RemoveAdmin(parse_key(field("key")?, "key")?),
        "version" => {
            let n: u32 = field("version")?
                .parse()
                .map_err(|_| err("bad version number"))?;
            let seal = field("seal")?.to_string();
            let digest = parse_key(field("digest")?, "digest")?;
            let size: u64 = field("size")?.parse().map_err(|_| err("bad size"))?;
            let time: u64 = field("time")?.parse().map_err(|_| err("bad time"))?;
            let modes = match field("modes")? {
                "-" => None,
                m => Some(parse_key(m, "modes")?),
            };
            let file = parse_key(field("file")?, "file")?;
            let to = parse_key(field("to")?, "to")?;
            Op::Version(SignedVersion {
                n,
                seal,
                digest,
                size,
                time,
                modes,
                file,
                to,
            })
        }
        "add-reader" | "remove-reader" | "limit-writer" | "unlimit-writer" => {
            let k = parse_key(field("key")?, "key")?;
            let raw = hex::decode(field("path")?).map_err(|_| err("path is not hex"))?;
            let p = String::from_utf8(raw).map_err(|_| err("path is not UTF-8"))?;
            match opname.as_str() {
                "add-reader" => Op::AddReader(k, p),
                "remove-reader" => Op::RemoveReader(k, p),
                "limit-writer" => Op::LimitWriter(k, p),
                _ => Op::UnlimitWriter(k, p),
            }
        }
        "rotate-key" => Op::RotateKey,
        other => return Err(err(format!("unknown op {other:?}"))),
    };
    let by = parse_key(field("by")?, "by")?;
    let prev = parse_key(field("prev")?, "prev")?;
    let sig_hex = field("sig")?;
    if toks.next().is_some() {
        return Err(err("extra text after sig="));
    }
    if sig_hex.len() != 128 {
        return Err(err("sig must be 128 hex digits"));
    }
    let raw = hex::decode(sig_hex).map_err(|_| err("sig is not hex"))?;
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&raw);
    let e = Entry {
        seq,
        op,
        by,
        prev,
        sig,
    };
    // One spelling only: anything that does not write back identically (upper-case hex,
    // leading zeros, `+1`, doubled spaces) is refused, so a line has exactly one hash.
    if e.line() != line {
        return Err(err("not written in the one accepted form"));
    }
    Ok(e)
}

/// Parse `ACCESS` text. Checks the form only; [`replay`] checks signatures and rights.
pub fn parse(text: &str) -> Result<Access> {
    let body = text
        .strip_suffix('\n')
        .ok_or_else(|| err("ACCESS: does not end with a newline (cut short?)"))?;
    let mut lines = body.split('\n');
    if lines.next() != Some(MAGIC) {
        return Err(err(format!("ACCESS: first line is not {MAGIC}")));
    }
    let vid = lines
        .next()
        .and_then(|l| l.strip_prefix("vault-id="))
        .ok_or_else(|| err("ACCESS: second line is not vault-id="))?;
    let vault_id = parse_key(vid, "ACCESS vault-id").map_err(|e| err(format!("ACCESS: {e}")))?;
    if hex32(&vault_id) != vid {
        return Err(err("ACCESS: vault-id not written in the one accepted form"));
    }
    let mut entries = Vec::new();
    for (i, line) in lines.enumerate() {
        if entries.len() >= MAX_ENTRIES {
            return Err(err(format!(
                "ACCESS: more than {MAX_ENTRIES} entries; refusing"
            )));
        }
        let e = parse_entry(line).map_err(|e| err(format!("ACCESS line {}: {e}", i + 3)))?;
        entries.push(e);
    }
    if entries.is_empty() {
        return Err(err("ACCESS: no entries"));
    }
    Ok(Access { vault_id, entries })
}

/// Read `vault_dir/ACCESS`. `Ok(None)` when the vault has no write rights (no file).
/// Anything else that is wrong with the file (not a regular file, too large, unreadable,
/// not UTF-8, bad form) is an error.
pub fn load(vault_dir: &Path) -> Result<Option<Access>> {
    let p = vault_dir.join(ACCESS_NAME);
    let meta = match fs::symlink_metadata(&p) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(err(format!("read ACCESS: {e}"))),
    };
    if !meta.is_file() {
        return Err(err("ACCESS is not a regular file; refusing"));
    }
    if meta.len() > MAX_ACCESS_BYTES {
        return Err(err(format!(
            "ACCESS is larger than {MAX_ACCESS_BYTES} bytes; refusing"
        )));
    }
    let raw = fs::read(&p).map_err(|e| err(format!("read ACCESS: {e}")))?;
    if raw.len() as u64 > MAX_ACCESS_BYTES {
        return Err(err("ACCESS grew while being read; refusing"));
    }
    let text = String::from_utf8(raw).map_err(|_| err("ACCESS is not UTF-8; refusing"))?;
    parse(&text).map(Some)
}

fn verify_sig(vault_id: &Key, e: &Entry) -> bool {
    match VerifyingKey::from_bytes(&e.by) {
        // verify_strict refuses small-order keys and non-canonical signatures.
        Ok(vk) => vk
            .verify_strict(&e.message(vault_id), &Signature::from_bytes(&e.sig))
            .is_ok(),
        Err(_) => false,
    }
}

/// True for a key that can hold a right: a valid Ed25519 point that is not of small order.
pub fn key_ok(k: &Key) -> bool {
    *k != [0u8; 32] && VerifyingKey::from_bytes(k).is_ok_and(|vk| !vk.is_weak())
}

/// Check every entry in order: position, link to the previous entry, signature, and that
/// the signer held the right the entry needs at that point. Returns who holds what now.
/// The first problem is an error naming the entry (or version).
pub fn replay(a: &Access) -> Result<Rights> {
    let mut writers: Vec<Key> = Vec::new();
    let mut admins: Vec<Key> = Vec::new();
    let mut versions: Vec<SignedVersion> = Vec::new();
    let mut hashes: Vec<Key> = Vec::with_capacity(a.entries.len());
    let mut readers: Vec<(String, Key)> = Vec::new();
    let mut limits: Vec<(String, Key)> = Vec::new();
    let mut limited: Vec<(u32, Vec<String>)> = Vec::new();
    let mut key_epoch: u64 = 0;
    let mut version_epochs: Vec<(u32, u64)> = Vec::new();
    let mut prev = [0u8; 32];
    for (i, e) in a.entries.iter().enumerate() {
        let at = format!("ACCESS entry {}", i + 1);
        if e.seq != i as u64 + 1 {
            return Err(err(format!(
                "{at}: numbered {} (entries were removed, reordered or added)",
                e.seq
            )));
        }
        if e.prev != prev {
            return Err(err(format!(
                "{at}: does not follow the entry before it (an entry was removed, swapped or changed)"
            )));
        }
        if !verify_sig(&a.vault_id, e) {
            return Err(err(format!(
                "{at}: signature does not verify (changed, or copied from another vault or position)"
            )));
        }
        let by = short(&e.by);
        match (&e.op, i) {
            (Op::Start, 0) => {
                if !key_ok(&e.by) {
                    return Err(err(format!("{at}: not a usable signing key")));
                }
                writers.push(e.by);
                admins.push(e.by);
            }
            (Op::Start, _) => return Err(err(format!("{at}: a second start entry"))),
            (_, 0) => return Err(err(format!("{at}: the list does not begin with start"))),
            (Op::Version(v), _) => {
                if !writers.contains(&e.by) {
                    return Err(err(format!(
                        "v{}: signed by {by}, which is not a writer at that point",
                        v.n
                    )));
                }
                if v.seal != format!("v{}.sg1", v.n) {
                    return Err(err(format!(
                        "v{}: seal name {:?} is not v{}.sg1",
                        v.n, v.seal, v.n
                    )));
                }
                if let Some(last) = versions.last() {
                    if v.n <= last.n {
                        return Err(err(format!(
                            "v{}: signed after v{} (versions out of order)",
                            v.n, last.n
                        )));
                    }
                }
                let mine = paths_of(&limits, &e.by);
                if !mine.is_empty() {
                    limited.push((v.n, mine));
                }
                version_epochs.push((v.n, key_epoch));
                versions.push(v.clone());
            }
            (op, _) => {
                if !admins.contains(&e.by) {
                    return Err(err(format!(
                        "{at}: rights change signed by {by}, which is not an admin at that point"
                    )));
                }
                match op {
                    Op::AddWriter(k) | Op::AddAdmin(k) => {
                        let set = if matches!(op, Op::AddWriter(_)) {
                            &mut writers
                        } else {
                            &mut admins
                        };
                        if !key_ok(k) {
                            return Err(err(format!("{at}: not a usable signing key")));
                        }
                        if set.contains(k) {
                            return Err(err(format!(
                                "{at}: {} already holds that right",
                                short(k)
                            )));
                        }
                        if set.len() >= MAX_KEYS {
                            return Err(err(format!("{at}: more than {MAX_KEYS} keys")));
                        }
                        if matches!(op, Op::AddAdmin(_)) && limits.iter().any(|(_, x)| x == k) {
                            return Err(err(format!(
                                "{at}: {} is a writer limited to paths; an admin cannot be limited",
                                short(k)
                            )));
                        }
                        set.push(*k);
                    }
                    Op::RemoveWriter(k) | Op::RemoveAdmin(k) => {
                        let is_admin = matches!(op, Op::RemoveAdmin(_));
                        let set = if is_admin { &mut admins } else { &mut writers };
                        let before = set.len();
                        set.retain(|x| x != k);
                        if set.len() == before {
                            return Err(err(format!(
                                "{at}: {} does not hold that right",
                                short(k)
                            )));
                        }
                        if is_admin && set.is_empty() {
                            return Err(err(format!("{at}: removes the last admin")));
                        }
                        if !is_admin {
                            // Its path limits go with the write right.
                            limits.retain(|(_, x)| x != k);
                        }
                    }
                    Op::AddReader(k, p) => {
                        if !scope_path_ok(p) {
                            return Err(err(format!(
                                "{at}: read scope path is not a plain path inside the folder"
                            )));
                        }
                        if *k == [0u8; 32] {
                            return Err(err(format!("{at}: not a usable encryption key")));
                        }
                        if readers.iter().any(|(rp, rk)| rp == p && rk == k) {
                            return Err(err(format!("{at}: {} already reads that path", short(k))));
                        }
                        if readers.len() >= MAX_READERS {
                            return Err(err(format!("{at}: more than {MAX_READERS} read scopes")));
                        }
                        readers.push((p.clone(), *k));
                    }
                    Op::RemoveReader(k, p) => {
                        let before = readers.len();
                        readers.retain(|(rp, rk)| !(rp == p && rk == k));
                        if readers.len() == before {
                            return Err(err(format!("{at}: {} does not read that path", short(k))));
                        }
                        // A removed reader must not keep the name key. The next commit
                        // sees this epoch and draws a new one.
                        key_epoch = key_epoch.saturating_add(1);
                    }
                    Op::RotateKey => {
                        key_epoch = key_epoch.saturating_add(1);
                    }
                    Op::LimitWriter(k, p) => {
                        if !scope_path_ok(p) {
                            return Err(err(format!(
                                "{at}: write limit path is not a plain path inside the folder"
                            )));
                        }
                        if admins.contains(k) {
                            return Err(err(format!(
                                "{at}: {} is an admin; an admin cannot be limited",
                                short(k)
                            )));
                        }
                        if limits.iter().any(|(lp, lk)| lp == p && lk == k) {
                            return Err(err(format!(
                                "{at}: {} is already limited to that path",
                                short(k)
                            )));
                        }
                        if limits.len() >= MAX_READERS {
                            return Err(err(format!("{at}: more than {MAX_READERS} write limits")));
                        }
                        // A key that is not yet a writer becomes one, limited from the
                        // start in this same entry: no shorter list makes it unlimited.
                        if !writers.contains(k) {
                            if !key_ok(k) {
                                return Err(err(format!("{at}: not a usable signing key")));
                            }
                            if writers.len() >= MAX_KEYS {
                                return Err(err(format!("{at}: more than {MAX_KEYS} keys")));
                            }
                            writers.push(*k);
                        }
                        limits.push((p.clone(), *k));
                    }
                    Op::UnlimitWriter(k, p) => {
                        let before = limits.len();
                        limits.retain(|(lp, lk)| !(lp == p && lk == k));
                        if limits.len() == before {
                            return Err(err(format!(
                                "{at}: {} is not limited to that path",
                                short(k)
                            )));
                        }
                        if !limits.iter().any(|(_, lk)| lk == k) {
                            return Err(err(format!(
                                "{at}: takes away the last path of a limited writer, which would let it change every file; remove the writer instead"
                            )));
                        }
                    }
                    // Start and Version are handled above.
                    Op::Start | Op::Version(_) => {
                        return Err(err(format!("{at}: unexpected entry")));
                    }
                }
            }
        }
        prev = e.hash();
        hashes.push(prev);
    }
    Ok(Rights {
        vault_id: a.vault_id,
        writers,
        admins,
        versions,
        hashes,
        readers,
        limits,
        limited,
        key_epoch,
        version_epochs,
    })
}

/// One version line of a `CHART`, as far as the signed list is concerned.
pub struct ChartVersion<'a> {
    /// Version number.
    pub n: u32,
    /// Seal file name.
    pub seal: &'a str,
    /// Contents digest.
    pub digest: &'a Key,
    /// Size.
    pub size: u64,
    /// Time.
    pub time: u64,
    /// Permissions digest.
    pub modes: Option<&'a Key>,
}

/// The `CHART` must list exactly the signed versions, with the signed details, and its tip
/// must be the newest signed version. The first difference is an error naming the version.
pub fn check_chart(r: &Rights, chart: &[ChartVersion<'_>], tip: u32) -> Result<()> {
    check_chart_named(r, chart, tip, "CHART")
}

/// [`check_chart`] for a layout whose version index has another name (`SHARED`): `name`
/// is the file name used in the errors.
pub fn check_chart_named(
    r: &Rights,
    chart: &[ChartVersion<'_>],
    tip: u32,
    name: &str,
) -> Result<()> {
    for c in chart {
        let Some(s) = r.version(c.n) else {
            return Err(err(format!(
                "v{} is not signed by a writer of this vault (added by a key without write \
                 rights, or by an older sigil); refusing",
                c.n
            )));
        };
        if s.seal != c.seal
            || &s.digest != c.digest
            || s.size != c.size
            || s.time != c.time
            || s.modes.as_ref() != c.modes
        {
            return Err(err(format!(
                "v{}: {name} details differ from the signed record (changed after signing); refusing",
                c.n
            )));
        }
    }
    for s in &r.versions {
        if !chart.iter().any(|c| c.n == s.n) {
            return Err(err(format!(
                "v{} is signed but missing from the {name} (removed, or a commit did not finish); refusing",
                s.n
            )));
        }
    }
    match r.versions.last() {
        Some(last) if last.n == tip => Ok(()),
        Some(last) => Err(err(format!(
            "{name} tip is v{tip} but the newest signed version is v{}; refusing",
            last.n
        ))),
        None => Err(err("no signed versions; refusing")),
    }
}

/// Digest of a recipient set, order-independent: what a version was sealed to.
pub fn recipients_digest(rs: &[PublicIdentity]) -> Key {
    let mut toks: Vec<String> = rs
        .iter()
        .map(|r| format!("{}.{}", hex32(&r.x25519_pk), hex32(&r.ed25519_pk)))
        .collect();
    toks.sort();
    toks.dedup();
    let mut s = format!("{TO_DOMAIN}\n");
    for t in toks {
        s.push_str(&t);
        s.push('\n');
    }
    sha256(s.as_bytes())
}

/// The Ed25519 public key of an identity.
pub fn signer_key(id: &Identity) -> Key {
    SigningKey::from_bytes(&id.ed25519_seed)
        .verifying_key()
        .to_bytes()
}

/// A new entry appended to `a`, signed by `id`, linked to `rights`' head.
pub fn signed_entry(a: &Access, rights: &Rights, op: Op, id: &Identity) -> Entry {
    let sk = SigningKey::from_bytes(&id.ed25519_seed);
    let mut e = Entry {
        seq: a.entries.len() as u64 + 1,
        op,
        by: sk.verifying_key().to_bytes(),
        prev: rights.head(),
        sig: [0u8; 64],
    };
    e.sig = sk.sign(&e.message(&a.vault_id)).to_bytes();
    e
}

/// A new list: `start` signed by `id`, then each of `adopt` (versions already in the vault,
/// vouched for by the same key). Not written; see [`write`].
pub fn start(id: &Identity, adopt: Vec<SignedVersion>) -> Result<(Access, Rights)> {
    let mut vault_id = [0u8; 32];
    crate::getrandom(&mut vault_id)?;
    if !key_ok(&signer_key(id)) {
        return Err(err("this identity's signing key cannot hold a right"));
    }
    let mut a = Access {
        vault_id,
        entries: Vec::new(),
    };
    let empty = Rights {
        vault_id,
        writers: Vec::new(),
        admins: Vec::new(),
        versions: Vec::new(),
        hashes: Vec::new(),
        readers: Vec::new(),
        limits: Vec::new(),
        limited: Vec::new(),
        key_epoch: 0,
        version_epochs: Vec::new(),
    };
    let first = signed_entry(&a, &empty, Op::Start, id);
    a.entries.push(first);
    let mut r = replay(&a)?;
    for v in adopt {
        let e = signed_entry(&a, &r, Op::Version(v), id);
        a.entries.push(e);
        r = replay(&a)?;
    }
    Ok((a, r))
}

/// Append one entry signed by `id` and check the whole list again before returning it.
/// The right is checked here too, so nothing unsigned or unauthorised is ever written.
pub fn append(a: &Access, rights: &Rights, op: Op, id: &Identity) -> Result<(Access, Rights)> {
    if a.entries.len() >= MAX_ENTRIES {
        return Err(err(format!(
            "ACCESS already has {MAX_ENTRIES} entries; refusing"
        )));
    }
    let e = signed_entry(a, rights, op, id);
    let mut next = a.clone();
    next.entries.push(e);
    let r = replay(&next)?;
    Ok((next, r))
}

/// Write the list to `vault_dir/ACCESS` in one step (a finished file renamed into place).
pub fn write(vault_dir: &Path, a: &Access) -> Result<()> {
    let p = vault_dir.join(ACCESS_NAME);
    let part = vault_dir.join(format!("{ACCESS_NAME}.part"));
    let res = (|| -> std::io::Result<()> {
        let mut f = fs::File::create(&part)?;
        f.write_all(a.to_text().as_bytes())?;
        f.sync_all()?;
        fs::rename(&part, &p)
    })();
    if let Err(e) = res {
        let _ = fs::remove_file(&part);
        return Err(err(format!("write ACCESS: {e}")));
    }
    Ok(())
}

/// Result of checking the list against a head the reader pinned earlier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinCheck {
    /// No pin given: versions cut off the end, rollback or replacement cannot be checked.
    NotCheckable,
    /// The pinned head is the newest entry.
    Same,
    /// The pinned head is in the list and this many entries came after it.
    Ahead(usize),
}

/// Check `rights` against `pin` (a head hash in 64 hex digits). An error when the pinned
/// entry is not in the list: entries were cut off the end, the vault was rolled back, or
/// the whole list was replaced.
pub fn check_pin(r: &Rights, pin: Option<&str>) -> Result<PinCheck> {
    let Some(pin) = pin else {
        return Ok(PinCheck::NotCheckable);
    };
    let p = parse_key(pin.trim(), "--pin")
        .map_err(|e| err(format!("{e} (a head from `sigil vault access`)")))?;
    match r.hashes.iter().position(|h| *h == p) {
        Some(i) if i + 1 == r.hashes.len() => Ok(PinCheck::Same),
        Some(i) => Ok(PinCheck::Ahead(r.hashes.len() - 1 - i)),
        None => Err(err(
            "the pinned head is not in this vault's signed list: entries were cut off the end, \
             the vault was rolled back, or its list was replaced; refusing",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id() -> Identity {
        Identity::generate().expect("identity")
    }

    fn sv(n: u32) -> SignedVersion {
        SignedVersion {
            n,
            seal: format!("v{n}.sg1"),
            digest: [n as u8; 32],
            size: 10 + n as u64,
            time: 1_700_000_000 + n as u64,
            modes: if n.is_multiple_of(2) {
                Some([7u8; 32])
            } else {
                None
            },
            file: [9u8; 32],
            to: [3u8; 32],
        }
    }

    /// alice starts (v1 adopted), adds bob as writer, bob signs v2.
    fn chain() -> (Access, Rights, Identity, Identity) {
        let alice = id();
        let bob = id();
        let (a, r) = start(&alice, vec![sv(1)]).expect("start");
        let (a, r) = append(&a, &r, Op::AddWriter(signer_key(&bob)), &alice).expect("add");
        let (a, r) = append(&a, &r, Op::Version(sv(2)), &bob).expect("v2");
        (a, r, alice, bob)
    }

    fn reparse(text: &str) -> Result<Rights> {
        replay(&parse(text)?)
    }

    #[test]
    fn round_trip_text_and_rights() {
        let (a, r, alice, bob) = chain();
        let back = reparse(&a.to_text()).expect("replay");
        assert_eq!(back.head(), r.head());
        assert_eq!(back.writers, vec![signer_key(&alice), signer_key(&bob)]);
        assert_eq!(back.admins, vec![signer_key(&alice)]);
        assert_eq!(back.versions.len(), 2);
        assert_eq!(back.version(2), Some(&sv(2)));
    }

    /// Change one hex digit inside the value of `field=` on entry line `line` (0-based
    /// among all lines of the file).
    fn flip(text: &str, line: usize, field: &str) -> String {
        let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
        let l = &mut lines[line];
        let at = l.find(&format!("{field}=")).expect("field") + field.len() + 1;
        let c = l.as_bytes()[at];
        let n = if c == b'0' { '1' } else { '0' };
        l.replace_range(at..at + 1, &n.to_string());
        let mut s = lines.join("\n");
        s.push('\n');
        s
    }

    #[test]
    fn a_changed_digit_in_any_field_is_refused() {
        let (a, _, _, _) = chain();
        let t = a.to_text();
        // line 0 magic, 1 vault-id, 2 start, 3 v1, 4 add-writer, 5 v2
        for f in [
            "sig", "by", "digest", "version", "prev", "size", "time", "modes", "file", "to",
            "entry",
        ] {
            let bad = flip(&t, 5, f);
            assert_ne!(bad, t, "{f}");
            assert!(reparse(&bad).is_err(), "flip in {f} must be refused");
        }
        let bad = flip(&t, 1, "vault-id");
        assert!(reparse(&bad).is_err(), "vault-id flip must be refused");
        let bad = flip(&t, 4, "key");
        assert!(reparse(&bad).is_err(), "key flip must be refused");
    }

    #[test]
    fn splice_reorder_and_cross_vault_copy_are_refused() {
        let (a, _, _, _) = chain();
        let t = a.to_text();
        let lines: Vec<&str> = t.lines().collect();
        // remove a middle entry
        let mut cut: Vec<&str> = lines.clone();
        cut.remove(4);
        assert!(reparse(&(cut.join("\n") + "\n")).is_err());
        // swap two entries
        let mut sw = lines.clone();
        sw.swap(3, 4);
        assert!(reparse(&(sw.join("\n") + "\n")).is_err());
        // an entry signed in another vault (same keys, same position)
        let (b, _, _, _) = chain();
        let other = b.to_text();
        let mut mixed: Vec<&str> = lines.clone();
        let ol: Vec<&str> = other.lines().collect();
        mixed[3] = ol[3];
        assert!(reparse(&(mixed.join("\n") + "\n")).is_err());
        // a whole list moved to another vault id
        let mut moved = lines.clone();
        let vid = format!("vault-id={}", hex32(&[5u8; 32]));
        moved[1] = &vid;
        assert!(reparse(&(moved.join("\n") + "\n")).is_err());
        // the last entry dropped is still a valid prefix: only a pin catches it
        let short_t = lines[..5].join("\n") + "\n";
        let r = reparse(&short_t).expect("prefix replays");
        assert_eq!(check_pin(&r, None).expect("no pin"), PinCheck::NotCheckable);
        let full = reparse(&t).expect("full");
        let pin = hex32(&full.head());
        assert!(check_pin(&r, Some(&pin)).is_err(), "cut-short list vs pin");
        assert_eq!(check_pin(&full, Some(&pin)).expect("same"), PinCheck::Same);
        let older = hex32(&full.hashes[2]);
        assert_eq!(
            check_pin(&full, Some(&older)).expect("ahead"),
            PinCheck::Ahead(1)
        );
        assert!(check_pin(&full, Some("abc")).is_err(), "short pin refused");
    }

    #[test]
    fn only_one_spelling_is_accepted() {
        let (a, _, _, _) = chain();
        let t = a.to_text();
        assert!(reparse(&t.to_uppercase()).is_err());
        let last = t.lines().last().expect("line");
        let sig_at = last.find(" sig=").expect("sig") + 5;
        let upper = format!("{}{}", &last[..sig_at], last[sig_at..].to_uppercase());
        assert!(reparse(&t.replace(last, &upper)).is_err(), "upper-case hex");
        assert!(reparse(&t.replace("entry=2 ", "entry=02 ")).is_err());
        assert!(reparse(&t.replace("entry=2 ", "entry=+2 ")).is_err());
        assert!(reparse(&t.replace(" op=start", "  op=start")).is_err());
        assert!(reparse(&t.replace('\n', "\r\n")).is_err());
        assert!(
            reparse(t.trim_end_matches('\n')).is_err(),
            "no final newline"
        );
        assert!(reparse(&format!("{t}\n")).is_err(), "blank line");
        assert!(reparse(&format!("{t}# note\n")).is_err(), "unknown line");
        assert!(reparse("sigil-access=2\n").is_err());
        let long = format!("{t}entry=6 op=start{}\n", " x".repeat(600));
        assert!(reparse(&long).is_err(), "over-long line");
    }

    #[test]
    fn rights_are_checked_at_each_point() {
        let (a, r, alice, bob) = chain();
        let rita = id();
        // a writer cannot change rights; a reader cannot add itself
        assert!(append(&a, &r, Op::AddWriter(signer_key(&rita)), &bob).is_err());
        assert!(append(&a, &r, Op::AddAdmin(signer_key(&rita)), &rita).is_err());
        assert!(append(&a, &r, Op::AddWriter(signer_key(&rita)), &rita).is_err());
        // a non-writer cannot sign a version
        assert!(append(&a, &r, Op::Version(sv(3)), &rita).is_err());
        // versions must go up
        assert!(append(&a, &r, Op::Version(sv(2)), &bob).is_err());
        let mut odd = sv(3);
        odd.seal = "../x.sg1".into();
        assert!(append(&a, &r, Op::Version(odd), &bob).is_err());
        // removed writer cannot sign afterwards; its old version still verifies
        let (a2, r2) = append(&a, &r, Op::RemoveWriter(signer_key(&bob)), &alice).expect("rm");
        assert!(append(&a2, &r2, Op::Version(sv(3)), &bob).is_err());
        assert!(r2.version(2).is_some());
        // last admin cannot be removed; duplicates and unknown keys refused
        assert!(append(&a2, &r2, Op::RemoveAdmin(signer_key(&alice)), &alice).is_err());
        assert!(append(&a2, &r2, Op::AddWriter(signer_key(&alice)), &alice).is_err());
        assert!(append(&a2, &r2, Op::RemoveWriter(signer_key(&rita)), &alice).is_err());
        // weak and zero keys cannot hold a right
        let mut small = [0u8; 32];
        small[0] = 1; // the identity point: small order
        assert!(!key_ok(&small));
        assert!(!key_ok(&[0u8; 32]));
        assert!(append(&a2, &r2, Op::AddWriter(small), &alice).is_err());
        // a second start, or a list not beginning with start
        assert!(append(&a2, &r2, Op::Start, &alice).is_err());
    }

    #[test]
    fn hand_written_escalation_is_refused() {
        // A reader signs its own add-writer entry and appends it by hand.
        let (a, r, _, _) = chain();
        let rita = id();
        let e = signed_entry(&a, &r, Op::AddWriter(signer_key(&rita)), &rita);
        let mut forged = a.clone();
        forged.entries.push(e);
        let msg = replay(&forged).expect_err("refused").to_string();
        assert!(msg.contains("not an admin"), "{msg}");
        let e = signed_entry(&a, &r, Op::Version(sv(3)), &rita);
        let mut forged = a.clone();
        forged.entries.push(e);
        let msg = replay(&forged).expect_err("refused").to_string();
        assert!(msg.contains("v3") && msg.contains("not a writer"), "{msg}");
    }

    #[test]
    fn read_scopes_replay_and_refusals() {
        let (a, r, alice, bob) = chain();
        let sam = [5u8; 32];
        let add = |p: &str| Op::AddReader(sam, p.to_string());
        let (a2, r2) = append(&a, &r, add("photos/trip"), &alice).expect("add");
        let back = reparse(&a2.to_text()).expect("replay");
        assert_eq!(back.readers, vec![("photos/trip".to_string(), sam)]);
        // a writer, or the reader itself, cannot add a scope
        assert!(append(&a, &r, add("docs"), &bob).is_err());
        let e = signed_entry(&a, &r, add("docs"), &id());
        let mut forged = a.clone();
        forged.entries.push(e);
        let msg = replay(&forged).expect_err("refused").to_string();
        assert!(msg.contains("not an admin"), "{msg}");
        // odd paths, a zero key, duplicates, removing what is not there
        for p in ["", "/x", "a//b", "a/../b", ".", "a\\b", "a\nb"] {
            assert!(append(&a, &r, add(p), &alice).is_err(), "{p:?}");
        }
        assert!(append(&a, &r, add(&"x".repeat(MAX_SCOPE_PATH + 1)), &alice).is_err());
        assert!(append(&a, &r, Op::AddReader([0u8; 32], "docs".into()), &alice).is_err());
        assert!(append(&a2, &r2, add("photos/trip"), &alice).is_err());
        assert!(append(&a2, &r2, Op::RemoveReader(sam, "docs".into()), &alice).is_err());
        // removing it replays to no scopes
        let (a3, _) = append(
            &a2,
            &r2,
            Op::RemoveReader(sam, "photos/trip".into()),
            &alice,
        )
        .expect("rm");
        assert!(reparse(&a3.to_text()).expect("replay").readers.is_empty());
        // a build that does not know the op refuses the list (how builds before read
        // scopes see it)
        let renamed = a2.to_text().replace("op=add-reader", "op=add-scope");
        let msg = reparse(&renamed).expect_err("refused").to_string();
        assert!(msg.contains("unknown op"), "{msg}");
        // a changed digit in the key or path of the scope entry
        let t = a2.to_text();
        let last = t.lines().count() - 1;
        for f in ["key", "path", "sig", "by"] {
            assert!(reparse(&flip(&t, last, f)).is_err(), "{f}");
        }
    }

    #[test]
    fn write_limits_replay_and_refusals() {
        let (a, r, alice, bob) = chain();
        let b = signer_key(&bob);
        let lim = |p: &str| Op::LimitWriter(b, p.to_string());
        let (a2, r2) = append(&a, &r, lim("photos"), &alice).expect("limit");
        let (a2, r2) = append(&a2, &r2, Op::Version(sv(3)), &bob).expect("v3");
        let back = reparse(&a2.to_text()).expect("replay");
        assert_eq!(back.limits_of(&b), vec!["photos".to_string()]);
        assert_eq!(back.limited_at(3), Some(&["photos".to_string()][..]));
        assert_eq!(back.limited_at(2), None, "v2 was signed before the limit");
        // only an admin limits; a limited writer cannot widen itself or others
        assert!(append(&a, &r, lim("docs"), &bob).is_err());
        assert!(append(&a2, &r2, lim("docs"), &bob).is_err());
        assert!(append(&a2, &r2, Op::UnlimitWriter(b, "photos".into()), &bob).is_err());
        let e = signed_entry(&a2, &r2, lim("docs"), &bob);
        let mut forged = a2.clone();
        forged.entries.push(e);
        let msg = replay(&forged).expect_err("refused").to_string();
        assert!(msg.contains("not an admin"), "{msg}");
        // the last path cannot be taken away (that would widen it); a second one can
        let msg = append(&a2, &r2, Op::UnlimitWriter(b, "photos".into()), &alice)
            .expect_err("last")
            .to_string();
        assert!(msg.contains("last path"), "{msg}");
        let (a3, r3) = append(&a2, &r2, lim("docs"), &alice).expect("second");
        let (_, r4) = append(&a3, &r3, Op::UnlimitWriter(b, "docs".into()), &alice).expect("rm");
        assert_eq!(r4.limits_of(&b), vec!["photos".to_string()]);
        // odd paths, non-writers, admins, duplicates
        for p in ["", "/x", "a//b", "a/../b", ".", "a\\b", "a\nb"] {
            assert!(append(&a, &r, lim(p), &alice).is_err(), "{p:?}");
        }
        // a key that is not a writer becomes one, limited from the same entry
        let rita = signer_key(&id());
        let (_, rr) = append(&a, &r, Op::LimitWriter(rita, "x".into()), &alice).expect("new");
        assert!(rr.writers.contains(&rita));
        assert_eq!(rr.limits_of(&rita), vec!["x".to_string()]);
        assert!(append(&a, &r, Op::LimitWriter([0u8; 32], "x".into()), &alice).is_err());
        assert!(append(
            &a,
            &r,
            Op::LimitWriter(signer_key(&alice), "x".into()),
            &alice
        )
        .is_err());
        assert!(append(&a2, &r2, lim("photos"), &alice).is_err());
        assert!(
            append(&a2, &r2, Op::AddAdmin(b), &alice).is_err(),
            "limited writer as admin"
        );
        // removing the writer takes its limits with it
        let (a5, r5) = append(&a2, &r2, Op::RemoveWriter(b), &alice).expect("rm writer");
        assert!(r5.limits_of(&b).is_empty());
        let (_, r6) = append(&a5, &r5, Op::AddWriter(b), &alice).expect("re-add");
        assert!(
            r6.limits_of(&b).is_empty(),
            "a new write right starts unlimited"
        );
        // a changed digit in the entry; an unknown entry kind
        let t = a3.to_text();
        let last = t.lines().count() - 1;
        for f in ["key", "path", "sig", "by"] {
            assert!(reparse(&flip(&t, last, f)).is_err(), "{f}");
        }
        let renamed = t.replace("op=limit-writer", "op=limit-writers");
        assert!(reparse(&renamed)
            .expect_err("unknown")
            .to_string()
            .contains("unknown op"));
    }

    type Row = (u32, String, Key, u64, u64, Option<Key>);

    #[test]
    fn chart_must_match_the_signed_versions() {
        let (_, r, _, _) = chain();
        let v1 = sv(1);
        let v2 = sv(2);
        let mk =
            |v: &SignedVersion| -> Row { (v.n, v.seal.clone(), v.digest, v.size, v.time, v.modes) };
        let rows = [mk(&v1), mk(&v2)];
        let view = |rows: &[Row]| -> Vec<Row> { rows.to_vec() };
        let as_chart = |rows: &[Row]| -> Result<()> {
            let cvs: Vec<ChartVersion<'_>> = rows
                .iter()
                .map(|(n, s, d, z, t, m)| ChartVersion {
                    n: *n,
                    seal: s,
                    digest: d,
                    size: *z,
                    time: *t,
                    modes: m.as_ref(),
                })
                .collect();
            check_chart(&r, &cvs, rows.last().map_or(0, |x| x.0))
        };
        as_chart(&rows).expect("matches");
        // unsigned extra version
        let mut extra = view(&rows);
        extra.push((3, "v3.sg1".into(), [1u8; 32], 1, 1, None));
        assert!(as_chart(&extra)
            .unwrap_err()
            .to_string()
            .contains("v3 is not signed"));
        // missing signed version
        assert!(as_chart(&rows[..1]).is_err());
        // changed digest / size / time / modes
        for k in 0..4 {
            let mut ch = view(&rows);
            match k {
                0 => ch[1].2[0] ^= 1,
                1 => ch[1].3 += 1,
                2 => ch[1].4 += 1,
                _ => ch[1].5 = None,
            }
            assert!(as_chart(&ch).is_err(), "change {k}");
        }
        // tip not the newest signed version
        let cvs: Vec<ChartVersion<'_>> = rows
            .iter()
            .map(|(n, s, d, z, t, m)| ChartVersion {
                n: *n,
                seal: s,
                digest: d,
                size: *z,
                time: *t,
                modes: m.as_ref(),
            })
            .collect();
        assert!(check_chart(&r, &cvs, 1).is_err());
    }

    #[test]
    fn recipients_digest_ignores_order_only() {
        let a = id().public();
        let b = id().public();
        assert_eq!(
            recipients_digest(&[a.clone(), b.clone()]),
            recipients_digest(&[b.clone(), a.clone()])
        );
        assert_ne!(
            recipients_digest(std::slice::from_ref(&a)),
            recipients_digest(&[a, b])
        );
        assert_ne!(recipients_digest(&[]), [0u8; 32]);
    }

    #[test]
    fn load_refuses_odd_files() {
        let d = crate::test_tmp::scratch("access-load");
        assert!(load(&d).expect("none").is_none());
        fs::create_dir(d.join(ACCESS_NAME)).expect("dir");
        assert!(load(&d).is_err(), "a folder named ACCESS");
        fs::remove_dir(d.join(ACCESS_NAME)).expect("rm");
        fs::write(d.join(ACCESS_NAME), [0xffu8, 0xfe]).expect("w");
        assert!(load(&d).is_err(), "not UTF-8");
        let f = fs::File::create(d.join(ACCESS_NAME)).expect("f");
        f.set_len(MAX_ACCESS_BYTES + 1).expect("len");
        assert!(load(&d).is_err(), "too large");
        let (a, _, _, _) = chain();
        write(&d, &a).expect("write");
        let back = load(&d).expect("load").expect("some");
        assert_eq!(back.to_text(), a.to_text());
        assert!(!d.join(format!("{ACCESS_NAME}.part")).exists());
    }
}
