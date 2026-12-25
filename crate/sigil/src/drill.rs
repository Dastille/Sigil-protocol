//! Automatic recovery drills (`sigil drill`).
//!
//! A drill proves that an existing Sigil archive can be verified, and with a key
//! opened, into a private scratch folder. The archive itself is never written.
//! The scratch folder is mode 0700 on Unix, extracted files are mode 0600, and
//! the folder is removed when the drill ends, including on error, Ctrl-C,
//! SIGTERM and SIGHUP, so decrypted plaintext does not stay on disk. SIGKILL
//! cannot be caught; the next drill sweeps leftover `sigil-drill-<pid>-*`
//! folders whose pid is gone, and leaves a live pid's folder alone.
//!
//! Verification, unsealing, recoverability assessment, private scratch folders
//! and no-replace receipt placement all reuse the existing crate helpers.

use crate::doctor::json_str;
use crate::identify::{self, Lock, What};
use crate::recovery::{self, ProbeBudget};
use crate::staging::{self, TempDir};
use crate::{hex32, sha256_path, Error, Result};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// How the drill opens the archive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrillMode {
    /// Verify without a passphrase or key file.
    Keyless,
    /// Unseal with `--pass-file` or `--key`.
    Keyed,
}

impl DrillMode {
    /// Stable machine name used in `--json` and receipts.
    pub fn as_str(self) -> &'static str {
        match self {
            DrillMode::Keyless => "keyless",
            DrillMode::Keyed => "keyed",
        }
    }
}

/// Options for [`drill_path`].
#[derive(Clone, Debug, Default)]
pub struct DrillOpts {
    /// Passphrase that opens a Warded archive (`--pass-file`).
    pub pass: Option<String>,
    /// Talisman key file (`--key`).
    pub key_file: Option<PathBuf>,
    /// Write a dated receipt here. Refused when the path already exists.
    pub receipt: Option<PathBuf>,
    /// Receipt body is JSON when true, plain text otherwise.
    pub json: bool,
}

/// Outcome of one drill.
#[derive(Clone, Debug)]
pub struct DrillReport {
    /// True when the archive verified (and, in keyed mode, opened) and the
    /// scratch folder was removed.
    pub ok: bool,
    /// Archive kind: `seal`, `work-pack`, `combined-repair`, `tome`, or `unknown`.
    pub kind: String,
    /// Keyless or keyed.
    pub mode: DrillMode,
    /// SHA-256 of the input bytes, hex, when the input could be read.
    pub sha256: String,
    /// Members or files verified.
    pub files: u64,
    /// Payload or archive bytes verified.
    pub bytes: u64,
    /// Wall time of the drill, in milliseconds.
    pub duration_ms: u64,
    /// UTC timestamp of the drill (`YYYY-MM-DDTHH:MM:SSZ`).
    pub utc: String,
    /// True when the private scratch folder is gone.
    pub scratch_cleaned: bool,
    /// True when the archive opens as-is but `scry` reports that it needs repair.
    pub needs_repair: bool,
    /// Why the drill failed, when it did.
    pub error: Option<String>,
}

impl DrillReport {
    /// One-screen plain-language summary.
    pub fn to_text(&self) -> String {
        let status = if !self.ok {
            "FAIL"
        } else if self.needs_repair {
            "NEEDS REPAIR"
        } else {
            "PASS"
        };
        let mut s = format!(
            "SIGIL · Recovery drill\n\
             Status:     {status}\n\
             Archive:    {}\n\
             Mode:       {}\n\
             SHA-256:    {}\n\
             Files:      {}\n\
             Bytes:      {}\n\
             Duration:   {} ms\n\
             UTC:        {}\n\
             Scratch:    {}\n",
            self.kind,
            self.mode.as_str(),
            if self.sha256.is_empty() {
                "(unread)"
            } else {
                &self.sha256
            },
            self.files,
            self.bytes,
            self.duration_ms,
            self.utc,
            if self.scratch_cleaned {
                "cleaned up"
            } else {
                "NOT cleaned up"
            },
        );
        if self.needs_repair {
            s.push_str("Repair:     opens as it is, but needs repair (run `sigil mend`)\n");
        }
        if let Some(e) = &self.error {
            s.push_str(&format!("Error:      {e}\n"));
        }
        s
    }

    /// Single-line JSON report.
    pub fn to_json(&self) -> String {
        let err = match &self.error {
            Some(e) => format!(",\"error\":{}", json_str(e)),
            None => String::new(),
        };
        format!(
            "{{\"ok\":{},\"kind\":{},\"mode\":{},\"sha256\":{},\"files\":{},\"bytes\":{},\"duration_ms\":{},\"utc\":{},\"scratch_cleaned\":{},\"needs_repair\":{}{err}}}",
            self.ok,
            json_str(&self.kind),
            json_str(self.mode.as_str()),
            json_str(&self.sha256),
            self.files,
            self.bytes,
            self.duration_ms,
            json_str(&self.utc),
            self.scratch_cleaned,
            self.needs_repair,
        )
    }
}

fn io(e: std::io::Error) -> Error {
    Error::Msg(e.to_string())
}

fn now_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    crate::seglog::iso_utc(secs)
}

fn fail_report(
    mode: DrillMode,
    started: Instant,
    sha256: String,
    kind: String,
    why: String,
    scratch_cleaned: bool,
) -> DrillReport {
    DrillReport {
        ok: false,
        kind,
        mode,
        sha256,
        files: 0,
        bytes: 0,
        duration_ms: started.elapsed().as_millis() as u64,
        utc: now_utc(),
        scratch_cleaned,
        needs_repair: false,
        error: Some(plain_error(&why)),
    }
}

/// Drill accepts `--pass-file` and `--key`, never `--identity`. Rewrite messages
/// that name that flag so a wrong key does not point at a missing option.
fn plain_error(msg: &str) -> String {
    msg.replace(
        "the passphrase or --identity given did not unlock it",
        "the passphrase or key given did not unlock it",
    )
    .replace(
        "passphrase or --identity required",
        "passphrase or --pass-file / --key required",
    )
    .replace("--identity", "--key")
}

/// Copy `src` to `dst` a window at a time. `dst` is created privately (0600).
fn copy_private(src: &Path, dst: &Path) -> Result<u64> {
    let mut inf = File::open(src).map_err(io)?;
    let mut out = staging::create_private(dst)?;
    let mut buf = [0u8; 65536];
    let mut total = 0u64;
    loop {
        crate::repair_ctl::check()?;
        let n = inf.read(&mut buf).map_err(io)?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n]).map_err(io)?;
        total = total.saturating_add(n as u64);
    }
    out.sync_all().map_err(io)?;
    Ok(total)
}

fn kind_of(path: &Path) -> String {
    if crate::combined::is_combined_file(path) {
        return "combined-repair".into();
    }
    if crate::is_dir_pack(path) {
        return "tome".into();
    }
    if crate::is_work_pack(path) {
        return "work-pack".into();
    }
    match identify::about(path) {
        Ok(a) => match a.what {
            What::Archive => "seal".into(),
            What::LargeFile => "work-pack".into(),
            What::Tome => "tome".into(),
            other => other.as_str().into(),
        },
        Err(_) => "unknown".into(),
    }
}

fn locked_without_open(path: &Path, pass: Option<&str>) -> bool {
    if pass.is_some() {
        return false;
    }
    if crate::is_dir_pack(path) {
        return crate::tome_version(path).is_some_and(|v| matches!(v, 2 | 5));
    }
    identify::about(path)
        .ok()
        .and_then(|a| a.label)
        .is_some_and(|l| l.lock != Lock::None || l.encrypted)
}

fn assess_condition(path: &Path) -> Result<recovery::Condition> {
    let mut budget = ProbeBudget::from_env()?;
    if crate::is_dir_pack(path) {
        Ok(recovery::assess_tome(path, &mut budget)?.0)
    } else {
        recovery::assess_path(path, &mut budget)
    }
}

/// `Ok(true)` when the archive opens as-is but still needs repair.
fn assess_opens(path: &Path) -> Result<bool> {
    let condition = assess_condition(path)?;
    if condition.opens_as_is() {
        Ok(matches!(condition, recovery::Condition::Torn(_)))
    } else if let Some(why) = condition.unrecoverable_reason() {
        Err(Error::Msg(format!("archive did not verify: {why}")))
    } else {
        Err(Error::Msg(
            "archive did not verify: it will not open as-is".into(),
        ))
    }
}

/// Confirm `input` is a regular archive file, following a symlink to one.
/// Refuses folders, FIFOs, sockets and device nodes before any open or read.
fn require_regular_archive(input: &Path) -> Result<fs::Metadata> {
    let link_meta = fs::symlink_metadata(input).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Error::Msg(format!("Can't find {}. Check the name", input.display()))
        } else {
            io(e)
        }
    })?;
    let meta = if link_meta.file_type().is_symlink() {
        fs::metadata(input).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                Error::Msg(format!(
                    "{} is a broken symbolic link; the archive it points to is missing",
                    input.display()
                ))
            } else {
                io(e)
            }
        })?
    } else {
        link_meta
    };
    if meta.is_dir() {
        return Err(Error::Msg(format!(
            "{} is a folder, not a Sigil archive file",
            input.display()
        )));
    }
    if !meta.is_file() {
        return Err(Error::Msg(format!(
            "{} is not a regular file",
            input.display()
        )));
    }
    Ok(meta)
}

fn is_regular_archive(input: &Path) -> bool {
    require_regular_archive(input).is_ok()
}

/// Owner-only modes on extracted scratch files (0600) and folders (0700).
fn tighten_scratch_modes(root: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut stack = vec![root.to_path_buf()];
        while let Some(p) = stack.pop() {
            crate::repair_ctl::check()?;
            let meta = fs::symlink_metadata(&p).map_err(io)?;
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).map_err(io)?;
                let rd = fs::read_dir(&p).map_err(io)?;
                for ent in rd {
                    stack.push(ent.map_err(io)?.path());
                }
            } else if meta.is_file() {
                fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).map_err(io)?;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = root;
    }
    Ok(())
}

/// Walk extracted files, hashing each one. Does not follow symbolic links.
fn tally_tree(root: &Path) -> Result<(u64, u64)> {
    let mut files = 0u64;
    let mut bytes = 0u64;
    let mut stack = vec![root.to_path_buf()];
    let mut seen = 0u32;
    const MAX: u32 = 100_000;
    while let Some(p) = stack.pop() {
        crate::repair_ctl::check()?;
        seen = seen.saturating_add(1);
        if seen > MAX {
            return Err(Error::Msg(
                "extracted tree is too large to tally; drill stopped".into(),
            ));
        }
        let meta = fs::symlink_metadata(&p).map_err(io)?;
        if meta.file_type().is_symlink() {
            return Err(Error::Msg(
                "extracted tree contains a symbolic link; drill stopped".into(),
            ));
        }
        if meta.is_dir() {
            let rd = fs::read_dir(&p).map_err(io)?;
            for ent in rd {
                let ent = ent.map_err(io)?;
                stack.push(ent.path());
            }
            continue;
        }
        if !meta.is_file() {
            return Err(Error::Msg(
                "extracted tree contains a non-file entry; drill stopped".into(),
            ));
        }
        let _digest = sha256_path(&p)?;
        files = files.saturating_add(1);
        bytes = bytes.saturating_add(meta.len());
    }
    Ok((files, bytes))
}

fn recover_into(archive: &Path, dest_dir: &Path, pass: Option<&str>) -> Result<(u64, u64)> {
    fs::create_dir(dest_dir).map_err(io)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dest_dir, fs::Permissions::from_mode(0o700)).map_err(io)?;
    }
    if crate::is_dir_pack(archive) {
        crate::unseal_dir(archive, dest_dir, pass, &[])?;
        let listed = crate::list_dir_pack_keys(archive, pass, &[], &[])?;
        let (files, bytes) = tally_tree(dest_dir)?;
        if files != listed.len() as u64 {
            return Err(Error::Msg(format!(
                "extracted {} files, Tome lists {}",
                files,
                listed.len()
            )));
        }
        for e in &listed {
            crate::repair_ctl::check()?;
            let p = dest_dir.join(&e.path);
            let meta = fs::symlink_metadata(&p).map_err(io)?;
            if let Some(want) = e.orig {
                if meta.len() != want {
                    return Err(Error::Msg(format!(
                        "extracted {} is {} bytes, Tome lists {want}",
                        e.path,
                        meta.len()
                    )));
                }
            }
            // Encrypted members store a keyed fingerprint, not the plaintext SHA-256.
            // Unseal already checked those; compare the digest only for a plain Tome.
            if pass.is_none() {
                if let Some(want) = e.digest {
                    let got = sha256_path(&p)?;
                    if got != want {
                        return Err(Error::Msg(format!(
                            "extracted {} does not match its stored SHA-256",
                            e.path
                        )));
                    }
                }
            }
        }
        tighten_scratch_modes(dest_dir)?;
        return Ok((files, bytes));
    }
    let out = dest_dir.join("payload");
    let n = crate::unseal_path(archive, &out, pass, &[])?;
    tighten_scratch_modes(dest_dir)?;
    let meta = fs::metadata(&out).map_err(io)?;
    if meta.len() != n {
        return Err(Error::Msg(format!(
            "unsealed {n} bytes but the scratch file is {} bytes",
            meta.len()
        )));
    }
    let _digest = sha256_path(&out)?;
    Ok((1, n))
}

fn keyless_counts(path: &Path) -> (u64, u64) {
    let bytes = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    if crate::is_dir_pack(path) {
        let files = identify::about(path)
            .ok()
            .and_then(|a| a.members)
            .unwrap_or(0);
        (files, bytes)
    } else {
        (1, bytes)
    }
}

/// Place `body` at `dest` with a no-replace hard link. Never overwrites.
pub fn write_receipt(dest: &Path, body: &str) -> Result<()> {
    let parent = match dest.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    if dest.file_name().is_none() {
        return Err(Error::Msg("receipt path is not a file name".into()));
    }
    if !parent.is_dir() {
        return Err(Error::Msg(format!(
            "receipt folder {} does not exist",
            parent.display()
        )));
    }
    let mut rnd = [0u8; 8];
    getrandom::getrandom(&mut rnd).map_err(|e| Error::Msg(format!("temp name: {e}")))?;
    let tmp = parent.join(format!(
        ".drill-receipt-{}-{:016x}",
        std::process::id(),
        u64::from_le_bytes(rnd)
    ));
    let write = (|| -> Result<()> {
        let mut f = staging::create_private(&tmp)?;
        f.write_all(body.as_bytes()).map_err(io)?;
        f.sync_all().map_err(io)?;
        Ok(())
    })();
    if let Err(e) = write {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    match fs::hard_link(&tmp, dest) {
        Ok(()) => {
            let _ = fs::remove_file(&tmp);
            Ok(())
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            if e.kind() == std::io::ErrorKind::AlreadyExists || dest.symlink_metadata().is_ok() {
                Err(Error::Msg(format!(
                    "{} already exists, so the receipt was not written. Pick another name",
                    dest.display()
                )))
            } else {
                Err(Error::Msg(format!(
                    "cannot write receipt {}: {e}",
                    dest.display()
                )))
            }
        }
    }
}

fn resolve_pass(opts: &DrillOpts) -> Result<Option<String>> {
    if opts.pass.is_some() && opts.key_file.is_some() {
        return Err(Error::Msg(
            "give either --pass-file or --key, not both".into(),
        ));
    }
    if let Some(k) = &opts.key_file {
        return Ok(Some(crate::talisman_pass(k)?));
    }
    Ok(opts.pass.clone())
}

/// Successful drill counts, cleanup flag and whether repair is still needed.
struct DrillOk {
    sha256: String,
    kind: String,
    files: u64,
    bytes: u64,
    cleaned: bool,
    needs_repair: bool,
}

fn run_drill(input: &Path, pass: Option<&str>, mode: DrillMode) -> (Result<DrillOk>, bool) {
    let meta = match require_regular_archive(input) {
        Ok(m) => m,
        Err(e) => return (Err(e), true),
    };
    if meta.len() == 0 {
        return (
            Err(Error::Msg(format!(
                "{} is empty, so it is not a Sigil file.",
                input.display()
            ))),
            true,
        );
    }
    if meta.len() <= 4 {
        return (
            Err(Error::Msg(format!(
                "{} is too short to be a Sigil file.",
                input.display()
            ))),
            true,
        );
    }

    let before = match sha256_path(input) {
        Ok(h) => hex32(&h),
        Err(e) => return (Err(e), true),
    };
    let kind = kind_of(input);

    let scratch = match TempDir::create("drill") {
        Ok(s) => s,
        Err(e) => return (Err(e), true),
    };
    let scratch_path = scratch.path().to_path_buf();
    register_scratch(&scratch_path);
    let outcome = (|| -> Result<(u64, u64, bool)> {
        crate::repair_ctl::check()?;
        let copy = scratch.path().join("archive.sg1");
        copy_private(input, &copy)?;
        tighten_scratch_modes(scratch.path())?;
        let copy_hash = hex32(&sha256_path(&copy)?);
        if copy_hash != before {
            return Err(Error::Msg(
                "scratch copy does not match the archive SHA-256".into(),
            ));
        }
        let mut needs_repair = assess_opens(&copy)?;
        let locked = locked_without_open(&copy, pass);
        let counts = if mode == DrillMode::Keyed || !locked {
            recover_into(&copy, &scratch.path().join("out"), pass)?
        } else {
            needs_repair = assess_opens(&copy)? || needs_repair;
            keyless_counts(&copy)
        };
        crate::repair_ctl::check()?;
        Ok((counts.0, counts.1, needs_repair))
    })();

    drop(scratch);
    clear_scratch();
    let cleaned = !scratch_path.exists();
    let after = sha256_path(input)
        .ok()
        .map(|h| hex32(&h))
        .unwrap_or_default();
    if after != before {
        return (
            Err(Error::Msg("archive bytes changed during the drill".into())),
            cleaned,
        );
    }
    if !cleaned {
        return (
            Err(Error::Msg(
                "scratch folder was not removed after the drill".into(),
            )),
            false,
        );
    }
    match outcome {
        Ok((files, bytes, needs_repair)) => (
            Ok(DrillOk {
                sha256: before,
                kind,
                files,
                bytes,
                cleaned,
                needs_repair,
            }),
            cleaned,
        ),
        Err(e) => (Err(e), cleaned),
    }
}

/// Install SIGINT / SIGTERM / SIGHUP so a running drill asks [`crate::repair_ctl`]
/// to stop; the scratch folder is then removed on the way out. Unix only.
/// Call once from the CLI, not from tests that share the process.
pub fn install_interrupt_handler() {
    interrupt::install();
}

/// Run a recovery drill on `input`. Always returns a report (pass or fail).
/// The input is never modified. The private scratch folder is removed before return.
pub fn drill_path(input: &Path, opts: &DrillOpts) -> DrillReport {
    let started = Instant::now();
    let utc = now_utc();
    let mode = if opts.pass.is_some() || opts.key_file.is_some() {
        DrillMode::Keyed
    } else {
        DrillMode::Keyless
    };

    sweep_stale_scratch(&std::env::temp_dir());

    let mut report = match resolve_pass(opts) {
        Err(e) => fail_report(
            mode,
            started,
            String::new(),
            "unknown".into(),
            e.to_string(),
            true,
        ),
        Ok(pass) => match run_drill(input, pass.as_deref(), mode) {
            (Ok(ok), _) => DrillReport {
                ok: ok.cleaned,
                kind: ok.kind,
                mode,
                sha256: ok.sha256,
                files: ok.files,
                bytes: ok.bytes,
                duration_ms: started.elapsed().as_millis() as u64,
                utc: utc.clone(),
                scratch_cleaned: ok.cleaned,
                needs_repair: ok.needs_repair,
                error: None,
            },
            (Err(e), cleaned) => {
                let sha = if is_regular_archive(input) {
                    sha256_path(input)
                        .ok()
                        .map(|h| hex32(&h))
                        .unwrap_or_default()
                } else {
                    String::new()
                };
                let kind = if is_regular_archive(input) {
                    kind_of(input)
                } else {
                    "unknown".into()
                };
                let mut r = fail_report(mode, started, sha, kind, e.to_string(), cleaned);
                r.utc = utc.clone();
                r
            }
        },
    };
    report.duration_ms = started.elapsed().as_millis() as u64;
    report.utc = utc;

    if let Some(path) = &opts.receipt {
        let body = if opts.json {
            format!("{}\n", report.to_json())
        } else {
            report.to_text()
        };
        if let Err(e) = write_receipt(path, &body) {
            report.ok = false;
            report.error = Some(plain_error(&e.to_string()));
        }
    }
    report
}

const SCRATCH_PREFIX: &str = "sigil-drill-";
const DOT_SCRATCH_PREFIX: &str = ".sigil-drill-";
const SWEEP_CAP: usize = 64;

fn parse_scratch_pid(name: &str) -> Option<u32> {
    let rest = name
        .strip_prefix(SCRATCH_PREFIX)
        .or_else(|| name.strip_prefix(DOT_SCRATCH_PREFIX))?;
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    let after = &rest[digits.len()..];
    if !after.is_empty() && !after.starts_with('-') {
        return None;
    }
    digits.parse().ok()
}

fn pid_is_live(pid: u32) -> bool {
    #[cfg(unix)]
    {
        // SAFETY: `kill` with signal 0 only checks whether `pid` exists; it
        // does not deliver a signal and takes no pointers.
        let r = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if r == 0 {
            return true;
        }
        std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

fn remove_tree_nofollow(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    if meta.is_dir() {
        let _ = fs::remove_dir_all(path);
    }
}

/// Best-effort sweep of leftover drill scratch folders whose pid is gone.
/// Never follows a symbolic link at the leftover name. Leaves a live pid alone.
fn sweep_stale_scratch(dir: &Path) {
    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(_) => return,
    };
    #[cfg(unix)]
    let uid = {
        // SAFETY: `geteuid` is always safe to call.
        unsafe { libc::geteuid() }
    };
    let mut removed = 0usize;
    for ent in rd {
        if removed >= SWEEP_CAP {
            break;
        }
        let Ok(ent) = ent else { continue };
        let name = ent.file_name();
        let Some(s) = name.to_str() else { continue };
        let Some(pid) = parse_scratch_pid(s) else {
            continue;
        };
        if pid_is_live(pid) {
            continue;
        }
        let path = ent.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.uid() != uid {
                continue;
            }
        }
        remove_tree_nofollow(&path);
        if !path.exists() {
            removed = removed.saturating_add(1);
        }
    }
}

fn register_scratch(path: &Path) {
    interrupt::register(path);
}

fn clear_scratch() {
    interrupt::clear();
}

/// Interrupt handling for a running drill. The handler only sets the stop flag
/// (async-signal-safe). The drill loop then returns and the scratch RAII guard
/// removes the folder. A second signal quits at once.
mod interrupt {
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};

    static ARMED: AtomicBool = AtomicBool::new(false);

    pub(super) fn register(path: &Path) {
        let _ = path;
        ARMED.store(true, Ordering::SeqCst);
    }

    pub(super) fn clear() {
        ARMED.store(false, Ordering::SeqCst);
    }

    pub(super) fn install() {
        #[cfg(unix)]
        unix::install();
    }

    #[cfg(unix)]
    mod unix {
        use super::ARMED;
        use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

        static INSTALLED: AtomicBool = AtomicBool::new(false);
        static LAST_SIG: AtomicI32 = AtomicI32::new(0);

        pub(super) fn install() {
            if INSTALLED.swap(true, Ordering::SeqCst) {
                return;
            }
            extern "C" fn on_stop(sig: libc::c_int) {
                LAST_SIG.store(sig, Ordering::SeqCst);
                if crate::repair_ctl::request_stop() {
                    // SAFETY: `_exit` is async-signal-safe and takes no pointers.
                    unsafe { libc::_exit(exit_code(sig)) };
                }
                let _ = ARMED.load(Ordering::SeqCst);
                let _ = LAST_SIG.load(Ordering::SeqCst);
            }
            // SAFETY: the handler only does atomic stores, `request_stop` (an
            // atomic swap) and optionally `_exit`; `signal` with a valid
            // `extern "C"` function pointer has no other preconditions.
            unsafe {
                libc::signal(libc::SIGINT, on_stop as *const () as libc::sighandler_t);
                libc::signal(libc::SIGTERM, on_stop as *const () as libc::sighandler_t);
                libc::signal(libc::SIGHUP, on_stop as *const () as libc::sighandler_t);
            }
        }

        fn exit_code(sig: libc::c_int) -> i32 {
            match sig {
                libc::SIGINT => 130,
                libc::SIGTERM => 143,
                libc::SIGHUP => 129,
                _ => 1,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_tmp;

    fn seal_plain(dir: &Path, name: &str, data: &[u8]) -> PathBuf {
        let src = dir.join(format!("{name}.bin"));
        fs::write(&src, data).unwrap();
        let out = dir.join(format!("{name}.sg1"));
        let sg = crate::seal(data, crate::Mode::Reflection, None, "n", false).unwrap();
        fs::write(&out, sg).unwrap();
        let _ = src;
        out
    }

    #[test]
    fn keyless_plain_seal_passes() {
        let d = test_tmp::scratch("drill-lib-plain");
        let archive = seal_plain(d.path(), "a", b"drill-plain-bytes");
        let before = fs::read(&archive).unwrap();
        let r = drill_path(
            &archive,
            &DrillOpts {
                json: false,
                ..DrillOpts::default()
            },
        );
        assert!(r.ok, "{:?}", r.error);
        assert_eq!(r.mode, DrillMode::Keyless);
        assert!(r.scratch_cleaned);
        assert_eq!(fs::read(&archive).unwrap(), before);
        assert!(r.to_text().contains("PASS"));
        assert!(!r.needs_repair);
        assert!(r.to_json().contains("\"ok\":true"));
        assert!(r.to_json().contains("\"needs_repair\":false"));
    }

    #[test]
    fn receipt_refuses_existing_without_force_wording() {
        let d = test_tmp::scratch("drill-lib-receipt");
        let archive = seal_plain(d.path(), "a", b"receipt-bytes");
        let receipt = d.path().join("out.txt");
        let r = drill_path(
            &archive,
            &DrillOpts {
                receipt: Some(receipt.clone()),
                ..DrillOpts::default()
            },
        );
        assert!(r.ok, "{:?}", r.error);
        let first = fs::read_to_string(&receipt).unwrap();
        let r = drill_path(
            &archive,
            &DrillOpts {
                receipt: Some(receipt.clone()),
                ..DrillOpts::default()
            },
        );
        assert!(!r.ok);
        let err = r.error.unwrap_or_default();
        assert!(err.contains("already exists"), "{err}");
        assert!(!err.contains("--force"), "{err}");
        assert_eq!(fs::read_to_string(&receipt).unwrap(), first);
    }

    #[test]
    fn missing_and_directory_fail_closed() {
        let d = test_tmp::scratch("drill-lib-bad");
        let r = drill_path(&d.path().join("gone.sg1"), &DrillOpts::default());
        assert!(!r.ok);
        let r = drill_path(d.path(), &DrillOpts::default());
        assert!(!r.ok);
        assert!(r.scratch_cleaned);
    }
}
