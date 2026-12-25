//! Automatic recovery drills (`sigil drill`).
//!
//! A drill proves that an existing Sigil archive can be verified, and with a key
//! opened, into a private scratch folder. The archive itself is never written.
//! The scratch folder is mode 0700 on Unix and is removed when the drill ends,
//! including on error, so decrypted plaintext does not stay on disk.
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
    /// Why the drill failed, when it did.
    pub error: Option<String>,
}

impl DrillReport {
    /// One-screen plain-language summary.
    pub fn to_text(&self) -> String {
        let status = if self.ok { "PASS" } else { "FAIL" };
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
            "{{\"ok\":{},\"kind\":{},\"mode\":{},\"sha256\":{},\"files\":{},\"bytes\":{},\"duration_ms\":{},\"utc\":{},\"scratch_cleaned\":{}{err}}}",
            self.ok,
            json_str(&self.kind),
            json_str(self.mode.as_str()),
            json_str(&self.sha256),
            self.files,
            self.bytes,
            self.duration_ms,
            json_str(&self.utc),
            self.scratch_cleaned,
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
        scratch_cleaned: true,
        error: Some(why),
    }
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

fn assess_opens(path: &Path) -> Result<()> {
    let mut budget = ProbeBudget::from_env()?;
    let condition = if crate::is_dir_pack(path) {
        recovery::assess_tome(path, &mut budget)?.0
    } else {
        recovery::assess_path(path, &mut budget)?
    };
    if condition.opens_as_is() {
        Ok(())
    } else if let Some(why) = condition.unrecoverable_reason() {
        Err(Error::Msg(format!("archive did not verify: {why}")))
    } else {
        Err(Error::Msg(
            "archive did not verify: it will not open as-is".into(),
        ))
    }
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
        return Ok((files, bytes));
    }
    let out = dest_dir.join("payload");
    let n = crate::unseal_path(archive, &out, pass, &[])?;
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

fn run_drill(
    input: &Path,
    pass: Option<&str>,
    mode: DrillMode,
) -> Result<(String, String, u64, u64, bool)> {
    let meta = fs::symlink_metadata(input).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Error::Msg(format!("Can't find {}. Check the name", input.display()))
        } else {
            io(e)
        }
    })?;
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
    if meta.len() == 0 {
        return Err(Error::Msg(format!(
            "{} is empty, so it is not a Sigil file.",
            input.display()
        )));
    }
    if meta.len() <= 4 {
        return Err(Error::Msg(format!(
            "{} is too short to be a Sigil file.",
            input.display()
        )));
    }

    let before = hex32(&sha256_path(input)?);
    let kind = kind_of(input);

    let scratch = TempDir::create("drill")?;
    let scratch_path = scratch.path().to_path_buf();
    let outcome = (|| -> Result<(u64, u64)> {
        crate::repair_ctl::check()?;
        let copy = scratch.path().join("archive.sg1");
        copy_private(input, &copy)?;
        let copy_hash = hex32(&sha256_path(&copy)?);
        if copy_hash != before {
            return Err(Error::Msg(
                "scratch copy does not match the archive SHA-256".into(),
            ));
        }
        assess_opens(&copy)?;
        let locked = locked_without_open(&copy, pass);
        if mode == DrillMode::Keyed || !locked {
            recover_into(&copy, &scratch.path().join("out"), pass)
        } else {
            assess_opens(&copy)?;
            Ok(keyless_counts(&copy))
        }
    })();

    drop(scratch);
    let cleaned = !scratch_path.exists();
    let after = sha256_path(input)
        .ok()
        .map(|h| hex32(&h))
        .unwrap_or_default();
    if after != before {
        return Err(Error::Msg("archive bytes changed during the drill".into()));
    }
    if !cleaned {
        return Err(Error::Msg(
            "scratch folder was not removed after the drill".into(),
        ));
    }
    let (files, bytes) = outcome?;
    Ok((before, kind, files, bytes, cleaned))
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

    let mut report = match resolve_pass(opts) {
        Err(e) => fail_report(
            mode,
            started,
            String::new(),
            "unknown".into(),
            e.to_string(),
        ),
        Ok(pass) => match run_drill(input, pass.as_deref(), mode) {
            Ok((sha256, kind, files, bytes, cleaned)) => DrillReport {
                ok: true,
                kind,
                mode,
                sha256,
                files,
                bytes,
                duration_ms: started.elapsed().as_millis() as u64,
                utc: utc.clone(),
                scratch_cleaned: cleaned,
                error: None,
            },
            Err(e) => {
                let sha = sha256_path(input)
                    .ok()
                    .map(|h| hex32(&h))
                    .unwrap_or_default();
                let kind = if input.is_file() {
                    kind_of(input)
                } else {
                    "unknown".into()
                };
                let mut r = fail_report(mode, started, sha, kind, e.to_string());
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
            report.error = Some(e.to_string());
        }
    }
    report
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
        assert!(r.to_json().contains("\"ok\":true"));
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
