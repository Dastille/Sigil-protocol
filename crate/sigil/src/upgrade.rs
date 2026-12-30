//! Class (i) key-free upgrade: wrap an existing `SGWK` work pack in combined
//! repair (`SGDRWRAP`) without a key or passphrase.
//!
//! The input file is never edited unless [`UpgradeOpts::in_place`] is set. A
//! healthy pack is wrapped as stored; a repairable damaged pack is mended into
//! a staged temp first. The combined file is written beside the output, checked
//! (structure and inner payload SHA-256), synced, then placed. A new output
//! (`-o` or the default `INPUT.upgraded.sg1`) is placed by hard link, which
//! fails if the name is already taken, so a file that appears during the wrap
//! is never overwritten. `--in-place` with keep-old (the default) moves `INPUT`
//! to `INPUT.prev-<short-id>` and then places the new file at `INPUT`; a crash
//! between those two steps leaves the previous copy at the backup path.
//! `--in-place --no-keep-old` replaces `INPUT` with one rename. After placement
//! the parent directory is synced. `--in-place` on a symbolic link replaces the
//! link itself and leaves the target untouched. Any failure before placement
//! leaves the input byte-identical and removes every temp. Classic single
//! `SGIL` seals are refused: wrapping them needs a reader change (Gap 2).

use crate::combined::{self, CombinedView};
use crate::packhead::{FileSrc, HeadSource};
use crate::work::{self, PackMendReport};
use crate::{Error, Result};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

fn io(e: std::io::Error) -> Error {
    Error::Msg(e.to_string())
}

fn msg(s: impl Into<String>) -> Error {
    Error::Msg(s.into())
}

/// Repair layout [`upgrade_path`] can add. Only combined repair is in this slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Repair {
    /// Wrap the work pack in the `SGDRWRAP` combined-repair layout.
    Combined,
}

/// Options for [`upgrade_path`]. Class (i) never takes a key or passphrase.
#[derive(Clone, Debug)]
pub struct UpgradeOpts {
    /// Where to write the upgraded file. `None` means [`default_output`] of the
    /// input, unless [`Self::in_place`] is set.
    pub output: Option<PathBuf>,
    /// Replace the input. With [`Self::keep_old`], `INPUT` is moved to
    /// `INPUT.prev-<short-id>` and the new file is then placed at `INPUT`.
    /// With keep-old off, `INPUT` is replaced by one rename. A symbolic-link
    /// input is replaced itself; the target is left untouched.
    pub in_place: bool,
    /// Repair layout to add. `None` is a no-op: nothing is written.
    pub repair: Option<Repair>,
    /// With [`Self::in_place`], keep the previous file as `INPUT.prev-<short-id>`.
    /// Default `true`. Ignored when not in place. A crash after the backup move
    /// and before the new file is placed leaves the previous copy at that path.
    pub keep_old: bool,
    /// Verify and report; write nothing.
    pub dry_run: bool,
}

impl Default for UpgradeOpts {
    fn default() -> Self {
        Self {
            output: None,
            in_place: false,
            repair: None,
            keep_old: true,
            dry_run: false,
        }
    }
}

/// What [`upgrade_path`] did, or would do under [`UpgradeOpts::dry_run`].
#[derive(Clone, Debug)]
pub struct UpgradeReport {
    /// Upgrade class: `"i"` for this key-free repair wrap.
    pub class: &'static str,
    /// Always `false` for Class (i).
    pub key_needed: bool,
    /// Layout of the input (`SGWK`, `SGDRWRAP`, `SGIL`, …).
    pub input_layout: String,
    /// Layout of the result (`SGDRWRAP`, or the input layout on a no-op).
    pub target_layout: String,
    /// Path that would be or was written. `None` on a no-op.
    pub output: Option<PathBuf>,
    /// Backup kept by `--in-place` with keep-old.
    pub backup: Option<PathBuf>,
    /// `true` when a file was written.
    pub wrote: bool,
    /// `true` when nothing needed doing (no `--repair`, or already combined).
    pub noop: bool,
    /// `true` when this was a dry run.
    pub dry_run: bool,
    /// SHA-256 of the `SGWK` pack bytes wrapped (after mend, if any).
    pub payload_sha256: Option<[u8; 32]>,
    /// A detached `INPUT.sig` sits beside the input.
    pub detached_sig: bool,
    /// Warning for a detached signature, when one is present.
    pub warning: Option<String>,
    /// Non-fatal warnings after a successful upgrade, such as a leftover temp
    /// that could not be removed. Empty when there is nothing to report.
    pub warnings: Vec<String>,
    /// Plain-English summary.
    pub message: String,
}

/// Default output path: `INPUT` with `.upgraded.sg1` appended
/// (`pack.sg1` → `pack.sg1.upgraded.sg1`).
pub fn default_output(input: &Path) -> PathBuf {
    let mut s = input.as_os_str().to_os_string();
    s.push(".upgraded.sg1");
    PathBuf::from(s)
}

/// Upgrade the `.sg1` at `input` according to `opts`. Class (i) never reads a
/// key or passphrase.
///
/// Failure windows:
/// - Before placement, the input is byte-identical, no output is written, and
///   no leftover temp remains
///   (`cli_upgrade::hostile_and_broken_inputs_fail_closed`,
///   `cli_upgrade::existing_output_is_refused`).
/// - After a new output is placed, a parent-directory sync error returns `Err`
///   while the upgraded file already exists at that output path and the input
///   is unchanged. The error names the output path
///   (`upgrade::tests::parent_sync_failure_after_place_names_output`).
/// - After `--in-place` with keep-old has placed the new file, a parent-sync
///   error returns `Err` while `INPUT` holds the upgraded file and the previous
///   copy is at `INPUT.prev-<short-id>`. The error names both paths
///   (`upgrade::tests::parent_sync_failure_in_place_keep_old_names_paths`).
/// - After `--in-place --no-keep-old` has replaced `INPUT`, a parent-sync error
///   returns `Err` while `INPUT` holds the upgraded file. The error names
///   `INPUT` (`upgrade::tests::parent_sync_failure_in_place_no_keep_old_names_output`).
/// - Under `--in-place` with keep-old, if placement of the new file fails and
///   rolling the backup back to `INPUT` also fails, `INPUT` may be missing (or
///   hold another file) and the previous copy sits at the backup path. The
///   error names the backup path and `INPUT`
///   (`upgrade::tests::keep_old_rollback_failure_names_backup`).
///
/// A leftover wrap temp after a successful hard-link placement does not fail
/// the upgrade; [`UpgradeReport::warnings`] names that temp
/// (`upgrade::tests::leftover_temp_unlink_failure_is_a_warning`).
pub fn upgrade_path(input: &Path, opts: &UpgradeOpts) -> Result<UpgradeReport> {
    crate::repair_ctl::check()?;
    check_input(input)?;
    let layout = classify(input)?;
    let detached = detached_sig_path(input).is_file();
    let warning = detached.then(|| sig_warning(input));

    if opts.in_place && opts.output.is_some() {
        return Err(msg(
            "--in-place and -o cannot be used together; nothing was written",
        ));
    }

    match layout {
        Layout::AlreadyCombined => {
            return Ok(noop_report(
                "SGDRWRAP",
                "SGDRWRAP",
                detached,
                warning,
                opts.dry_run,
                format!(
                    "{} already uses combined repair; nothing to do",
                    shown(input)
                ),
            ));
        }
        Layout::Classic => {
            return Err(msg(format!(
                "{} is a classic single SGIL seal; wrapping it in combined repair is not supported without a reader change (Gap 2). Nothing was written",
                shown(input)
            )));
        }
        Layout::Other(kind) => {
            return Err(msg(other_layout_message(input, kind)));
        }
        Layout::WorkPack => {}
    }

    if opts.repair.is_none() {
        return Ok(noop_report(
            "SGWK",
            "SGWK",
            detached,
            warning,
            opts.dry_run,
            format!(
                "nothing to do: pass --repair combined to wrap {} in combined repair",
                shown(input)
            ),
        ));
    }

    let dest = output_path(input, opts)?;
    if !opts.in_place {
        refuse_new_output(&dest, input)?;
    }

    let verified = verify_pack(input)?;
    let needs_mend = pack_needs_mend(&verified);

    if opts.dry_run {
        if needs_mend {
            probe_mend(input, &dest)?;
        }
        let sha = if needs_mend {
            None
        } else {
            Some(crate::sha256_path(input)?)
        };
        let mut message = format!(
            "dry run: would upgrade {} from SGWK to combined repair (SGDRWRAP), class (i), no key needed; would write {}",
            shown(input),
            shown(&dest)
        );
        if needs_mend {
            message.push_str("; the pack is damaged and would be mended first");
        }
        if let Some(w) = &warning {
            message.push_str("; ");
            message.push_str(w);
        }
        return Ok(UpgradeReport {
            class: "i",
            key_needed: false,
            input_layout: "SGWK".into(),
            target_layout: "SGDRWRAP".into(),
            output: Some(dest),
            backup: None,
            wrote: false,
            noop: false,
            dry_run: true,
            payload_sha256: sha,
            detached_sig: detached,
            warning,
            warnings: Vec::new(),
            message,
        });
    }

    let staged = if needs_mend {
        let p = crate::folder::scratch_beside(&dest, "upgrade-pack");
        if let Err(e) = work::mend_pack_path(input, &p, true) {
            let _ = fs::remove_file(&p);
            return Err(e);
        }
        Some(p)
    } else {
        None
    };
    let pack_path = staged.as_deref().unwrap_or(input);
    let result = write_combined(input, pack_path, &dest, opts);
    if let Some(p) = &staged {
        let _ = fs::remove_file(p);
    }
    let (payload_sha, backup, warnings) = result?;

    let mut message = format!(
        "upgraded {} → {} (combined repair, class (i), no key needed)",
        shown(input),
        shown(&dest)
    );
    if let Some(b) = &backup {
        message.push_str(&format!("; previous copy kept as {}", shown(b)));
    }
    if let Some(w) = &warning {
        message.push_str("; ");
        message.push_str(w);
    }
    Ok(UpgradeReport {
        class: "i",
        key_needed: false,
        input_layout: "SGWK".into(),
        target_layout: "SGDRWRAP".into(),
        output: Some(dest),
        backup,
        wrote: true,
        noop: false,
        dry_run: false,
        payload_sha256: Some(payload_sha),
        detached_sig: detached,
        warning,
        warnings,
        message,
    })
}

fn noop_report(
    input_layout: &str,
    target_layout: &str,
    detached: bool,
    warning: Option<String>,
    dry_run: bool,
    mut message: String,
) -> UpgradeReport {
    if let Some(w) = &warning {
        message.push_str("; ");
        message.push_str(w);
    }
    UpgradeReport {
        class: "i",
        key_needed: false,
        input_layout: input_layout.into(),
        target_layout: target_layout.into(),
        output: None,
        backup: None,
        wrote: false,
        noop: true,
        dry_run,
        payload_sha256: None,
        detached_sig: detached,
        warning,
        warnings: Vec::new(),
        message,
    }
}

fn shown(p: &Path) -> String {
    crate::shown::name(&p.to_string_lossy())
}

fn check_input(input: &Path) -> Result<()> {
    if let Some(m) = crate::input_check::missing(input) {
        return Err(msg(m));
    }
    let meta = fs::metadata(input).map_err(io)?;
    if meta.is_dir() {
        return Err(msg(format!(
            "{} is a folder, not a large-file SGWK work pack; nothing was written",
            shown(input)
        )));
    }
    if !meta.is_file() {
        return Err(msg(format!(
            "{} is not a file; nothing was written",
            shown(input)
        )));
    }
    if let Some(m) = crate::input_check::too_short(input) {
        return Err(msg(m));
    }
    Ok(())
}

enum Layout {
    WorkPack,
    AlreadyCombined,
    Classic,
    Other(&'static str),
}

fn classify(path: &Path) -> Result<Layout> {
    match combined::wraps_pack(path) {
        Ok(true) => return Ok(Layout::AlreadyCombined),
        Ok(false) => {}
        Err(e) => return Err(e),
    }
    if combined::is_combined_file(path) {
        return Ok(Layout::AlreadyCombined);
    }
    if work::is_work_pack(path)
        || work::is_damaged_work_pack(path)
        || work::is_shifted_work_pack(path)
    {
        return Ok(Layout::WorkPack);
    }
    if crate::is_dir_pack(path) {
        return Ok(Layout::Other("a Tome"));
    }
    let mag = peek_magic(path)?;
    if mag.starts_with(b"SGIL") {
        return Ok(Layout::Classic);
    }
    if mag.starts_with(b"SGWK") {
        return Ok(Layout::WorkPack);
    }
    if mag.starts_with(b"SGDR") {
        return Ok(Layout::Other("a Tome"));
    }
    // A classic seal whose magic is damaged can still be recognised by its header copies.
    if looks_like_classic(path) {
        return Ok(Layout::Classic);
    }
    Ok(Layout::Other("not a Sigil work pack"))
}

fn peek_magic(path: &Path) -> Result<[u8; 8]> {
    let mut f = File::open(path).map_err(io)?;
    let mut b = [0u8; 8];
    let n = f.read(&mut b).map_err(io)?;
    if n < 8 {
        b[n..].fill(0);
    }
    Ok(b)
}

fn looks_like_classic(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    // Classic seals are read whole; refuse a huge unknown file rather than load it.
    if meta.len() > 64 * 1024 * 1024 {
        return false;
    }
    let Ok(bytes) = fs::read(path) else {
        return false;
    };
    crate::locate_header(&bytes).is_ok()
}

fn other_layout_message(input: &Path, kind: &str) -> String {
    if kind == "not a Sigil work pack" {
        format!(
            "{} is not a Sigil work pack; nothing was written",
            shown(input)
        )
    } else {
        format!(
            "{} is {kind}, not a large-file SGWK work pack; nothing was written",
            shown(input)
        )
    }
}

/// Refuse a new output path that is already taken. `upgrade` has no `--force`.
fn refuse_new_output(dest: &Path, input: &Path) -> Result<()> {
    if crate::out_guard::same_file(dest, input) {
        return Err(msg(format!(
            "{} is the same file as the input {}; writing there would destroy it, so nothing was written. Pick another name with -o, or use --in-place to replace the input",
            shown(dest),
            shown(input)
        )));
    }
    match fs::symlink_metadata(dest) {
        Ok(m) if m.is_dir() => Err(msg(format!(
            "{} is a folder, so nothing was written. Pick a file name with -o",
            shown(dest)
        ))),
        Ok(_) => Err(taken_output(dest)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(msg(format!("cannot write {}: {e}", shown(dest)))),
    }
}

fn taken_output(dest: &Path) -> Error {
    msg(format!(
        "{} already exists, so nothing was written. Pick another name with -o, or use --in-place to replace the input",
        shown(dest)
    ))
}

fn taken_backup(backup: &Path) -> Error {
    msg(format!(
        "{} already exists, so nothing was written",
        shown(backup)
    ))
}

/// Place `tmp` at `dest` without replacing a name that is already there: hard
/// link, then unlink the temp. Fails closed if `dest` exists, including a
/// dangling symlink. Disks without hard links fall back to a check, then rename.
///
/// Returns `Ok(Some(warning))` when the hard link succeeded (the output is in
/// place) but the temp could not be unlinked; the warning names that temp.
///
/// Race: when `hard_link` fails for a reason other than a taken name and
/// `symlink_metadata` reports `dest` absent, this falls back to `fs::rename`,
/// which replaces a name created in the gap between that check and the rename.
/// The fallback is used on filesystems that refuse hard links (some network
/// mounts and FAT-style volumes). `staging.rs` and `out_guard.rs` share the
/// same fallback. This crate has no declared dependency that exposes an atomic
/// no-replace rename, so the fallback stays.
fn place_noreplace(tmp: &Path, dest: &Path) -> Result<Option<String>> {
    let taken = || taken_output(dest);
    match fs::hard_link(tmp, dest) {
        Ok(()) => match unlink_placed_temp(tmp) {
            Ok(()) => Ok(None),
            Err(_) => Ok(Some(leftover_temp_warning(tmp, dest))),
        },
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(taken()),
        Err(_) if fs::symlink_metadata(dest).is_ok() => Err(taken()),
        Err(_) => {
            if fs::symlink_metadata(dest).is_ok() {
                return Err(taken());
            }
            fs::rename(tmp, dest).map_err(io)?;
            Ok(None)
        }
    }
}

fn leftover_temp_warning(tmp: &Path, dest: &Path) -> String {
    format!(
        "leftover temp {} could not be removed; the upgraded file is at {}",
        shown(tmp),
        shown(dest)
    )
}

/// Move `from` to `to` without replacing a name that is already there.
///
/// Race: when `hard_link` fails for a reason other than a taken name and
/// `symlink_metadata` reports `to` absent, this falls back to `fs::rename`,
/// which replaces a name created in the gap between that check and the rename.
/// The fallback is used on filesystems that refuse hard links (some network
/// mounts and FAT-style volumes). `staging.rs` and `out_guard.rs` share the
/// same fallback. This crate has no declared dependency that exposes an atomic
/// no-replace rename, so the fallback stays.
fn move_noreplace(from: &Path, to: &Path) -> Result<()> {
    let taken = || taken_backup(to);
    match fs::hard_link(from, to) {
        Ok(()) => {
            if let Err(e) = fs::remove_file(from) {
                let _ = fs::remove_file(to);
                return Err(io(e));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(taken()),
        Err(_) if fs::symlink_metadata(to).is_ok() => Err(taken()),
        Err(_) => {
            if fs::symlink_metadata(to).is_ok() {
                return Err(taken());
            }
            fs::rename(from, to).map_err(io)
        }
    }
}

fn output_path(input: &Path, opts: &UpgradeOpts) -> Result<PathBuf> {
    if opts.in_place {
        return Ok(input.to_path_buf());
    }
    Ok(opts.output.clone().unwrap_or_else(|| default_output(input)))
}

fn verify_pack(input: &Path) -> Result<PackMendReport> {
    crate::repair_ctl::check()?;
    let mut src = FileSrc::open(input)?;
    match work::check_pack_src(&mut src) {
        Ok(rep) => Ok(rep),
        Err(hard) => {
            drop(src);
            probe_mend(input, input)?;
            // Soft mend can repair what the hard check refused; report a dummy
            // "needs mend" so the write path mends into a staged temp.
            let _ = hard;
            Ok(PackMendReport {
                stars: 0,
                mended: vec![0],
                soft_used: true,
                facets_checked: false,
                bytes: 0,
                head: HeadSource::Intact,
                facets_rebuilt: false,
                guards_restored: 0,
                framing_rebuilt: false,
                group_cells_rebuilt: 0,
                group_data_rewritten: false,
                combined: None,
            })
        }
    }
}

fn pack_needs_mend(rep: &PackMendReport) -> bool {
    !rep.mended.is_empty()
        || !matches!(rep.head, HeadSource::Intact)
        || rep.facets_rebuilt
        || rep.guards_restored > 0
        || rep.framing_rebuilt
        || rep.group_cells_rebuilt > 0
        || rep.group_data_rewritten
        || rep.soft_used
}

/// Mend `input` into a scratch file and drop it: proves a damaged pack can be
/// repaired without leaving output.
fn probe_mend(input: &Path, beside: &Path) -> Result<()> {
    let tmp = crate::folder::scratch_beside(beside, "upgrade-probe");
    let r = work::mend_pack_path(input, &tmp, true);
    let _ = fs::remove_file(&tmp);
    r.map(|_| ())
}

fn write_combined(
    input: &Path,
    pack_path: &Path,
    dest: &Path,
    opts: &UpgradeOpts,
) -> Result<([u8; 32], Option<PathBuf>, Vec<String>)> {
    crate::repair_ctl::check()?;
    let want = crate::sha256_path(pack_path)?;
    let len = fs::metadata(pack_path).map_err(io)?.len();
    // Room for the 32 KiB of head copies, inner-code expansion, and a modest
    // share of outer parity (about a quarter of the pack).
    let target = len.saturating_add(len / 4).saturating_add(32 * 1024);
    let mode = pack_mode(pack_path);
    let tmp = crate::folder::scratch_beside(dest, "upgrade-wrap");
    let wrap = combined::wrap_file(pack_path, &tmp, combined::DEFAULT_T, target, mode);
    if let Err(e) = wrap {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = verify_combined(&tmp, want) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = sync_file(&tmp) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    let (backup, leftover) = match place(input, dest, &tmp, opts, want) {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
    };
    let leftover_path = leftover.as_ref().map(|_| tmp.as_path());
    sync_parent_after_place(dest, input, backup.as_deref(), leftover_path)?;
    let warnings = leftover.into_iter().collect();
    Ok((want, backup, warnings))
}

fn unlink_placed_temp(tmp: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    if test_hooks::fail_temp_unlink() {
        return Err(std::io::Error::other("forced temp unlink failure"));
    }
    fs::remove_file(tmp)
}

fn sync_parent_after_place(
    dest: &Path,
    input: &Path,
    backup: Option<&Path>,
    leftover: Option<&Path>,
) -> Result<()> {
    let sync = {
        #[cfg(test)]
        {
            if test_hooks::fail_parent_sync() {
                Err(msg("forced parent sync failure"))
            } else {
                sync_parent(dest)
            }
        }
        #[cfg(not(test))]
        {
            sync_parent(dest)
        }
    };
    if let Err(e) = sync {
        let mut t = format!(
            "the upgraded file is at {}, but the parent directory could not be synced ({e})",
            shown(dest)
        );
        if dest != input {
            t.push_str(&format!("; the input {} is unchanged", shown(input)));
        }
        if let Some(b) = backup {
            t.push_str(&format!("; the previous copy is at {}", shown(b)));
        }
        if let Some(tmp) = leftover {
            t.push_str(&format!("; leftover temp {}", shown(tmp)));
        }
        return Err(msg(t));
    }
    Ok(())
}

fn verify_combined(path: &Path, want: [u8; 32]) -> Result<()> {
    crate::repair_ctl::check()?;
    let mut view = CombinedView::open(path)?
        .ok_or_else(|| msg("combined repair: the upgraded file is not a combined-repair file"))?;
    if let Some(why) = view.findings()? {
        return Err(msg(format!(
            "combined repair: the upgraded file failed its own check ({why})"
        )));
    }
    let got = view.payload_sha()?;
    if got != want {
        return Err(msg(
            "combined repair: inner SGWK payload SHA-256 does not match the verified pack",
        ));
    }
    let mut src = FileSrc::open(path)?;
    work::check_pack_src(&mut src)?;
    Ok(())
}

fn pack_mode(path: &Path) -> Option<crate::Mode> {
    let (_head, locs) = work::index_pack(path).ok()?;
    let loc = locs.first()?;
    let mut f = File::open(path).ok()?;
    use std::io::{Seek, SeekFrom};
    f.seek(SeekFrom::Start(loc.file_off)).ok()?;
    let n = usize::try_from(loc.star_len)
        .ok()?
        .min(crate::header::KEYSTONE_SPAN + 64);
    let mut peek = vec![0u8; n];
    f.read_exact(&mut peek).ok()?;
    crate::locate_header(&peek).ok().map(|(h, _, _)| h.mode())
}

fn place(
    input: &Path,
    dest: &Path,
    tmp: &Path,
    opts: &UpgradeOpts,
    payload_sha: [u8; 32],
) -> Result<(Option<PathBuf>, Option<String>)> {
    if !opts.in_place {
        let leftover = place_noreplace(tmp, dest)?;
        return Ok((None, leftover));
    }
    if opts.keep_old {
        let backup = backup_path(input, payload_sha);
        if fs::symlink_metadata(&backup).is_ok() {
            return Err(taken_backup(&backup));
        }
        move_noreplace(input, &backup)?;
        #[cfg(test)]
        test_hooks::after_keep_old_backup(input);
        match place_noreplace(tmp, dest) {
            Ok(leftover) => Ok((Some(backup), leftover)),
            Err(e) => Err(rollback_keep_old(&backup, input, e)),
        }
    } else {
        fs::rename(tmp, dest).map_err(io)?;
        Ok((None, None))
    }
}

/// After `INPUT` was moved to `backup`, putting the new file in place failed.
/// Try to move the backup back; if that fails, name the backup path in the error.
fn rollback_keep_old(backup: &Path, input: &Path, place_err: Error) -> Error {
    match move_noreplace(backup, input) {
        Ok(()) => place_err,
        Err(rb) => msg(format!(
            "{place_err}; the previous copy is at {} and could not be moved back to {}: {rb}",
            shown(backup),
            shown(input)
        )),
    }
}

fn backup_path(input: &Path, sha: [u8; 32]) -> PathBuf {
    let short = crate::hex32(&sha);
    let short = short.get(..8).unwrap_or(short.as_str());
    let name = input
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "pack.sg1".into());
    input.with_file_name(format!("{name}.prev-{short}"))
}

fn detached_sig_path(input: &Path) -> PathBuf {
    let mut p = input.as_os_str().to_os_string();
    p.push(".sig");
    PathBuf::from(p)
}

fn sig_warning(input: &Path) -> String {
    format!(
        "a detached signature {}.sig is beside the input; it will not verify against the upgraded file (sign the new file again if you need a signature)",
        shown(input)
    )
}

fn sync_file(path: &Path) -> Result<()> {
    File::open(path).map_err(io)?.sync_all().map_err(io)
}

fn sync_parent(path: &Path) -> Result<()> {
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    File::open(dir).map_err(io)?.sync_all().map_err(io)
}

#[cfg(test)]
mod test_hooks {
    use std::cell::Cell;
    use std::path::Path;

    thread_local! {
        static FAIL_TEMP_UNLINK: Cell<bool> = const { Cell::new(false) };
        static FAIL_PARENT_SYNC: Cell<bool> = const { Cell::new(false) };
        static PLANT_INPUT_AFTER_BACKUP: Cell<bool> = const { Cell::new(false) };
    }

    pub fn fail_temp_unlink() -> bool {
        FAIL_TEMP_UNLINK.with(Cell::get)
    }

    pub fn fail_parent_sync() -> bool {
        FAIL_PARENT_SYNC.with(Cell::get)
    }

    pub fn after_keep_old_backup(input: &Path) {
        if PLANT_INPUT_AFTER_BACKUP.with(Cell::get) {
            let _ = std::fs::write(input, b"planted-during-keep-old");
        }
    }

    pub struct Guard;

    impl Drop for Guard {
        fn drop(&mut self) {
            FAIL_TEMP_UNLINK.with(|c| c.set(false));
            FAIL_PARENT_SYNC.with(|c| c.set(false));
            PLANT_INPUT_AFTER_BACKUP.with(|c| c.set(false));
        }
    }

    pub fn fail_unlink() -> Guard {
        FAIL_TEMP_UNLINK.with(|c| c.set(true));
        Guard
    }

    pub fn fail_sync() -> Guard {
        FAIL_PARENT_SYNC.with(|c| c.set(true));
        Guard
    }

    pub fn plant_input_after_backup() -> Guard {
        PLANT_INPUT_AFTER_BACKUP.with(|c| c.set(true));
        Guard
    }
}

#[cfg(test)]
mod tests {
    use super::test_hooks;
    use super::*;

    #[test]
    fn default_output_appends_upgraded_sg1() {
        assert_eq!(
            default_output(Path::new("pack.sg1")),
            PathBuf::from("pack.sg1.upgraded.sg1")
        );
    }

    #[test]
    fn one_byte_is_too_short_not_an_empty_pack() {
        let dir = crate::test_tmp::scratch("upg-one");
        let p = dir.path().join("one.sg1");
        fs::write(&p, [0u8]).unwrap();
        let e = upgrade_path(&p, &UpgradeOpts::default()).unwrap_err();
        let t = e.to_string();
        assert!(t.contains("too short") || t.contains("empty"), "{t}");
        assert!(!crate::work::is_work_pack(&p));
    }

    #[test]
    fn place_noreplace_refuses_existing_target_without_overwrite() {
        let dir = crate::test_tmp::scratch("upg-noreplace");
        let tmp = dir.path().join("tmp-out");
        let dest = dir.path().join("dest.sg1");
        fs::write(&tmp, b"new-bytes").unwrap();
        fs::write(&dest, b"keep-me").unwrap();
        let err = place_noreplace(&tmp, &dest).unwrap_err();
        let t = err.to_string();
        assert!(
            t.contains("already exists") || t.contains("nothing was written"),
            "{t}"
        );
        assert!(!t.contains("--force"), "{t}");
        assert_eq!(fs::read(&dest).unwrap(), b"keep-me");
        assert_eq!(fs::read(&tmp).unwrap(), b"new-bytes");

        #[cfg(unix)]
        {
            let link = dir.path().join("link.sg1");
            std::os::unix::fs::symlink("no-such-place-target", &link).unwrap();
            let err = place_noreplace(&tmp, &link).unwrap_err();
            let t = err.to_string();
            assert!(!t.contains("--force"), "{t}");
            let meta = fs::symlink_metadata(&link).unwrap();
            assert!(
                meta.file_type().is_symlink(),
                "dangling dest symlink was replaced"
            );
            assert_eq!(
                fs::read_link(&link).unwrap(),
                PathBuf::from("no-such-place-target")
            );
            assert_eq!(fs::read(&tmp).unwrap(), b"new-bytes");
        }
    }

    #[test]
    fn empty_file_is_not_a_blank_pack() {
        let dir = crate::test_tmp::scratch("upg-empty");
        let p = dir.path().join("empty.sg1");
        fs::write(&p, []).unwrap();
        let e = upgrade_path(
            &p,
            &UpgradeOpts {
                repair: Some(Repair::Combined),
                ..UpgradeOpts::default()
            },
        )
        .unwrap_err();
        assert!(e.to_string().contains("empty"), "{e}");
    }

    fn fixture_plain() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pack-v0/pack-v2-reflection.sg1")
    }

    fn copy_plain(dir: &Path, name: &str) -> PathBuf {
        let dest = dir.join(name);
        fs::copy(fixture_plain(), &dest).unwrap();
        dest
    }

    fn leftover_wrap_temps(dir: &Path) -> Vec<PathBuf> {
        fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .map(|n| n.to_string_lossy().contains("upgrade-wrap"))
                    .unwrap_or(false)
            })
            .collect()
    }

    fn combined_opts() -> UpgradeOpts {
        UpgradeOpts {
            repair: Some(Repair::Combined),
            ..UpgradeOpts::default()
        }
    }

    /// A temp unlink failure after a successful hard-link placement still
    /// upgrades, and the leftover temp path is reported as a warning.
    #[test]
    fn leftover_temp_unlink_failure_is_a_warning() {
        let dir = crate::test_tmp::scratch("upg-unlink-warn");
        let input = copy_plain(dir.path(), "pack.sg1");
        let before = fs::read(&input).unwrap();
        let _guard = test_hooks::fail_unlink();
        let rep = upgrade_path(&input, &combined_opts()).unwrap();
        assert!(rep.wrote, "{rep:?}");
        assert_eq!(fs::read(&input).unwrap(), before);
        let dest = dir.path().join("pack.sg1.upgraded.sg1");
        assert_eq!(&fs::read(&dest).unwrap()[..8], b"SGDRWRAP");
        let left = leftover_wrap_temps(dir.path());
        assert_eq!(left.len(), 1, "{left:?}");
        let leftover = left[0].to_string_lossy();
        let named = rep
            .warnings
            .iter()
            .any(|w| w.contains(leftover.as_ref()) || w.contains("upgrade-wrap"));
        assert!(
            named,
            "leftover temp must be named in warnings: leftover={leftover} warnings={:?} message={}",
            rep.warnings, rep.message
        );
    }

    /// Parent-directory sync after a new output is placed returns Err while the
    /// upgraded file already exists; the error names that output path.
    #[test]
    fn parent_sync_failure_after_place_names_output() {
        let dir = crate::test_tmp::scratch("upg-sync-out");
        let input = copy_plain(dir.path(), "pack.sg1");
        let before = fs::read(&input).unwrap();
        let _guard = test_hooks::fail_sync();
        let err = upgrade_path(&input, &combined_opts()).unwrap_err();
        let t = err.to_string();
        let dest = dir.path().join("pack.sg1.upgraded.sg1");
        assert!(dest.is_file(), "placed output must remain: {t}");
        assert_eq!(&fs::read(&dest).unwrap()[..8], b"SGDRWRAP");
        assert_eq!(fs::read(&input).unwrap(), before);
        assert!(
            t.contains("pack.sg1.upgraded.sg1"),
            "parent-sync error must name the placed output: {t}"
        );
    }

    /// `--in-place` keep-old: parent-sync failure after placement names the
    /// upgraded input and the backup path.
    #[test]
    fn parent_sync_failure_in_place_keep_old_names_paths() {
        let dir = crate::test_tmp::scratch("upg-sync-keep");
        let input = copy_plain(dir.path(), "pack.sg1");
        let before = fs::read(&input).unwrap();
        let _guard = test_hooks::fail_sync();
        let err = upgrade_path(
            &input,
            &UpgradeOpts {
                in_place: true,
                keep_old: true,
                repair: Some(Repair::Combined),
                ..UpgradeOpts::default()
            },
        )
        .unwrap_err();
        let t = err.to_string();
        assert_eq!(&fs::read(&input).unwrap()[..8], b"SGDRWRAP");
        let prev: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("pack.sg1.prev-"))
            .collect();
        assert_eq!(prev.len(), 1, "{prev:?}");
        assert_eq!(fs::read(dir.path().join(&prev[0])).unwrap(), before);
        assert!(t.contains("pack.sg1"), "must name the upgraded input: {t}");
        assert!(
            t.contains(&prev[0]),
            "must name the backup {}: {t}",
            prev[0]
        );
    }

    /// `--in-place --no-keep-old`: parent-sync failure after the rename names
    /// the replaced input, which now holds the upgraded file.
    #[test]
    fn parent_sync_failure_in_place_no_keep_old_names_output() {
        let dir = crate::test_tmp::scratch("upg-sync-drop");
        let input = copy_plain(dir.path(), "pack.sg1");
        let _guard = test_hooks::fail_sync();
        let err = upgrade_path(
            &input,
            &UpgradeOpts {
                in_place: true,
                keep_old: false,
                repair: Some(Repair::Combined),
                ..UpgradeOpts::default()
            },
        )
        .unwrap_err();
        let t = err.to_string();
        assert_eq!(&fs::read(&input).unwrap()[..8], b"SGDRWRAP");
        assert!(
            t.contains("pack.sg1"),
            "parent-sync error must name the replaced input: {t}"
        );
    }

    /// Keep-old placement failure plus a failed rollback leaves the previous
    /// copy at the backup path; the error names that path.
    #[test]
    fn keep_old_rollback_failure_names_backup() {
        let dir = crate::test_tmp::scratch("upg-rollback");
        let input = copy_plain(dir.path(), "pack.sg1");
        let before = fs::read(&input).unwrap();
        let _guard = test_hooks::plant_input_after_backup();
        let err = upgrade_path(
            &input,
            &UpgradeOpts {
                in_place: true,
                keep_old: true,
                repair: Some(Repair::Combined),
                ..UpgradeOpts::default()
            },
        )
        .unwrap_err();
        let t = err.to_string();
        let prev: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("pack.sg1.prev-"))
            .collect();
        assert_eq!(prev.len(), 1, "{prev:?} err={t}");
        assert_eq!(fs::read(dir.path().join(&prev[0])).unwrap(), before);
        assert!(
            t.contains(&prev[0]),
            "rollback failure must name the backup {}: {t}",
            prev[0]
        );
        assert!(
            t.contains("pack.sg1"),
            "rollback failure must name the input: {t}"
        );
    }
}
