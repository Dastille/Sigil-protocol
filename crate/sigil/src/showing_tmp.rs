//! Private temp copy used by `sigil show`, and a best-effort sweep of leftovers.
//!
//! The decrypted file is a mode-0600 file inside an exclusive mode-0700 directory
//! named `sigil-showing-<pid>-<seq>-<random>` under the process temp folder.
//! The directory name is not guessable, and both the directory and the file are
//! created with `create_new` / exclusive `mkdir` so a planted symlink is never
//! written through.
//!
//! Ctrl-C (SIGINT), SIGTERM and SIGHUP unlink the file and remove the directory
//! (async-signal-safe `unlink` / `rmdir` then `_exit`). SIGKILL cannot be caught;
//! the next `show` or `open` sweeps leftover `sigil-showing-*` names owned by this
//! user, never following symbolic links, at most [`SWEEP_CAP`] entries.

use crate::Result;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Default `--idle` for `sigil show` (20 minutes). Stale-sweep uses the same window
/// when a leftover's owning process can no longer be checked.
pub const DEFAULT_IDLE_SECS: u64 = 1200;

/// Most leftover `sigil-showing-*` entries one sweep will try to remove.
pub const SWEEP_CAP: usize = 64;

const PREFIX: &str = "sigil-showing-";
const PLAIN: &str = "plain";

/// A 0700 directory we created, holding a 0600 plaintext file named `plain`.
pub(crate) struct ShowingTemp {
    dir: PathBuf,
    file: PathBuf,
}

impl ShowingTemp {
    /// Exclusive 0700 directory `sigil-showing-<pid>-<seq>-<16 hex>` in the process
    /// temp folder. The plaintext file is not created until the first unseal.
    pub(crate) fn create() -> Result<Self> {
        Self::create_in(&std::env::temp_dir())
    }

    pub(crate) fn create_in(parent: &Path) -> Result<Self> {
        let dir = exclusive_dir_in(parent)?;
        let file = dir.join(PLAIN);
        Ok(ShowingTemp { dir, file })
    }

    pub(crate) fn file(&self) -> &Path {
        &self.file
    }

    /// Install SIGINT / SIGTERM / SIGHUP so the plaintext is unlinked before `_exit`.
    /// Unix only; no-op elsewhere. Call once from `run_showing`, not from tests
    /// that share the process with other cases.
    pub(crate) fn install_stop_handler(&self) {
        #[cfg(unix)]
        stop::install(&self.file, &self.dir);
    }

    /// Unlink the plaintext (never through a symlink) and drop the empty directory.
    pub(crate) fn remove_plain(&self) {
        remove_file_nofollow(&self.file);
    }

    pub(crate) fn remove_all(&self) {
        remove_file_nofollow(&self.file);
        remove_dir_nofollow(&self.dir);
    }
}

impl Drop for ShowingTemp {
    fn drop(&mut self) {
        self.remove_all();
    }
}

fn exclusive_dir_in(parent: &Path) -> Result<PathBuf> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let mut last = None;
    for _ in 0..16 {
        let mut r = [0u8; 8];
        getrandom::getrandom(&mut r).map_err(|e| crate::Error::Msg(format!("temp name: {e}")))?;
        let path = parent.join(format!(
            "{PREFIX}{}-{}-{:016x}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed),
            u64::from_le_bytes(r)
        ));
        let mut b = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        match b.create(&path) {
            Ok(()) => return Ok(path),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last = Some(e),
            Err(e) => return Err(crate::Error::Msg(e.to_string())),
        }
    }
    Err(crate::Error::Msg(
        last.map(|e| e.to_string())
            .unwrap_or_else(|| "no free showing temp name".into()),
    ))
}

/// Create `dest` exclusively, mode 0600 on Unix, and unseal `mark` into it.
/// Refuses if `dest` is already a symbolic link.
pub(crate) fn unseal_into_private(dest: &Path, mark: &Path, pass: Option<&str>) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = fs::symlink_metadata(dest) {
            if meta.file_type().is_symlink() {
                return Err(crate::Error::Msg(
                    "showing temp is a symbolic link; refusing to write through it".into(),
                ));
            }
            if meta.file_type().is_file() && meta.uid() == our_uid() {
                // A leftover from an interrupted unseal in this same process (idle
                // deleted it, or we are retrying). Only unlink a regular file we own.
                let _ = fs::remove_file(dest);
            } else {
                return Err(crate::Error::Msg(
                    "showing temp already exists; refusing to replace it".into(),
                ));
            }
        }
    }
    #[cfg(not(unix))]
    {
        if dest.exists() {
            let _ = fs::remove_file(dest);
        }
    }
    let mut f = crate::staging::create_private(dest)?;
    {
        let mut w = std::io::BufWriter::new(&mut f);
        crate::work::unseal_path_into(mark, &mut w, pass, &[], &[])?;
        use std::io::Write;
        w.flush().map_err(|e| crate::Error::Msg(e.to_string()))?;
    }
    f.sync_all().map_err(|e| crate::Error::Msg(e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut p = f
            .metadata()
            .map_err(|e| crate::Error::Msg(e.to_string()))?
            .permissions();
        p.set_mode(0o600);
        f.set_permissions(p)
            .map_err(|e| crate::Error::Msg(e.to_string()))?;
    }
    Ok(())
}

fn remove_file_nofollow(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            // Unlink the symlink itself (does not touch the target).
            let _ = fs::remove_file(path);
            return;
        }
        if meta.file_type().is_file() {
            let _ = fs::remove_file(path);
        }
    }
}

fn remove_dir_nofollow(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    if meta.file_type().is_dir() {
        let _ = fs::remove_dir(path);
    }
}

#[cfg(unix)]
fn our_uid() -> u32 {
    // SAFETY: `geteuid` is always safe to call.
    unsafe { libc::geteuid() }
}

/// Best-effort sweep of leftover `sigil-showing-*` names in `dir` that we own.
/// Never follows symbolic links. Stops after [`SWEEP_CAP`] removals.
///
/// A name whose encoded pid is still a live process is left alone (a running
/// `show`). A name whose pid is gone is removed even if it is recent (SIGKILL
/// cannot run a handler). A name with no pid is removed only when it is older
/// than `idle`.
pub(crate) fn sweep_stale_showing(dir: &Path, idle: Duration) -> usize {
    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(_) => return 0,
    };
    #[cfg(unix)]
    let uid = our_uid();
    let mut removed = 0usize;
    for ent in rd {
        if removed >= SWEEP_CAP {
            break;
        }
        let Ok(ent) = ent else { continue };
        let name = ent.file_name();
        let Some(s) = name.to_str() else { continue };
        if !s.starts_with(PREFIX) {
            continue;
        }
        let path = ent.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.uid() != uid {
                continue;
            }
        }
        if !should_sweep(s, &meta, idle) {
            continue;
        }
        if meta.file_type().is_file() {
            let _ = fs::remove_file(&path);
            removed += 1;
        } else if meta.file_type().is_dir() {
            let plain = path.join(PLAIN);
            if let Ok(pm) = fs::symlink_metadata(&plain) {
                if pm.file_type().is_file() {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::MetadataExt;
                        if pm.uid() == uid {
                            let _ = fs::remove_file(&plain);
                        }
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = fs::remove_file(&plain);
                    }
                }
            }
            if fs::remove_dir(&path).is_ok() {
                removed += 1;
            }
        }
    }
    removed
}

/// Sweep `TMPDIR` with the default idle window. Called at the start of `show` and `open`.
pub(crate) fn sweep_default_tmp() {
    let _ = sweep_stale_showing(
        &std::env::temp_dir(),
        Duration::from_secs(DEFAULT_IDLE_SECS),
    );
}

fn should_sweep(name: &str, meta: &fs::Metadata, idle: Duration) -> bool {
    if let Some(pid) = parse_showing_pid(name) {
        if pid_is_live(pid) {
            return false;
        }
        return true;
    }
    is_older_than(meta, idle)
}

fn parse_showing_pid(name: &str) -> Option<u32> {
    let rest = name.strip_prefix(PREFIX)?;
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    // Require the pid to be a whole first field (`123` or `123-...`), not a
    // prefix of a non-numeric token.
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

fn is_older_than(meta: &fs::Metadata, idle: Duration) -> bool {
    let Ok(modified) = meta.modified() else {
        return false;
    };
    let Ok(age) = std::time::SystemTime::now().duration_since(modified) else {
        return false;
    };
    age > idle
}

/// SIGINT / SIGTERM / SIGHUP: unlink the plaintext and rmdir, then `_exit`.
/// Only async-signal-safe calls (`unlink`, `rmdir`, `_exit`).
#[cfg(unix)]
mod stop {
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};

    const CAP: usize = 4096;
    static mut FILE: [u8; CAP] = [0; CAP];
    static mut DIR: [u8; CAP] = [0; CAP];
    static READY: AtomicBool = AtomicBool::new(false);

    fn store(buf: *mut [u8; CAP], path: &Path) -> bool {
        use std::os::unix::ffi::OsStrExt;
        let bytes = path.as_os_str().as_bytes();
        if bytes.len() + 1 > CAP {
            return false;
        }
        // SAFETY: `buf` is a unique pointer to one of the static path buffers,
        // written only from `install` before the handler is installed.
        unsafe {
            let sl = &mut *buf;
            sl[..bytes.len()].copy_from_slice(bytes);
            sl[bytes.len()] = 0;
            sl[bytes.len() + 1..].fill(0);
        }
        true
    }

    pub(super) fn install(file: &Path, dir: &Path) {
        // Paths are written once, then the handler is installed. The handler
        // never writes the buffers; READY is published last.
        let ok = store(&raw mut FILE, file) && store(&raw mut DIR, dir);
        if !ok {
            return;
        }
        READY.store(true, Ordering::SeqCst);
        extern "C" fn on_stop(sig: libc::c_int) {
            if READY.load(Ordering::SeqCst) {
                // SAFETY: FILE/DIR are NUL-terminated paths written before the
                // handler was installed and never mutated afterwards. `unlink`
                // and `rmdir` are async-signal-safe; they do not follow a
                // symlink at the last component (they unlink the name).
                // `&raw const` avoids creating a reference to a mutable static.
                unsafe {
                    libc::unlink((&raw const FILE) as *const libc::c_char);
                    libc::rmdir((&raw const DIR) as *const libc::c_char);
                }
            }
            let code = match sig {
                libc::SIGINT => 130,
                libc::SIGTERM => 143,
                libc::SIGHUP => 129,
                _ => 1,
            };
            // SAFETY: `_exit` is async-signal-safe and takes no pointers.
            unsafe { libc::_exit(code) };
        }
        // SAFETY: the handler only loads an atomic, calls async-signal-safe
        // `unlink`/`rmdir`/`_exit`, and does not allocate. `signal` with a
        // valid `extern "C"` function pointer has no other preconditions.
        unsafe {
            libc::signal(libc::SIGINT, on_stop as *const () as libc::sighandler_t);
            libc::signal(libc::SIGTERM, on_stop as *const () as libc::sighandler_t);
            libc::signal(libc::SIGHUP, on_stop as *const () as libc::sighandler_t);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_tmp::scratch;
    use std::fs;
    use std::os::unix::fs::MetadataExt;

    #[cfg(unix)]
    #[test]
    fn exclusive_dir_is_0700_and_name_starts_with_prefix() {
        let s = scratch("showing-dir");
        let t = ShowingTemp::create_in(s.path()).expect("create");
        let dir = t.dir.clone();
        assert!(dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with(PREFIX)));
        let meta = fs::symlink_metadata(&dir).expect("meta");
        assert!(meta.file_type().is_dir());
        assert_eq!(meta.mode() & 0o777, 0o700);
        let name = dir.file_name().unwrap().to_str().unwrap();
        assert!(
            name.starts_with(&format!("{PREFIX}{}-", std::process::id())),
            "{name}"
        );
        assert!(name.len() > PREFIX.len() + 8, "{name}");
        drop(t);
        assert!(!dir.exists(), "drop must remove the directory");
    }

    #[cfg(unix)]
    #[test]
    fn sweep_leaves_live_pid_matching_and_nonmatching_and_symlinks() {
        let s = scratch("showing-sweep");
        let root = s.path();
        let idle = Duration::from_secs(60);

        // Non-matching name: must stay.
        let other = root.join("not-showing-secret");
        fs::write(&other, b"keep").unwrap();

        // Symlink to a canary: must not delete the canary (or the symlink, we skip).
        let canary = root.join("canary-bytes");
        fs::write(&canary, b"canary").unwrap();
        let link = root.join(format!("{PREFIX}999999-link"));
        std::os::unix::fs::symlink(&canary, &link).unwrap();

        // Recent leftover of this live pid: must stay (we are still running).
        let live = root.join(format!("{PREFIX}{}", std::process::id()));
        fs::write(&live, b"live").unwrap();

        // Dead-pid leftover (pid 1 is usually init and *is* live). Use a huge pid.
        let dead = root.join(format!("{PREFIX}4194303"));
        fs::write(&dead, b"dead").unwrap();
        assert!(!pid_is_live(4_194_303), "synthetic pid must be dead");

        // Stale no-pid name (older than idle): goes.
        let stale = root.join(format!("{PREFIX}stale-nopid"));
        fs::write(&stale, b"stale").unwrap();
        let old = std::time::SystemTime::now() - Duration::from_secs(3600);
        let f = fs::File::options().write(true).open(&stale).unwrap();
        f.set_modified(old).unwrap();
        drop(f);

        // Fresh no-pid name: stays.
        let fresh = root.join(format!("{PREFIX}fresh-nopid"));
        fs::write(&fresh, b"fresh").unwrap();

        let n = sweep_stale_showing(root, idle);
        assert!(
            n >= 2,
            "dead pid and stale no-pid should be removed, got {n}"
        );
        assert!(other.exists(), "non-matching file must stay");
        assert!(canary.exists(), "symlink target must stay");
        assert!(link.exists(), "symlink itself is skipped");
        assert!(live.exists(), "live pid leftover must stay");
        assert!(!dead.exists(), "dead pid leftover must go");
        assert!(!stale.exists(), "stale no-pid must go");
        assert!(fresh.exists(), "fresh no-pid must stay");
    }

    #[cfg(unix)]
    #[test]
    fn create_private_is_0600_even_when_umask_is_open() {
        let s = scratch("showing-mode");
        let dest = s.path().join("plain");
        // SAFETY: `umask` is a process-wide mask with no pointer arguments;
        // this test restores `prev` before returning.
        let prev = unsafe { libc::umask(0o000) };
        let r = crate::staging::create_private(&dest);
        // SAFETY: restores the umask saved above; no pointers.
        unsafe { libc::umask(prev) };
        let f = r.expect("create");
        drop(f);
        let mode = fs::symlink_metadata(&dest).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o600, "{mode:o}");
    }

    #[cfg(unix)]
    #[test]
    fn create_private_refuses_existing_symlink() {
        let s = scratch("showing-symlink");
        let canary = s.path().join("canary");
        fs::write(&canary, b"keep-me").unwrap();
        let dest = s.path().join("plain");
        std::os::unix::fs::symlink(&canary, &dest).unwrap();
        let err = crate::staging::create_private(&dest).expect_err("symlink");
        assert!(canary.exists(), "must not write through the symlink");
        let _ = err;
        assert_eq!(fs::read(&canary).unwrap(), b"keep-me");
    }

    #[test]
    fn parse_showing_pid_fields() {
        assert_eq!(parse_showing_pid("sigil-showing-123"), Some(123));
        assert_eq!(parse_showing_pid("sigil-showing-123-0-aabb"), Some(123));
        assert_eq!(parse_showing_pid("sigil-showing-stale-nopid"), None);
        assert_eq!(parse_showing_pid("other-123"), None);
    }
}
