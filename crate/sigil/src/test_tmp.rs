//! Shared test scratch folders and a Drop cleaner used by library unit tests
//! and CLI integration tests.
//!
//! Each folder is created with one exclusive `mkdir` (the name is never reused
//! if something already sits there), mode 0700 on Unix, and removed when the
//! handle is dropped. Drop restores write permission, does not follow symbolic
//! links, never panics, and stops after a bounded number of entries and depth.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, Once};

/// Largest number of entries (the root and everything under it) one Drop walk
/// will touch. A tree bigger than this is left partially in place rather than
/// walked without a limit.
pub const MAX_ENTRIES: u32 = 100_000;
/// Deepest directory level a Drop walk will enter (the root is depth 0).
pub const MAX_DEPTH: u32 = 64;

/// A private scratch folder, removed on drop.
pub struct Scratch {
    path: PathBuf,
}

impl Scratch {
    /// The folder path. Valid until `self` is dropped.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Take ownership of an existing path (file or folder) and remove it on
    /// drop. Does not create the path. Used when a test plants a name, or
    /// when a product command leaves a temp folder the test must not change.
    pub fn adopt(path: PathBuf) -> Self {
        Scratch { path }
    }
}

impl std::ops::Deref for Scratch {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.path
    }
}

impl AsRef<Path> for Scratch {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = remove_tree_nofollow(&self.path, MAX_DEPTH, MAX_ENTRIES);
    }
}

/// A fresh, empty, private scratch folder under the process temp directory.
/// Panics only if the temp folder is unusable (same contract as the previous
/// test helper).
pub fn scratch(tag: &str) -> Scratch {
    reap_product_temps_on_exit();
    scratch_in(&std::env::temp_dir(), tag)
}

/// Like [`scratch`], but created inside `parent`.
pub fn scratch_in(parent: &Path, tag: &str) -> Scratch {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let tag = sanitize_tag(tag);
    for _ in 0..16 {
        let mut r = [0u8; 8];
        getrandom::getrandom(&mut r).expect("random temp name");
        let path = parent.join(format!(
            "sigil-test-{tag}-{}-{}-{:016x}",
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
            Ok(()) => return Scratch { path },
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => panic!("scratch folder {}: {e}", path.display()),
        }
    }
    panic!("no free scratch folder name");
}

fn sanitize_tag(tag: &str) -> String {
    let s: String = tag
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .take(40)
        .collect();
    if s.is_empty() {
        "tmp".into()
    } else {
        s
    }
}

/// Restore write permission, then remove `path`. Never follows a symbolic
/// link (a link is unlinked; its target is left). Stops after `max_entries`
/// or `max_depth`. Missing paths are success. Never panics.
pub fn remove_tree_nofollow(path: &Path, max_depth: u32, max_entries: u32) -> io::Result<()> {
    let mut remaining = max_entries;
    remove_one(path, max_depth, &mut remaining)
}

fn remove_one(path: &Path, depth: u32, remaining: &mut u32) -> io::Result<()> {
    if *remaining == 0 {
        return Ok(());
    }
    *remaining = remaining.saturating_sub(1);
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    chmod_owner_write(path, &meta);
    // Directories only: symlink_metadata so a link to a folder is unlinked,
    // not walked. Everything else (regular file, fifo, socket, device, link)
    // is unlinked.
    if meta.is_dir() {
        if depth > 0 {
            if let Ok(rd) = fs::read_dir(path) {
                for ent in rd.flatten() {
                    if *remaining == 0 {
                        break;
                    }
                    let _ = remove_one(&ent.path(), depth - 1, remaining);
                }
            }
        }
        match fs::remove_dir(path) {
            Ok(()) => Ok(()),
            Err(e)
                if e.kind() == io::ErrorKind::NotFound
                    || e.kind() == io::ErrorKind::DirectoryNotEmpty =>
            {
                Ok(())
            }
            Err(e) => Err(e),
        }
    } else {
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}

fn chmod_owner_write(path: &Path, meta: &fs::Metadata) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode();
        let add = if meta.is_dir() { 0o300 } else { 0o200 };
        let p = fs::Permissions::from_mode(mode | add);
        let _ = fs::set_permissions(path, p);
    }
    #[cfg(not(unix))]
    {
        let mut p = meta.permissions();
        p.set_readonly(false);
        let _ = fs::set_permissions(path, p);
        let _ = path;
    }
}

static EXIT_PATHS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
static EXIT_REGISTER: Once = Once::new();

fn register_atexit() {
    EXIT_REGISTER.call_once(|| {
        extern "C" fn run() {
            let paths = match EXIT_PATHS.lock() {
                Ok(mut g) => std::mem::take(&mut *g),
                Err(p) => std::mem::take(&mut *p.into_inner()),
            };
            for p in paths {
                let _ = remove_tree_nofollow(&p, MAX_DEPTH, MAX_ENTRIES);
            }
            reap_product_dirs();
        }
        // SAFETY: `run` is an extern "C" function with the atexit signature;
        // it never panics, and EXIT_PATHS is a process-lifetime mutex.
        unsafe {
            let _ = libc::atexit(run);
        }
    });
}

/// Remember `path` so it is removed when the process exits. Used for a
/// process-lifetime scratch (for example pass-files held in a static) because
/// destructors of statics are not guaranteed to run. Safe to call more than
/// once for the same path. The cleanup never panics.
#[allow(dead_code)] // called from integration tests via the path-included copy
pub fn cleanup_on_exit(path: PathBuf) {
    match EXIT_PATHS.lock() {
        Ok(mut g) => {
            if !g.iter().any(|p| p == &path) {
                g.push(path);
            }
        }
        Err(p) => p.into_inner().push(path),
    }
    register_atexit();
}

/// Product `open --keep` leaves `sigil-open-<pid>` on purpose. `sigil show`
/// uses `sigil-showing-<pid>-…` and deletes it on idle, return, SIGINT, SIGTERM
/// and SIGHUP; SIGKILL cannot be caught, so a killed test process can still
/// leave one. Tests that create a scratch register a process-exit walk of those
/// prefixes so a full default suite leaves nothing behind in TMPDIR.
pub fn reap_product_temps_on_exit() {
    // Register the atexit hook (idempotent). The hook itself scans prefixes.
    register_atexit();
}

fn reap_product_dirs() {
    let tmp = std::env::temp_dir();
    let Ok(rd) = fs::read_dir(&tmp) else {
        return;
    };
    for ent in rd.flatten() {
        let name = ent.file_name();
        let n = name.to_string_lossy();
        if n.starts_with("sigil-open-") || n.starts_with("sigil-showing-") {
            let _ = remove_tree_nofollow(&ent.path(), MAX_DEPTH, MAX_ENTRIES);
        }
    }
}
