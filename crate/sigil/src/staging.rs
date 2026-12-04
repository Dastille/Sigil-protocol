//! All-or-nothing output for restores that write many files (folder packs and
//! constellations).
//!
//! Every output file is first written in full to a hidden part file next to
//! its destination (`.<name>.<pid>-<n>.sigil-part`), flushed and synced. Only
//! when every member has unsealed and verified does [`Staging::commit`] move
//! the part files to their destinations. If anything fails before that, the
//! part files and every directory this restore created are removed when the
//! [`Staging`] is dropped, and files that already existed are left untouched.
//!
//! A [`Staging::confined`] restore (a Tome) does not replace a file that is already
//! there: commit lists every such file and places nothing, unless the caller asked to
//! replace (`--force`). Without it each part file is placed by hard link, which fails if
//! the name was taken meanwhile. The archive being restored is never replaced.
//!
//! Limits, stated plainly: the final renames are one per file, not one atomic
//! step across the whole folder. If a rename itself fails part-way through
//! commit (for example the disk is pulled), files renamed before it stay in
//! place; each of them is complete and verified, never a partial write. A crash
//! before commit can leave `.sigil-part` files behind; they are named so they
//! cannot be mistaken for restored files.
//!
//! A [`Staging::confined`] restore never writes through a symbolic link inside its
//! output folder: a folder on the way to a file that is already a link (planted there,
//! or pointing outside) stops the restore before anything is placed. Files restored
//! with file details get their permissions and modified time on the part file, before
//! it is renamed into place, so a private file is never readable by others in between.

use crate::Result;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

fn io(e: std::io::Error) -> crate::Error {
    crate::Error::Msg(e.to_string())
}

/// A scratch file in the system temp folder for code that needs a path (it only ever
/// holds sealed bytes, never plaintext). Named `sigil-<tag>-<pid>-<counter>-<random>`
/// and created exclusively (`create_new`), so two threads or processes never share
/// one and a planted file or symlink is never written through; mode 0600 on Unix.
/// Removed when dropped.
pub(crate) struct TempFile {
    path: PathBuf,
}

impl TempFile {
    /// Create an empty scratch file.
    pub(crate) fn reserve(tag: &str) -> Result<Self> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let mut last = None;
        for _ in 0..16 {
            let mut r = [0u8; 8];
            getrandom::getrandom(&mut r)
                .map_err(|e| crate::Error::Msg(format!("temp name: {e}")))?;
            let path = std::env::temp_dir().join(format!(
                "sigil-{tag}-{}-{}-{:016x}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed),
                u64::from_le_bytes(r)
            ));
            let mut o = OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            match o.open(&path) {
                Ok(_) => return Ok(TempFile { path }),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last = Some(e),
                Err(e) => return Err(io(e)),
            }
        }
        Err(io(last.unwrap_or_else(|| {
            std::io::Error::other("no free temp name")
        })))
    }

    /// Create a scratch file holding `bytes`.
    pub(crate) fn with_bytes(tag: &str, bytes: &[u8]) -> Result<Self> {
        let t = Self::reserve(tag)?;
        fs::write(&t.path, bytes).map_err(io)?;
        Ok(t)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

/// Create `path` exclusively (never through an existing file or symlink), mode 0600 on Unix.
pub(crate) fn create_private(path: &Path) -> Result<File> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path).map_err(io)
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// A private scratch folder in the system temp folder for work that needs a whole
/// directory tree (for example unpacking and repacking an initrd as root). Named
/// `sigil-<tag>-<pid>-<counter>-<random>` with 64 random bits, created with a single
/// `mkdir` that fails if anything (folder, file or symlink) already has that name,
/// mode 0700 on Unix so other users cannot read it, plant files in it or swap its
/// contents. Removed with everything inside when dropped.
pub(crate) struct TempDir {
    path: PathBuf,
}

impl TempDir {
    /// Create an empty private scratch folder.
    pub(crate) fn create(tag: &str) -> Result<Self> {
        Self::create_in(&std::env::temp_dir(), tag)
    }

    /// Create an empty private scratch folder inside `parent`.
    pub(crate) fn create_in(parent: &Path, tag: &str) -> Result<Self> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let mut last = None;
        for _ in 0..16 {
            let mut r = [0u8; 8];
            getrandom::getrandom(&mut r)
                .map_err(|e| crate::Error::Msg(format!("temp name: {e}")))?;
            let path = parent.join(format!(
                "sigil-{tag}-{}-{}-{:016x}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed),
                u64::from_le_bytes(r)
            ));
            // Not `recursive`: the final mkdir must be the one that creates the name.
            let mut b = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                b.mode(0o700);
            }
            match b.create(&path) {
                Ok(()) => return Ok(TempDir { path }),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last = Some(e),
                Err(e) => return Err(io(e)),
            }
        }
        Err(io(last.unwrap_or_else(|| {
            std::io::Error::other("no free temp folder name")
        })))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Output files of one restore, held as part files until [`Staging::commit`].
pub(crate) struct Staging {
    /// `(part file, final destination)` in the order they were written.
    parts: Vec<(PathBuf, PathBuf)>,
    /// Directories this restore created, outermost first.
    made: Vec<PathBuf>,
    seq: u32,
    /// Output folder no write may leave through a symbolic link (see [`Staging::confined`]).
    root: Option<PathBuf>,
    /// Empty folders this restore created, with the details to give them at commit.
    dir_details: Vec<(
        PathBuf,
        crate::details::FileDetail,
        crate::details::RestoreOpts,
    )>,
    /// Commit may replace files that are already there (see [`Staging::replacing`]).
    replace: bool,
    /// Files commit never replaces, even with `replace` (the archive being restored).
    keep: Vec<PathBuf>,
}

/// Error for a restore that would write through a symbolic link in its output folder.
pub(crate) const THROUGH_LINK: &str =
    "refusing to restore through a symbolic link inside the output folder";

impl Staging {
    pub(crate) fn new() -> Self {
        Staging {
            parts: Vec::new(),
            made: Vec::new(),
            seq: 0,
            root: None,
            dir_details: Vec::new(),
            replace: true,
            keep: Vec::new(),
        }
    }

    /// A staging whose writes all stay under `root`: no folder between `root` and a
    /// file it writes may be a symbolic link, and nothing outside `root` is written.
    /// It never replaces a file that is already there unless [`Staging::replacing`] says so.
    pub(crate) fn confined(root: &Path) -> Self {
        let mut s = Self::new();
        s.root = Some(root.to_path_buf());
        s.replace = false;
        s
    }

    /// Whether commit may replace files that are already there (`--force`).
    pub(crate) fn replacing(mut self, replace: bool) -> Self {
        self.replace = replace;
        self
    }

    /// Never replace `input` (the archive being restored), not even when replacing.
    pub(crate) fn keeping(mut self, input: &Path) -> Self {
        self.keep.push(input.to_path_buf());
        self
    }

    /// For a confined staging: refuse `dir` when it is outside the root, or when it or
    /// a folder between it and the root is a symbolic link.
    fn check_confined(&self, dir: &Path) -> Result<()> {
        let Some(root) = &self.root else {
            return Ok(());
        };
        let Ok(rel) = dir.strip_prefix(root) else {
            return Err(crate::Error::Msg(format!(
                "refusing to restore outside the output folder: {}",
                crate::shown::name(&dir.to_string_lossy())
            )));
        };
        let mut cur = root.clone();
        for c in rel.components() {
            match c {
                std::path::Component::Normal(n) => cur.push(n),
                _ => {
                    return Err(crate::Error::Msg(format!(
                        "refusing unsafe path in Tome: {}",
                        crate::shown::name(&dir.to_string_lossy())
                    )))
                }
            }
            if let Ok(m) = fs::symlink_metadata(&cur) {
                if m.file_type().is_symlink() {
                    return Err(crate::Error::Msg(format!(
                        "{THROUGH_LINK}: {}",
                        crate::shown::name(&cur.to_string_lossy())
                    )));
                }
            }
        }
        Ok(())
    }

    /// Create `dir` and any missing ancestors, remembering the ones created so
    /// a failed restore can remove them again.
    pub(crate) fn make_dir(&mut self, dir: &Path) -> Result<()> {
        self.check_confined(dir)?;
        let mut missing = Vec::new();
        let mut cur = Some(dir);
        while let Some(p) = cur {
            if p.as_os_str().is_empty() || p.exists() {
                break;
            }
            missing.push(p.to_path_buf());
            cur = p.parent();
        }
        for p in missing.into_iter().rev() {
            match fs::create_dir(&p) {
                Ok(()) => self.made.push(p),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && p.is_dir() => {}
                Err(e) => return Err(io(e)),
            }
        }
        Ok(())
    }

    /// Write the file that will become `out` through `f` into a new part file.
    pub(crate) fn write_with<T>(
        &mut self,
        out: &Path,
        f: impl FnOnce(&mut BufWriter<File>) -> Result<T>,
    ) -> Result<T> {
        self.write_with_detail(out, None, f)
    }

    /// [`Staging::write_with`], then give the part file `detail` (permissions and
    /// modified time) before it is synced.
    pub(crate) fn write_with_detail<T>(
        &mut self,
        out: &Path,
        detail: Option<(&crate::details::FileDetail, crate::details::RestoreOpts)>,
        f: impl FnOnce(&mut BufWriter<File>) -> Result<T>,
    ) -> Result<T> {
        if let Some(parent) = out.parent() {
            self.make_dir(parent)?;
        }
        let name = out
            .file_name()
            .ok_or_else(|| crate::Error::Msg(format!("no file name in {}", out.display())))?;
        let mut part_name = OsString::from(".");
        part_name.push(name);
        part_name.push(format!(".{}-{}.sigil-part", std::process::id(), self.seq));
        self.seq += 1;
        let part = out.with_file_name(part_name);
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&part)
            .map_err(io)?;
        self.parts.push((part, out.to_path_buf()));
        let mut w = BufWriter::new(file);
        let v = f(&mut w)?;
        w.flush().map_err(io)?;
        let file = w
            .into_inner()
            .map_err(|e| crate::Error::Msg(e.to_string()))?;
        if let Some((d, opts)) = detail {
            crate::details::apply_to_file(&file, d, opts);
        }
        file.sync_all().map_err(io)?;
        Ok(v)
    }

    /// Drop the part file for `out` (a file that could not be opened and is skipped), and
    /// any folder made for it that is now empty, except `keep` (the restore folder).
    pub(crate) fn discard(&mut self, out: &Path, keep: &Path) {
        self.parts.retain(|(part, dest)| {
            let hit = dest == out;
            if hit {
                let _ = fs::remove_file(part);
            }
            !hit
        });
        let mut i = self.made.len();
        while i > 0 {
            i -= 1;
            let d = &self.made[i];
            if d != keep && fs::remove_dir(d).is_ok() {
                self.made.remove(i);
            }
        }
    }

    /// Write `bytes` as the file that will become `out`.
    pub(crate) fn write(&mut self, out: &Path, bytes: &[u8]) -> Result<()> {
        self.write_with(out, |w| w.write_all(bytes).map_err(io))
    }

    /// [`Staging::write`] with file details.
    pub(crate) fn write_detail(
        &mut self,
        out: &Path,
        bytes: &[u8],
        detail: Option<(&crate::details::FileDetail, crate::details::RestoreOpts)>,
    ) -> Result<()> {
        self.write_with_detail(out, detail, |w| w.write_all(bytes).map_err(io))
    }

    /// Create the empty folder `dir` (kept in a Tome's file details). A folder that is
    /// already there is left as it is; one this restore creates gets `detail` at commit.
    pub(crate) fn empty_dir(
        &mut self,
        dir: &Path,
        detail: &crate::details::FileDetail,
        opts: crate::details::RestoreOpts,
    ) -> Result<()> {
        let existed = fs::symlink_metadata(dir).is_ok();
        self.make_dir(dir)?;
        if !existed {
            self.dir_details.push((dir.to_path_buf(), *detail, opts));
        }
        Ok(())
    }

    /// Before anything is placed: refuse a destination that is one of the kept inputs
    /// (always), and, unless replacing, list destinations that are already there and stop.
    fn refuse_existing(&self) -> Result<()> {
        const SHOWN: usize = 10;
        let keep: Vec<&Path> = self.keep.iter().map(PathBuf::as_path).collect();
        let mut taken = Vec::new();
        for (_, d) in &self.parts {
            crate::out_guard::refuse_input(d, &keep)?;
            if !self.replace && fs::symlink_metadata(d).is_ok() {
                taken.push(d);
            }
        }
        if taken.is_empty() {
            return Ok(());
        }
        let mut list: Vec<String> = taken
            .iter()
            .take(SHOWN)
            .map(|d| crate::shown::name(&d.to_string_lossy()))
            .collect();
        if taken.len() > SHOWN {
            list.push(format!("and {} more", taken.len() - SHOWN));
        }
        Err(crate::Error::Msg(format!(
            "{} to restore {} ({}). Nothing was restored. Restore into a new folder with -o, or add --force to replace them",
            crate::pretty::count(taken.len() as u64, "file", "files"),
            crate::out_guard::EXISTS,
            list.join(", ")
        )))
    }

    /// Put one part file at `dest`: a rename when replacing, else a hard link that fails
    /// if `dest` appeared meanwhile (check, then rename, on disks without hard links).
    fn place(&self, part: &Path, dest: &Path) -> std::io::Result<()> {
        if self.replace {
            return fs::rename(part, dest);
        }
        let taken = || {
            std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("{} (it appeared while restoring)", crate::out_guard::EXISTS),
            )
        };
        match fs::hard_link(part, dest) {
            Ok(()) => {
                let _ = fs::remove_file(part);
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(taken()),
            Err(_) if fs::symlink_metadata(dest).is_ok() => Err(taken()),
            Err(_) => fs::rename(part, dest),
        }
    }

    /// Place every part file at its destination. Destinations that are directories are
    /// refused before anything is placed; so are files that are already there, unless
    /// replacing (see [`Staging::confined`]).
    pub(crate) fn commit(mut self) -> Result<()> {
        if let Some((_, d)) = self.parts.iter().find(|(_, d)| d.is_dir()) {
            return Err(crate::Error::Msg(format!(
                "{} is a folder; nothing was restored",
                d.display()
            )));
        }
        self.refuse_existing()?;
        let parts = std::mem::take(&mut self.parts);
        for (i, (part, dest)) in parts.iter().enumerate() {
            if let Err(e) = self.place(part, dest) {
                // Drop removes the parts not yet placed.
                self.parts = parts[i..].to_vec();
                self.made.clear();
                return Err(crate::Error::Msg(format!(
                    "restore stopped after placing {i} of {} files (each placed file is complete): {}: {e}",
                    parts.len(),
                    dest.display()
                )));
            }
        }
        self.made.clear();
        for (dir, d, opts) in std::mem::take(&mut self.dir_details) {
            crate::details::apply_to_dir(&dir, &d, opts);
        }
        Ok(())
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        for (part, _) in &self.parts {
            let _ = fs::remove_file(part);
        }
        // Innermost first; remove_dir only removes empty directories.
        for d in self.made.iter().rev() {
            let _ = fs::remove_dir(d);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> crate::test_tmp::Scratch {
        crate::test_tmp::scratch(tag)
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn dropped_staging_removes_parts_and_created_dirs() {
        let root = scratch("drop");
        fs::write(root.join("old.txt"), b"old").unwrap();
        {
            let mut s = Staging::new();
            s.write(&root.join("old.txt"), b"new").unwrap();
            s.write(&root.join("a/b/c.txt"), b"c").unwrap();
            assert!(names(&root).iter().any(|n| n.ends_with(".sigil-part")));
            let r: Result<()> = s.write_with(&root.join("a/d.txt"), |w| {
                w.write_all(b"half").map_err(io)?;
                Err(crate::Error::Msg("boom".into()))
            });
            assert!(r.is_err());
        }
        assert_eq!(names(&root), vec!["old.txt"]);
        assert_eq!(fs::read(root.join("old.txt")).unwrap(), b"old");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn commit_places_every_file() {
        let root = scratch("commit");
        fs::write(root.join("old.txt"), b"old").unwrap();
        let mut s = Staging::new();
        s.make_dir(&root.join("out")).unwrap();
        s.write(&root.join("out/x/y.txt"), b"y").unwrap();
        s.write(&root.join("old.txt"), b"new").unwrap();
        s.commit().unwrap();
        assert_eq!(names(&root), vec!["old.txt", "out"]);
        assert_eq!(fs::read(root.join("old.txt")).unwrap(), b"new");
        assert_eq!(fs::read(root.join("out/x/y.txt")).unwrap(), b"y");
        assert_eq!(names(&root.join("out/x")), vec!["y.txt"]);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn commit_onto_a_folder_places_nothing() {
        let root = scratch("dir");
        fs::create_dir_all(root.join("taken")).unwrap();
        let mut s = Staging::new();
        s.write(&root.join("a.txt"), b"a").unwrap();
        s.write(&root.join("taken"), b"t").unwrap();
        assert!(s.commit().is_err());
        assert_eq!(names(&root), vec!["taken"]);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn temp_files_are_unique_private_and_removed() {
        let a = TempFile::with_bytes("t", b"one").unwrap();
        let b = TempFile::with_bytes("t", b"two").unwrap();
        assert_ne!(a.path(), b.path());
        assert_eq!(fs::read(a.path()).unwrap(), b"one");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = fs::metadata(a.path()).unwrap().permissions().mode();
            assert_eq!(m & 0o777, 0o600, "{m:o}");
        }
        let p = a.path().to_path_buf();
        drop(a);
        assert!(!p.exists());
        // create_private never writes through an existing file or symlink.
        let excl = TempDir::create("staging-excl").unwrap();
        let d = excl.path().to_path_buf();
        let victim = d.join("victim");
        fs::write(&victim, b"keep").unwrap();
        #[cfg(unix)]
        {
            let link = d.join("link");
            std::os::unix::fs::symlink(&victim, &link).unwrap();
            assert!(create_private(&link).is_err());
        }
        assert!(create_private(&victim).is_err());
        assert_eq!(fs::read(&victim).unwrap(), b"keep");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn temp_dir_is_private_unique_and_removed() {
        let a = TempDir::create("t").unwrap();
        let b = TempDir::create("t").unwrap();
        assert_ne!(a.path(), b.path());
        assert!(a.path().is_dir());
        let name = a.path().file_name().unwrap().to_string_lossy().into_owned();
        // sigil-t-<pid>-<seq>-<16 hex>: the random part is not guessable from the pid.
        let rand = name.rsplit('-').next().unwrap();
        assert_eq!(rand.len(), 16, "{name}");
        assert!(rand.chars().all(|c| c.is_ascii_hexdigit()), "{name}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = fs::metadata(a.path()).unwrap().permissions().mode();
            assert_eq!(m & 0o777, 0o700, "{m:o}");
        }
        fs::create_dir_all(a.path().join("x/y")).unwrap();
        fs::write(a.path().join("x/y/f"), b"z").unwrap();
        let p = a.path().to_path_buf();
        drop(a);
        assert!(!p.exists());
    }

    #[test]
    fn temp_dir_never_reuses_an_existing_name() {
        // A planted folder or symlink at the chosen name must make create fail for that
        // name, never adopt it. Plant at every name this parent could hand out next is
        // impossible (64 random bits), so check the primitive: mkdir on an existing path.
        let parent = TempDir::create("parent").unwrap();
        let planted = parent.path().join("planted");
        fs::create_dir(&planted).unwrap();
        let mut b = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        assert!(b.create(&planted).is_err());
        #[cfg(unix)]
        {
            let link = parent.path().join("link");
            std::os::unix::fs::symlink(&planted, &link).unwrap();
            assert!(b.create(&link).is_err());
        }
        // create_in still works inside a parent that holds other entries.
        let c = TempDir::create_in(parent.path(), "inner").unwrap();
        assert!(c.path().starts_with(parent.path()));
    }
}
