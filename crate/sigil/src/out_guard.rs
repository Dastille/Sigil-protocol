//! Output guard: a command never replaces a file that is already there unless asked
//! (`--force`), never writes over one of its own inputs (not even with `--force`), and
//! puts each output in place all-or-nothing.
//!
//! [`Outputs`] gives a command a private work path for each output: a file with the same
//! name inside a new hidden folder (mode 0700 on Unix) next to the final output, so the
//! work path is on the same disk and nobody else can plant a file or link in it. The
//! command writes there; [`Outputs::place`] then moves the finished file into place. Without
//! `--force` the move is a hard link (it fails if the name was taken meanwhile, so a file
//! that appears while the command runs is not replaced either), falling back to check then
//! rename on disks without hard links (FAT USB sticks). With `--force` it is a rename,
//! which replaces the old file in one step. If the command fails, or the guard is dropped
//! before [`Outputs::place`], the hidden folder and everything in it are removed and every
//! existing file is left as it was.

use crate::{Error, Result};
use std::fs;
use std::path::{Path, PathBuf};

/// Part of every refusal message: the output exists and `--force` was not given.
pub const EXISTS: &str = "already exists, so nothing was written";

/// Part of every refusal message: the output is one of the command's inputs.
pub const SAME_AS_INPUT: &str = "is the same file as the input";

/// Part of the message when the folder an output would go in does not exist.
pub const NO_FOLDER: &str = "does not exist. Create it first, or choose another output path";

/// True for an error message from this guard (not damage, not a key problem).
pub fn is_refusal(msg: &str) -> bool {
    msg.contains(EXISTS) || msg.contains(SAME_AS_INPUT) || msg.contains(NO_FOLDER)
}

fn shown(p: &Path) -> String {
    crate::shown::name(&p.to_string_lossy())
}

/// `a` and `b` are the same file on disk: same device and inode on Unix (so a symbolic
/// or hard link to the file counts), same canonical path elsewhere. False when either
/// cannot be read.
pub fn same_file(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (fs::metadata(a), fs::metadata(b)) {
            (Ok(x), Ok(y)) => x.dev() == y.dev() && x.ino() == y.ino(),
            _ => false,
        }
    }
    #[cfg(not(unix))]
    {
        match (fs::canonicalize(a), fs::canonicalize(b)) {
            (Ok(x), Ok(y)) => x == y,
            _ => false,
        }
    }
}

/// Refuse `output` when it is the same file as one of `inputs` (always), and when a file
/// output names something that is already there (unless `force`; a folder is always
/// refused, since a file cannot replace it).
pub fn check(output: &Path, inputs: &[&Path], force: bool) -> Result<()> {
    refuse_input(output, inputs)?;
    match fs::symlink_metadata(output) {
        Ok(m) if m.is_dir() => Err(Error::Msg(format!(
            "{} is a folder, so nothing was written. Pick a file name with -o",
            shown(output)
        ))),
        Ok(_) if !force => Err(Error::Msg(format!(
            "{} {EXISTS}. Pick another name with -o, or add --force to replace it",
            shown(output)
        ))),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Error::Msg(format!("cannot write {}: {e}", shown(output)))),
    }
}

/// Refuse `output` when it is the same file or folder as one of `inputs`. Used on its own
/// for an output folder (a Tome restore checks each file it would place at commit).
pub fn refuse_input(output: &Path, inputs: &[&Path]) -> Result<()> {
    if let Some(i) = inputs.iter().find(|i| same_file(output, i)) {
        return Err(Error::Msg(format!(
            "{} {SAME_AS_INPUT} {}: writing there would destroy it, so nothing was written (not even with --force). Pick another name with -o",
            shown(output),
            shown(i)
        )));
    }
    Ok(())
}

/// Most folder entries [`refuse_taken_names`] looks at; a fuller folder is refused
/// rather than half-checked.
const DIR_SCAN_MAX: usize = 100_000;

/// Refuse writing a multi-file layout into `dir` when it already holds any file whose
/// name `ours` claims (unless `force`). A missing folder is fine. Lists up to ten names.
pub fn refuse_taken_names(dir: &Path, ours: &dyn Fn(&str) -> bool, force: bool) -> Result<()> {
    if force {
        return Ok(());
    }
    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(Error::Msg(format!("cannot read {}: {e}", shown(dir)))),
    };
    let mut taken: Vec<String> = Vec::new();
    for (seen, entry) in rd.enumerate() {
        if seen >= DIR_SCAN_MAX {
            return Err(Error::Msg(format!(
                "{} holds more than {DIR_SCAN_MAX} entries, so it was not checked and nothing was written. Pick an empty folder, or add --force",
                shown(dir)
            )));
        }
        let Ok(entry) = entry else { continue };
        let name = entry.file_name().to_string_lossy().into_owned();
        if ours(&name) {
            taken.push(name);
        }
    }
    if taken.is_empty() {
        return Ok(());
    }
    taken.sort();
    let more = if taken.len() > 10 {
        format!(" and {} more", taken.len() - 10)
    } else {
        String::new()
    };
    let list: Vec<String> = taken
        .iter()
        .take(10)
        .map(|n| crate::shown::name(n))
        .collect();
    Err(Error::Msg(format!(
        "{}: {}{more} {EXISTS}. Pick an empty folder, or add --force to replace them",
        shown(dir),
        list.join(", ")
    )))
}

/// A new hidden folder in `parent`, mode 0700 on Unix, made by one `mkdir` that fails if
/// the name is taken. At most 16 names are tried.
fn hidden_dir(parent: &Path) -> std::io::Result<PathBuf> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let mut last = None;
    for _ in 0..16 {
        let mut r = [0u8; 8];
        getrandom::getrandom(&mut r).map_err(|e| std::io::Error::other(e.to_string()))?;
        let path = parent.join(format!(
            ".sigil-out-{}-{}-{:016x}",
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
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| std::io::Error::other("no free folder name")))
}

struct Slot {
    dir: PathBuf,
    work: PathBuf,
    out: PathBuf,
}

/// The outputs of one command, written to private work paths until [`Outputs::place`].
pub struct Outputs {
    inputs: Vec<PathBuf>,
    force: bool,
    slots: Vec<Slot>,
}

impl Outputs {
    /// Outputs for a command that reads `inputs`; `force` allows replacing existing files.
    pub fn new(inputs: &[&Path], force: bool) -> Self {
        Outputs {
            inputs: inputs.iter().map(|p| p.to_path_buf()).collect(),
            force,
            slots: Vec::new(),
        }
    }

    /// Check `output` with [`check`] and return the private path to write it to.
    pub fn add(&mut self, output: &Path) -> Result<PathBuf> {
        self.add_outside(output, None)
    }

    /// [`Outputs::add`] for a command that reads the whole folder `walked` (a folder
    /// Inscribe): when `output` is inside that folder, the work folder goes next to
    /// `walked` instead, so it never shows up in the folder being packed.
    pub fn add_outside(&mut self, output: &Path, walked: Option<&Path>) -> Result<PathBuf> {
        let inputs: Vec<&Path> = self.inputs.iter().map(PathBuf::as_path).collect();
        check(output, &inputs, self.force)?;
        let name = output
            .file_name()
            .ok_or_else(|| Error::Msg(format!("{} is not a file name", shown(output))))?;
        let mut parent = match output.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        };
        if let Some(w) = walked {
            if let (Ok(p), Ok(w)) = (fs::canonicalize(&parent), fs::canonicalize(w)) {
                if p.starts_with(&w) {
                    parent = w.parent().map(Path::to_path_buf).unwrap_or(w);
                }
            }
        }
        let dir = hidden_dir(&parent).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound && !parent.exists() {
                return Error::Msg(format!(
                    "cannot write {}: the folder {} {NO_FOLDER}",
                    shown(output),
                    shown(&parent)
                ));
            }
            Error::Msg(format!(
                "cannot write {}: folder {}: {e}",
                shown(output),
                shown(&parent)
            ))
        })?;
        let work = dir.join(name);
        self.slots.push(Slot {
            dir,
            work: work.clone(),
            out: output.to_path_buf(),
        });
        Ok(work)
    }

    /// Move every finished output into place, in the order added. Each is checked again
    /// first, then placed without replacing anything (or by rename with `--force`).
    pub fn place(mut self) -> Result<()> {
        let inputs: Vec<&Path> = self.inputs.iter().map(PathBuf::as_path).collect();
        for s in &self.slots {
            check(&s.out, &inputs, self.force)?;
            if !s.work.is_file() {
                return Err(Error::Msg(format!(
                    "{} was not written (nothing to put in place)",
                    shown(&s.out)
                )));
            }
        }
        let slots = std::mem::take(&mut self.slots);
        let mut res = Ok(());
        for s in &slots {
            if res.is_ok() {
                res = put(&s.work, &s.out, self.force);
            }
            let _ = fs::remove_dir_all(&s.dir);
        }
        res
    }
}

impl Drop for Outputs {
    fn drop(&mut self) {
        for s in &self.slots {
            let _ = fs::remove_dir_all(&s.dir);
        }
    }
}

/// Move the finished `work` file to `out`: a rename with `force`, else a hard link that
/// fails if `out` was taken meanwhile (check, then rename, where the disk has no links).
fn put(work: &Path, out: &Path, force: bool) -> Result<()> {
    let taken = || {
        Error::Msg(format!(
            "{} {EXISTS} (it appeared while this command ran). Pick another name with -o, or add --force to replace it",
            shown(out)
        ))
    };
    let io = |e: std::io::Error| Error::Msg(format!("cannot write {}: {e}", shown(out)));
    if force {
        return fs::rename(work, out).map_err(io);
    }
    match fs::hard_link(work, out) {
        Ok(()) => {
            let _ = fs::remove_file(work);
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(taken()),
        Err(_) if fs::symlink_metadata(out).is_ok() => Err(taken()),
        Err(_) => fs::rename(work, out).map_err(io),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let mut r = [0u8; 8];
        getrandom::getrandom(&mut r).unwrap();
        let d = std::env::temp_dir().join(format!(
            "sigil-outguard-{tag}-{}-{:016x}",
            std::process::id(),
            u64::from_le_bytes(r)
        ));
        fs::create_dir(&d).unwrap();
        d
    }

    fn entries(d: &Path) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(d)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn new_output_is_placed_and_work_folder_removed() {
        let d = scratch("new");
        let out = d.join("a.sg1");
        let mut o = Outputs::new(&[], false);
        let w = o.add(&out).unwrap();
        fs::write(&w, b"x").unwrap();
        o.place().unwrap();
        assert_eq!(fs::read(&out).unwrap(), b"x");
        assert_eq!(entries(&d), vec!["a.sg1".to_string()]);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn existing_output_refused_without_force_and_replaced_with_it() {
        let d = scratch("exists");
        let out = d.join("keep.txt");
        fs::write(&out, b"precious").unwrap();
        let mut o = Outputs::new(&[], false);
        let e = o.add(&out).unwrap_err().to_string();
        assert!(e.contains(EXISTS) && e.contains("--force"), "{e}");
        assert!(is_refusal(&e));
        assert_eq!(fs::read(&out).unwrap(), b"precious");
        let mut o = Outputs::new(&[], true);
        let w = o.add(&out).unwrap();
        fs::write(&w, b"new").unwrap();
        o.place().unwrap();
        assert_eq!(fs::read(&out).unwrap(), b"new");
        assert_eq!(entries(&d), vec!["keep.txt".to_string()]);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn missing_output_folder_is_named() {
        let d = scratch("nofolder");
        let out = d.join("not-here").join("m.sg1");
        let mut o = Outputs::new(&[], false);
        let e = o.add(&out).unwrap_err().to_string();
        assert!(e.contains("not-here") && e.contains(NO_FOLDER), "{e}");
        assert!(is_refusal(&e));
        assert!(!d.join("not-here").exists());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn file_that_appears_meanwhile_is_not_replaced() {
        let d = scratch("race");
        let out = d.join("late.sg1");
        let mut o = Outputs::new(&[], false);
        let w = o.add(&out).unwrap();
        fs::write(&w, b"new").unwrap();
        fs::write(&out, b"theirs").unwrap();
        let e = o.place().unwrap_err().to_string();
        assert!(e.contains(EXISTS), "{e}");
        assert_eq!(fs::read(&out).unwrap(), b"theirs");
        assert_eq!(entries(&d), vec!["late.sg1".to_string()]);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn input_refused_even_with_force_also_through_a_link() {
        let d = scratch("same");
        let input = d.join("notes.txt");
        fs::write(&input, b"notes").unwrap();
        for force in [false, true] {
            let mut o = Outputs::new(&[&input], force);
            let e = o.add(&input).unwrap_err().to_string();
            assert!(e.contains(SAME_AS_INPUT), "{e}");
        }
        #[cfg(unix)]
        {
            let link = d.join("link.txt");
            std::os::unix::fs::symlink(&input, &link).unwrap();
            let hard = d.join("hard.txt");
            fs::hard_link(&input, &hard).unwrap();
            for p in [&link, &hard] {
                let mut o = Outputs::new(&[&input], true);
                assert!(o.add(p).unwrap_err().to_string().contains(SAME_AS_INPUT));
            }
        }
        assert_eq!(fs::read(&input).unwrap(), b"notes");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn work_folder_stays_out_of_a_walked_folder() {
        let d = scratch("walked");
        let album = d.join("album");
        fs::create_dir(&album).unwrap();
        let out = album.join("self.sg1");
        let mut o = Outputs::new(&[&album], false);
        let w = o.add_outside(&out, Some(&album)).unwrap();
        assert!(!w.starts_with(&album), "{}", w.display());
        assert!(entries(&album).is_empty());
        fs::write(&w, b"x").unwrap();
        o.place().unwrap();
        assert_eq!(entries(&album), vec!["self.sg1".to_string()]);
        assert_eq!(entries(&d), vec!["album".to_string()]);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn folder_output_refused_and_dropped_guard_cleans_up() {
        let d = scratch("dir");
        fs::create_dir(d.join("sub")).unwrap();
        let mut o = Outputs::new(&[], true);
        assert!(o.add(&d.join("sub")).is_err());
        let w = o.add(&d.join("x.sg1")).unwrap();
        fs::write(&w, b"half").unwrap();
        drop(o);
        assert_eq!(entries(&d), vec!["sub".to_string()]);
        fs::remove_dir_all(&d).unwrap();
    }
}
