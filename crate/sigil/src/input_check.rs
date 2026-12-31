//! Plain messages for the most common input mistakes: a file name that does not exist, a
//! folder where a file is expected (and a Codex in particular), an empty or too-short file,
//! a key or identity file given where a Sigil Archive is expected, and a file that is not a
//! Sigil Archive at all.
//!
//! These only describe a mistake; they never decide whether an archive can be opened or
//! repaired. The CLI checks [`missing`], [`identity_as_archive`] and [`too_short`] before
//! it asks for any passphrase, and uses those (plus [`folder`] and [`not_a_sigil`]) to
//! reword an error the normal read already returned so a raw IO string is never shown.
//! Every probe here is bounded: at most [`NEARBY_SCAN_MAX`] folder entries and
//! [`PROBE_BYTES`] bytes from each end of a file (identity detection reads at most 4 bytes).

use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// Most folder entries read when looking for names similar to a missing file.
pub const NEARBY_SCAN_MAX: usize = 2048;

/// Most similar names listed after "Check the name".
pub const NEARBY_SHOWN_MAX: usize = 3;

/// Bytes read from the start and from the end of a file when looking for Sigil markers.
pub const PROBE_BYTES: u64 = 1024 * 1024;

/// Size of a Sigil (or identity) magic. A file this short, or shorter, cannot be a
/// Sigil Archive (the header, and any Keystone spare, are longer).
pub const MAGIC_LEN: u64 = 4;

/// The raw `std::io::Read::read_exact` error when a file ends before a header buffer
/// is filled. Never shown to a person; [`too_short`] rewords it.
pub const FILL_BUFFER: &str = "failed to fill whole buffer";

/// The read error when no header and no spare copy of it (Keystone, trailer, Ember) was
/// found. A file that gives this and has no Sigil marker is worded by [`not_a_sigil`].
pub const NO_HEADER_LEFT: &str = crate::header::NO_HEADER_LEFT;

/// Names longer than this (in bytes) are not compared for similarity.
const NAME_CMP_MAX: usize = 96;

/// File name endings Sigil itself writes. A file with one of these is never called "not a
/// Sigil Archive", however damaged it is.
const SIGIL_ENDINGS: &[&str] = &[".sg1", ".sga", ".sgp", ".mana", ".sgwk", ".sgk", ".sig"];

fn shown(p: &Path) -> String {
    crate::shown::name(&p.to_string_lossy())
}

fn word(p: &Path) -> String {
    crate::mend_out::shell_word(&p.to_string_lossy())
}

/// "Can't find X. Check the name" when `path` does not exist (not even as a dangling
/// link) and is not the short name of a Codex next to it (`sky` for `sky.sigil/`).
/// Up to [`NEARBY_SHOWN_MAX`] similar names from the same folder are listed. `None` when
/// the path exists or cannot be checked for another reason (for example no permission).
pub fn missing(path: &Path) -> Option<String> {
    if path.as_os_str().is_empty() || path.as_os_str() == "-" {
        return None;
    }
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        _ => return None,
    }
    if crate::container::sky_for_read(path) != path {
        return None;
    }
    let near = nearby_names(path);
    Some(if near.is_empty() {
        format!("Can't find {}. Check the name", shown(path))
    } else {
        format!(
            "Can't find {}. Check the name (similar names here: {})",
            shown(path),
            near.join(", ")
        )
    })
}

/// Names in `path`'s folder that are close to its file name (edit distance 1 or 2, or 1
/// for very short names), sorted, at most [`NEARBY_SHOWN_MAX`]. Reads at most
/// [`NEARBY_SCAN_MAX`] entries; hidden names are skipped.
fn nearby_names(path: &Path) -> Vec<String> {
    let Some(want) = path.file_name().and_then(|n| n.to_str()) else {
        return Vec::new();
    };
    if want.len() > NAME_CMP_MAX {
        return Vec::new();
    }
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => std::path::PathBuf::from("."),
    };
    let Ok(rd) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let limit = if want.chars().count() <= 4 { 1 } else { 2 };
    let mut hits: Vec<(usize, String)> = Vec::new();
    for entry in rd.take(NEARBY_SCAN_MAX).flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.starts_with('.') || name.len() > NAME_CMP_MAX || name == want {
            continue;
        }
        let d = edit_distance(want, name);
        if d <= limit {
            hits.push((d, name.to_string()));
        }
    }
    hits.sort();
    hits.into_iter()
        .take(NEARBY_SHOWN_MAX)
        .map(|(_, n)| crate::shown::name(&n))
        .collect()
}

/// Levenshtein distance over chars. Callers bound both lengths by [`NAME_CMP_MAX`].
fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0usize; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        cur[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let sub = prev[j] + usize::from(ca != cb);
            cur[j + 1] = sub.min(prev[j + 1] + 1).min(cur[j] + 1);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

/// The message and "What you can try" lines for a folder given where a Sigil Archive
/// file is expected. A Codex (`name.sigil/` with its manifest) points to `sigil detect`;
/// any other folder to `sigil inscribe` (make a Tome) and `sigil gather` (rebuild from
/// pieces or mana). `None` when `path` is not a folder.
pub fn folder(path: &Path) -> Option<(String, Vec<String>)> {
    if !path.is_dir() {
        return None;
    }
    if crate::shared::is_shared_codex(path) {
        return Some((
            format!(
                "{} is a folder, not a file. This folder is a shared-file vault. List its versions with: sigil vault versions {}",
                shown(path),
                word(path)
            ),
            Vec::new(),
        ));
    }
    if crate::container::is_container(path) {
        return Some((
            format!(
                "{} is a folder, not a file. This folder is a Codex. Check it with: sigil detect {}",
                shown(path),
                word(path)
            ),
            Vec::new(),
        ));
    }
    Some((
        format!(
            "{} is a folder, not a file; this command reads a Sigil file (.sg1)",
            shown(path)
        ),
        vec![
            format!(
                "To wrap the folder into a Sigil file (a Tome): sigil inscribe {}",
                word(path)
            ),
            format!(
                "If it holds .sgp pieces or Channel mana, rebuild from them: sigil gather {} -o <rebuilt.sg1>",
                word(path)
            ),
        ],
    ))
}

/// What an input is, from its file type and length alone.
///
/// A folder is decided by file type and wins over length. A directory's reported
/// length is not a file size: it is 0 on btrfs, about 40 on tmpfs and usually 4096
/// on ext4. Classifying by length first would call a btrfs directory empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputKind {
    /// A directory, whatever length the filesystem reports.
    Folder,
    /// A regular file of 0 bytes.
    Empty,
    /// A regular file of 1 to [`MAGIC_LEN`] bytes.
    TooShort,
    /// Not a folder and not a too-short regular file.
    Other,
}

/// Classify an input from file type and length. `is_dir` wins over `len`.
pub fn classify_input(is_dir: bool, is_file: bool, len: u64) -> InputKind {
    if is_dir {
        return InputKind::Folder;
    }
    if is_file && len == 0 {
        return InputKind::Empty;
    }
    if is_file && len <= MAGIC_LEN {
        return InputKind::TooShort;
    }
    InputKind::Other
}

/// [`classify_input`] for metadata already read from disk.
pub fn class_of(meta: &fs::Metadata) -> InputKind {
    classify_input(meta.is_dir(), meta.is_file(), meta.len())
}

/// "{name} is empty, so it is not a Sigil file." or "{name} is too short to be a
/// Sigil file." when `path` is a regular file of at most [`MAGIC_LEN`] bytes.
/// `None` when the path is missing, a folder, or longer (a longer empty-looking
/// file may still be a wiped archive; that is not decided here). A folder is
/// recognized by file type, before its length is considered.
pub fn too_short(path: &Path) -> Option<String> {
    if path.as_os_str().is_empty() || path.as_os_str() == "-" {
        return None;
    }
    let meta = fs::metadata(path).ok()?;
    match class_of(&meta) {
        InputKind::Empty => Some(format!(
            "{} is empty, so it is not a Sigil file.",
            shown(path)
        )),
        InputKind::TooShort => Some(format!("{} is too short to be a Sigil file.", shown(path))),
        InputKind::Folder | InputKind::Other => None,
    }
}

/// "{name} is not a regular file" when `path` exists and, following a symlink, is
/// neither a regular file nor a folder: a named pipe (FIFO), a socket, or a device
/// such as `/dev/null`. Uses the file type only and never opens `path`, so a pipe
/// with no writer cannot block the check. `None` when the path is missing, a folder,
/// a regular file (including a `/proc` file), `-`, or cannot be checked.
pub fn not_regular(path: &Path) -> Option<String> {
    if path.as_os_str().is_empty() || path.as_os_str() == "-" {
        return None;
    }
    let meta = fs::metadata(path).ok()?;
    if meta.is_dir() || meta.is_file() {
        return None;
    }
    Some(format!("{} is not a regular file", shown(path)))
}

/// "{name} is a named pipe or socket, which cannot be sealed as a file" when `path`
/// exists and, following a symlink, is a FIFO or a socket. Device nodes such as
/// `/dev/null` are not included: sealing one is allowed today. Uses the file type
/// only and never opens `path`, so a pipe with no writer cannot block the check.
#[cfg(unix)]
pub fn pipe_or_socket(path: &Path) -> Option<String> {
    use std::os::unix::fs::FileTypeExt;
    if path.as_os_str().is_empty() || path.as_os_str() == "-" {
        return None;
    }
    let kind = fs::metadata(path).ok()?.file_type();
    if kind.is_fifo() || kind.is_socket() {
        return Some(format!(
            "{} is a named pipe or socket, which cannot be sealed as a file",
            shown(path)
        ));
    }
    None
}

/// Four-byte magics of a Sigil key or identity file (plain, public, passphrase-
/// protected, or passkey-wrapped). Peeked only; the file is not unlocked.
const IDENTITY_MAGICS: [[u8; 4]; 4] = [
    crate::keys::ID_MAGIC,
    crate::keys::PUB_MAGIC,
    crate::passid::SGKP_MAGIC,
    crate::passkey::SGKW_MAGIC,
];

/// "{name} is a key/identity file, not a Sigil Archive." plus one short pointer,
/// when the file starts with an identity magic. `None` when the path cannot be
/// peeked or is some other kind of file. Never follows a symlink to a new target
/// beyond opening the given path; reads at most 4 bytes.
pub fn identity_as_archive(path: &Path) -> Option<String> {
    if path.as_os_str().is_empty() || path.as_os_str() == "-" {
        return None;
    }
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let mut mag = [0u8; 4];
    let n = fs::File::open(path).ok()?.read(&mut mag).ok()?;
    if n < 4 {
        return None;
    }
    if !IDENTITY_MAGICS.contains(&mag) {
        return None;
    }
    let name = shown(path);
    let use_it = word(path);
    let pointer = if mag == crate::keys::PUB_MAGIC {
        format!("Use --to {use_it} when you seal a file to it.")
    } else {
        format!("Use --identity {use_it} when you open a file sealed to it.")
    };
    Some(format!(
        "{name} is a key/identity file, not a Sigil Archive. {pointer}"
    ))
}

/// "X is not a Sigil Archive (.sg1). To wrap it: sigil inscribe X" when `path` is a
/// regular file with no Sigil marker anywhere in its first and last [`PROBE_BYTES`]
/// bytes, a name that does not end like a file Sigil writes (`.sg1`, `.sga`, …), and
/// real content there: a file whose probed bytes are all one value (zero-filled, as a
/// wiped or failed disk leaves an archive) is damage, not a different kind of file.
///
/// Only call this after the normal read (with its header, Keystone, trailer and Ember
/// recovery) has already failed: it rewords that failure and never replaces it. Any
/// read error, any marker, uniform bytes, or a Sigil-style name gives `None` (keep the
/// original error).
pub fn not_a_sigil(path: &Path) -> Option<String> {
    let lower = path.file_name()?.to_string_lossy().to_ascii_lowercase();
    if SIGIL_ENDINGS.iter().any(|e| lower.ends_with(e)) {
        return None;
    }
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let (marker, uniform) = probe_bounded(path, meta.len()).ok()?;
    if marker || uniform {
        return None;
    }
    Some(format!(
        "{} is not a Sigil file (.sg1). To wrap it: sigil inscribe {}",
        shown(path),
        word(path)
    ))
}

/// Probe the first and last [`PROBE_BYTES`] bytes of the file: (a 4-byte Sigil marker
/// is there, `SG` plus two capital letters or `SIGG` / `ATLS`; every probed byte has the
/// same value, or there are none).
fn probe_bounded(path: &Path, len: u64) -> std::io::Result<(bool, bool)> {
    let mut f = fs::File::open(path)?;
    let mut head = Vec::new();
    (&mut f).take(PROBE_BYTES).read_to_end(&mut head)?;
    let mut tail = Vec::new();
    if len > PROBE_BYTES {
        // Overlap by 3 bytes so a marker split across the two windows is still seen.
        let start = len
            .saturating_sub(PROBE_BYTES)
            .max(PROBE_BYTES.saturating_sub(3));
        f.seek(SeekFrom::Start(start))?;
        f.take(PROBE_BYTES + 3).read_to_end(&mut tail)?;
    }
    let marker = has_marker(&head) || has_marker(&tail);
    let first = head.first().copied();
    let uniform = head.iter().chain(tail.iter()).all(|&b| Some(b) == first);
    Ok((marker, uniform))
}

fn has_marker(buf: &[u8]) -> bool {
    buf.windows(4).any(|w| {
        (w[0] == b'S' && w[1] == b'G' && w[2].is_ascii_uppercase() && w[3].is_ascii_uppercase())
            || w == b"SIGG"
            || w == b"ATLS"
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> crate::test_tmp::Scratch {
        crate::test_tmp::scratch(tag)
    }

    #[test]
    fn edit_distance_basics() {
        assert_eq!(edit_distance("phot.jpg", "photo.jpg"), 1);
        assert_eq!(edit_distance("abc", "abc"), 0);
        assert_eq!(edit_distance("", "ab"), 2);
        assert_eq!(edit_distance("kitten", "sitting"), 3);
    }

    #[test]
    fn missing_names_the_file_and_similar_names_bounded() {
        let d = scratch("missing");
        for n in [
            "photo.jpg",
            "photos.jpg",
            "phot.png",
            "photo2.jpg",
            "zzz.txt",
        ] {
            fs::write(d.join(n), b"x").unwrap();
        }
        let m = missing(&d.join("phot.jpg")).unwrap();
        assert!(m.starts_with("Can't find "), "{m}");
        assert!(m.contains("phot.jpg. Check the name"), "{m}");
        assert!(m.contains("photo.jpg") && !m.contains("zzz.txt"), "{m}");
        let listed = m.rsplit(": ").next().unwrap().trim_end_matches(')');
        assert!(listed.split(", ").count() <= NEARBY_SHOWN_MAX, "{m}");
        assert!(missing(&d.join("photo.jpg")).is_none());
        let none = missing(&d.join("qqqqqqqq.bin")).unwrap();
        assert!(!none.contains("similar"), "{none}");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn missing_scan_stops_at_the_count_limit() {
        let d = scratch("many");
        for i in 0..(NEARBY_SCAN_MAX + 50) {
            fs::write(d.join(format!("f{i:05}.bin")), b"").unwrap();
        }
        let m = missing(&d.join("f00001.bix")).unwrap();
        assert!(m.starts_with("Can't find "), "{m}");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn missing_skips_a_codex_short_name_and_dangling_links() {
        let d = scratch("codex");
        let c = d.join("sky.sigil");
        crate::container::ensure(&c, "constellation", "sky").unwrap();
        assert!(missing(&d.join("sky")).is_none());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(d.join("gone"), d.join("link")).unwrap();
            assert!(missing(&d.join("link")).is_none());
        }
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn folder_messages() {
        let d = scratch("folder");
        assert!(folder(&d.join("nope")).is_none());
        let plain = d.join("album");
        fs::create_dir_all(&plain).unwrap();
        let (m, hints) = folder(&plain).unwrap();
        assert!(m.contains("is a folder, not a file"), "{m}");
        assert!(
            hints.iter().any(|h| h.contains("sigil inscribe")),
            "{hints:?}"
        );
        let c = d.join("essay.txt.sigil");
        crate::container::ensure(&c, "vault", "essay.txt").unwrap();
        let (m, _) = folder(&c).unwrap();
        assert!(
            m.contains("This folder is a Codex. Check it with: sigil detect "),
            "{m}"
        );
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn not_a_sigil_only_without_markers_and_sigil_names() {
        let d = scratch("notsigil");
        let jpg = d.join("photo.jpg");
        fs::write(&jpg, b"\xff\xd8\xff\xe0 plain picture bytes").unwrap();
        let m = not_a_sigil(&jpg).unwrap();
        assert!(m.contains("is not a Sigil file (.sg1). To wrap it: sigil inscribe "));
        // A Sigil-style name is never called "not a Sigil", whatever it holds.
        let sg1 = d.join("wiped.sg1");
        fs::write(&sg1, vec![0u8; 4096]).unwrap();
        assert!(not_a_sigil(&sg1).is_none());
        // A marker in the first or the last window keeps the original error.
        let mut big = vec![0u8; (PROBE_BYTES as usize) * 3];
        let n = big.len();
        big[n - 10..n - 6].copy_from_slice(b"SGEM");
        let tail = d.join("tail.bin");
        fs::write(&tail, &big).unwrap();
        assert!(not_a_sigil(&tail).is_none());
        let mut head = vec![0u8; 8192];
        head[100..104].copy_from_slice(b"SGIL");
        let headf = d.join("head.bin");
        fs::write(&headf, &head).unwrap();
        assert!(not_a_sigil(&headf).is_none());
        // A marker only in the unread middle of a big file is not looked for (bounded).
        let mut mid: Vec<u8> = (0..(PROBE_BYTES as usize) * 3)
            .map(|i| (i % 251) as u8)
            .collect();
        let at = PROBE_BYTES as usize + 1000;
        mid[at..at + 4].copy_from_slice(b"SGIL");
        let midf = d.join("mid.bin");
        fs::write(&midf, &mid).unwrap();
        assert!(not_a_sigil(&midf).is_some());
        // Zero-filled (or one repeated byte, or empty) is damage, not another kind of file.
        for (n, body) in [
            ("zeros.jpg", vec![0u8; 5000]),
            ("ones.jpg", vec![0xffu8; 5000]),
            ("empty.jpg", Vec::new()),
        ] {
            fs::write(d.join(n), &body).unwrap();
            assert!(not_a_sigil(&d.join(n)).is_none(), "{n}");
        }
        assert!(not_a_sigil(&d).is_none());
        assert!(not_a_sigil(&d.join("gone.jpg")).is_none());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_real_seal_renamed_is_never_called_not_a_sigil() {
        let d = scratch("real");
        let sealed =
            crate::seal(b"hello there", crate::Mode::Reflection, None, "h", false).unwrap();
        let mut wiped = sealed.clone();
        wiped[..64].fill(0);
        let p = d.join("renamed.jpg");
        fs::write(&p, &wiped).unwrap();
        assert!(not_a_sigil(&p).is_none());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn empty_and_tiny_files_are_too_short() {
        let d = scratch("short");
        fs::write(d.join("empty"), b"").unwrap();
        let m = too_short(&d.join("empty")).unwrap();
        assert!(m.contains("is empty, so it is not a Sigil file."), "{m}");
        fs::write(d.join("one"), b"x").unwrap();
        let m = too_short(&d.join("one")).unwrap();
        assert!(m.contains("is too short to be a Sigil file."), "{m}");
        fs::write(d.join("four"), b"SGIL").unwrap();
        let m = too_short(&d.join("four")).unwrap();
        assert!(m.contains("is too short to be a Sigil file."), "{m}");
        fs::write(d.join("five"), b"SGIL!").unwrap();
        assert!(too_short(&d.join("five")).is_none());
        assert!(too_short(&d).is_none());
        assert!(too_short(&d.join("gone")).is_none());
        fs::remove_dir_all(&d).unwrap();
    }

    /// File type decides a folder, including a length of 0 (what btrfs reports for a
    /// directory). This does not stat a directory of each size: `classify_input` is
    /// given the length directly, and one real directory checks that `class_of`
    /// agrees for whatever length this filesystem reports.
    #[test]
    fn a_folder_is_a_folder_at_every_reported_length() {
        use super::InputKind::{Empty, Folder, Other, TooShort};
        for len in [0u64, 40, 4096, 1] {
            assert_eq!(classify_input(true, false, len), Folder, "dir len {len}");
        }
        assert_eq!(classify_input(false, true, 0), Empty);
        assert_eq!(classify_input(false, true, 1), TooShort);
        assert_eq!(classify_input(false, true, MAGIC_LEN), TooShort);
        assert_eq!(classify_input(false, true, MAGIC_LEN + 1), Other);
        let d = scratch("kind");
        let meta = fs::metadata(&d).unwrap();
        assert_eq!(class_of(&meta), Folder, "len {}", meta.len());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn identity_magics_are_named_as_a_key_file() {
        let d = scratch("id");
        for (name, mag, needle) in [
            ("me.sgk", crate::keys::ID_MAGIC, "--identity"),
            ("me.pub", crate::keys::PUB_MAGIC, "--to"),
            ("me.sgkp", crate::passid::SGKP_MAGIC, "--identity"),
            ("me.sgkw", crate::passkey::SGKW_MAGIC, "--identity"),
        ] {
            let mut b = mag.to_vec();
            b.extend_from_slice(&[1, 0, 0, 0]);
            fs::write(d.join(name), &b).unwrap();
            let m = identity_as_archive(&d.join(name)).unwrap();
            assert!(
                m.contains("is a key/identity file, not a Sigil Archive"),
                "{m}"
            );
            assert!(m.contains(needle), "{name}: {m}");
            assert!(!m.contains("Keystone"), "{m}");
            assert!(!m.contains(FILL_BUFFER), "{m}");
        }
        fs::write(d.join("plain.bin"), b"hello world").unwrap();
        assert!(identity_as_archive(&d.join("plain.bin")).is_none());
        fs::write(d.join("empty"), b"").unwrap();
        assert!(identity_as_archive(&d.join("empty")).is_none());
        fs::remove_dir_all(&d).unwrap();
    }
}
