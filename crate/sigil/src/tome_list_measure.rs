//! Tome folder-list damage measurement (ROADMAP step 3): how much damage to a Tome's
//! folder list loses which files, for each Tome layout, and that every outcome fails
//! closed (a file is either restored with its exact bytes or not written at all).
//!
//! Reproduce the full table (fixed seeds; the same numbers on every run):
//! `cargo test --release -p sigil --lib tome_list_damage_table -- --ignored --nocapture`.
//! `SIGIL_TL_TRIALS` overrides the trials per row (default 10). The smaller test
//! [`tome_list_damage_claims`] runs with the normal test suite and checks the claims
//! that `docs/TOME-LIST-DAMAGE.md` makes.
//!
//! Each damaged copy goes through what a person would run, in order: `unseal` (exact
//! tree, or refused with nothing written), then `mend` and `unseal` of the mended copy,
//! then `unseal --salvage`. Every file a step writes is compared with the source tree.

use crate::folder::TreeOpts;
use crate::salvage::{Outcome, SalvageOpts};
use crate::*;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn xorshift(seed: u64) -> impl FnMut() -> u64 {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    }
}

/// A fresh empty folder under the system temp folder (unique per call, so tests that
/// run at the same time never share one).
fn scratch(tag: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("sigil-tl-{tag}-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The measured folder: 48 files, 200 B to 20 KB each (half text, half incompressible),
/// modified times fixed so the sealed bytes are the same on every run. Long names
/// (about 70 bytes, 3 levels of folders) by default; `short` gives names of at most 16
/// bytes, which a member's own header keeps whole.
fn make_tree(root: &Path, short: bool) -> BTreeMap<String, Vec<u8>> {
    let mut r = xorshift(0x7031);
    let mut want = BTreeMap::new();
    for i in 0..48usize {
        let ext = if i % 2 == 0 { "txt" } else { "bin" };
        let rel = if short {
            format!("d{}/f{i:04}.{ext}", i % 4)
        } else {
            format!(
                "projects/area-{:02}/level-{:02}-notes-and-drafts/document-{i:04}-final-version.{ext}",
                i % 4,
                i % 3
            )
        };
        let len = 200 + (r() as usize % 20_000);
        let body: Vec<u8> = if i % 2 == 0 {
            format!("document {i} line of ordinary text\n")
                .bytes()
                .cycle()
                .take(len)
                .collect()
        } else {
            (0..len).map(|_| r() as u8).collect()
        };
        let p = root.join(&rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, &body).unwrap();
        let f = std::fs::File::options().write(true).open(&p).unwrap();
        f.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_790_000_000))
            .unwrap();
        want.insert(rel, body);
    }
    want
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Layout {
    /// `seal --old-tome-layout`: list in the clear, no repair data for it (v1).
    PlainV1,
    /// v1 with names of at most 16 bytes.
    PlainV1Short,
    /// Default plain Tome: list inside the repair-protected body (v4).
    ProtectedV4,
    /// v4 with a body larger than one chunk (`--chunk 65536`): a chunked body.
    ProtectedV4Chunked,
    /// Warded Tome (key: an identity): list inside the encrypted body (v5).
    WardedV5,
}

impl Layout {
    fn label(self) -> &'static str {
        match self {
            Layout::PlainV1 => "plain v1 (--old-tome-layout)",
            Layout::PlainV1Short => "plain v1, names <= 16 bytes",
            Layout::ProtectedV4 => "plain v4 (default)",
            Layout::ProtectedV4Chunked => "plain v4, chunked body (--chunk 65536)",
            Layout::WardedV5 => "Warded v5 (--to KEY)",
        }
    }
}

struct Sealed {
    raw: Vec<u8>,
    /// File byte offsets that hold the folder list (see [`list_region`]).
    region: Vec<usize>,
    files: usize,
}

fn seal(layout: Layout, src: &Path, at: &Path, id: &Identity) -> Sealed {
    crate::set_test_random_seed(Some(0x5eed_0003));
    let rcpt = [id.public()];
    let r = match layout {
        Layout::PlainV1 | Layout::PlainV1Short => crate::folder::inscribe_dir_old_layout(
            src,
            at,
            Mode::Reflection,
            None,
            "",
            &[],
            crate::work::DEFAULT_CHUNK,
            &[],
            &[],
            false,
            TreeOpts::default(),
        ),
        Layout::ProtectedV4 | Layout::ProtectedV4Chunked | Layout::WardedV5 => {
            let chunk = if layout == Layout::ProtectedV4Chunked {
                65_536
            } else {
                crate::work::DEFAULT_CHUNK
            };
            let rc: &[PublicIdentity] = if layout == Layout::WardedV5 {
                &rcpt
            } else {
                &[]
            };
            crate::folder::inscribe_dir_to(src, at, Mode::Reflection, None, "", &[], chunk, &[], rc)
        }
    };
    crate::set_test_random_seed(None);
    let (files, _) = r.unwrap();
    let raw = std::fs::read(at).unwrap();
    let region = list_region(layout, at, &raw);
    Sealed {
        raw,
        region,
        files: files as usize,
    }
}

/// Where the folder list is on disk.
///
/// * v1: exactly the list bytes: the 9-byte head (`SGDR`, version, count) and every
///   member head (`name_len | name | star_len`) between the member stars.
/// * v4 / v5: the list is part of the body's payload (deflated with the member data when
///   that is smaller, then folded or encrypted), which is spread over the body's data
///   shards with Reed–Solomon parity. The list starts at the front of the payload, so the
///   region is the payload bytes of the first data shard of the body's first star.
fn list_region(layout: Layout, at: &Path, raw: &[u8]) -> Vec<usize> {
    if matches!(layout, Layout::PlainV1 | Layout::PlainV1Short) {
        let locs = crate::folder::member_locs(at).unwrap();
        let mut out: Vec<usize> = (0..9).collect();
        let mut prev = 9usize;
        for (_, off, len) in locs {
            out.extend(prev..off as usize);
            prev = (off + len) as usize;
        }
        assert_eq!(prev, raw.len());
        return out;
    }
    let star = 17 + find(&raw[17..], b"SGIL").unwrap();
    let (h, _, _) = crate::header::locate_header(&raw[star..]).unwrap();
    let mut embers = Vec::new();
    let mut i = star + 160;
    while embers.len() < h.n as usize {
        let j = i + find(&raw[i..], b"SGEM").unwrap();
        embers.push(j);
        i = j + 4;
    }
    let stride = embers[1] - embers[0];
    assert!(embers.windows(2).all(|w| w[1] - w[0] == stride));
    // An Ember (and Vow) prefix, then the shard, then its CRC32.
    let start = embers[1] - 4 - h.shard_len as usize;
    assert!(start > embers[0]);
    (start..start + h.shard_len as usize).collect()
}

fn find(hay: &[u8], pat: &[u8]) -> Option<usize> {
    hay.windows(pat.len()).position(|w| w == pat)
}

#[derive(Clone, Copy, Debug)]
enum Dmg {
    /// Flip this many random bits, each in a random byte of the list region.
    Flips(usize),
    /// Zero this many bytes in a row, starting at a random byte of the list region
    /// (a bad sector: the run continues past the list into whatever follows).
    Run(usize),
    /// Keep only this fraction (per mille) of the file.
    Cut(u32),
}

impl Dmg {
    fn label(self) -> String {
        match self {
            Dmg::Flips(n) => format!("{n} bit flips"),
            Dmg::Run(n) => format!("{n} B zero run"),
            Dmg::Cut(pm) => format!("cut to {}%", pm as f64 / 10.0),
        }
    }
}

fn damage(s: &Sealed, d: Dmg, seed: u64) -> Vec<u8> {
    let mut r = xorshift(seed ^ 0xd00d);
    let mut t = s.raw.clone();
    match d {
        Dmg::Flips(n) => {
            for _ in 0..n {
                let at = s.region[r() as usize % s.region.len()];
                t[at] ^= 1 << (r() % 8);
            }
        }
        Dmg::Run(n) => {
            let at = s.region[r() as usize % s.region.len()];
            let end = (at + n).min(t.len());
            t[at..end].fill(0);
        }
        Dmg::Cut(pm) => t.truncate(s.raw.len() * pm as usize / 1000),
    }
    t
}

/// How a damaged copy came out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Got {
    /// `unseal` restored the exact tree.
    Opened,
    /// `unseal` refused; `mend` repaired it and the mended copy restored the exact tree.
    Mended,
    /// Both refused; `unseal --salvage` saved this many files with their exact bytes
    /// (`named` of them under their own names).
    Salvaged { saved: usize, named: usize },
    /// `unseal` (or `unseal` after `mend`) exited 0 with every file's bytes right but
    /// `renamed` files under a damaged name: the documented limit of the plain v1 list.
    WrongName { renamed: usize },
}

/// Every file under `dir` as (path relative to `dir`, bytes).
fn tree(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else {
                let rel = p
                    .strip_prefix(dir)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, std::fs::read(&p).unwrap());
            }
        }
    }
    out
}

/// Names that differ between two trees (missing, extra, or different bytes).
fn tree_diff(got: &BTreeMap<String, Vec<u8>>, want: &BTreeMap<String, Vec<u8>>) -> String {
    let mut s = String::new();
    for (k, v) in want {
        match got.get(k) {
            None => s.push_str(&format!("missing {k}; ")),
            Some(g) if g != v => {
                s.push_str(&format!("different {k} ({} vs {} B); ", g.len(), v.len()))
            }
            _ => {}
        }
    }
    for k in got.keys().filter(|k| !want.contains_key(*k)) {
        s.push_str(&format!("extra {k}; "));
    }
    s
}

/// A tree restored with exit 0 that is not the source tree. Allowed only where the
/// layout cannot check names (`names_unchecked`: a plain v1 Tome with names longer than
/// the 16 bytes a member header keeps), and only as renamed files: every file's bytes
/// must still be exactly one source file's bytes, none missing, none extra.
fn wrong_names(
    got: &BTreeMap<String, Vec<u8>>,
    want: &BTreeMap<String, Vec<u8>>,
    names_unchecked: bool,
) -> Got {
    assert!(
        names_unchecked,
        "exit 0 with a different tree: {}",
        tree_diff(got, want)
    );
    let mut a: Vec<&Vec<u8>> = got.values().collect();
    let mut b: Vec<&Vec<u8>> = want.values().collect();
    a.sort();
    b.sort();
    assert!(
        a == b,
        "exit 0 with different file bytes: {}",
        tree_diff(got, want)
    );
    let renamed = want.keys().filter(|k| !got.contains_key(*k)).count();
    Got::WrongName { renamed }
}

fn gone(p: &Path, what: &str) {
    assert!(!p.exists(), "{what} refused but left {}", p.display());
}

/// Run one damaged copy through unseal, mend + unseal, and salvage; panic on any wrong
/// byte or on output left behind by a refusal.
fn run(
    dir: &Path,
    bad: &[u8],
    want: &BTreeMap<String, Vec<u8>>,
    keyed: bool,
    names_unchecked: bool,
    id: &Identity,
) -> Got {
    let f = dir.join("bad.sg1");
    let out = dir.join("out");
    let _ = std::fs::remove_dir_all(dir.join("out"));
    let _ = std::fs::remove_dir_all(dir.join("out2"));
    let _ = std::fs::remove_dir_all(dir.join("salv"));
    let _ = std::fs::remove_file(dir.join("mended.sg1"));
    let _ = std::fs::remove_file(dir.join("salv.salvage-report.txt"));
    std::fs::write(&f, bad).unwrap();
    let ids: &[Identity] = if keyed { std::slice::from_ref(id) } else { &[] };
    let unseal = |from: &Path, to: &Path| {
        crate::folder::unseal_dir_only_keys_opts(
            from,
            to,
            None,
            &[],
            &[],
            &[],
            ids,
            crate::details::RestoreOpts::default(),
        )
    };
    match unseal(&f, &out) {
        Ok(_) => {
            let got = tree(&out);
            if got == *want {
                return Got::Opened;
            }
            return wrong_names(&got, want, names_unchecked);
        }
        Err(_) => gone(&out, "unseal"),
    }
    let m = dir.join("mended.sg1");
    let mended = if crate::folder::is_sealed_dir_pack(&f) {
        crate::folder::mend_sealed_dir(&f, &m, true)
    } else if crate::folder::is_plain_dir_pack(&f) {
        crate::folder::mend_plain_dir(&f, &m, true)
    } else {
        Err(Error::Msg("not recognised as a Tome".into()))
    };
    match mended {
        Ok(_) => {
            let out2 = dir.join("out2");
            match unseal(&m, &out2) {
                Ok(_) => {
                    let got = tree(&out2);
                    if got == *want {
                        return Got::Mended;
                    }
                    return wrong_names(&got, want, names_unchecked);
                }
                Err(_) => gone(&out2, "unseal of mended copy"),
            }
        }
        Err(_) => gone(&m, "mend"),
    }
    let dest = dir.join("salv");
    let opts = SalvageOpts {
        pass: None,
        companions: &[],
        identities: ids,
        wards: &[],
        max_secs: Some(60),
    };
    let rep = match crate::salvage::salvage_tome(&f, &dest, &opts) {
        Ok(r) => r,
        Err(_) => {
            gone(&dest, "salvage");
            return Got::Salvaged { saved: 0, named: 0 };
        }
    };
    assert!(
        rep.stopped.is_none(),
        "salvage hit a limit: {:?}",
        rep.stopped
    );
    let got = tree(&dest);
    let contents: std::collections::BTreeSet<&Vec<u8>> = want.values().collect();
    let mut named = 0;
    for o in &rep.outcomes {
        match o {
            Outcome::Restored { path } => {
                assert_eq!(
                    got.get(path),
                    want.get(path),
                    "salvage restored {path} wrong"
                );
                named += 1;
            }
            Outcome::Renamed { path, .. } => {
                assert!(
                    contents.contains(got.get(path).unwrap()),
                    "salvage renamed {path} wrong"
                );
            }
            Outcome::Lost { .. } => {}
        }
    }
    let saved = rep.restored() + rep.renamed();
    // Nothing else is written into the output folder.
    assert_eq!(got.len(), saved, "salvage wrote files it did not report");
    assert_eq!(rep.exit_code() == 0, saved == want.len() && named == saved);
    Got::Salvaged { saved, named }
}

#[derive(Default, Clone, Debug, PartialEq, Eq)]
struct Row {
    trials: usize,
    opened: usize,
    mended: usize,
    /// Copies salvage saved some but not all files of.
    partial: usize,
    /// Copies salvage saved every file of (under any name).
    salvaged_all: usize,
    /// Copies nothing was saved from.
    refused: usize,
    /// Files saved by salvage, summed over the copies that reached salvage.
    files_saved: usize,
    /// Of those, saved under their own names.
    files_named: usize,
    /// Copies that exited 0 with some files under a damaged name (plain v1 only).
    wrong_name: usize,
}

impl Row {
    fn add(&mut self, g: Got, total: usize) {
        self.trials += 1;
        match g {
            Got::Opened => self.opened += 1,
            Got::Mended => self.mended += 1,
            Got::WrongName { .. } => self.wrong_name += 1,
            Got::Salvaged { saved, named } => {
                self.files_saved += saved;
                self.files_named += named;
                if saved == 0 {
                    self.refused += 1;
                } else if saved == total {
                    self.salvaged_all += 1;
                } else {
                    self.partial += 1;
                }
            }
        }
    }
}

fn measure(layout: Layout, cases: &[Dmg], trials: usize) -> (Sealed, Vec<(Dmg, Row)>) {
    let tag = format!("{layout:?}").to_lowercase();
    let d = scratch(&tag);
    let src = d.join("src");
    let want = make_tree(&src, layout == Layout::PlainV1Short);
    crate::set_test_random_seed(Some(0x1d));
    let id = Identity::generate().unwrap();
    crate::set_test_random_seed(None);
    let s = seal(layout, &src, &d.join("t.sg1"), &id);
    assert_eq!(s.files, want.len());
    let keyed = layout == Layout::WardedV5;
    let unchecked = layout == Layout::PlainV1;
    assert_eq!(run(&d, &s.raw, &want, keyed, unchecked, &id), Got::Opened);
    let mut rows = Vec::new();
    for &c in cases {
        let mut row = Row::default();
        let n = if matches!(c, Dmg::Cut(_)) { 1 } else { trials };
        for t in 0..n {
            let bad = damage(&s, c, t as u64 * 7919 + 1);
            row.add(run(&d, &bad, &want, keyed, unchecked, &id), want.len());
        }
        rows.push((c, row));
    }
    let _ = std::fs::remove_dir_all(&d);
    (s, rows)
}

const LAYOUTS: [Layout; 5] = [
    Layout::PlainV1,
    Layout::PlainV1Short,
    Layout::ProtectedV4,
    Layout::ProtectedV4Chunked,
    Layout::WardedV5,
];

#[test]
#[ignore]
fn tome_list_damage_table() {
    let trials: usize = std::env::var("SIGIL_TL_TRIALS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(10);
    let cases = [
        Dmg::Flips(1),
        Dmg::Flips(4),
        Dmg::Flips(16),
        Dmg::Flips(64),
        Dmg::Flips(256),
        Dmg::Flips(1024),
        Dmg::Run(16),
        Dmg::Run(256),
        Dmg::Run(4096),
        Dmg::Run(32_768),
        Dmg::Run(131_072),
        Dmg::Run(262_144),
        Dmg::Cut(990),
        Dmg::Cut(900),
        Dmg::Cut(750),
        Dmg::Cut(500),
        Dmg::Cut(250),
    ];
    println!("layout|file bytes|list region bytes|damage|copies|opened|mended|salvage saved all|salvage saved some|nothing saved|files saved (named)|exit 0, damaged name");
    for layout in LAYOUTS {
        let (s, rows) = measure(layout, &cases, trials);
        for (c, r) in rows {
            println!(
                "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{} ({}) of {}|{}",
                layout.label(),
                s.raw.len(),
                s.region.len(),
                c.label(),
                r.trials,
                r.opened,
                r.mended,
                r.salvaged_all,
                r.partial,
                r.refused,
                r.files_saved,
                r.files_named,
                r.trials.saturating_sub(r.opened + r.mended + r.wrong_name) * s.files,
                r.wrong_name,
            );
        }
    }
}

fn row(rows: &[(Dmg, Row)], i: usize) -> Row {
    rows[i].1.clone()
}

/// The claims `docs/TOME-LIST-DAMAGE.md` makes, on the same folder, seeds and damage as
/// the table (10 copies per row).
#[test]
fn tome_list_damage_claims() {
    let r = |trials, opened, mended, salvaged_all, partial, refused, saved, named, wrong| Row {
        trials,
        opened,
        mended,
        partial,
        salvaged_all,
        refused,
        files_saved: saved,
        files_named: named,
        wrong_name: wrong,
    };
    // Plain v1, long names: one flipped bit in the list. unseal and mend refuse 9 of 10
    // copies; salvage saves every file but cannot confirm any long name. One copy keeps
    // its first 16 bytes and its order: exit 0 with one file under a damaged name.
    let (_, rows) = measure(Layout::PlainV1, &[Dmg::Flips(1)], 10);
    assert_eq!(row(&rows, 0), r(10, 0, 0, 9, 0, 0, 432, 0, 1));
    // Plain v1, names of at most 16 bytes: the member headers confirm most names.
    let (_, rows) = measure(Layout::PlainV1Short, &[Dmg::Flips(1)], 10);
    assert_eq!(row(&rows, 0), r(10, 0, 0, 9, 1, 0, 479, 470, 0));
    // Plain v4 (default) and Warded v5: the list is inside the repair-protected body.
    for layout in [Layout::ProtectedV4, Layout::WardedV5] {
        let (_, rows) = measure(
            layout,
            &[Dmg::Flips(1024), Dmg::Run(32_768), Dmg::Run(131_072)],
            10,
        );
        assert_eq!(row(&rows, 0), r(10, 10, 0, 0, 0, 0, 0, 0, 0), "{layout:?}");
        assert_eq!(row(&rows, 1), r(10, 10, 0, 0, 0, 0, 0, 0, 0), "{layout:?}");
        assert_eq!(row(&rows, 2), r(10, 0, 0, 0, 0, 10, 0, 0, 0), "{layout:?}");
    }
    // Chunked body: a run that wipes the first chunk loses every file, even though the
    // later chunks are intact; a cut keeps the files stored in the chunks before it.
    let (_, rows) = measure(
        Layout::ProtectedV4Chunked,
        &[Dmg::Run(4096), Dmg::Run(32_768), Dmg::Cut(500)],
        10,
    );
    assert_eq!(row(&rows, 0), r(10, 10, 0, 0, 0, 0, 0, 0, 0));
    assert_eq!(row(&rows, 1), r(10, 0, 0, 0, 0, 10, 0, 0, 0));
    assert_eq!(row(&rows, 2), r(1, 0, 0, 0, 1, 0, 17, 17, 0));
}
