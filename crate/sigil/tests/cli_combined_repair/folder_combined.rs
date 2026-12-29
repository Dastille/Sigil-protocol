//! Default combined repair for folder bodies (Tome), and every older folder layout.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const PASS: &str = "fixture-pass";

struct Case {
    scratch: crate::common::Scratch,
}

impl Case {
    fn new() -> Self {
        Self {
            scratch: crate::common::scratch("folder-combined"),
        }
    }
    fn p(&self, name: &str) -> PathBuf {
        self.scratch.path().join(name)
    }
    fn run(&self, args: &[&str]) -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_sigil"))
            .current_dir(self.scratch.path())
            .env_remove("SIGIL_OLD_TOME_LAYOUT")
            .stdin(Stdio::null())
            .args(crate::common::pass_via_file(args))
            .output()
            .unwrap()
    }
    fn ok(&self, args: &[&str]) -> String {
        let o = self.run(args);
        let t = text(&o);
        assert!(o.status.success(), "sigil {args:?} failed: {t}");
        t
    }
    fn folder(&self, files: &[(&str, Vec<u8>)]) {
        let _ = fs::remove_dir_all(self.p("src"));
        fs::create_dir_all(self.p("src")).unwrap();
        for (name, data) in files {
            fs::write(self.p("src").join(name), data).unwrap();
        }
    }
    fn seal(&self, enc: bool, extra: &[&str]) -> Vec<u8> {
        remove(&self.p("f.sg1"));
        let mut a = vec!["seal"];
        a.extend_from_slice(extra);
        if enc {
            a.extend_from_slice(&["--pass", PASS]);
        }
        a.extend_from_slice(&["-o", "f.sg1", "src"]);
        self.ok(&a);
        fs::read(self.p("f.sg1")).unwrap()
    }
    fn put(&self, bytes: &[u8]) {
        fs::write(self.p("damaged.sg1"), bytes).unwrap();
    }
    fn extract(&self, name: &str, enc: bool) -> std::process::Output {
        remove(&self.p("restored"));
        let mut a = vec!["unseal"];
        if enc {
            a.extend_from_slice(&["--pass", PASS]);
        }
        a.extend_from_slice(&["-o", "restored", name]);
        let o = self.run(&a);
        if !o.status.success() {
            assert!(
                !self.p("restored").exists(),
                "failed extraction left output"
            );
        }
        o
    }
    fn expect_same(&self, name: &str, enc: bool) {
        let o = self.extract(name, enc);
        assert!(o.status.success(), "extract {name}: {}", text(&o));
        assert_eq!(tree(&self.p("src")), tree(&self.p("restored")));
    }
    fn mend(&self, name: &str) -> std::process::Output {
        remove(&self.p("mended.sg1"));
        let o = self.run(&["mend", "--yes", name, "-o", "mended.sg1"]);
        if !o.status.success() {
            assert!(!self.p("mended.sg1").exists(), "failed mend left output");
        }
        o
    }
    /// verify exits 0 for damage that mend can repair, but must say so.
    fn assert_verify_reports_damage(&self, label: &str) {
        let o = self.run(&["verify", "damaged.sg1"]);
        let t = text(&o);
        assert!(
            !o.status.success()
                || t.contains("needs mend")
                || t.contains("needs repair")
                || t.contains("NOT recoverable"),
            "{label}: verify did not report damage: {t}"
        );
    }
    fn readers(&self, name: &str, enc: bool) {
        let key: &[&str] = if enc { &["--pass", PASS] } else { &[] };
        for cmd in ["verify", "scry", "path"] {
            let mut a = vec![cmd, name];
            a.extend_from_slice(key);
            self.ok(&a);
        }
        remove(&self.p("exported"));
        fs::create_dir_all(self.p("mountpoint")).unwrap();
        let mut a = vec!["mount", name, "mountpoint", "--export-dir", "exported"];
        a.extend_from_slice(key);
        self.ok(&a);
        assert_eq!(tree(&self.p("src")), tree(&self.p("exported")));
    }
}

fn remove(p: &Path) {
    if p.is_dir() {
        fs::remove_dir_all(p).unwrap();
    } else if p.exists() {
        fs::remove_file(p).unwrap();
    }
}

fn text(o: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn tree(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for e in fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(root, &p, out);
            } else {
                out.insert(
                    p.strip_prefix(root).unwrap().to_path_buf(),
                    fs::read(p).unwrap(),
                );
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn noise(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed;
    (0..n)
        .map(|_| {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            (x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8
        })
        .collect()
}

fn combined(b: &[u8]) -> bool {
    b.get(..4) == Some(b"SGDR") && b.get(17..25) == Some(b"SGDRWRAP")
}

fn assert_combined(b: &[u8]) {
    assert!(combined(b), "folder body is not wrapped in combined repair");
}

fn u32_at(b: &[u8], at: usize) -> usize {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap()) as usize
}

fn one_mib(c: &Case) {
    c.folder(&[("a.bin", noise(1 << 20, 11))]);
}

#[test]
fn minimal_folder_two_percent_tail_truncation() {
    let c = Case::new();
    let n = 4 * 1024 * 1024 + 250 * 1024;
    c.folder(&[("blob.bin", noise(n, 158))]);
    let b = c.seal(false, &[]);
    c.put(&b[..b.len() - n / 50]);
    let o = c.mend("damaged.sg1");
    assert!(o.status.success(), "{}", text(&o));
    assert_combined(&fs::read(c.p("mended.sg1")).unwrap());
    c.expect_same("mended.sg1", false);
}

/// Everything after the last block that holds payload bytes can be cut off: padding,
/// parity and the 16 KiB of head copies. Cutting off that last payload block as well loses a
/// payload block with no parity left, and fails closed.
#[test]
fn tail_truncation_at_the_limit_and_one_block_past_it() {
    for enc in [false, true] {
        let c = Case::new();
        one_mib(&c);
        let b = c.seal(enc, &[]);
        assert_combined(&b);
        let h = 17;
        let groups = u32_at(&b, h + 80);
        let data = u32_at(&b, h + 84);
        let parity = u32_at(&b, h + 88);
        let payload = u64::from_le_bytes(b[h + 24..h + 32].try_into().unwrap()) as usize;
        let blocks = b.len() - 17 - 2 * 16384;
        assert_eq!(blocks, groups * (data + parity) * 512);
        // Keep only the blocks that hold payload bytes.
        let used = payload.div_ceil(490);
        let limit_removed = b.len() - (17 + 16384 + used * 512);
        assert!(limit_removed >= 16384 + groups * parity * 512);
        c.put(&b[..b.len() - limit_removed]);
        c.assert_verify_reports_damage("at the limit");
        let o = c.mend("damaged.sg1");
        assert!(o.status.success(), "at the limit: {}", text(&o));
        assert_combined(&fs::read(c.p("mended.sg1")).unwrap());
        c.readers("mended.sg1", enc);
        c.expect_same("mended.sg1", enc);

        c.put(&b[..b.len() - limit_removed - 512]);
        let o = c.mend("damaged.sg1");
        assert!(!o.status.success(), "one block past the limit must fail");
        assert!(
            !c.run(&["verify", "damaged.sg1"]).status.success(),
            "verify accepted a file past the limit"
        );
        let o = c.extract("damaged.sg1", enc);
        assert!(!o.status.success(), "extraction past the limit must fail");
    }
}

#[test]
fn bit_flips_repair_exactly_or_fail_closed() {
    for enc in [false, true] {
        let c = Case::new();
        one_mib(&c);
        let b = c.seal(enc, &[]);
        assert_combined(&b);

        // One flipped bit is corrected by the inner code.
        let mut single = b.clone();
        single[17 + 16384 + 100] ^= 1;
        c.put(&single);
        c.assert_verify_reports_damage("single bit flip");
        c.expect_same("damaged.sg1", enc);
        let o = c.mend("damaged.sg1");
        assert!(o.status.success(), "{}", text(&o));
        c.readers("mended.sg1", enc);
        c.expect_same("mended.sg1", enc);

        // A whole wiped body cannot be rebuilt.
        let mut wiped = b.clone();
        let end = wiped.len() - 16384;
        for x in &mut wiped[17 + 16384..end] {
            *x ^= 0xff;
        }
        c.put(&wiped);
        assert!(!c.run(&["verify", "damaged.sg1"]).status.success());
        assert!(!c.mend("damaged.sg1").status.success());
        assert!(!c.extract("damaged.sg1", enc).status.success());
        assert!(!c.run(&["path", "damaged.sg1"]).status.success() || enc);
        remove(&c.p("exported"));
        let mut a = vec![
            "mount",
            "damaged.sg1",
            "mountpoint",
            "--export-dir",
            "exported",
        ];
        if enc {
            a.extend_from_slice(&["--pass", PASS]);
        }
        fs::create_dir_all(c.p("mountpoint")).unwrap();
        assert!(!c.run(&a).status.success());
        assert!(!c.p("exported").exists());
    }
}

#[test]
fn encrypted_folders_refuse_wrong_or_missing_keys() {
    let c = Case::new();
    c.folder(&[
        ("secret-a.bin", noise(1 << 20, 21)),
        ("secret-b.bin", noise(70001, 22)),
    ]);
    let b = c.seal(true, &["--chunk", "262144"]);
    assert_combined(&b);
    assert_eq!(b[4], 5);
    assert!(
        !b.windows(12).any(|w| w == b"secret-a.bin"),
        "encrypted folder shows a member name"
    );
    c.readers("f.sg1", true);
    c.expect_same("f.sg1", true);
    let o = c.mend("f.sg1");
    assert!(o.status.success(), "keyless mend: {}", text(&o));
    c.expect_same("mended.sg1", true);

    for name in ["f.sg1", "mended.sg1"] {
        for key in [vec!["--pass", "wrong-pass"], vec![]] {
            remove(&c.p("restored"));
            let mut a = vec!["unseal"];
            a.extend_from_slice(&key);
            a.extend_from_slice(&["-o", "restored", name]);
            assert!(!c.run(&a).status.success());
            assert!(!c.p("restored").exists());

            remove(&c.p("exported"));
            fs::create_dir_all(c.p("mountpoint")).unwrap();
            let mut a = vec!["mount", name, "mountpoint", "--export-dir", "exported"];
            a.extend_from_slice(&key);
            assert!(!c.run(&a).status.success());
            assert!(!c.p("exported").exists());

            let mut a = vec!["scry", name, "--details"];
            a.extend_from_slice(&key);
            let t = text(&c.run(&a));
            assert!(!t.contains("secret-a.bin"), "{t}");
        }
    }
}

fn edit_head_copies(b: &mut [u8], edit: impl Fn(&mut [u8]), rechecksum: bool) {
    use sha2::{Digest, Sha256};
    for start in [17, b.len() - 16384] {
        for slot in 0..4 {
            for i in 0..32 {
                let at = start + slot * 4096 + i * 128;
                let r = &mut b[at..at + 128];
                edit(r);
                if rechecksum {
                    let d = Sha256::digest(&r[..96]);
                    r[96..].copy_from_slice(&d);
                }
            }
        }
    }
}

#[test]
fn edited_headers_repair_exactly_or_fail_closed() {
    let c = Case::new();
    one_mib(&c);
    let b = c.seal(false, &[]);
    assert_combined(&b);

    // The outer header: member count and body length. Reading may refuse, or reading may
    // repair; neither may return different files.
    let mut edits: Vec<(&str, Vec<u8>)> = Vec::new();
    for (label, at) in [
        ("magic", 0usize),
        ("version", 4),
        ("count", 5),
        ("length", 9),
        ("length high byte", 16),
    ] {
        let mut e = b.clone();
        e[at] ^= 0x40;
        edits.push((label, e));
    }
    let mut appended = b.clone();
    appended.extend_from_slice(b"extra");
    edits.push(("appended bytes", appended));

    for (label, e) in &edits {
        c.put(e);
        let o = c.extract("damaged.sg1", false);
        if o.status.success() {
            assert_eq!(tree(&c.p("src")), tree(&c.p("restored")), "{label}");
        }
        let o = c.mend("damaged.sg1");
        if o.status.success() {
            c.expect_same("mended.sg1", false);
        }
    }
    // Changed member count, length and appended bytes are refused by extraction.
    for (label, e) in &edits[2..] {
        c.put(e);
        assert!(
            !c.extract("damaged.sg1", false).status.success(),
            "{label}: extraction accepted the edit"
        );
    }

    // All combined head copies edited: with a stale checksum, or consistently with a
    // recomputed one (an unkeyed checksum authenticates nothing).
    let fields = [8usize, 9, 10, 11, 24, 32, 48, 80, 84, 88];
    for field in fields {
        for rechecksum in [false, true] {
            let mut e = b.clone();
            edit_head_copies(
                &mut e,
                |r| {
                    if field == 10 {
                        // A seal mode this layout does not define.
                        r[field] = 9;
                    } else {
                        r[field] ^= 1;
                    }
                },
                rechecksum,
            );
            c.put(&e);
            let o = c.extract("damaged.sg1", false);
            if o.status.success() {
                assert_eq!(
                    tree(&c.p("src")),
                    tree(&c.p("restored")),
                    "field {field}, rechecksum {rechecksum}"
                );
            }
            let o = c.mend("damaged.sg1");
            if o.status.success() {
                c.expect_same("mended.sg1", false);
            }
            // A changed checksum or file id is refused by extraction, verify and mend.
            if field == 48 || field == 32 {
                assert!(
                    !c.extract("damaged.sg1", false).status.success(),
                    "field {field}, rechecksum {rechecksum}: extraction accepted the edit"
                );
            }
            if !rechecksum || field == 8 || field == 10 {
                assert!(
                    !c.extract("damaged.sg1", false).status.success(),
                    "field {field}, rechecksum {rechecksum}: extraction accepted the edit"
                );
            }
            if !rechecksum || field == 48 || field == 32 {
                c.put(&e);
                assert!(
                    !c.run(&["verify", "damaged.sg1"]).status.success(),
                    "field {field}, rechecksum {rechecksum}: verify accepted the edit"
                );
                assert!(
                    !c.mend("damaged.sg1").status.success(),
                    "field {field}, rechecksum {rechecksum}: mend accepted the edit"
                );
            }
        }
    }

    // One damaged copy among many is ignored.
    let mut e = b.clone();
    e[17 + 48] ^= 1;
    c.put(&e);
    c.expect_same("damaged.sg1", false);

    // New reader refusal for a newer combined layout.
    let mut e = b.clone();
    edit_head_copies(&mut e, |r| r[8] = 2, true);
    c.put(&e);
    let t = text(&c.extract("damaged.sg1", false));
    assert!(t.contains("newer sigil"), "{t}");
}

#[test]
fn empty_tiny_boundary_and_multipart_folders() {
    let c = Case::new();
    c.folder(&[]);
    let o = c.run(&["seal", "-o", "empty.sg1", "src"]);
    assert!(!o.status.success());
    assert!(text(&o).contains("folder is empty"), "{}", text(&o));
    assert!(!c.p("empty.sg1").exists());

    for enc in [false, true] {
        for (n, second) in [
            (0usize, false),
            (1, false),
            (1000, true),
            ((1 << 20) - 4096, false),
        ] {
            let mut files = vec![("a.bin", noise(n, 31))];
            if second {
                files.push(("b.bin", vec![7; 9]));
            }
            c.folder(&files);
            let b = c.seal(enc, &[]);
            assert!(!combined(&b), "tiny folder of {n} bytes changed layout");
            c.readers("f.sg1", enc);
            c.expect_same("f.sg1", enc);
        }
        for n in [1 << 20, (1 << 20) + 1] {
            c.folder(&[("a.bin", noise(n, 32)), ("b.bin", Vec::new())]);
            let b = c.seal(enc, &[]);
            assert_combined(&b);
            c.readers("f.sg1", enc);
            c.expect_same("f.sg1", enc);
        }
        c.folder(&[
            ("a.bin", noise(2 << 20, 33)),
            ("b.bin", vec![b'x'; 3 << 20]),
        ]);
        let b = c.seal(enc, &["--chunk", "1048576"]);
        assert_combined(&b);
        c.readers("f.sg1", enc);
        c.expect_same("f.sg1", enc);
        let o = c.mend("f.sg1");
        assert!(o.status.success(), "{}", text(&o));
        assert_combined(&fs::read(c.p("mended.sg1")).unwrap());
        c.expect_same("mended.sg1", enc);
    }
}

#[test]
fn standard_repair_opts_folders_out() {
    for enc in [false, true] {
        let c = Case::new();
        c.folder(&[("a.bin", noise(200_000, 41))]);

        let small = c.seal(enc, &["--combined-repair"]);
        assert_combined(&small);

        let b = c.seal(enc, &["--chunk", "65536", "--combined-repair"]);
        assert_combined(&b);
        let std = c.seal(enc, &["--chunk", "65536", "--standard-repair"]);
        assert_eq!(&std[17..21], b"SGWK");
        c.readers("f.sg1", enc);
        c.expect_same("f.sg1", enc);

        one_mib(&c);
        let std = c.seal(enc, &["--standard-repair"]);
        assert!(!combined(&std));
        c.expect_same("f.sg1", enc);
        let glyph = c.seal(enc, &["--mode", "glyph"]);
        assert!(!combined(&glyph));
        c.expect_same("f.sg1", enc);
        let seal = c.seal(enc, &["--mode", "seal"]);
        assert_combined(&seal);
        c.expect_same("f.sg1", enc);
    }
}

#[test]
fn bodies_store_a_fixed_name() {
    let c = Case::new();
    c.folder(&[("a.bin", noise(200_000, 51))]);
    let b = c.seal(false, &["--chunk", "65536", "--standard-repair"]);
    assert_eq!(&b[17..21], b"SGWK");
    let n = b[17 + 17] as usize;
    assert_eq!(&b[17 + 18..17 + 18 + n], b"folder.sgdr");

    one_mib(&c);
    let b = c.seal(false, &[]);
    assert_combined(&b);
    // The first combined block starts with the inner pack head.
    let at = 17 + 16384;
    assert_eq!(&b[at..at + 4], b"SGWK");
    let n = b[at + 17] as usize;
    assert_eq!(&b[at + 18..at + 18 + n], b"folder.sgdr");
    assert!(!b.windows(12).any(|w| w == b".sgdr-inner-"));
}

#[test]
fn base_fixtures_of_every_folder_layout_still_open_verify_and_mend() {
    let fixtures: &[(&str, &[u8], bool)] = &[
        (
            "v1-plain",
            include_bytes!("../fixtures/folder-legacy/v1-plain.sg1"),
            false,
        ),
        (
            "v2-encrypted",
            include_bytes!("../fixtures/folder-legacy/v2-encrypted.sg1"),
            true,
        ),
        (
            "v3-plain",
            include_bytes!("../fixtures/folder-legacy/v3-plain.sg1"),
            false,
        ),
        (
            "v4-plain",
            include_bytes!("../fixtures/folder-legacy/v4-plain.sg1"),
            false,
        ),
        (
            "v5-encrypted",
            include_bytes!("../fixtures/folder-legacy/v5-encrypted.sg1"),
            true,
        ),
        (
            "classic-plain",
            include_bytes!("../fixtures/folder-legacy/classic-plain.sg1"),
            false,
        ),
        (
            "classic-encrypted",
            include_bytes!("../fixtures/folder-legacy/classic-encrypted.sg1"),
            true,
        ),
    ];
    for &(name, bytes, enc) in fixtures {
        let c = Case::new();
        let n = if name.starts_with("classic") {
            4000
        } else {
            40000
        };
        c.folder(&[("a.txt", noise(n, 158)), ("b.txt", noise(n, 159))]);
        fs::write(c.p("old.sg1"), bytes).unwrap();
        c.readers("old.sg1", enc);
        c.expect_same("old.sg1", enc);

        // Bytes changed inside the archive are repaired from the fixture's own repair data.
        let mut d = bytes.to_vec();
        // A fifth of the way in: every base fixture reports this damage and can mend it.
        let at = d.len() / 5;
        for x in &mut d[at..at + 8] {
            *x ^= 0x5a;
        }
        c.put(&d);
        c.assert_verify_reports_damage(name);
        let o = c.mend("damaged.sg1");
        assert!(o.status.success(), "{name}: {}", text(&o));
        c.readers("mended.sg1", enc);
        c.expect_same("mended.sg1", enc);
        let m = fs::read(c.p("mended.sg1")).unwrap();
        assert_eq!(m[..5], bytes[..5], "{name}: mend changed the layout");
        assert!(!combined(&m), "{name}: mend changed the layout");
    }
}

#[test]
fn destroyed_outer_folder_head_still_restores_from_the_combined_body() {
    for enc in [false, true] {
        let c = Case::new();
        one_mib(&c);
        let mut b = c.seal(enc, &[]);
        assert_combined(&b);
        b[..17].fill(0);
        c.put(&b);
        c.expect_same("damaged.sg1", enc);
        assert!(!c.run(&["verify", "damaged.sg1"]).status.success());
        if enc {
            let o = c.extract("damaged.sg1", false);
            assert!(!o.status.success());
        }
    }
}
