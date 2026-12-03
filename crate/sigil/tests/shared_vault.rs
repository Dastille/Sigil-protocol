//! Shared-file vault layout (`vault track --shared`): round trip, sharing between
//! versions, the extra repair piece, fail-closed reads on damaged or swapped stored
//! copies, export to a standalone `.sg1`, default-layout vaults unchanged, and bounds on
//! hostile Codex folders. Each claim in `docs/SHARED-VAULT.md` points at a test here.
mod common;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use sigil::{container, shared, Mode};

fn sigil_cmd(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .env_remove("SIGIL_SOFT_AUTHENTICATOR")
        .args(common::pass_via_file(args))
        .output()
        .expect("run sigil")
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn ok(dir: &Path, args: &[&str]) -> String {
    let o = sigil_cmd(dir, args);
    assert!(o.status.success(), "{args:?}: {}", text(&o));
    text(&o)
}

fn fails(dir: &Path, args: &[&str]) -> String {
    let o = sigil_cmd(dir, args);
    assert!(
        !o.status.success(),
        "expected failure {args:?}: {}",
        text(&o)
    );
    text(&o)
}

/// Deterministic incompressible bytes (xorshift), so tests need no extra crates.
fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut v = Vec::with_capacity(len);
    while v.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        v.extend_from_slice(&x.to_le_bytes());
    }
    v.truncate(len);
    v
}

/// A small folder: two large files, a duplicate, a nested text file and an empty folder.
fn corpus(root: &Path) -> PathBuf {
    let live = root.join("album");
    fs::create_dir_all(live.join("raw")).unwrap();
    fs::create_dir_all(live.join("empty")).unwrap();
    fs::write(live.join("raw/one.bin"), noise(1, 200_000)).unwrap();
    fs::write(live.join("raw/two.bin"), noise(2, 150_000)).unwrap();
    fs::write(live.join("raw/two-copy.bin"), noise(2, 150_000)).unwrap();
    fs::write(live.join("notes.txt"), b"first notes\n").unwrap();
    live
}

fn digest(dir: &Path) -> [u8; 32] {
    sigil::vault_tree_digest(dir).unwrap().0
}

fn items(codex: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for d in fs::read_dir(codex.join(shared::ITEMS_DIR)).unwrap() {
        for f in fs::read_dir(d.unwrap().path()).unwrap() {
            out.push(f.unwrap().path());
        }
    }
    out.sort();
    out
}

fn item_for(codex: &Path, content: &[u8]) -> PathBuf {
    let d: [u8; 32] = sigil::sha256(content);
    shared::item_path(codex, &d)
}

fn bytes_under(p: &Path) -> u64 {
    let mut n = 0;
    for e in fs::read_dir(p).unwrap() {
        let e = e.unwrap();
        let m = fs::symlink_metadata(e.path()).unwrap();
        if m.is_dir() {
            n += bytes_under(&e.path());
        } else {
            n += m.len();
        }
    }
    n
}

/// Track, three commits, restore each: every version comes back exactly (files, empty
/// folder), identical content is stored once, and unchanged versions are skipped.
#[test]
fn round_trip_and_sharing() {
    let t = common::scratch("sv-round");
    let live = corpus(t.path());
    let codex = container::with_suffix(&live);
    let r1 = sigil::vault_track_shared(&live, Mode::Reflection, None, &[], &[]).unwrap();
    assert_eq!(r1.version, 1);
    let d1 = digest(&live);
    // one.bin, two.bin (stored once for both copies), notes.txt
    assert_eq!(items(&codex).len(), 3);
    assert!(
        !codex.join(sigil::VAULT_CHART).exists(),
        "no CHART in the shared layout"
    );

    fs::write(live.join("notes.txt"), b"second notes\n").unwrap();
    let c2 = sigil::vault_commit_ex(&live, Mode::Reflection, None, false, &[], &[]).unwrap();
    assert_eq!((c2.version, c2.skipped), (2, false));
    let d2 = digest(&live);
    assert_eq!(
        items(&codex).len(),
        4,
        "only the changed file is stored again"
    );

    let again = sigil::vault_commit_ex(&live, Mode::Reflection, None, false, &[], &[]).unwrap();
    assert!(again.skipped);

    fs::remove_file(live.join("raw/one.bin")).unwrap();
    fs::write(live.join("raw/new.bin"), noise(3, 50_000)).unwrap();
    sigil::vault_commit_ex(&live, Mode::Reflection, None, false, &[], &[]).unwrap();
    let d3 = digest(&live);

    let chart = sigil::vault_list_versions(&live).unwrap();
    assert_eq!(chart.tip, 3);
    assert_eq!(chart.versions.len(), 3);

    for (n, want) in [(1u32, d1), (2, d2), (3, d3)] {
        let r = sigil::vault_restore_ex(&live, Some(n), None, &[], &[], true).unwrap();
        assert_eq!(r.version, n);
        assert_eq!(digest(&live), want, "v{n} restored exactly");
        assert!(live.join("empty").is_dir(), "empty folder kept in v{n}");
    }
    let st = sigil::vault_status(&live).unwrap();
    assert_eq!(st.tip, 3);
}

/// Unsaved edits are saved as a new version before a restore replaces them; --force
/// discards them on purpose.
#[test]
fn restore_saves_unsaved_edits_first() {
    let t = common::scratch("sv-dirty");
    let live = corpus(t.path());
    sigil::vault_track_shared(&live, Mode::Reflection, None, &[], &[]).unwrap();
    let d1 = digest(&live);
    fs::write(live.join("notes.txt"), b"unsaved\n").unwrap();
    let edited = digest(&live);
    let r = sigil::vault_restore_ex(&live, Some(1), None, &[], &[], false).unwrap();
    assert_eq!((r.version, r.saved_first), (1, Some(2)));
    assert_eq!(digest(&live), d1);
    let r = sigil::vault_restore_ex(&live, Some(2), None, &[], &[], false).unwrap();
    assert_eq!(r.saved_first, None);
    assert_eq!(digest(&live), edited);
    fs::write(live.join("notes.txt"), b"scratch\n").unwrap();
    let r = sigil::vault_restore_ex(&live, Some(1), None, &[], &[], true).unwrap();
    assert_eq!(r.saved_first, None);
    assert_eq!(digest(&live), d1);
    assert_eq!(sigil::vault_list_versions(&live).unwrap().versions.len(), 2);
}

/// Every stored item carries one extra repair piece (n = 4m + 1) and still opens with
/// the standard reader; version lists use the plain geometry.
#[test]
fn items_carry_one_extra_piece() {
    let t = common::scratch("sv-geom");
    let live = corpus(t.path());
    let codex = container::with_suffix(&live);
    sigil::vault_track_shared(&live, Mode::Reflection, None, &[], &[]).unwrap();
    for p in items(&codex) {
        let raw = fs::read(&p).unwrap();
        let h = sigil::read_header(&raw).unwrap();
        assert_eq!(h.n % 4, 1, "{}: k={} n={}", p.display(), h.k, h.n);
        assert!(h.n > h.k);
        let plain = sigil::unseal(&raw, None).unwrap();
        assert_eq!(sigil::sha256(&plain), h.digest);
    }
    let list = fs::read(codex.join(shared::LISTS_DIR).join("v1.sg1")).unwrap();
    let h = sigil::read_header(&list).unwrap();
    assert_eq!(h.n % 4, 0);
}

/// A few flipped bytes inside one stored item are repaired: restore succeeds with the
/// exact original, and the stored copy is healed on disk.
#[test]
fn bit_flip_is_repaired() {
    let t = common::scratch("sv-flip");
    let live = corpus(t.path());
    let codex = container::with_suffix(&live);
    sigil::vault_track_shared(&live, Mode::Reflection, None, &[], &[]).unwrap();
    let d1 = digest(&live);
    let p = item_for(&codex, &noise(1, 200_000));
    let good = fs::read(&p).unwrap();
    let mut bad = good.clone();
    let at = sigil::HEADER_SIZE + 5_000;
    for i in 0..3 {
        bad[at + i * 7] ^= 0x5a;
    }
    fs::write(&p, &bad).unwrap();
    fs::remove_dir_all(&live).unwrap();
    sigil::vault_restore_ex(&live, Some(1), None, &[], &[], false).unwrap();
    assert_eq!(digest(&live), d1);
    let healed = fs::read(&p).unwrap();
    assert_ne!(healed, bad, "stored copy healed");
    assert_eq!(
        sigil::sha256(&sigil::unseal(&healed, None).unwrap()),
        sigil::sha256(&noise(1, 200_000))
    );
}

fn restore_must_fail(live: &Path, codex: &Path, n: u32, needle: &str) {
    let before = digest(live);
    let e = sigil::vault_restore_ex(live, Some(n), None, &[], &[], true).unwrap_err();
    assert!(e.to_string().contains(needle), "{e}");
    assert_eq!(digest(live), before, "live folder untouched after refusal");
    let out = codex.parent().unwrap().join("refused-export.sg1");
    assert!(sigil::vault_export(live, Some(n), &out).is_err());
    assert!(!out.exists(), "nothing written by a refused export");
}

/// Damage beyond the repair budget is refused; nothing is written.
#[test]
fn heavy_damage_fails_closed() {
    let t = common::scratch("sv-heavy");
    let live = corpus(t.path());
    let codex = container::with_suffix(&live);
    sigil::vault_track_shared(&live, Mode::Reflection, None, &[], &[]).unwrap();
    fs::write(live.join("notes.txt"), b"v2\n").unwrap();
    sigil::vault_commit_ex(&live, Mode::Reflection, None, false, &[], &[]).unwrap();
    let p = item_for(&codex, &noise(1, 200_000));
    let mut bad = fs::read(&p).unwrap();
    let start = sigil::HEADER_SIZE;
    let end = start + (bad.len() - start) * 7 / 10;
    for b in &mut bad[start..end] {
        *b = 0;
    }
    fs::write(&p, &bad).unwrap();
    restore_must_fail(&live, &codex, 1, "one.bin");
}

/// A truncated stored item is refused.
#[test]
fn truncation_fails_closed() {
    let t = common::scratch("sv-trunc");
    let live = corpus(t.path());
    let codex = container::with_suffix(&live);
    sigil::vault_track_shared(&live, Mode::Reflection, None, &[], &[]).unwrap();
    let p = item_for(&codex, &noise(2, 150_000));
    let raw = fs::read(&p).unwrap();
    fs::write(&p, &raw[..sigil::HEADER_SIZE + 10]).unwrap();
    fs::write(live.join("notes.txt"), b"edit\n").unwrap();
    restore_must_fail(&live, &codex, 1, "two");
}

/// A missing stored item is refused.
#[test]
fn missing_item_fails_closed() {
    let t = common::scratch("sv-missing");
    let live = corpus(t.path());
    let codex = container::with_suffix(&live);
    sigil::vault_track_shared(&live, Mode::Reflection, None, &[], &[]).unwrap();
    fs::remove_file(item_for(&codex, b"first notes\n")).unwrap();
    fs::write(live.join("notes.txt"), b"edit\n").unwrap();
    restore_must_fail(&live, &codex, 1, "missing");
}

/// A valid seal of other content placed at an item's name (swapped item) is refused.
#[test]
fn swapped_item_fails_closed() {
    let t = common::scratch("sv-swap");
    let live = corpus(t.path());
    let codex = container::with_suffix(&live);
    sigil::vault_track_shared(&live, Mode::Reflection, None, &[], &[]).unwrap();
    let a = item_for(&codex, &noise(1, 200_000));
    let b = item_for(&codex, &noise(2, 150_000));
    fs::copy(&a, &b).unwrap();
    fs::write(live.join("notes.txt"), b"edit\n").unwrap();
    restore_must_fail(&live, &codex, 1, "fingerprint");
}

fn edit_chart(codex: &Path, field: usize) {
    let p = codex.join(shared::CHART_FILE);
    let text = fs::read_to_string(&p).unwrap();
    let mut out = String::new();
    for line in text.lines() {
        if line.starts_with("v 1 ") {
            let mut parts: Vec<String> = line.split(' ').map(str::to_string).collect();
            let f = &mut parts[field];
            let first = if f.starts_with('0') { "1" } else { "0" };
            f.replace_range(0..1, first);
            out.push_str(&parts.join(" "));
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    fs::write(&p, out).unwrap();
}

/// A wrong tree fingerprint in the chart is refused after rebuild, before the live folder
/// is touched.
#[test]
fn wrong_tree_digest_fails_closed() {
    let t = common::scratch("sv-wrongtree");
    let live = corpus(t.path());
    let codex = container::with_suffix(&live);
    sigil::vault_track_shared(&live, Mode::Reflection, None, &[], &[]).unwrap();
    fs::write(live.join("notes.txt"), b"edit\n").unwrap();
    edit_chart(&codex, 3);
    restore_must_fail(&live, &codex, 1, "does not match");
}

/// A version list that does not match the fingerprint in the chart is refused.
#[test]
fn wrong_list_digest_fails_closed() {
    let t = common::scratch("sv-wronglist");
    let live = corpus(t.path());
    let codex = container::with_suffix(&live);
    sigil::vault_track_shared(&live, Mode::Reflection, None, &[], &[]).unwrap();
    fs::write(live.join("notes.txt"), b"edit\n").unwrap();
    edit_chart(&codex, 7);
    restore_must_fail(&live, &codex, 1, "version list");
}

/// A version list replaced by another version's list (valid seal, wrong content) is refused.
#[test]
fn swapped_list_fails_closed() {
    let t = common::scratch("sv-swaplist");
    let live = corpus(t.path());
    let codex = container::with_suffix(&live);
    sigil::vault_track_shared(&live, Mode::Reflection, None, &[], &[]).unwrap();
    fs::write(live.join("notes.txt"), b"edit\n").unwrap();
    sigil::vault_commit_ex(&live, Mode::Reflection, None, false, &[], &[]).unwrap();
    let lists = codex.join(shared::LISTS_DIR);
    fs::copy(lists.join("v2.sg1"), lists.join("v1.sg1")).unwrap();
    restore_must_fail(&live, &codex, 1, "version list");
}

/// Export writes a standalone Tome that the ordinary reader opens to exactly that
/// version; it never overwrites an existing file.
#[test]
fn export_round_trip() {
    let t = common::scratch("sv-export");
    let live = corpus(t.path());
    sigil::vault_track_shared(&live, Mode::Reflection, None, &[], &[]).unwrap();
    let d1 = digest(&live);
    fs::write(live.join("notes.txt"), b"v2 notes\n").unwrap();
    sigil::vault_commit_ex(&live, Mode::Reflection, None, false, &[], &[]).unwrap();
    let out = t.path().join("v1.sg1");
    let r = sigil::vault_export(&live, Some(1), &out).unwrap();
    assert_eq!(r.version, 1);
    // Opens with no vault present at all.
    let alone = t.path().join("alone");
    fs::create_dir_all(&alone).unwrap();
    fs::rename(&out, alone.join("v1.sg1")).unwrap();
    ok(&alone, &["unseal", "v1.sg1", "-o", "back"]);
    assert_eq!(digest(&alone.join("back")), d1);
    // Refuses to overwrite.
    fs::write(&out, b"keep me").unwrap();
    assert!(sigil::vault_export(&live, Some(1), &out).is_err());
    assert_eq!(fs::read(&out).unwrap(), b"keep me");
    // CLI form, tip by default.
    ok(t.path(), &["vault", "export", "album", "-o", "tip.sg1"]);
    ok(t.path(), &["unseal", "tip.sg1", "-o", "tipback"]);
    assert_eq!(digest(&t.path().join("tipback")), digest(&live));
}

/// Default-layout vaults are unchanged: CHART + versions/, Codex layout 1, plain
/// geometry (no extra piece), and export is a byte copy of the version seal.
#[test]
fn default_layout_unchanged() {
    let t = common::scratch("sv-default");
    let live = corpus(t.path());
    let codex = container::with_suffix(&live);
    sigil::vault_track_ex(&live, Mode::Reflection, None, &[], &[]).unwrap();
    assert!(codex.join(sigil::VAULT_CHART).is_file());
    assert!(!codex.join(shared::CHART_FILE).exists());
    let m = container::read_manifest(&codex).unwrap();
    assert_eq!(m.version, 1);
    let seal = codex.join("versions/v1.sg1");
    let raw = fs::read(&seal).unwrap();
    let (h, ..) = sigil::verify(&raw).unwrap();
    assert_eq!(h.n % 4, 0, "no extra piece in the default layout");
    assert!(shared::detect(&live).is_none());
    let out = t.path().join("copy.sg1");
    sigil::vault_export(&live, None, &out).unwrap();
    assert_eq!(fs::read(&out).unwrap(), raw);
    // --shared on a folder already in the default layout is refused.
    let e = sigil::vault_track_shared(&live, Mode::Reflection, None, &[], &[]).unwrap_err();
    assert!(e.to_string().contains("default layout"), "{e}");
}

/// The shared layout's CONTAINER says version 2, which earlier readers refuse.
#[test]
fn older_readers_refuse_layout_2() {
    let t = common::scratch("sv-older");
    let live = corpus(t.path());
    let codex = container::with_suffix(&live);
    sigil::vault_track_shared(&live, Mode::Reflection, None, &[], &[]).unwrap();
    let text = fs::read_to_string(codex.join(container::CONTAINER_FILE)).unwrap();
    assert!(text.starts_with("sigil-container=2\n"));
    let e = container::Manifest::parse(&text).unwrap_err();
    assert!(e.to_string().contains("newer"), "{e}");
}

/// Commands that do not understand the shared layout yet refuse it instead of guessing.
#[test]
fn unsupported_commands_refuse() {
    let t = common::scratch("sv-refuse");
    corpus(t.path());
    ok(t.path(), &["vault", "track", "--shared", "album"]);
    for args in [
        vec!["vault", "prune", "album", "--keep", "1"],
        vec!["vault", "retention", "album"],
        vec!["gc", "album"],
        vec!["tidy", "album"],
    ] {
        let o = fails(t.path(), &args);
        assert!(
            o.contains("not available for a shared-file vault"),
            "{args:?}: {o}"
        );
    }
    let o = fails(t.path(), &["doctor", "album"]);
    assert!(o.contains("shared-file vault"), "{o}");
    let o = fails(t.path(), &["vault", "commit", "album", "--keep", "1"]);
    assert!(o.contains("shared-file vault"), "{o}");
    let o = fails(t.path(), &["vault", "commit", "album", "--mode", "glyph"]);
    assert!(o.contains("Reflection"), "{o}");
    let o = fails(
        t.path(),
        &["vault", "track", "--shared", "--mode", "glyph", "album"],
    );
    assert!(
        o.contains("already tracked") || o.contains("Reflection"),
        "{o}"
    );
    // Locking is refused, not silently ignored.
    let e = sigil::vault_commit_ex(
        &t.path().join("album"),
        Mode::Reflection,
        Some("pw"),
        true,
        &[],
        &[],
    )
    .unwrap_err();
    assert!(e.to_string().contains("cannot be locked"), "{e}");
    let live = t.path().join("album");
    let e = sigil::vault_set_recipients(&live, &[]).unwrap_err();
    assert!(e.to_string().contains("not available"), "{e}");
    let e = sigil::vault_remove_version(&live, 1, None, false, false).unwrap_err();
    assert!(e.to_string().contains("not available"), "{e}");
    // scry on a shared Codex folder is a check of the folder itself, not an
    // attempt to open it as a .sg1.
    let o = ok(t.path(), &["scry", "--json", "album.sigil"]);
    assert!(
        o.contains("\"ok\":true") && o.contains("\"what\":\"codex-vault\""),
        "{o}"
    );
    // A single file cannot be a shared-file vault.
    fs::write(t.path().join("single.txt"), b"x").unwrap();
    let o = fails(t.path(), &["vault", "track", "--shared", "single.txt"]);
    assert!(o.contains("folder"), "{o}");
}

/// Hostile Codex folders: an oversized chart, a symlinked item and a symlinked list are
/// refused with bounded reads.
#[test]
fn hostile_codex_is_bounded() {
    let t = common::scratch("sv-hostile");
    let live = corpus(t.path());
    let codex = container::with_suffix(&live);
    sigil::vault_track_shared(&live, Mode::Reflection, None, &[], &[]).unwrap();
    fs::write(live.join("notes.txt"), b"edit\n").unwrap();

    // Symlinked item (points at a valid seal of the same content elsewhere).
    let p = item_for(&codex, &noise(2, 150_000));
    let moved = t.path().join("elsewhere.sg1");
    fs::rename(&p, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &p).unwrap();
    restore_must_fail(&live, &codex, 1, "two");
    fs::remove_file(&p).unwrap();
    fs::rename(&moved, &p).unwrap();

    // Symlinked version list.
    let l = codex.join(shared::LISTS_DIR).join("v1.sg1");
    let moved = t.path().join("list.sg1");
    fs::rename(&l, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &l).unwrap();
    restore_must_fail(&live, &codex, 1, "version list");
    fs::remove_file(&l).unwrap();
    fs::rename(&moved, &l).unwrap();

    // Oversized chart.
    let c = codex.join(shared::CHART_FILE);
    let keep = fs::read(&c).unwrap();
    let f = fs::OpenOptions::new().append(true).open(&c).unwrap();
    f.set_len(shared::MAX_CHART_BYTES + 1).unwrap();
    let e = sigil::vault_status(&live).unwrap_err();
    assert!(e.to_string().contains("larger than"), "{e}");
    fs::write(&c, keep).unwrap();
    sigil::vault_restore_ex(&live, Some(1), None, &[], &[], true).unwrap();
}

/// Space: on the same folder history, the shared layout uses much less disk than the
/// default layout (whole Tome per version) when most files stay the same.
#[test]
fn shared_uses_less_space_than_default() {
    let t = common::scratch("sv-space");
    let a = t.path().join("a");
    let b = t.path().join("b");
    let la = corpus(&a);
    let lb = corpus(&b);
    sigil::vault_track_ex(&la, Mode::Reflection, None, &[], &[]).unwrap();
    sigil::vault_track_shared(&lb, Mode::Reflection, None, &[], &[]).unwrap();
    for i in 0..4u64 {
        for live in [&la, &lb] {
            fs::write(live.join("notes.txt"), format!("notes {i}\n")).unwrap();
            fs::write(live.join(format!("raw/add{i}.bin")), noise(10 + i, 20_000)).unwrap();
        }
        sigil::vault_commit_ex(&la, Mode::Reflection, None, false, &[], &[]).unwrap();
        sigil::vault_commit_ex(&lb, Mode::Reflection, None, false, &[], &[]).unwrap();
    }
    let da = bytes_under(&container::with_suffix(&la));
    let db = bytes_under(&container::with_suffix(&lb));
    assert!(db * 3 < da, "shared {db} bytes vs default {da} bytes");
}

/// Files above 64 MiB are streamed from their stored copy (bounded memory) with the same
/// size and fingerprint checks; damage within the repair budget is repaired on the way,
/// and a swapped large item is refused.
#[test]
fn large_items_stream_with_checks() {
    let t = common::scratch("sv-large");
    let live = t.path().join("big");
    fs::create_dir_all(&live).unwrap();
    let big = noise(7, (64 << 20) + 4096);
    fs::write(live.join("big.bin"), &big).unwrap();
    fs::write(live.join("small.txt"), b"small\n").unwrap();
    let codex = container::with_suffix(&live);
    sigil::vault_track_shared(&live, Mode::Reflection, None, &[], &[]).unwrap();
    let d1 = digest(&live);
    let p = item_for(&codex, &big);
    // Damage within budget: repaired on the way out.
    let mut raw = fs::read(&p).unwrap();
    for b in &mut raw[sigil::HEADER_SIZE + 1_000_000..sigil::HEADER_SIZE + 1_000_064] {
        *b ^= 0xff;
    }
    fs::write(&p, &raw).unwrap();
    fs::remove_dir_all(&live).unwrap();
    sigil::vault_restore_ex(&live, Some(1), None, &[], &[], false).unwrap();
    assert_eq!(digest(&live), d1);
    // Swapped: a valid seal of other content under the large item's name.
    let small = item_for(&codex, b"small\n");
    fs::copy(&small, &p).unwrap();
    fs::write(live.join("small.txt"), b"edit\n").unwrap();
    restore_must_fail(&live, &codex, 1, "big.bin");
}
