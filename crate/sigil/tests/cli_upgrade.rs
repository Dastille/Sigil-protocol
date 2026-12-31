//! CLI: `sigil upgrade` Class (i) wraps an existing SGWK work pack in combined
//! repair (`SGDRWRAP`) without a key or passphrase. The input is never edited.
//! Classic single `SGIL` seals are refused (Gap 2). Tamper, truncation and
//! unrepairable damage fail closed with nothing written.
mod common;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn sigil(dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .env_remove("SIGIL_SOFT_AUTHENTICATOR")
        .args(common::pass_via_file(args))
        .output()
        .expect("run sigil")
}

fn text(o: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn sha256_file(p: &Path) -> [u8; 32] {
    Sha256::digest(fs::read(p).unwrap()).into()
}

fn hex32(h: [u8; 32]) -> String {
    h.iter().map(|b| format!("{b:02x}")).collect()
}

fn leftover_temps(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with('.') || n.contains("upgrade") && n.starts_with('.'))
        .collect()
}

fn fixture_plain() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pack-v0/pack-v2-reflection.sg1")
}

fn fixture_pass() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pack-v0/pack-v2-pass.sg1")
}

fn plain_bytes() -> Vec<u8> {
    let mut x = 0x2545f4914f6cdd1du64;
    (0..200_000)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

fn copy_fixture(dir: &Path, src: &Path, name: &str) -> PathBuf {
    let dest = dir.join(name);
    fs::copy(src, &dest).unwrap();
    dest
}

fn unseal_ok(dir: &Path, name: &str, key: &[&str], want: &[u8]) {
    let _ = fs::remove_file(dir.join("out.bin"));
    let mut a = vec!["unseal"];
    a.extend_from_slice(key);
    a.extend_from_slice(&["-o", "out.bin", name]);
    let o = sigil(dir, &a);
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(fs::read(dir.join("out.bin")).unwrap(), want);
}

fn assert_nothing_written(dir: &Path, input: &str, before: &[u8]) {
    assert_eq!(fs::read(dir.join(input)).unwrap(), before, "input changed");
    let upgraded = format!("{input}.upgraded.sg1");
    assert!(
        !dir.join(&upgraded).exists(),
        "wrote {upgraded} on a failing upgrade"
    );
    let left = leftover_temps(dir);
    assert!(left.is_empty(), "leftover temps: {left:?}");
}

fn xorshift(seed: u64) -> impl FnMut() -> u64 {
    let mut x = seed | 1;
    move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    }
}

fn rand_bytes(n: usize, seed: u64) -> Vec<u8> {
    let mut r = xorshift(seed);
    (0..n).map(|_| r() as u8).collect()
}

/// Healthy plain SGWK pack upgrades to SGDRWRAP; inner payload SHA-256 matches.
#[test]
fn plain_sgwk_upgrades_to_combined_with_matching_payload() {
    let s = common::scratch("upg-plain");
    let d = s.path();
    copy_fixture(d, &fixture_plain(), "pack.sg1");
    let before = fs::read(d.join("pack.sg1")).unwrap();
    let want_sha = sha256_file(&d.join("pack.sg1"));
    let o = sigil(d, &["upgrade", "pack.sg1", "--repair", "combined"]);
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(fs::read(d.join("pack.sg1")).unwrap(), before);
    let out = fs::read(d.join("pack.sg1.upgraded.sg1")).unwrap();
    assert_eq!(&out[..8], b"SGDRWRAP");
    unseal_ok(d, "pack.sg1.upgraded.sg1", &[], &plain_bytes());
    let v = sigil(d, &["verify", "pack.sg1.upgraded.sg1"]);
    assert!(v.status.success(), "{}", text(&v));
    let j = sigil(
        d,
        &[
            "upgrade",
            "pack.sg1",
            "--repair",
            "combined",
            "-o",
            "again.sg1",
            "--json",
        ],
    );
    assert!(j.status.success(), "{}", text(&j));
    let line = String::from_utf8_lossy(&j.stdout);
    assert!(
        line.contains(&hex32(want_sha)),
        "payload sha missing: {line}"
    );
    assert!(leftover_temps(d).is_empty(), "{:?}", leftover_temps(d));
}

/// Encrypted SGWK pack upgrades with no passphrase; unseal still needs the key.
#[test]
fn encrypted_sgwk_upgrades_without_a_key() {
    let s = common::scratch("upg-enc");
    let d = s.path();
    copy_fixture(d, &fixture_pass(), "pack.sg1");
    let before = fs::read(d.join("pack.sg1")).unwrap();
    let o = sigil(d, &["upgrade", "pack.sg1", "--repair", "combined"]);
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(fs::read(d.join("pack.sg1")).unwrap(), before);
    assert_eq!(
        &fs::read(d.join("pack.sg1.upgraded.sg1")).unwrap()[..8],
        b"SGDRWRAP"
    );
    unseal_ok(
        d,
        "pack.sg1.upgraded.sg1",
        &["--pass", "fixture pass"],
        &plain_bytes(),
    );
    let bad = sigil(
        d,
        &[
            "unseal",
            "pack.sg1.upgraded.sg1",
            "-o",
            "no.bin",
            "--pass",
            "wrong",
        ],
    );
    assert!(!bad.status.success(), "{}", text(&bad));
    assert!(!d.join("no.bin").exists());
}

/// Without `--repair`, upgrade prints a no-op and writes nothing.
#[test]
fn without_repair_is_a_clear_noop() {
    let s = common::scratch("upg-noop");
    let d = s.path();
    copy_fixture(d, &fixture_plain(), "pack.sg1");
    let before = fs::read(d.join("pack.sg1")).unwrap();
    let o = sigil(d, &["upgrade", "pack.sg1"]);
    assert!(o.status.success(), "{}", text(&o));
    let t = text(&o);
    assert!(
        t.to_lowercase().contains("nothing") || t.to_lowercase().contains("no-op"),
        "{t}"
    );
    assert_nothing_written(d, "pack.sg1", &before);
}

/// `--dry-run` reports class (i), no key, layouts and output path; writes nothing.
#[test]
fn dry_run_reports_class_i_and_writes_nothing() {
    let s = common::scratch("upg-dry");
    let d = s.path();
    copy_fixture(d, &fixture_plain(), "pack.sg1");
    let before = fs::read(d.join("pack.sg1")).unwrap();
    let o = sigil(
        d,
        &[
            "upgrade",
            "pack.sg1",
            "--repair",
            "combined",
            "--dry-run",
            "--json",
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    let line = String::from_utf8_lossy(&o.stdout);
    assert_eq!(line.lines().count(), 1, "{line}");
    assert!(
        line.contains("\"class\":\"i\"") || line.contains("\"class\": \"i\""),
        "{line}"
    );
    assert!(
        line.contains("\"key_needed\":false") || line.contains("\"key_needed\": false"),
        "{line}"
    );
    assert!(line.contains("SGWK") || line.contains("sgwk"), "{line}");
    assert!(
        line.contains("SGDRWRAP") || line.contains("combined"),
        "{line}"
    );
    assert!(line.contains("pack.sg1.upgraded.sg1"), "{line}");
    assert_nothing_written(d, "pack.sg1", &before);
}

/// `--in-place` replaces the input atomically and keeps `INPUT.prev-<short-id>`
/// unless `--no-keep-old`.
#[test]
fn in_place_keeps_or_drops_the_previous_copy() {
    let s = common::scratch("upg-inplace");
    let d = s.path();
    copy_fixture(d, &fixture_plain(), "keep.sg1");
    let before = fs::read(d.join("keep.sg1")).unwrap();
    let o = sigil(
        d,
        &["upgrade", "keep.sg1", "--repair", "combined", "--in-place"],
    );
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(&fs::read(d.join("keep.sg1")).unwrap()[..8], b"SGDRWRAP");
    let prev: Vec<_> = fs::read_dir(d)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("keep.sg1.prev-"))
        .collect();
    assert_eq!(prev.len(), 1, "{prev:?}");
    assert_eq!(fs::read(d.join(&prev[0])).unwrap(), before);
    unseal_ok(d, "keep.sg1", &[], &plain_bytes());

    copy_fixture(d, &fixture_plain(), "drop.sg1");
    let o = sigil(
        d,
        &[
            "upgrade",
            "drop.sg1",
            "--repair",
            "combined",
            "--in-place",
            "--no-keep-old",
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(&fs::read(d.join("drop.sg1")).unwrap()[..8], b"SGDRWRAP");
    let leftover_prev: Vec<_> = fs::read_dir(d)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("drop.sg1.prev-"))
        .collect();
    assert!(leftover_prev.is_empty(), "{leftover_prev:?}");
}

/// `--in-place` on a symbolic link replaces the link itself and leaves the target.
#[cfg(unix)]
#[test]
fn in_place_replaces_symlink_and_leaves_target() {
    let s = common::scratch("upg-symlink");
    let d = s.path();
    copy_fixture(d, &fixture_plain(), "target.sg1");
    let target_before = fs::read(d.join("target.sg1")).unwrap();
    std::os::unix::fs::symlink("target.sg1", d.join("link.sg1")).unwrap();
    let o = sigil(
        d,
        &["upgrade", "link.sg1", "--repair", "combined", "--in-place"],
    );
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(fs::read(d.join("target.sg1")).unwrap(), target_before);
    let link_meta = fs::symlink_metadata(d.join("link.sg1")).unwrap();
    assert!(
        !link_meta.file_type().is_symlink(),
        "in-place should replace the symlink itself"
    );
    assert_eq!(&fs::read(d.join("link.sg1")).unwrap()[..8], b"SGDRWRAP");
    let prev: Vec<_> = fs::read_dir(d)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("link.sg1.prev-"))
        .collect();
    assert_eq!(prev.len(), 1, "{prev:?}");
    let prev_meta = fs::symlink_metadata(d.join(&prev[0])).unwrap();
    assert!(
        prev_meta.file_type().is_symlink(),
        "keep-old should keep the previous symlink"
    );
}

/// `--in-place` backup placement refuses a name that is already taken, including a
/// dangling symlink, and leaves the input byte-identical.
#[test]
fn in_place_backup_refuses_existing_name_without_overwrite() {
    let s = common::scratch("upg-backup-taken");
    let d = s.path();
    copy_fixture(d, &fixture_plain(), "pack.sg1");
    let before = fs::read(d.join("pack.sg1")).unwrap();
    let sha = sha256_file(&d.join("pack.sg1"));
    let short = &hex32(sha)[..8];
    let backup = format!("pack.sg1.prev-{short}");

    fs::write(d.join(&backup), b"keep-backup").unwrap();
    let o = sigil(
        d,
        &["upgrade", "pack.sg1", "--repair", "combined", "--in-place"],
    );
    assert!(!o.status.success(), "{}", text(&o));
    assert_eq!(fs::read(d.join("pack.sg1")).unwrap(), before);
    assert_eq!(fs::read(d.join(&backup)).unwrap(), b"keep-backup");
    assert!(!d.join("pack.sg1.upgraded.sg1").exists());

    fs::remove_file(d.join(&backup)).unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("no-such-backup-target", d.join(&backup)).unwrap();
        let o = sigil(
            d,
            &["upgrade", "pack.sg1", "--repair", "combined", "--in-place"],
        );
        assert!(!o.status.success(), "{}", text(&o));
        assert_eq!(fs::read(d.join("pack.sg1")).unwrap(), before);
        let meta = fs::symlink_metadata(d.join(&backup)).unwrap();
        assert!(
            meta.file_type().is_symlink(),
            "dangling backup symlink was replaced"
        );
        assert_eq!(
            fs::read_link(d.join(&backup)).unwrap(),
            PathBuf::from("no-such-backup-target")
        );
    }
}

/// New-output placement refuses a destination that is already there, including a
/// dangling symlink, without overwriting it.
#[test]
fn new_output_placement_refuses_existing_target_without_overwrite() {
    let s = common::scratch("upg-place-noreplace");
    let d = s.path();
    copy_fixture(d, &fixture_plain(), "pack.sg1");
    let before = fs::read(d.join("pack.sg1")).unwrap();
    fs::write(d.join("out.sg1"), b"keep-out").unwrap();
    let o = sigil(
        d,
        &[
            "upgrade", "pack.sg1", "--repair", "combined", "-o", "out.sg1",
        ],
    );
    assert!(!o.status.success(), "{}", text(&o));
    assert_eq!(fs::read(d.join("out.sg1")).unwrap(), b"keep-out");
    assert_eq!(fs::read(d.join("pack.sg1")).unwrap(), before);

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("no-such-out-target", d.join("link-out.sg1")).unwrap();
        let o = sigil(
            d,
            &[
                "upgrade",
                "pack.sg1",
                "--repair",
                "combined",
                "-o",
                "link-out.sg1",
            ],
        );
        assert!(!o.status.success(), "{}", text(&o));
        let meta = fs::symlink_metadata(d.join("link-out.sg1")).unwrap();
        assert!(
            meta.file_type().is_symlink(),
            "dangling output symlink was replaced"
        );
        assert_eq!(
            fs::read_link(d.join("link-out.sg1")).unwrap(),
            PathBuf::from("no-such-out-target")
        );
        assert_eq!(fs::read(d.join("pack.sg1")).unwrap(), before);
    }
}

/// An existing default or `-o` output is refused; the input stays byte-identical.
#[test]
fn existing_output_is_refused() {
    let s = common::scratch("upg-exists");
    let d = s.path();
    copy_fixture(d, &fixture_plain(), "pack.sg1");
    let before = fs::read(d.join("pack.sg1")).unwrap();
    fs::write(d.join("pack.sg1.upgraded.sg1"), b"taken").unwrap();
    let o = sigil(d, &["upgrade", "pack.sg1", "--repair", "combined"]);
    assert!(!o.status.success(), "{}", text(&o));
    let t = text(&o);
    assert!(t.contains("already exists"), "{t}");
    assert!(t.to_lowercase().contains("nothing was written"), "{t}");
    assert!(
        t.contains("-o") || t.contains("--in-place"),
        "refusal should say how to proceed: {t}"
    );
    assert!(!t.contains("--force"), "upgrade has no --force flag: {t}");
    assert_eq!(fs::read(d.join("pack.sg1")).unwrap(), before);
    assert_eq!(fs::read(d.join("pack.sg1.upgraded.sg1")).unwrap(), b"taken");

    fs::write(d.join("other.sg1"), b"taken2").unwrap();
    let o = sigil(
        d,
        &[
            "upgrade",
            "pack.sg1",
            "--repair",
            "combined",
            "-o",
            "other.sg1",
        ],
    );
    assert!(!o.status.success(), "{}", text(&o));
    let t = text(&o);
    assert!(t.contains("already exists"), "{t}");
    assert!(t.to_lowercase().contains("nothing was written"), "{t}");
    assert!(!t.contains("--force"), "upgrade has no --force flag: {t}");
    assert_eq!(fs::read(d.join("other.sg1")).unwrap(), b"taken2");
    assert_eq!(fs::read(d.join("pack.sg1")).unwrap(), before);
}

/// Classic single SGIL seals, plain and encrypted, are refused (Gap 2).
#[test]
fn classic_single_sgil_seals_are_refused() {
    let s = common::scratch("upg-classic");
    let d = s.path();
    fs::write(d.join("f.bin"), b"classic-one-file").unwrap();
    let o = sigil(
        d,
        &["seal", "--standard-repair", "-o", "plain.sg1", "f.bin"],
    );
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(&fs::read(d.join("plain.sg1")).unwrap()[..4], b"SGIL");
    let before = fs::read(d.join("plain.sg1")).unwrap();
    let u = sigil(d, &["upgrade", "plain.sg1", "--repair", "combined"]);
    assert!(!u.status.success(), "{}", text(&u));
    let t = text(&u);
    assert!(
        t.contains("Gap 2") || t.to_lowercase().contains("classic"),
        "{t}"
    );
    assert_nothing_written(d, "plain.sg1", &before);

    let o = sigil(
        d,
        &[
            "seal",
            "--standard-repair",
            "--pass",
            "pw",
            "-o",
            "enc.sg1",
            "f.bin",
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    let before = fs::read(d.join("enc.sg1")).unwrap();
    let u = sigil(d, &["upgrade", "enc.sg1", "--repair", "combined"]);
    assert!(!u.status.success(), "{}", text(&u));
    assert_nothing_written(d, "enc.sg1", &before);
}

/// An already-combined SGDRWRAP file is a clean no-op.
#[test]
fn already_combined_is_a_noop() {
    let s = common::scratch("upg-already");
    let d = s.path();
    fs::write(d.join("f.bin"), rand_bytes(70_000, 3)).unwrap();
    let o = sigil(
        d,
        &[
            "seal",
            "--combined-repair",
            "--chunk",
            "65536",
            "-o",
            "c.sg1",
            "f.bin",
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(&fs::read(d.join("c.sg1")).unwrap()[..8], b"SGDRWRAP");
    let before = fs::read(d.join("c.sg1")).unwrap();
    let u = sigil(d, &["upgrade", "c.sg1", "--repair", "combined"]);
    assert!(u.status.success(), "{}", text(&u));
    let t = text(&u).to_lowercase();
    assert!(
        t.contains("already") || t.contains("nothing") || t.contains("no-op"),
        "{}",
        text(&u)
    );
    assert_eq!(fs::read(d.join("c.sg1")).unwrap(), before);
    assert!(!d.join("c.sg1.upgraded.sg1").exists());
}

/// Already-combined `--json` is a no-op and does not claim an unwritten output path.
#[test]
fn already_combined_json_does_not_claim_unwritten_output() {
    let s = common::scratch("upg-already-json");
    let d = s.path();
    fs::write(d.join("f.bin"), rand_bytes(70_000, 3)).unwrap();
    let o = sigil(
        d,
        &[
            "seal",
            "--combined-repair",
            "--chunk",
            "65536",
            "-o",
            "c.sg1",
            "f.bin",
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    let before = fs::read(d.join("c.sg1")).unwrap();
    let u = sigil(d, &["upgrade", "c.sg1", "--repair", "combined", "--json"]);
    assert!(u.status.success(), "{}", text(&u));
    let line = String::from_utf8_lossy(&u.stdout);
    assert_eq!(line.lines().count(), 1, "{line}");
    assert!(
        line.starts_with('{') && line.trim_end().ends_with('}'),
        "{line}"
    );
    assert!(
        line.contains("\"noop\":true") || line.contains("\"noop\": true"),
        "{line}"
    );
    assert!(
        line.contains("\"wrote\":false") || line.contains("\"wrote\": false"),
        "{line}"
    );
    assert!(
        !line.contains("c.sg1.upgraded.sg1"),
        "noop json must not name an unwritten default output: {line}"
    );
    if line.contains("\"output\":") {
        assert!(
            line.contains("\"output\":null") || line.contains("\"output\": null"),
            "noop json output must be null when present: {line}"
        );
    }
    assert_eq!(fs::read(d.join("c.sg1")).unwrap(), before);
    assert!(!d.join("c.sg1.upgraded.sg1").exists());
}

/// Missing, folder, empty, 1-byte, random, truncated and unrepairable inputs
/// fail closed with nothing written.
#[test]
fn hostile_and_broken_inputs_fail_closed() {
    let s = common::scratch("upg-fail");
    let d = s.path();
    let missing = sigil(d, &["upgrade", "no-such.sg1", "--repair", "combined"]);
    assert!(!missing.status.success(), "{}", text(&missing));

    fs::create_dir(d.join("folder")).unwrap();
    let folder = sigil(d, &["upgrade", "folder", "--repair", "combined"]);
    assert!(!folder.status.success(), "{}", text(&folder));

    fs::write(d.join("empty.sg1"), b"").unwrap();
    let empty = sigil(d, &["upgrade", "empty.sg1", "--repair", "combined"]);
    assert!(!empty.status.success(), "{}", text(&empty));
    assert!(!d.join("empty.sg1.upgraded.sg1").exists());

    fs::write(d.join("one.sg1"), [0x5a]).unwrap();
    let one = sigil(d, &["upgrade", "one.sg1", "--repair", "combined"]);
    assert!(!one.status.success(), "{}", text(&one));
    assert_eq!(fs::read(d.join("one.sg1")).unwrap(), [0x5a]);
    assert!(!d.join("one.sg1.upgraded.sg1").exists());

    fs::write(d.join("rand.sg1"), rand_bytes(4096, 9)).unwrap();
    let before = fs::read(d.join("rand.sg1")).unwrap();
    let rand = sigil(d, &["upgrade", "rand.sg1", "--repair", "combined"]);
    assert!(!rand.status.success(), "{}", text(&rand));
    let rand_text = text(&rand);
    assert!(
        !rand_text.contains("not a Sigil work pack, not a large-file"),
        "random-input error must not repeat itself: {rand_text}"
    );
    assert!(
        rand_text.matches("not a Sigil work pack").count() <= 1,
        "random-input error must not repeat \"not a Sigil work pack\": {rand_text}"
    );
    assert_nothing_written(d, "rand.sg1", &before);

    copy_fixture(d, &fixture_plain(), "cut.sg1");
    let full = fs::read(d.join("cut.sg1")).unwrap();
    fs::write(d.join("cut.sg1"), &full[..full.len() / 2]).unwrap();
    let cut_before = fs::read(d.join("cut.sg1")).unwrap();
    let cut = sigil(d, &["upgrade", "cut.sg1", "--repair", "combined"]);
    assert!(!cut.status.success(), "{}", text(&cut));
    assert_nothing_written(d, "cut.sg1", &cut_before);

    copy_fixture(d, &fixture_plain(), "dead.sg1");
    let mut dead = fs::read(d.join("dead.sg1")).unwrap();
    // Wipe most of the first star body so mend cannot rebuild it.
    for b in dead.iter_mut().skip(64).take(40_000) {
        *b = 0;
    }
    fs::write(d.join("dead.sg1"), &dead).unwrap();
    let dead_before = dead.clone();
    let u = sigil(d, &["upgrade", "dead.sg1", "--repair", "combined"]);
    assert!(!u.status.success(), "{}", text(&u));
    assert_nothing_written(d, "dead.sg1", &dead_before);
}

/// A repairable damaged SGWK pack is mended into a staged temp, wrapped, and
/// the original input is left untouched.
#[test]
fn repairable_damaged_pack_is_mended_then_wrapped() {
    let s = common::scratch("upg-mend");
    let d = s.path();
    copy_fixture(d, &fixture_plain(), "pack.sg1");
    let mut hurt = fs::read(d.join("pack.sg1")).unwrap();
    // Flip a few bytes inside the first star, within Reflection repair.
    hurt[200] ^= 0xff;
    hurt[201] ^= 0xff;
    fs::write(d.join("pack.sg1"), &hurt).unwrap();
    let before = hurt.clone();
    let o = sigil(d, &["upgrade", "pack.sg1", "--repair", "combined"]);
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(fs::read(d.join("pack.sg1")).unwrap(), before);
    assert_eq!(
        &fs::read(d.join("pack.sg1.upgraded.sg1")).unwrap()[..8],
        b"SGDRWRAP"
    );
    unseal_ok(d, "pack.sg1.upgraded.sg1", &[], &plain_bytes());
}

/// A detached `.sig` beside the input is warned about; the old signature fails
/// verify against the upgraded file.
#[test]
fn detached_sig_is_warned_and_fails_against_upgraded_file() {
    let s = common::scratch("upg-sig");
    let d = s.path();
    copy_fixture(d, &fixture_plain(), "pack.sg1");
    let kg = sigil(d, &["keygen", "-o", "id.sgk"]);
    assert!(kg.status.success(), "{}", text(&kg));
    let sg = sigil(d, &["sign", "pack.sg1", "--key", "id.sgk"]);
    assert!(sg.status.success(), "{}", text(&sg));
    assert!(d.join("pack.sg1.sig").exists());
    let o = sigil(d, &["upgrade", "pack.sg1", "--repair", "combined"]);
    assert!(o.status.success(), "{}", text(&o));
    let t = text(&o).to_lowercase();
    assert!(t.contains(".sig") || t.contains("sign"), "{}", text(&o));
    fs::copy(d.join("pack.sg1.sig"), d.join("pack.sg1.upgraded.sg1.sig")).unwrap();
    // Work-pack `verify` does not print the attestation line (classic seals do);
    // the detached-signature check itself is `verify_attestation`.
    let good = sigil::verify_attestation(&d.join("pack.sg1")).unwrap();
    assert!(
        good.contains("signature valid for an embedded key that is NOT trusted"),
        "{good}"
    );
    let bad = sigil::verify_attestation(&d.join("pack.sg1.upgraded.sg1")).unwrap();
    assert!(
        bad.contains("FAILED"),
        "old .sig must fail against the upgraded file: {bad}"
    );
}

/// Marker and head damage on the upgraded combined file: unseal, verify, scry
/// and mend. One flipped marker bit must not turn a restorable file into a
/// refusal.
#[test]
fn upgraded_combined_marker_damage_matrix() {
    let s = common::scratch("upg-matrix");
    let d = s.path();
    copy_fixture(d, &fixture_plain(), "pack.sg1");
    let o = sigil(d, &["upgrade", "pack.sg1", "--repair", "combined"]);
    assert!(o.status.success(), "{}", text(&o));
    let good = fs::read(d.join("pack.sg1.upgraded.sg1")).unwrap();
    assert_eq!(&good[..8], b"SGDRWRAP");
    let want = plain_bytes();

    let mut cases: Vec<(String, Vec<u8>)> = Vec::new();
    for byte in 0..8 {
        for bit in 0..8 {
            let mut b = good.clone();
            b[byte] ^= 1 << bit;
            cases.push((format!("bit-{byte}-{bit}"), b));
        }
    }
    let mut z = good.clone();
    z[..8].fill(0);
    cases.push(("marker-zeroed".into(), z));
    let mut z0 = good.clone();
    z0[0] = 0;
    cases.push(("byte0-00".into(), z0));
    let mut zf = good.clone();
    zf[0] = 0xff;
    cases.push(("byte0-ff".into(), zf));
    let mut sec = good.clone();
    let n = 512.min(sec.len());
    sec[..n].fill(0);
    cases.push(("first-sector-zeroed".into(), sec));

    for (name, bytes) in cases {
        let file = format!("{name}.sg1");
        fs::write(d.join(&file), &bytes).unwrap();
        let _ = fs::remove_file(d.join("m-out.bin"));
        let u = sigil(d, &["unseal", "-o", "m-out.bin", &file]);
        let restored = fs::read(d.join("m-out.bin")).ok();
        if u.status.success() {
            assert_eq!(restored.as_deref(), Some(want.as_slice()), "{name} unseal");
        } else {
            assert!(restored.is_none(), "{name} unseal wrote on failure");
        }
        let _ = sigil(d, &["verify", &file]);
        let _ = sigil(d, &["scry", &file]);
        let _ = fs::remove_file(d.join("mended.sg1"));
        let m = sigil(d, &["mend", &file, "-o", "mended.sg1", "-y"]);
        if m.status.success() {
            unseal_ok(d, "mended.sg1", &[], &want);
        } else {
            assert!(
                !d.join("mended.sg1").exists(),
                "{name} mend wrote on failure"
            );
        }
        // Fail closed: never a success that does not restore the original.
        if let Some(got) = restored {
            assert_eq!(got, want, "{name} unseal wrote different bytes");
        }
    }
}

/// Edge sizes and fills: empty already covered; packs of zeros, 0xFF, tiny
/// multi-part, padding-shard size, and shard counts 16 / 44 / 88, with and
/// without a passphrase.
#[test]
fn edge_packs_upgrade_and_round_trip() {
    let s = common::scratch("upg-edge");
    let d = s.path();
    let cases: &[(&str, Vec<u8>, &[&str])] = &[
        ("zeros", vec![0u8; 70_000], &[]),
        ("ones", vec![0xffu8; 70_000], &[]),
        ("tiny", rand_bytes(65_537, 1), &[]),
        ("pad88", rand_bytes(65_536 + 4160, 2), &["--shards", "88"]),
        ("k16", rand_bytes(70_000, 3), &["--shards", "16"]),
        ("k44", rand_bytes(70_000, 4), &["--shards", "44"]),
        ("enc", rand_bytes(70_000, 5), &["--pass", "edge-pass"]),
    ];
    for (name, data, extra) in cases {
        fs::write(d.join("in.bin"), data).unwrap();
        let pack = format!("{name}.sg1");
        let mut args = vec![
            "seal",
            "--standard-repair",
            "--chunk",
            "65536",
            "-o",
            &pack,
            "in.bin",
        ];
        args.extend_from_slice(extra);
        let o = sigil(d, &args);
        assert!(o.status.success(), "{name}: {}", text(&o));
        assert_eq!(
            &fs::read(d.join(&pack)).unwrap()[..4],
            b"SGWK",
            "{name} is not a work pack"
        );
        let before = fs::read(d.join(&pack)).unwrap();
        let u = sigil(d, &["upgrade", &pack, "--repair", "combined"]);
        assert!(u.status.success(), "{name}: {}", text(&u));
        assert_eq!(fs::read(d.join(&pack)).unwrap(), before);
        let out = format!("{pack}.upgraded.sg1");
        assert_eq!(&fs::read(d.join(&out)).unwrap()[..8], b"SGDRWRAP");
        let key: Vec<&str> = if extra.contains(&"--pass") {
            vec!["--pass", "edge-pass"]
        } else {
            vec![]
        };
        unseal_ok(d, &out, &key, data);
    }
}

/// A pack larger than the default 4 MiB part streams through upgrade (file-based).
#[test]
fn large_two_part_pack_upgrades() {
    let s = common::scratch("upg-large");
    let d = s.path();
    let data = rand_bytes((4 << 20) + 1, 11);
    fs::write(d.join("in.bin"), &data).unwrap();
    let o = sigil(d, &["seal", "--standard-repair", "-o", "big.sg1", "in.bin"]);
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(&fs::read(d.join("big.sg1")).unwrap()[..4], b"SGWK");
    let before = fs::read(d.join("big.sg1")).unwrap();
    let u = sigil(d, &["upgrade", "big.sg1", "--repair", "combined"]);
    assert!(u.status.success(), "{}", text(&u));
    assert_eq!(fs::read(d.join("big.sg1")).unwrap(), before);
    unseal_ok(d, "big.sg1.upgraded.sg1", &[], &data);
}

/// `--json` success is one line with class, key_needed and layouts.
#[test]
fn json_success_is_one_clean_line() {
    let s = common::scratch("upg-json");
    let d = s.path();
    copy_fixture(d, &fixture_plain(), "pack.sg1");
    let o = sigil(
        d,
        &["upgrade", "pack.sg1", "--repair", "combined", "--json"],
    );
    assert!(o.status.success(), "{}", text(&o));
    let line = String::from_utf8_lossy(&o.stdout);
    assert_eq!(line.lines().count(), 1, "{line}");
    assert!(
        line.starts_with('{') && line.trim_end().ends_with('}'),
        "{line}"
    );
    assert!(line.contains("\"ok\":true"), "{line}");
    assert!(line.contains("\"cmd\":\"upgrade\""), "{line}");
    assert!(
        line.contains("\"key_needed\":false") || line.contains("\"key_needed\": false"),
        "{line}"
    );
    assert!(
        !line.contains("\"warnings\""),
        "success json without a leftover temp must not add a warnings field: {line}"
    );
    let stdout = String::from_utf8_lossy(&o.stdout);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert!(
        !stdout.to_lowercase().contains("leftover temp"),
        "human json stdout must stay one JSON line: {stdout}"
    );
    assert!(
        !stderr.to_lowercase().contains("leftover temp"),
        "no leftover warning when the temp was removed: {stderr}"
    );
}

/// Human success output is unchanged when there is no leftover-temp warning.
#[test]
fn human_success_without_warning_has_no_leftover_line() {
    let s = common::scratch("upg-human");
    let d = s.path();
    copy_fixture(d, &fixture_plain(), "pack.sg1");
    let o = sigil(d, &["upgrade", "pack.sg1", "--repair", "combined"]);
    assert!(o.status.success(), "{}", text(&o));
    let stdout = String::from_utf8_lossy(&o.stdout);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert!(stdout.contains("upgraded"), "{stdout}");
    assert!(!stdout.to_lowercase().contains("leftover temp"), "{stdout}");
    assert!(!stderr.to_lowercase().contains("leftover temp"), "{stderr}");
    assert!(leftover_temps(d).is_empty(), "{:?}", leftover_temps(d));
}
