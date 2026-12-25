//! CLI: `sigil drill ARCHIVE` proves an existing archive can be verified (and, with a
//! key, opened) into a private scratch folder, writes an optional dated receipt, and
//! always deletes the scratch folder. The archive itself is never changed.
mod common;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn sigil(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .env_remove("SIGIL_SOFT_AUTHENTICATOR")
        .args(common::pass_via_file(args))
        .stdin(Stdio::null())
        .output()
        .expect("run sigil")
}

fn sigil_tmp(dir: &Path, tmp: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .env("TMPDIR", tmp)
        .env_remove("SIGIL_SOFT_AUTHENTICATOR")
        .args(common::pass_via_file(args))
        .stdin(Stdio::null())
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

fn sha256_file(p: &Path) -> String {
    let o = Command::new("sha256sum")
        .arg(p)
        .output()
        .expect("sha256sum");
    assert!(o.status.success());
    String::from_utf8_lossy(&o.stdout)
        .split_whitespace()
        .next()
        .unwrap()
        .to_string()
}

fn noise(n: usize, mut x: u64) -> Vec<u8> {
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

fn owner_only(p: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(p, fs::Permissions::from_mode(0o600)).unwrap();
    }
    #[cfg(not(unix))]
    let _ = p;
}

fn write_pass(dir: &Path, name: &str, pass: &str) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, format!("{pass}\n")).unwrap();
    owner_only(&p);
    p
}

fn leftover_scratch(tmp: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(tmp)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("sigil-drill-") || n.starts_with(".sigil-out-"))
        .collect();
    v.sort();
    v
}

fn assert_untouched(path: &Path, before: &str) {
    assert_eq!(sha256_file(path), before, "archive bytes changed");
}

fn assert_pass_summary(out: &str) {
    assert!(out.contains("PASS"), "{out}");
    assert!(
        out.to_lowercase().contains("keyless") || out.to_lowercase().contains("keyed"),
        "{out}"
    );
    assert!(
        out.to_lowercase().contains("scratch") && out.to_lowercase().contains("clean"),
        "{out}"
    );
}

#[test]
fn keyless_plain_seal_passes_and_leaves_archive_and_scratch_clean() {
    let d = common::scratch("drill-plain");
    let tmp = common::scratch("drill-plain-tmp");
    fs::write(d.join("a.bin"), noise(2048, 1)).unwrap();
    let o = sigil(&d, &["seal", "--standard-repair", "-o", "a.sg1", "a.bin"]);
    assert!(o.status.success(), "{}", text(&o));
    let before = sha256_file(&d.join("a.sg1"));
    let o = sigil_tmp(&d, tmp.path(), &["drill", "a.sg1"]);
    let out = text(&o);
    assert!(o.status.success(), "{out}");
    assert_pass_summary(&out);
    assert!(
        out.contains(&before) || out.to_lowercase().contains("sha-256"),
        "{out}"
    );
    assert_untouched(&d.join("a.sg1"), &before);
    assert!(
        leftover_scratch(tmp.path()).is_empty(),
        "{:?}",
        leftover_scratch(tmp.path())
    );
}

#[test]
fn keyless_encrypted_seal_verifies_without_a_key() {
    let d = common::scratch("drill-enc");
    let tmp = common::scratch("drill-enc-tmp");
    fs::write(d.join("a.bin"), noise(1500, 2)).unwrap();
    write_pass(&d, "pw", "drill-pass");
    let o = sigil(
        &d,
        &[
            "seal",
            "--standard-repair",
            "--pass-file",
            "pw",
            "-o",
            "a.sg1",
            "a.bin",
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    let before = sha256_file(&d.join("a.sg1"));
    let o = sigil_tmp(&d, tmp.path(), &["drill", "a.sg1"]);
    let out = text(&o);
    assert!(o.status.success(), "{out}");
    assert!(out.to_lowercase().contains("keyless"), "{out}");
    assert_untouched(&d.join("a.sg1"), &before);
    assert!(leftover_scratch(tmp.path()).is_empty());
}

#[test]
fn keyed_encrypted_seal_unseals_and_cleans_plaintext() {
    let d = common::scratch("drill-keyed");
    let tmp = common::scratch("drill-keyed-tmp");
    fs::write(d.join("a.bin"), noise(1800, 3)).unwrap();
    write_pass(&d, "pw", "drill-pass");
    let o = sigil(
        &d,
        &[
            "seal",
            "--standard-repair",
            "--pass-file",
            "pw",
            "-o",
            "a.sg1",
            "a.bin",
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    let before = sha256_file(&d.join("a.sg1"));
    let o = sigil_tmp(&d, tmp.path(), &["drill", "a.sg1", "--pass-file", "pw"]);
    let out = text(&o);
    assert!(o.status.success(), "{out}");
    assert!(out.to_lowercase().contains("keyed"), "{out}");
    assert_untouched(&d.join("a.sg1"), &before);
    assert!(leftover_scratch(tmp.path()).is_empty());
    // No plaintext of the original file left in the working folder.
    assert!(!d.join("a.bin.recovered").exists());
}

#[test]
fn keyed_wrong_pass_fails_closed() {
    let d = common::scratch("drill-wrong");
    let tmp = common::scratch("drill-wrong-tmp");
    fs::write(d.join("a.bin"), noise(1200, 4)).unwrap();
    write_pass(&d, "pw", "right-pass");
    write_pass(&d, "bad", "wrong-pass");
    let o = sigil(
        &d,
        &[
            "seal",
            "--standard-repair",
            "--pass-file",
            "pw",
            "-o",
            "a.sg1",
            "a.bin",
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    let before = sha256_file(&d.join("a.sg1"));
    let o = sigil_tmp(&d, tmp.path(), &["drill", "a.sg1", "--pass-file", "bad"]);
    let out = text(&o);
    assert!(!o.status.success(), "{out}");
    assert!(
        out.contains("FAIL") || out.to_lowercase().contains("fail"),
        "{out}"
    );
    assert_untouched(&d.join("a.sg1"), &before);
    assert!(leftover_scratch(tmp.path()).is_empty());
}

#[test]
fn json_is_one_line_on_pass_and_fail() {
    let d = common::scratch("drill-json");
    fs::write(d.join("a.bin"), noise(800, 5)).unwrap();
    let o = sigil(&d, &["seal", "--standard-repair", "-o", "a.sg1", "a.bin"]);
    assert!(o.status.success(), "{}", text(&o));
    let o = sigil(&d, &["drill", "--json", "a.sg1"]);
    assert!(o.status.success(), "{}", text(&o));
    let line = String::from_utf8_lossy(&o.stdout);
    let lines: Vec<&str> = line.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 1, "{line}");
    assert!(
        lines[0].starts_with('{') && lines[0].ends_with('}'),
        "{line}"
    );
    assert!(lines[0].contains("\"ok\":true"), "{line}");
    assert!(lines[0].contains("\"mode\":\"keyless\""), "{line}");
    assert!(lines[0].contains("\"sha256\":\""), "{line}");

    fs::write(d.join("junk.sg1"), b"not-a-sigil-file!!!!").unwrap();
    let o = sigil(&d, &["drill", "--json", "junk.sg1"]);
    assert!(!o.status.success(), "{}", text(&o));
    let line = String::from_utf8_lossy(&o.stdout);
    let lines: Vec<&str> = line.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 1, "{line}");
    assert!(
        lines[0].starts_with('{') && lines[0].ends_with('}'),
        "{line}"
    );
    assert!(lines[0].contains("\"ok\":false"), "{line}");
}

#[test]
fn receipt_is_written_once_and_existing_path_is_refused() {
    let d = common::scratch("drill-receipt");
    fs::write(d.join("a.bin"), noise(900, 6)).unwrap();
    let o = sigil(&d, &["seal", "--standard-repair", "-o", "a.sg1", "a.bin"]);
    assert!(o.status.success(), "{}", text(&o));
    let o = sigil(&d, &["drill", "a.sg1", "--receipt", "drill.txt"]);
    assert!(o.status.success(), "{}", text(&o));
    let body = fs::read_to_string(d.join("drill.txt")).unwrap();
    assert!(body.contains("PASS"), "{body}");
    let o = sigil(&d, &["drill", "a.sg1", "--receipt", "drill.txt"]);
    let out = text(&o);
    assert!(!o.status.success(), "{out}");
    assert!(!out.contains("--force"), "{out}");
    assert_eq!(fs::read_to_string(d.join("drill.txt")).unwrap(), body);
}

#[test]
fn json_receipt_is_json() {
    let d = common::scratch("drill-jreceipt");
    fs::write(d.join("a.bin"), noise(700, 7)).unwrap();
    let o = sigil(&d, &["seal", "--standard-repair", "-o", "a.sg1", "a.bin"]);
    assert!(o.status.success(), "{}", text(&o));
    let o = sigil(&d, &["drill", "--json", "a.sg1", "--receipt", "drill.json"]);
    assert!(o.status.success(), "{}", text(&o));
    let body = fs::read_to_string(d.join("drill.json")).unwrap();
    let body = body.trim();
    assert!(body.starts_with('{') && body.ends_with('}'), "{body}");
    assert!(body.contains("\"ok\":true"), "{body}");
}

#[test]
fn work_pack_plain_and_encrypted() {
    let d = common::scratch("drill-pack");
    let tmp = common::scratch("drill-pack-tmp");
    // One byte over the default 4 MiB chunk so the file is an SGWK pack.
    fs::write(d.join("big.bin"), noise(4 * 1024 * 1024 + 32, 8)).unwrap();
    let o = sigil(
        &d,
        &["seal", "--standard-repair", "-o", "big.sg1", "big.bin"],
    );
    assert!(o.status.success(), "{}", text(&o));
    let raw = fs::read(d.join("big.sg1")).unwrap();
    assert_eq!(&raw[..4], b"SGWK");
    let before = sha256_file(&d.join("big.sg1"));
    let o = sigil_tmp(&d, tmp.path(), &["drill", "big.sg1"]);
    assert!(o.status.success(), "{}", text(&o));
    assert_untouched(&d.join("big.sg1"), &before);

    write_pass(&d, "pw", "pack-pass");
    let o = sigil(
        &d,
        &[
            "seal",
            "--standard-repair",
            "--pass-file",
            "pw",
            "-o",
            "locked.sg1",
            "big.bin",
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    let before = sha256_file(&d.join("locked.sg1"));
    let o = sigil_tmp(&d, tmp.path(), &["drill", "locked.sg1"]);
    assert!(o.status.success(), "{}", text(&o));
    let o = sigil_tmp(
        &d,
        tmp.path(),
        &["drill", "locked.sg1", "--pass-file", "pw"],
    );
    assert!(o.status.success(), "{}", text(&o));
    assert_untouched(&d.join("locked.sg1"), &before);
    assert!(leftover_scratch(tmp.path()).is_empty());
}

#[test]
fn combined_repair_archive() {
    let d = common::scratch("drill-cmb");
    fs::write(d.join("m.bin"), noise(1 << 20, 9)).unwrap();
    let o = sigil(&d, &["seal", "-o", "m.sg1", "m.bin"]);
    assert!(o.status.success(), "{}", text(&o));
    let raw = fs::read(d.join("m.sg1")).unwrap();
    assert_eq!(&raw[..8], b"SGDRWRAP");
    let before = sha256_file(&d.join("m.sg1"));
    let o = sigil(&d, &["drill", "m.sg1"]);
    assert!(o.status.success(), "{}", text(&o));
    assert_untouched(&d.join("m.sg1"), &before);
}

#[test]
fn tome_plain_and_encrypted() {
    let d = common::scratch("drill-tome");
    let tmp = common::scratch("drill-tome-tmp");
    fs::create_dir(d.join("tree")).unwrap();
    fs::write(d.join("tree/a.txt"), b"hello tome").unwrap();
    fs::write(d.join("tree/b.txt"), noise(400, 10)).unwrap();
    let o = sigil(&d, &["seal", "-o", "tree.sg1", "tree"]);
    assert!(o.status.success(), "{}", text(&o));
    let before = sha256_file(&d.join("tree.sg1"));
    let o = sigil_tmp(&d, tmp.path(), &["drill", "tree.sg1"]);
    assert!(o.status.success(), "{}", text(&o));
    assert_untouched(&d.join("tree.sg1"), &before);

    write_pass(&d, "pw", "tome-pass");
    let o = sigil(
        &d,
        &["seal", "--pass-file", "pw", "-o", "locked.sg1", "tree"],
    );
    assert!(o.status.success(), "{}", text(&o));
    let before = sha256_file(&d.join("locked.sg1"));
    let o = sigil_tmp(&d, tmp.path(), &["drill", "locked.sg1"]);
    assert!(o.status.success(), "{}", text(&o));
    let o = sigil_tmp(
        &d,
        tmp.path(),
        &["drill", "locked.sg1", "--pass-file", "pw"],
    );
    assert!(o.status.success(), "{}", text(&o));
    assert_untouched(&d.join("locked.sg1"), &before);
    assert!(leftover_scratch(tmp.path()).is_empty());
}

#[test]
fn talisman_key_opens_keyed_drill() {
    let d = common::scratch("drill-key");
    fs::write(d.join("a.bin"), noise(640, 11)).unwrap();
    fs::write(d.join("usb.key"), noise(32, 12)).unwrap();
    let o = sigil(
        &d,
        &[
            "seal",
            "--standard-repair",
            "--talisman",
            "usb.key",
            "-o",
            "a.sg1",
            "a.bin",
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    let before = sha256_file(&d.join("a.sg1"));
    let o = sigil(&d, &["drill", "a.sg1", "--key", "usb.key"]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(text(&o).to_lowercase().contains("keyed"), "{}", text(&o));
    fs::write(d.join("other.key"), noise(32, 13)).unwrap();
    let o = sigil(&d, &["drill", "a.sg1", "--key", "other.key"]);
    assert!(!o.status.success(), "{}", text(&o));
    assert_untouched(&d.join("a.sg1"), &before);
}

#[test]
fn pass_file_and_key_together_are_refused() {
    let d = common::scratch("drill-both");
    fs::write(d.join("a.bin"), b"x").unwrap();
    write_pass(&d, "pw", "p");
    fs::write(d.join("k"), b"key-bytes").unwrap();
    let o = sigil(&d, &["seal", "--standard-repair", "-o", "a.sg1", "a.bin"]);
    assert!(o.status.success(), "{}", text(&o));
    let o = sigil(&d, &["drill", "a.sg1", "--pass-file", "pw", "--key", "k"]);
    assert!(!o.status.success(), "{}", text(&o));
}

#[test]
fn tampered_truncated_empty_tiny_random_missing_and_directory_fail_closed() {
    let d = common::scratch("drill-bad");
    let tmp = common::scratch("drill-bad-tmp");
    fs::write(d.join("a.bin"), noise(1600, 14)).unwrap();
    let o = sigil(&d, &["seal", "--standard-repair", "-o", "a.sg1", "a.bin"]);
    assert!(o.status.success(), "{}", text(&o));
    let before = sha256_file(&d.join("a.sg1"));

    let mut tampered = fs::read(d.join("a.sg1")).unwrap();
    // Flip enough of the seal that it will not open as-is (past the repair budget).
    let start = tampered.len() / 4;
    let end = (start + tampered.len() / 2).min(tampered.len());
    for b in &mut tampered[start..end] {
        *b ^= 0xff;
    }
    fs::write(d.join("tampered.sg1"), &tampered).unwrap();
    let t_before = sha256_file(&d.join("tampered.sg1"));
    let o = sigil_tmp(&d, tmp.path(), &["drill", "tampered.sg1"]);
    assert!(!o.status.success(), "{}", text(&o));
    assert_untouched(&d.join("tampered.sg1"), &t_before);

    let raw = fs::read(d.join("a.sg1")).unwrap();
    fs::write(d.join("cut.sg1"), &raw[..raw.len() / 3]).unwrap();
    let c_before = sha256_file(&d.join("cut.sg1"));
    let o = sigil_tmp(&d, tmp.path(), &["drill", "cut.sg1"]);
    assert!(!o.status.success(), "{}", text(&o));
    assert_untouched(&d.join("cut.sg1"), &c_before);

    fs::write(d.join("empty"), b"").unwrap();
    let o = sigil_tmp(&d, tmp.path(), &["drill", "empty"]);
    assert!(!o.status.success(), "{}", text(&o));

    fs::write(d.join("one"), b"x").unwrap();
    let o = sigil_tmp(&d, tmp.path(), &["drill", "one"]);
    assert!(!o.status.success(), "{}", text(&o));

    fs::write(d.join("rand"), noise(64, 15)).unwrap();
    let o = sigil_tmp(&d, tmp.path(), &["drill", "rand"]);
    assert!(!o.status.success(), "{}", text(&o));

    let o = sigil_tmp(&d, tmp.path(), &["drill", "missing.sg1"]);
    assert!(!o.status.success(), "{}", text(&o));

    fs::create_dir(d.join("folder")).unwrap();
    let o = sigil_tmp(&d, tmp.path(), &["drill", "folder"]);
    assert!(!o.status.success(), "{}", text(&o));

    assert_untouched(&d.join("a.sg1"), &before);
    assert!(
        leftover_scratch(tmp.path()).is_empty(),
        "{:?}",
        leftover_scratch(tmp.path())
    );
}

#[test]
fn help_lists_drill() {
    let d = common::scratch("drill-help");
    let o = sigil(&d, &["drill", "--help"]);
    let out = text(&o);
    assert!(o.status.success(), "{out}");
    assert!(out.contains("--pass-file"), "{out}");
    assert!(out.contains("--key"), "{out}");
    assert!(out.contains("--receipt"), "{out}");
    assert!(out.contains("--json"), "{out}");
    assert!(!out.contains("--force"), "{out}");
}
