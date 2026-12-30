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
        .filter(|n| {
            n.starts_with("sigil-drill-")
                || n.starts_with(".sigil-drill-")
                || n.starts_with(".sigil-out-")
        })
        .collect();
    v.sort();
    v
}

fn seal_plain(dir: &Path, payload: &[u8]) {
    fs::write(dir.join("a.bin"), payload).unwrap();
    let o = sigil(dir, &["seal", "--standard-repair", "-o", "a.sg1", "a.bin"]);
    assert!(o.status.success(), "{}", text(&o));
}

fn wait_for_scratch(tmp: &Path) -> PathBuf {
    for _ in 0..200 {
        let left = leftover_scratch(tmp);
        if let Some(name) = left.first() {
            return tmp.join(name);
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    panic!("drill scratch folder did not appear in {}", tmp.display());
}

#[cfg(unix)]
fn spawn_drill(dir: &Path, tmp: &Path) -> std::process::Child {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .env("TMPDIR", tmp)
        .env_remove("SIGIL_SOFT_AUTHENTICATOR")
        .args(["drill", "a.sg1"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn drill")
}

#[cfg(unix)]
fn collect_exit(mut child: std::process::Child, why: &str, rounds: u32) -> Output {
    for _ in 0..rounds {
        if child.try_wait().ok().flatten().is_some() {
            return child.wait_with_output().expect("collect drill output");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("drill did not exit after {why}");
}

#[cfg(unix)]
fn wait_exit(child: std::process::Child, sig: &str) -> Output {
    let pid = child.id();
    let _ = Command::new("kill").args([sig, &pid.to_string()]).status();
    collect_exit(child, sig, 80)
}

#[cfg(unix)]
fn send_sig(pid: u32, sig: &str) {
    let _ = Command::new("kill").args([sig, &pid.to_string()]).status();
}

#[cfg(unix)]
fn wait_exit_two(child: std::process::Child, first: &str, second: &str) -> Output {
    let pid = child.id();
    send_sig(pid, first);
    send_sig(pid, second);
    collect_exit(child, &format!("{first} then {second}"), 160)
}

#[cfg(unix)]
fn assert_stopped_drill(o: &Output, tmp: &Path, archive: &Path, before: &str) {
    let out = text(o);
    assert!(
        leftover_scratch(tmp).is_empty(),
        "stopped drill must remove scratch: {:?}",
        leftover_scratch(tmp)
    );
    assert!(
        !out.contains("archive bytes changed"),
        "stopped drill must not claim the archive changed: {out}"
    );
    assert!(
        !out.contains("(unread)"),
        "stopped drill must print the real SHA-256: {out}"
    );
    assert!(
        out.to_lowercase().contains("stopped"),
        "stopped drill must keep the stop reason: {out}"
    );
    assert!(
        out.contains(before),
        "stopped drill must print the input SHA-256 {before}: {out}"
    );
    assert_eq!(
        o.status.code(),
        Some(130),
        "stopped drill must exit 130: {out}"
    );
    assert_untouched(archive, before);
}

#[cfg(unix)]
fn dir_has_nonzero_file(dir: &Path) -> bool {
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    for ent in rd.flatten() {
        let path = ent.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_file() && meta.len() > 0 {
            return true;
        }
        if meta.is_dir() && dir_has_nonzero_file(&path) {
            return true;
        }
    }
    false
}

#[cfg(unix)]
fn wait_for_out_data(scratch: &Path) {
    let out = scratch.join("out");
    for _ in 0..400 {
        if dir_has_nonzero_file(&out) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!(
        "drill out/ did not receive decrypted data in {}",
        scratch.display()
    );
}

fn pid_alive(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

fn unused_pid() -> u32 {
    for pid in (900_000..999_999).rev() {
        if !pid_alive(pid) {
            return pid;
        }
    }
    panic!("no unused pid found");
}

/// Damage a seal so it still opens, but `scry` reports that it needs repair.
fn torn_but_openable(dir: &Path) {
    let raw = fs::read(dir.join("a.sg1")).unwrap();
    let original = fs::read(dir.join("a.bin")).unwrap();
    for i in (raw.len() / 5..raw.len()).step_by(17) {
        let mut damaged = raw.clone();
        damaged[i] ^= 0xff;
        fs::write(dir.join("torn.sg1"), &damaged).unwrap();
        let scry = sigil(dir, &["scry", "torn.sg1"]);
        let report = text(&scry);
        if !report.to_lowercase().contains("needs repair") {
            continue;
        }
        let opened = sigil(dir, &["unseal", "-o", "opened.bin", "torn.sg1"]);
        if opened.status.success()
            && fs::read(dir.join("opened.bin")).ok().as_deref() == Some(&original)
        {
            let _ = fs::remove_file(dir.join("opened.bin"));
            return;
        }
        let _ = fs::remove_file(dir.join("opened.bin"));
    }
    panic!("could not make a damaged-but-openable archive");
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
    assert!(
        !out.contains("--identity"),
        "wrong-key error must not mention --identity: {out}"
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

#[cfg(unix)]
#[test]
fn sigterm_mid_drill_removes_scratch() {
    let d = common::scratch("drill-term");
    let tmp = common::scratch("drill-term-tmp");
    // Large enough that the scratch folder is visible before the drill finishes.
    seal_plain(&d, &noise(6 * 1024 * 1024, 21));
    let before = sha256_file(&d.join("a.sg1"));
    let child = spawn_drill(&d, tmp.path());
    let _scratch = wait_for_scratch(tmp.path());
    let o = wait_exit(child, "-TERM");
    assert_stopped_drill(&o, tmp.path(), &d.join("a.sg1"), &before);
}

#[cfg(unix)]
#[test]
fn sigint_mid_drill_removes_scratch() {
    let d = common::scratch("drill-int");
    let tmp = common::scratch("drill-int-tmp");
    seal_plain(&d, &noise(6 * 1024 * 1024, 22));
    let before = sha256_file(&d.join("a.sg1"));
    let child = spawn_drill(&d, tmp.path());
    let _scratch = wait_for_scratch(tmp.path());
    let o = wait_exit(child, "-INT");
    assert_stopped_drill(&o, tmp.path(), &d.join("a.sg1"), &before);
}

#[cfg(unix)]
#[test]
fn sighup_mid_drill_removes_scratch() {
    let d = common::scratch("drill-hup");
    let tmp = common::scratch("drill-hup-tmp");
    seal_plain(&d, &noise(6 * 1024 * 1024, 28));
    let before = sha256_file(&d.join("a.sg1"));
    let child = spawn_drill(&d, tmp.path());
    let _scratch = wait_for_scratch(tmp.path());
    let o = wait_exit(child, "-HUP");
    assert_stopped_drill(&o, tmp.path(), &d.join("a.sg1"), &before);
}

#[cfg(unix)]
#[test]
fn two_stop_signals_mid_drill_remove_scratch() {
    let d = common::scratch("drill-two-term");
    let tmp = common::scratch("drill-two-term-tmp");
    // Large enough that out/ holds decrypted bytes before the drill finishes.
    seal_plain(&d, &noise(12 * 1024 * 1024, 24));
    let before = sha256_file(&d.join("a.sg1"));
    let child = spawn_drill(&d, tmp.path());
    let scratch = wait_for_scratch(tmp.path());
    wait_for_out_data(&scratch);
    let o = wait_exit_two(child, "-TERM", "-TERM");
    assert_stopped_drill(&o, tmp.path(), &d.join("a.sg1"), &before);
}

#[cfg(unix)]
#[test]
fn two_int_signals_mid_drill_remove_scratch() {
    let d = common::scratch("drill-two-int");
    let tmp = common::scratch("drill-two-int-tmp");
    seal_plain(&d, &noise(12 * 1024 * 1024, 25));
    let before = sha256_file(&d.join("a.sg1"));
    let child = spawn_drill(&d, tmp.path());
    let scratch = wait_for_scratch(tmp.path());
    wait_for_out_data(&scratch);
    let o = wait_exit_two(child, "-INT", "-INT");
    assert_stopped_drill(&o, tmp.path(), &d.join("a.sg1"), &before);
}

#[cfg(unix)]
#[test]
fn term_then_int_mid_drill_remove_scratch() {
    let d = common::scratch("drill-term-int");
    let tmp = common::scratch("drill-term-int-tmp");
    seal_plain(&d, &noise(12 * 1024 * 1024, 29));
    let before = sha256_file(&d.join("a.sg1"));
    let child = spawn_drill(&d, tmp.path());
    let scratch = wait_for_scratch(tmp.path());
    wait_for_out_data(&scratch);
    let o = wait_exit_two(child, "-TERM", "-INT");
    assert_stopped_drill(&o, tmp.path(), &d.join("a.sg1"), &before);
}

#[cfg(unix)]
#[test]
fn two_hup_signals_mid_drill_remove_scratch() {
    let d = common::scratch("drill-two-hup");
    let tmp = common::scratch("drill-two-hup-tmp");
    seal_plain(&d, &noise(12 * 1024 * 1024, 30));
    let before = sha256_file(&d.join("a.sg1"));
    let child = spawn_drill(&d, tmp.path());
    let scratch = wait_for_scratch(tmp.path());
    wait_for_out_data(&scratch);
    let o = wait_exit_two(child, "-HUP", "-HUP");
    assert_stopped_drill(&o, tmp.path(), &d.join("a.sg1"), &before);
}

#[cfg(unix)]
fn flip_archive_byte(path: &Path) {
    let mut bytes = fs::read(path).unwrap();
    let i = bytes.len() / 2;
    bytes[i] ^= 0xff;
    fs::write(path, bytes).unwrap();
}

#[cfg(unix)]
#[test]
fn archive_changed_during_drill_is_reported() {
    let d = common::scratch("drill-changed");
    let tmp = common::scratch("drill-changed-tmp");
    seal_plain(&d, &noise(12 * 1024 * 1024, 31));
    let archive = d.join("a.sg1");
    let before = sha256_file(&archive);
    let child = spawn_drill(&d, tmp.path());
    let _scratch = wait_for_scratch(tmp.path());
    flip_archive_byte(&archive);
    let o = collect_exit(child, "changed archive", 160);
    let out = text(&o);
    assert!(
        leftover_scratch(tmp.path()).is_empty(),
        "changed-archive drill must remove scratch: {:?}",
        leftover_scratch(tmp.path())
    );
    assert!(
        out.contains("archive bytes changed"),
        "a real input change must be reported: {out}"
    );
    assert_ne!(sha256_file(&archive), before);
    assert!(!o.status.success(), "{out}");
}

#[cfg(unix)]
#[test]
fn archive_changed_during_stopped_drill_is_reported() {
    let d = common::scratch("drill-changed-stop");
    let tmp = common::scratch("drill-changed-stop-tmp");
    seal_plain(&d, &noise(12 * 1024 * 1024, 32));
    let archive = d.join("a.sg1");
    let before = sha256_file(&archive);
    let child = spawn_drill(&d, tmp.path());
    let _scratch = wait_for_scratch(tmp.path());
    flip_archive_byte(&archive);
    let o = wait_exit(child, "-TERM");
    let out = text(&o);
    assert!(
        leftover_scratch(tmp.path()).is_empty(),
        "stopped changed-archive drill must remove scratch: {:?}",
        leftover_scratch(tmp.path())
    );
    assert!(
        out.contains("archive bytes changed"),
        "a real input change during a stopped drill must be reported: {out}"
    );
    assert_ne!(sha256_file(&archive), before);
    assert!(!o.status.success(), "{out}");
}

#[cfg(unix)]
#[test]
fn unreadable_archive_fails_without_panic() {
    let d = common::scratch("drill-unreadable");
    let tmp = common::scratch("drill-unreadable-tmp");
    seal_plain(&d, &noise(800, 33));
    let archive = d.join("a.sg1");
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&archive, fs::Permissions::from_mode(0o000)).unwrap();
    let o = sigil_tmp(&d, tmp.path(), &["drill", "a.sg1"]);
    let out = text(&o);
    fs::set_permissions(&archive, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(!o.status.success(), "{out}");
    assert!(
        !out.to_lowercase().contains("panic"),
        "unreadable input must fail cleanly: {out}"
    );
    assert!(leftover_scratch(tmp.path()).is_empty());
}

#[cfg(unix)]
#[test]
fn next_drill_sweeps_dead_pid_scratch_and_leaves_live_pid() {
    let d = common::scratch("drill-sweep");
    let tmp = common::scratch("drill-sweep-tmp");
    seal_plain(&d, &noise(1200, 23));
    let dead = unused_pid();
    let mut live = Command::new("sleep").arg("60").spawn().expect("sleep");
    let live_pid = live.id();
    let stale = tmp.join(format!("sigil-drill-{dead}-0-deadbeefdeadbeef"));
    let held = tmp.join(format!("sigil-drill-{live_pid}-0-cafebabecafebabe"));
    fs::create_dir(&stale).unwrap();
    fs::write(stale.join("plain"), b"leftover-from-dead-drill").unwrap();
    fs::create_dir(&held).unwrap();
    fs::write(held.join("plain"), b"live-drill-must-stay").unwrap();
    let o = sigil_tmp(&d, tmp.path(), &["drill", "a.sg1"]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(
        !stale.exists(),
        "stale scratch from a dead pid must be swept"
    );
    assert!(
        held.exists() && held.join("plain").exists(),
        "scratch from a live pid must stay"
    );
    let _ = live.kill();
    let _ = live.wait();
    let _ = fs::remove_dir_all(&held);
}

#[cfg(unix)]
#[test]
fn symlink_to_regular_archive_drills_and_leaves_both_untouched() {
    let d = common::scratch("drill-link");
    let tmp = common::scratch("drill-link-tmp");
    seal_plain(&d, &noise(1600, 24));
    std::os::unix::fs::symlink("a.sg1", d.join("link.sg1")).unwrap();
    let before_target = sha256_file(&d.join("a.sg1"));
    let before_link = fs::read_link(d.join("link.sg1")).unwrap();
    let o = sigil_tmp(&d, tmp.path(), &["drill", "link.sg1"]);
    let out = text(&o);
    assert!(o.status.success(), "{out}");
    assert_pass_summary(&out);
    assert_untouched(&d.join("a.sg1"), &before_target);
    assert_eq!(fs::read_link(d.join("link.sg1")).unwrap(), before_link);
    assert!(leftover_scratch(tmp.path()).is_empty());

    std::os::unix::fs::symlink("missing.sg1", d.join("broken.sg1")).unwrap();
    let o = sigil_tmp(&d, tmp.path(), &["drill", "broken.sg1"]);
    assert!(!o.status.success(), "{}", text(&o));
}

#[cfg(unix)]
#[test]
fn fifo_input_is_refused_immediately() {
    let d = common::scratch("drill-fifo");
    let tmp = common::scratch("drill-fifo-tmp");
    let fifo = d.join("pipe.sg1");
    let st = Command::new("mkfifo").arg(&fifo).status().expect("mkfifo");
    assert!(st.success());
    let start = std::time::Instant::now();
    let o = Command::new("timeout")
        .args(["5", env!("CARGO_BIN_EXE_sigil"), "drill", "pipe.sg1"])
        .current_dir(&*d)
        .env("TMPDIR", tmp.path())
        .env_remove("SIGIL_SOFT_AUTHENTICATOR")
        .stdin(Stdio::null())
        .output()
        .expect("run drill on fifo");
    let elapsed = start.elapsed();
    let out = text(&o);
    assert!(
        elapsed < std::time::Duration::from_secs(4),
        "FIFO drill hung: {elapsed:?} {out}"
    );
    assert_ne!(
        o.status.code(),
        Some(124),
        "timeout killed a hung drill: {out}"
    );
    assert!(!o.status.success(), "{out}");
    assert!(
        out.to_lowercase().contains("regular")
            || out.to_lowercase().contains("not a")
            || out.contains("FAIL"),
        "{out}"
    );
}

#[test]
fn damaged_but_openable_archive_flags_repair_instead_of_plain_pass() {
    let d = common::scratch("drill-torn");
    let tmp = common::scratch("drill-torn-tmp");
    seal_plain(&d, &noise(2400, 25));
    torn_but_openable(&d);
    let before = sha256_file(&d.join("torn.sg1"));
    let o = sigil_tmp(&d, tmp.path(), &["drill", "torn.sg1"]);
    let out = text(&o);
    assert!(
        !out.contains("Status:     PASS\n") && !out.lines().any(|l| l.trim() == "Status:     PASS"),
        "plain PASS must not hide damage: {out}"
    );
    assert!(
        out.to_lowercase().contains("needs repair")
            || out.to_lowercase().contains("needs_repair")
            || out.contains("FAIL"),
        "{out}"
    );
    let j = sigil_tmp(&d, tmp.path(), &["drill", "--json", "torn.sg1"]);
    let line = String::from_utf8_lossy(&j.stdout);
    assert!(
        line.contains("\"needs_repair\":true") || line.contains("\"ok\":false"),
        "{line}"
    );
    assert_untouched(&d.join("torn.sg1"), &before);
    assert!(leftover_scratch(tmp.path()).is_empty());
}

#[test]
fn missing_receipt_parent_dir_is_a_clear_error() {
    let d = common::scratch("drill-receipt-parent");
    seal_plain(&d, &noise(800, 26));
    let o = sigil(
        &d,
        &["drill", "a.sg1", "--receipt", "no-such-folder/drill.txt"],
    );
    let out = text(&o);
    assert!(!o.status.success(), "{out}");
    assert!(
        !out.contains("os error 2"),
        "bare os error 2 is not a clear message: {out}"
    );
    assert!(
        out.to_lowercase().contains("folder")
            || out.to_lowercase().contains("directory")
            || out.to_lowercase().contains("does not exist")
            || out.to_lowercase().contains("no such"),
        "{out}"
    );
    assert!(!d.join("no-such-folder/drill.txt").exists());
}

#[cfg(unix)]
#[test]
fn extracted_scratch_files_are_owner_only_while_drill_runs() {
    let d = common::scratch("drill-mode");
    let tmp = common::scratch("drill-mode-tmp");
    fs::write(d.join("a.bin"), noise(1800, 27)).unwrap();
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
    let mut child = Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(&*d)
        .env("TMPDIR", tmp.path())
        .env_remove("SIGIL_SOFT_AUTHENTICATOR")
        .args(common::pass_via_file([
            "drill",
            "a.sg1",
            "--pass-file",
            "pw",
        ]))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn keyed drill");
    let scratch = wait_for_scratch(tmp.path());
    use std::os::unix::fs::PermissionsExt;
    let dir_mode = fs::symlink_metadata(&scratch).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700, "scratch dir must be 0700");
    // Give unseal a moment to write plaintext, then inspect whatever is there.
    std::thread::sleep(std::time::Duration::from_millis(50));
    if scratch.exists() {
        for ent in walk_files(&scratch) {
            let mode = fs::symlink_metadata(&ent).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{} must be 0600, got {mode:o}", ent.display());
        }
    }
    let _ = child.wait();
    assert!(leftover_scratch(tmp.path()).is_empty());
}

#[cfg(unix)]
fn walk_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(p) = stack.pop() {
        let Ok(rd) = fs::read_dir(&p) else { continue };
        for ent in rd.flatten() {
            let path = ent.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                out.push(path);
            }
        }
    }
    out
}
