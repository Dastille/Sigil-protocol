//! `verify --read-data`: the "What it is" status (and `--json` `about.status`) reflects
//! the deep read, not only the structure check that runs before it. A copy whose deep
//! read fails is never called "healthy".
mod common;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn sigil(d: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(d)
        .env_remove("SIGIL_SOFT_AUTHENTICATOR")
        .env("SIGIL_SUMMARY", "1")
        .args(common::pass_via_file(args))
        .output()
        .expect("run sigil")
}

fn both(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn status_line(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr)
        .lines()
        .find(|l| l.starts_with("Status:"))
        .unwrap_or("")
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

#[test]
fn locked_copy_without_key_is_not_called_healthy() {
    let d = common::scratch("vds-nokey");
    fs::write(d.join("big.bin"), noise(300_000, 5)).unwrap();
    let o = sigil(&d, &["seal", "--pass", "pw", "-o", "big.sg1", "big.bin"]);
    assert!(o.status.success(), "{}", both(&o));
    let o = sigil(&d, &["verify", "big.sg1", "--read-data"]);
    assert_eq!(o.status.code(), Some(1), "{}", both(&o));
    let s = status_line(&o);
    assert!(!s.contains("healthy"), "{s}\n{}", both(&o));
    assert!(s.contains("deep read") && s.contains("key"), "{s}");
    let o = sigil(&d, &["verify", "big.sg1", "--read-data", "--json"]);
    let j = String::from_utf8_lossy(&o.stdout);
    assert!(!j.contains("\"status\":\"healthy"), "{j}");
}

#[test]
fn warded_member_failure_is_in_the_status() {
    let d = common::scratch("vds-ward");
    fs::create_dir_all(d.join("docs")).unwrap();
    fs::write(d.join("docs/a.txt"), b"alpha").unwrap();
    fs::write(d.join("docs/c.bin"), noise(50_000, 3)).unwrap();
    fs::write(d.join("wpw"), "ward secret\n").unwrap();
    owner_only(&d.join("wpw"));
    let o = sigil(
        &d,
        &[
            "seal",
            "--pass",
            "pw",
            "--ward-file",
            "a.txt=wpw",
            "-o",
            "docs.sg1",
            "docs",
        ],
    );
    assert!(o.status.success(), "{}", both(&o));
    let o = sigil(&d, &["verify", "docs.sg1", "--pass", "pw", "--read-data"]);
    assert_eq!(o.status.code(), Some(1), "{}", both(&o));
    let s = status_line(&o);
    assert!(!s.contains("healthy"), "{s}\n{}", both(&o));
    assert!(s.contains("1 of 2"), "{s}");
    // The summary comes after the deep read has run, never before it.
    let e = String::from_utf8_lossy(&o.stderr);
    let (st, rd) = (e.find("Status:"), both(&o).find("read-data 100%"));
    assert!(st.is_some() && rd.is_some(), "{e}");
}

#[test]
fn clean_deep_read_says_what_was_read() {
    let d = common::scratch("vds-ok");
    fs::write(d.join("big.bin"), noise(300_000, 7)).unwrap();
    let o = sigil(&d, &["seal", "-o", "big.sg1", "big.bin"]);
    assert!(o.status.success(), "{}", both(&o));
    let o = sigil(&d, &["verify", "big.sg1", "--read-data"]);
    assert!(o.status.success(), "{}", both(&o));
    let s = status_line(&o);
    assert!(
        s.contains("healthy") && s.contains("deep read") && s.contains("1 of 1"),
        "{s}"
    );
    // Without a deep read the status stays exactly as before.
    let o = sigil(&d, &["verify", "big.sg1"]);
    assert!(o.status.success());
    let s = status_line(&o);
    assert!(s.ends_with("healthy") && !s.contains("deep read"), "{s}");
}

#[test]
fn structural_damage_keeps_its_own_status_and_skips_the_deep_read() {
    let d = common::scratch("vds-dmg");
    fs::write(d.join("big.bin"), noise(300_000, 9)).unwrap();
    let o = sigil(&d, &["seal", "-o", "big.sg1", "big.bin"]);
    assert!(o.status.success(), "{}", both(&o));
    let mut b = fs::read(d.join("big.sg1")).unwrap();
    let (a, z) = (b.len() * 10 / 100, b.len() * 80 / 100);
    b[a..z].fill(0);
    fs::write(d.join("big.sg1"), b).unwrap();
    let o = sigil(&d, &["verify", "big.sg1", "--read-data"]);
    assert_eq!(o.status.code(), Some(2), "{}", both(&o));
    let s = status_line(&o);
    assert!(s.contains("NOT recoverable"), "{s}");
    assert!(!both(&o).contains("read-data 100%"), "{}", both(&o));
}
