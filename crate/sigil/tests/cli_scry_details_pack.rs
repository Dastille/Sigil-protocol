//! `sigil scry --details` on a large-file pack at a real terminal: the part count is
//! said once (on the `file` row), and the Details section uses plain words.
//!
//! The Details section is drawn only when stdout and stderr are terminals, so this
//! runs the binary under `script` (util-linux) to give it one. Where `script` is not
//! installed the test says so and returns.
mod common;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

fn have_script() -> bool {
    Command::new("script")
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn on_a_terminal(dir: &Path, args: &str) -> String {
    let cmd = format!(
        "stty cols 100 rows 60; '{}' {args}",
        env!("CARGO_BIN_EXE_sigil")
    );
    let o = Command::new("script")
        .current_dir(dir)
        .args(["-qfec", &cmd, "/dev/null"])
        .env("LC_ALL", "C.UTF-8")
        .env("NO_COLOR", "1")
        .env_remove("SIGIL_SUMMARY")
        .env_remove("SIGIL_ASCII")
        .env_remove("COLUMNS")
        .stdin(Stdio::null())
        .output()
        .expect("run script");
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    // Drop the progress line (drawn with \r) and keep what is left on each line.
    String::from_utf8_lossy(&o.stdout)
        .split('\n')
        .map(|l| l.rsplit('\r').find(|p| !p.trim().is_empty()).unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn details_on_a_pack_says_the_part_count_once_in_plain_words() {
    if !have_script() {
        eprintln!("skipped: `script` is not installed (needed for a terminal)");
        return;
    }
    let d = common::scratch("scry-details-pack");
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let data: Vec<u8> = (0..(4 << 20))
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 32) as u8
        })
        .collect();
    fs::write(d.join("pack.bin"), &data).expect("write");
    let o = Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(&*d)
        .args([
            "inscribe",
            "--mode",
            "reflection",
            "--chunk",
            "65536",
            "-o",
            "pack.sg1",
            "pack.bin",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run sigil");
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );

    let s = on_a_terminal(&d, "scry --details pack.sg1");
    assert!(s.contains("SIGIL · Reflection"), "{s}");
    assert!(s.contains("Details"), "the Details section is drawn: {s}");
    assert!(
        s.lines().any(|l| l.trim() == "pack.sg1 is healthy."),
        "plain lead: {s}"
    );
    assert_eq!(s.matches("64 parts").count(), 1, "part count once: {s}");
    assert!(
        s.lines()
            .any(|l| l.trim_start().starts_with("file") && l.contains("pack.bin · 64 parts")),
        "{s}"
    );
    assert!(
        s.lines()
            .any(|l| l.trim_start().starts_with("parts") && l.contains("up to 64.0 KiB each")),
        "{s}"
    );
    for gone in [
        "overture", "follow", "facet", "chunk", "--json", "checked", "original",
    ] {
        assert!(!s.contains(gone), "{gone} in {s}");
    }
    assert!(!s.contains("Archive"), "{s}");

    // A start-up section smaller than the file is one row, with its exact size.
    let o = Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(&*d)
        .args([
            "inscribe",
            "--mode",
            "reflection",
            "--chunk",
            "65536",
            "--overture-mb",
            "1",
            "-o",
            "early.sg1",
            "pack.bin",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run sigil");
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let e = on_a_terminal(&d, "scry --details early.sg1");
    assert!(
        e.lines()
            .any(|l| l.trim_start().starts_with("start-up")
                && l.contains("first 16 parts (1.0 MiB)")),
        "{e}"
    );
    assert_eq!(e.matches("64 parts").count(), 1, "{e}");
    assert!(!e.contains("overture") && !e.contains("follow"), "{e}");

    // The default view still says the count once, on the same `file` row.
    let m = on_a_terminal(&d, "scry pack.sg1");
    assert_eq!(m.matches("64 parts").count(), 1, "{m}");
    assert!(m.contains("More: sigil scry --details <file>"), "{m}");
}
