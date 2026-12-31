//! `sigil log read` streams segment plaintext to a hidden part file and hands it out
//! only after every check passed. Peak memory stays bounded for a large classic segment,
//! and a damaged segment fails closed with no output and no leftover part file.
#![cfg(target_os = "linux")]
mod common;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const BIG: usize = 48 << 20;
/// Most the peak resident set may grow (KiB) from a 1 MiB segment to a 48 MiB one.
/// Buffering the segment would add at least about 47 MiB.
const MARGIN_KIB: i64 = 24 << 10;

fn sigil(dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run sigil")
}

fn ok(dir: &Path, args: &[&str]) {
    let o = sigil(dir, args);
    assert!(
        o.status.success(),
        "{args:?}: {}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
}

fn write_noise(path: &Path, n: usize) {
    use std::io::Write;
    let mut f = std::io::BufWriter::new(fs::File::create(path).unwrap());
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut left = n;
    let mut buf = Vec::with_capacity(1 << 20);
    while left > 0 {
        buf.clear();
        while buf.len() < (1 << 20).min(left) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            buf.extend_from_slice(&x.to_le_bytes());
        }
        buf.truncate((1 << 20).min(left));
        f.write_all(&buf).unwrap();
        left -= buf.len();
    }
    f.flush().unwrap();
}

/// Peak RSS (KiB) of `sigil log read ev --seq 1 -o <out>`, which must succeed.
#[allow(clippy::zombie_processes)]
fn read_rss(dir: &Path, out: &str) -> i64 {
    let child = Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .args(["log", "read", "ev", "--seq", "1", "-o", out])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("run sigil");
    let pid = child.id() as libc::pid_t;
    let mut status: libc::c_int = 0;
    // SAFETY: `rusage` is a plain C struct of integers; all-zero bytes are a valid value.
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: `pid` is our own child, not yet waited for (std's `Child` is never waited
    // on here), and `status` / `ru` are valid, writable locals for the whole call.
    let r = unsafe { libc::wait4(pid, &mut status, 0, &mut ru) };
    assert_eq!(r, pid, "wait4 failed");
    assert_eq!(status, 0, "log read failed");
    ru.ru_maxrss
}

fn log_with_segment(tag: &str, size: usize) -> common::Scratch {
    let d = common::scratch(tag);
    let dir = d.path();
    ok(dir, &["log", "init", "ev"]);
    write_noise(&dir.join("big.bin"), size);
    ok(dir, &["log", "append", "ev", "big.bin"]);
    d
}

fn same(a: &Path, b: &Path) -> bool {
    fs::read(a).unwrap() == fs::read(b).unwrap()
}

fn part_files(dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.to_string_lossy().contains("sigil-part"))
        .collect()
}

#[test]
fn log_read_peak_memory_stays_bounded_for_a_large_classic_segment() {
    let small = log_with_segment("log-read-small", 1 << 20);
    let big = log_with_segment("log-read-big", BIG);
    let s = read_rss(small.path(), "s.out");
    let b = read_rss(big.path(), "b.out");
    assert!(same(
        &small.path().join("s.out"),
        &small.path().join("big.bin")
    ));
    assert!(same(&big.path().join("b.out"), &big.path().join("big.bin")));
    assert!(
        b - s < MARGIN_KIB,
        "peak RSS grew by {} KiB from a 1 MiB to a 48 MiB segment (small {s}, big {b})",
        b - s
    );
    assert!(part_files(big.path()).is_empty());
}

#[test]
fn log_read_of_a_damaged_segment_fails_closed_and_leaves_no_output() {
    let d = log_with_segment("log-read-tamper", 4 << 20);
    let dir = d.path();
    let seg = sigil::seglog::segment_path(&dir.join("ev.sigil"), 1);
    let mut bytes = fs::read(&seg).unwrap();
    // Damage half the segment, more than its repair data can rebuild.
    let (from, to) = (bytes.len() / 4, 3 * bytes.len() / 4);
    for b in &mut bytes[from..to] {
        *b ^= 0xa5;
    }
    fs::write(&seg, &bytes).unwrap();

    let o = sigil(dir, &["log", "read", "ev", "--seq", "1", "-o", "out.bin"]);
    assert!(!o.status.success(), "damaged segment must fail");
    assert!(!dir.join("out.bin").exists(), "no output file");
    assert!(part_files(dir).is_empty(), "no part file left");

    let o = sigil(dir, &["log", "read", "ev", "--seq", "1"]);
    assert!(!o.status.success(), "damaged segment must fail");
    assert!(o.stdout.is_empty(), "nothing on stdout");
    assert!(part_files(dir).is_empty(), "no part file left");

    // An existing output file is left as it was.
    fs::write(dir.join("keep.bin"), b"keep").unwrap();
    let o = sigil(dir, &["log", "read", "ev", "--seq", "1", "-o", "keep.bin"]);
    assert!(!o.status.success());
    assert_eq!(fs::read(dir.join("keep.bin")).unwrap(), b"keep");
}

#[test]
fn log_read_keeps_existing_output_permissions_and_special_destinations() {
    use std::os::unix::fs::PermissionsExt;
    let d = log_with_segment("log-read-permissions", 1 << 16);
    let dir = d.path();
    let private = dir.join("private.bin");
    fs::write(&private, b"old").unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o600)).unwrap();
    ok(
        dir,
        &["log", "read", "ev", "--seq", "1", "-o", "private.bin"],
    );
    assert_eq!(
        fs::metadata(&private).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(same(&private, &dir.join("big.bin")));

    std::os::unix::fs::symlink("private.bin", dir.join("link.bin")).unwrap();
    fs::write(&private, b"old").unwrap();
    ok(dir, &["log", "read", "ev", "--seq", "1", "-o", "link.bin"]);
    assert!(fs::symlink_metadata(dir.join("link.bin"))
        .unwrap()
        .file_type()
        .is_symlink());
    assert!(same(&private, &dir.join("big.bin")));

    ok(dir, &["log", "read", "ev", "--seq", "1", "-o", "/dev/null"]);

    let o = sigil(dir, &["log", "read", "ev", "--seq", "1"]);
    assert!(o.status.success());
    assert_eq!(o.stdout, fs::read(dir.join("big.bin")).unwrap());
    assert!(part_files(dir).is_empty());
}
