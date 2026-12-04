//! CLI: `sigil selftest` passes on a good build, names its 13 checks under a `SIGIL · Self-test`
//! title, and writes nothing (neither in the working folder nor in the temp folder).
mod common;
use std::process::{Command, Stdio};

fn entries(p: &std::path::Path) -> usize {
    std::fs::read_dir(p).unwrap().count()
}

#[test]
fn selftest_passes_and_writes_nothing() {
    let cwd = common::scratch("selftest-cwd");
    let tmp = common::scratch("selftest-tmp");
    let o = Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(cwd.path())
        .env("TMPDIR", tmp.path())
        .arg("selftest")
        .stdin(Stdio::null())
        .output()
        .expect("run sigil");
    let out = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(o.status.success(), "{out}");
    assert!(out.contains("SIGIL · Self-test"), "{out}");
    assert!(out.contains("All 13 checks passed"), "{out}");
    for g in ["ciphers", "repair code", "round trip", "refusals"] {
        assert!(out.contains(g), "group {g} missing: {out}");
    }
    assert!(!out.contains("FAILED"), "{out}");
    assert_eq!(
        entries(cwd.path()),
        0,
        "selftest wrote into the working folder"
    );
    assert_eq!(
        entries(tmp.path()),
        0,
        "selftest wrote into the temp folder"
    );
}
