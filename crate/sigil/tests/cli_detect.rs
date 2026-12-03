//! `sigil detect` is the health check. `doctor` is a hidden alias with the same
//! output and exit codes. Help and program text do not use virus or contagion wording.
mod common;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn sigil_cmd(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .env_remove("SIGIL_SOFT_AUTHENTICATOR")
        .args(common::pass_via_file(args))
        .output()
        .expect("run sigil")
}

fn run(dir: &Path, args: &[&str]) -> (i32, String, String) {
    let o = sigil_cmd(dir, args);
    (
        o.status.code().expect("exit code"),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn same(dir: &Path, rest: &[&str]) -> (i32, String, String) {
    let mut detect = vec!["detect"];
    detect.extend_from_slice(rest);
    let mut doctor = vec!["doctor"];
    doctor.extend_from_slice(rest);
    let a = run(dir, &detect);
    let b = run(dir, &doctor);
    assert_eq!(a, b, "detect vs doctor, args={rest:?}");
    a
}

fn vault(dir: &Path) {
    fs::write(dir.join("n.txt"), b"one one one one one one").unwrap();
    let o = sigil_cmd(dir, &["vault", "track", "n.txt"]);
    assert!(
        o.status.success(),
        "vault track: {}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
}

const FORBIDDEN: &[&str] = &["virus", "contagion", "infect", "poison", "disease"];

fn assert_no_forbidden(label: &str, text: &str) {
    let low = text.to_ascii_lowercase();
    for w in FORBIDDEN {
        assert!(!low.contains(w), "{label} contains {w:?}:\n{text}");
    }
}

#[test]
fn detect_and_doctor_match_on_a_healthy_folder() {
    let dir = common::scratch("detect-healthy");
    vault(&dir);
    let (code, out, err) = same(&dir, &["n.txt"]);
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("result: healthy"), "{out}");
    assert!(out.starts_with("detect "), "{out}");
    assert_no_forbidden("detect healthy", &format!("{out}{err}"));
}

#[test]
fn detect_and_doctor_match_on_a_damaged_folder() {
    let dir = common::scratch("detect-damaged");
    vault(&dir);
    let seal = dir.join("n.txt.sigil/versions/v1.sg1");
    let mut b = fs::read(&seal).unwrap();
    let mid = b.len() / 2;
    let end = (mid + 32).min(b.len());
    for x in &mut b[mid..end] {
        *x ^= 0xff;
    }
    fs::write(&seal, b).unwrap();
    let (code, out, err) = same(&dir, &["n.txt"]);
    assert_ne!(code, 0, "expected a non-zero exit after damage: {out}{err}");
    assert!(
        out.contains("bit-rot") || out.contains("PROBLEMS") || out.contains("warnings"),
        "{out}{err}"
    );
    assert!(out.starts_with("detect "), "{out}");
    assert_no_forbidden("detect damaged", &format!("{out}{err}"));
}

#[test]
fn detect_and_doctor_match_on_an_empty_folder() {
    let dir = common::scratch("detect-empty");
    fs::create_dir_all(dir.join("empty")).unwrap();
    let (code, out, err) = same(&dir, &["empty"]);
    assert_eq!(code, 3, "{out}{err}");
    let text = format!("{out}{err}");
    assert!(text.contains("sigil detect:"), "{text}");
    assert!(text.contains("nothing found"), "{text}");
    assert_no_forbidden("detect empty", &text);
}

#[test]
fn help_lists_detect_and_hides_doctor() {
    let dir = common::scratch("detect-help");
    for flag in ["-h", "--help"] {
        let (code, out, err) = run(&dir, &[flag]);
        assert_eq!(code, 0, "{flag}: {out}{err}");
        let text = format!("{out}{err}");
        let listed: Vec<&str> = text
            .lines()
            .skip_while(|l| !l.starts_with("Commands:"))
            .skip(1)
            .take_while(|l| !l.trim().is_empty())
            .filter_map(|l| l.split_whitespace().next())
            .collect();
        assert!(listed.contains(&"detect"), "{flag} commands: {listed:?}");
        assert!(
            !listed.contains(&"doctor"),
            "{flag} still lists doctor: {listed:?}"
        );
        assert_no_forbidden(&format!("sigil {flag}"), &text);
    }
    let detect_help = run(&dir, &["detect", "--help"]);
    let doctor_help = run(&dir, &["doctor", "--help"]);
    assert_eq!(detect_help, doctor_help, "detect --help vs doctor --help");
    assert_eq!(detect_help.0, 0, "{}", detect_help.1);
    assert!(
        detect_help.1.contains("Usage: sigil detect"),
        "{}",
        detect_help.1
    );
    assert!(!detect_help
        .1
        .to_ascii_lowercase()
        .contains("usage: sigil doctor"));
    assert_no_forbidden(
        "detect --help",
        &format!("{}{}", detect_help.1, detect_help.2),
    );
}
