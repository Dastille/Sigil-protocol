//! `sigil deluge` and Channel mana (`deluge --channel`) warn on stderr when the
//! archive is not locked (no passphrase, no encrypt-to key): anyone holding one
//! piece, or some packets, can read parts of the file and see its name. With
//! `--json` the result line says `"locked":false` and carries the same `"warning"`
//! text. A locked archive gets no warning and `"locked":true`. Exit codes and the
//! pieces or packets written are unchanged.
mod common;
use std::fs;
use std::path::Path;
use std::process::Command;

const WARN: &str = "warning: this archive is not locked.";

fn run(d: &Path, a: &[&str]) -> (i32, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(d)
        .args(common::pass_via_file(a))
        .output()
        .expect("run sigil");
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).to_string(),
        String::from_utf8_lossy(&o.stderr).to_string(),
    )
}

fn ok(d: &Path, a: &[&str]) -> (String, String) {
    let (c, out, err) = run(d, a);
    assert_eq!(c, 0, "{a:?}: {out}{err}");
    (out, err)
}

/// Writes `f` and three Seals of it: plain, passphrase, encrypt-to.
fn seals(d: &Path) -> Vec<u8> {
    let data: Vec<u8> = (0..60_000u32).map(|i| (i * 31 + i / 7) as u8).collect();
    fs::write(d.join("f"), &data).unwrap();
    ok(d, &["seal", "--mode", "seal", "f", "-o", "plain.sg1"]);
    ok(
        d,
        &[
            "seal",
            "--mode",
            "seal",
            "--pass",
            "pw for deluge",
            "f",
            "-o",
            "pw.sg1",
        ],
    );
    ok(d, &["keygen", "--no-pass", "-o", "k.sgk"]);
    ok(
        d,
        &[
            "seal",
            "--mode",
            "seal",
            "--to",
            "k.sgk.pub",
            "f",
            "-o",
            "to.sg1",
        ],
    );
    data
}

/// Minimal strict JSON check (objects, arrays, strings, numbers, true/false/null): the
/// whole input must be exactly one value, with no stray control characters in strings.
fn parses(s: &str) -> bool {
    fn ws(b: &[u8], i: &mut usize) {
        while *i < b.len() && matches!(b[*i], b' ' | b'\t' | b'\n' | b'\r') {
            *i += 1;
        }
    }
    fn string(b: &[u8], i: &mut usize) -> bool {
        if b.get(*i) != Some(&b'"') {
            return false;
        }
        *i += 1;
        while let Some(&c) = b.get(*i) {
            *i += 1;
            match c {
                b'"' => return true,
                b'\\' => match b.get(*i) {
                    Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => *i += 1,
                    Some(b'u') => {
                        if b.len() < *i + 5 || !b[*i + 1..*i + 5].iter().all(u8::is_ascii_hexdigit)
                        {
                            return false;
                        }
                        *i += 5;
                    }
                    _ => return false,
                },
                c if c < 0x20 => return false,
                _ => {}
            }
        }
        false
    }
    fn value(b: &[u8], i: &mut usize, depth: usize) -> bool {
        if depth > 32 {
            return false;
        }
        ws(b, i);
        match b.get(*i) {
            Some(b'{') => {
                *i += 1;
                ws(b, i);
                if b.get(*i) == Some(&b'}') {
                    *i += 1;
                    return true;
                }
                loop {
                    ws(b, i);
                    if !string(b, i) {
                        return false;
                    }
                    ws(b, i);
                    if b.get(*i) != Some(&b':') {
                        return false;
                    }
                    *i += 1;
                    if !value(b, i, depth + 1) {
                        return false;
                    }
                    ws(b, i);
                    match b.get(*i) {
                        Some(b',') => *i += 1,
                        Some(b'}') => {
                            *i += 1;
                            return true;
                        }
                        _ => return false,
                    }
                }
            }
            Some(b'[') => {
                *i += 1;
                ws(b, i);
                if b.get(*i) == Some(&b']') {
                    *i += 1;
                    return true;
                }
                loop {
                    if !value(b, i, depth + 1) {
                        return false;
                    }
                    ws(b, i);
                    match b.get(*i) {
                        Some(b',') => *i += 1,
                        Some(b']') => {
                            *i += 1;
                            return true;
                        }
                        _ => return false,
                    }
                }
            }
            Some(b'"') => string(b, i),
            Some(b't') if b[*i..].starts_with(b"true") => {
                *i += 4;
                true
            }
            Some(b'f') if b[*i..].starts_with(b"false") => {
                *i += 5;
                true
            }
            Some(b'n') if b[*i..].starts_with(b"null") => {
                *i += 4;
                true
            }
            Some(c) if *c == b'-' || c.is_ascii_digit() => {
                let start = *i;
                while *i < b.len()
                    && matches!(b[*i], b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
                {
                    *i += 1;
                }
                *i > start
            }
            _ => false,
        }
    }
    let b = s.as_bytes();
    let mut i = 0;
    if !value(b, &mut i, 0) {
        return false;
    }
    ws(b, &mut i);
    i == b.len()
}

#[test]
fn json_checker_rejects_broken_lines() {
    assert!(parses("{\"a\":[1,true,null,\"x\\n\"]}\n"));
    assert!(!parses("{\"a\":1"));
    assert!(!parses("{\"a\":\"raw\ncontrol\"}"));
    assert!(!parses("{\"a\":1}{\"b\":2}"));
}

#[test]
fn plain_deluge_warns_and_still_round_trips() {
    let d = common::scratch("deluge-warn-plain");
    let data = seals(&d);
    let (_, err) = ok(&d, &["deluge", "plain.sg1", "-o", "rain"]);
    assert!(err.contains(WARN), "{err}");
    assert!(err.contains("one of these pieces"), "{err}");
    assert!(err.contains("see its name"), "{err}");
    assert!(err.contains("--pass") && err.contains("--to"), "{err}");
    ok(&d, &["gather", "rain", "-o", "back.sg1"]);
    assert_eq!(
        fs::read(d.join("back.sg1")).unwrap(),
        fs::read(d.join("plain.sg1")).unwrap()
    );
    ok(&d, &["unseal", "back.sg1", "-o", "back"]);
    assert_eq!(fs::read(d.join("back")).unwrap(), data);
}

#[test]
fn locked_seals_get_no_warning() {
    let d = common::scratch("deluge-warn-locked");
    seals(&d);
    for s in ["pw.sg1", "to.sg1"] {
        let (out, err) = ok(&d, &["deluge", s, "-o", &format!("rain-{s}")]);
        assert!(
            !err.contains("not locked") && !out.contains("not locked"),
            "{s}: {out}{err}"
        );
        let (out, err) = ok(
            &d,
            &[
                "deluge",
                "--channel",
                "--extra",
                "2",
                s,
                "-o",
                &format!("mana-{s}"),
            ],
        );
        assert!(
            !err.contains("not locked") && !out.contains("not locked"),
            "{s} channel: {out}{err}"
        );
    }
}

#[test]
fn json_line_carries_locked_and_warning_and_parses() {
    let d = common::scratch("deluge-warn-json");
    seals(&d);
    let (out, err) = ok(&d, &["deluge", "plain.sg1", "-o", "rain", "--json"]);
    assert_eq!(out.lines().count(), 1, "{out}");
    assert!(parses(&out), "{out}");
    assert!(
        out.contains("\"locked\":false,\"warning\":\"this archive is not locked."),
        "{out}"
    );
    assert!(err.contains(WARN), "human warning stays on stderr: {err}");
    assert!(err.contains("one of these pieces"), "{err}");
    for s in ["pw.sg1", "to.sg1"] {
        let (out, err) = ok(&d, &["deluge", s, "-o", &format!("rain-{s}"), "--json"]);
        assert_eq!(out.lines().count(), 1, "{out}");
        assert!(parses(&out), "{out}");
        assert!(out.contains("\"locked\":true"), "{s}: {out}");
        assert!(
            !out.contains("\"warning\"") && !err.contains("not locked"),
            "{s}: {out}{err}"
        );
    }
    let (out, err) = ok(
        &d,
        &[
            "deluge",
            "--channel",
            "--extra",
            "2",
            "plain.sg1",
            "-o",
            "mana",
            "--json",
        ],
    );
    assert!(parses(&out), "{out}");
    assert!(out.contains("\"locked\":false,\"warning\":"), "{out}");
    assert!(
        err.contains(WARN) && err.contains("some of these packets"),
        "{err}"
    );
}

#[test]
fn plain_channel_warns_and_refused_deluge_does_not() {
    let d = common::scratch("deluge-warn-channel");
    let data = seals(&d);
    let (_, err) = ok(
        &d,
        &[
            "deluge",
            "--channel",
            "--extra",
            "2",
            "plain.sg1",
            "-o",
            "mana",
        ],
    );
    assert!(
        err.contains(WARN) && err.contains("some of these packets"),
        "{err}"
    );
    ok(&d, &["gather", "mana", "-o", "back.sg1"]);
    assert_eq!(
        fs::read(d.join("back.sg1")).unwrap(),
        fs::read(d.join("plain.sg1")).unwrap()
    );
    ok(&d, &["unseal", "back.sg1", "-o", "back"]);
    assert_eq!(fs::read(d.join("back")).unwrap(), data);
    // A refused deluge (other contents already in the folder) keeps its old exit
    // code and says nothing about locks. Writing the same Sigil again is allowed.
    ok(&d, &["deluge", "plain.sg1", "-o", "rain"]);
    fs::write(d.join("g"), b"other file").unwrap();
    ok(&d, &["seal", "--mode", "seal", "g", "-o", "other.sg1"]);
    let (c, _, err) = run(&d, &["deluge", "other.sg1", "-o", "rain"]);
    assert_eq!(c, 1, "{err}");
    assert!(!err.contains("not locked"), "{err}");
}
