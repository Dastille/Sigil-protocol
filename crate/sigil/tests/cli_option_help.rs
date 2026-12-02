//! Every option in `sigil COMMAND -h` says what it does: no bare `--pass <PASS>` line
//! with nothing after it. The global `--identity-pass-file` paragraph is shown only on
//! commands that open an identity.
mod common;
use std::process::Command;

const EVERYDAY: [&str; 12] = [
    "seal", "unseal", "scry", "mend", "open", "verify", "keygen", "sign", "scatter", "gather",
    "deluge", "vault",
];

fn help(args: &[&str]) -> String {
    let o = Command::new(env!("CARGO_BIN_EXE_sigil"))
        .args(args)
        .arg("-h")
        .output()
        .expect("run sigil");
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn commands_in(t: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut take = false;
    for l in t.lines() {
        if l.starts_with("Commands:") {
            take = true;
            continue;
        }
        if take {
            if l.starts_with("Options:") || l.starts_with("Arguments:") || l.starts_with("Usage:") {
                break;
            }
            let s = l.trim();
            if s.is_empty() || s.starts_with('[') {
                continue;
            }
            let name = s.split_whitespace().next().unwrap_or("");
            if name.is_empty() || name == "help" {
                continue;
            }
            out.push(name.to_string());
        }
    }
    out
}

/// Option lines (flag column only, indentation up to 6) with no description after the flags
/// and no description on the following indented line (clap's wrapped layout).
fn bare_options(t: &str) -> Vec<String> {
    let mut bare = Vec::new();
    let lines: Vec<&str> = t.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        if lines[i].starts_with("Options:") {
            i += 1;
            while i < lines.len() && !lines[i].trim().is_empty() {
                let l = lines[i];
                let indent = l.len() - l.trim_start().len();
                if indent <= 6 && l.trim_start().starts_with('-') {
                    let has_same = l.trim().contains("  ");
                    let has_next = lines.get(i + 1).is_some_and(|n| {
                        let ni = n.len() - n.trim_start().len();
                        !n.trim().is_empty() && ni > 6 && !n.trim_start().starts_with('-')
                    });
                    if !has_same && !has_next {
                        bare.push(l.trim().to_string());
                    }
                }
                i += 1;
            }
        }
        i += 1;
    }
    bare
}

fn walk(prefix: &[&str], paths: &mut Vec<Vec<String>>) {
    let t = help(prefix);
    paths.push(prefix.iter().map(|s| s.to_string()).collect());
    for c in commands_in(&t) {
        let mut next: Vec<&str> = prefix.to_vec();
        next.push(&c);
        // leak-free: recurse with owned
        let owned: Vec<String> = next.iter().map(|s| s.to_string()).collect();
        let refs: Vec<&str> = owned.iter().map(|s| s.as_str()).collect();
        walk(&refs, paths);
    }
}

#[test]
fn every_option_of_the_everyday_commands_has_a_description() {
    let mut bare = Vec::new();
    for c in EVERYDAY {
        for o in bare_options(&help(&[c])) {
            bare.push(format!("{c}: {o}"));
        }
    }
    assert!(bare.is_empty(), "options without a description: {bare:#?}");
}

#[test]
fn every_option_of_every_command_has_a_description() {
    let mut paths = Vec::new();
    walk(&[], &mut paths);
    let mut bare = Vec::new();
    for p in &paths {
        let args: Vec<&str> = p.iter().map(|s| s.as_str()).collect();
        for o in bare_options(&help(&args)) {
            let name = if args.is_empty() {
                "<top>".into()
            } else {
                args.join(" ")
            };
            bare.push(format!("{name}: {o}"));
        }
    }
    assert!(bare.is_empty(), "options without a description: {bare:#?}");
}

#[test]
fn identity_pass_file_is_not_repeated_on_every_help_screen() {
    let mut paths = Vec::new();
    walk(&[], &mut paths);
    let mut as_option = Vec::new();
    let mut mentioned = Vec::new();
    for p in &paths {
        let args: Vec<&str> = p.iter().map(|s| s.as_str()).collect();
        let t = help(&args);
        let name = if args.is_empty() {
            "<top>".into()
        } else {
            args.join(" ")
        };
        // A listed Options flag (not just a mention in another option's text).
        if t.lines().any(|l| {
            let s = l.trim_start();
            s.starts_with("--identity-pass-file") || s.contains("--identity-pass-file <")
        }) {
            as_option.push(name.clone());
        }
        if t.contains("--identity-pass-file") {
            mentioned.push(name);
        }
    }
    assert!(
        as_option.is_empty(),
        "the 5-line --identity-pass-file option should not be listed on every screen: {as_option:?}"
    );
    assert!(
        mentioned
            .iter()
            .any(|s| s == "unseal" || s == "sign" || s.starts_with("identity")),
        "commands that open an identity should still mention --identity-pass-file: {mentioned:?}"
    );
    assert!(
        !mentioned.iter().any(|s| *s == "<top>" || *s == "mend" || *s == "scatter"),
        "--identity-pass-file should stay off the top page and off commands that do not open an identity: {mentioned:?}"
    );
}
