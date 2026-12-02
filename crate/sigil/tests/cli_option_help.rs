//! Every option of the everyday commands says what it does in `sigil COMMAND -h`: no bare
//! `--pass <PASS>` line with nothing after it.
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

/// Option lines (flag column only, indentation up to 6) with no description after the flags.
fn bare_options(t: &str) -> Vec<String> {
    t.lines()
        .skip_while(|l| !l.starts_with("Options:"))
        .skip(1)
        .take_while(|l| !l.trim().is_empty())
        .filter(|l| l.len() - l.trim_start().len() <= 6 && l.trim_start().starts_with('-'))
        .filter(|l| !l.trim().contains("  "))
        .map(|l| l.trim().to_string())
        .collect()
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
