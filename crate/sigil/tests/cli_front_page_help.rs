//! The command list in `sigil -h` / `--help`: everyday commands come first with a short line
//! each, a lab benchmark is not listed (it still runs), and `check` is another name for
//! `scry`. The full text of each command stays in `sigil COMMAND --help`.
mod common;
use std::path::Path;
use std::process::{Command, Output};

fn sigil(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .args(args)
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

fn listed(help: &str) -> Vec<String> {
    help.lines()
        .skip_while(|l| !l.starts_with("Commands:"))
        .skip(1)
        .take_while(|l| !l.trim().is_empty())
        .filter_map(|l| l.split_whitespace().next().map(str::to_string))
        .collect()
}

#[test]
fn everyday_commands_come_first_with_one_short_line_each() {
    let d = common::scratch("front-help");
    for flag in ["-h", "--help"] {
        let t = text(&sigil(&d, &[flag]));
        let names = listed(&t);
        assert_eq!(
            names[..4],
            ["seal", "unseal", "scry", "mend"],
            "{flag}: {names:?}"
        );
        let pos = |n: &str| names.iter().position(|x| x == n).expect(n);
        assert!(pos("keygen") < pos("seal-folder-names"), "{names:?}");
        assert!(!names.contains(&"bench-mds".to_string()), "{names:?}");
        assert!(names.contains(&"tidy".to_string()), "{names:?}");
        for l in t
            .lines()
            .skip_while(|l| !l.starts_with("Commands:"))
            .skip(1)
        {
            if l.trim().is_empty() {
                break;
            }
            if ["seal ", "unseal ", "scry ", "mend ", "open ", "keygen "]
                .iter()
                .any(|p| l.trim_start().starts_with(p))
            {
                assert!(l.len() < 110, "{flag}: line too long: {l}");
            }
        }
    }
}

#[test]
fn hidden_and_renamed_commands_still_work() {
    let d = common::scratch("front-help-alias");
    // `check` is `scry`.
    let a = sigil(&d, &["check", "nosuch.sg1"]);
    let b = sigil(&d, &["scry", "nosuch.sg1"]);
    assert_eq!(a.status.code(), b.status.code());
    assert_eq!(text(&a), text(&b));
    // The benchmark is not listed but still has its help.
    let o = sigil(&d, &["bench-mds", "--help"]);
    assert!(o.status.success(), "{}", text(&o));
    // The full text of a command stays in its own help.
    let t = text(&sigil(&d, &["scry", "--help"]));
    assert!(t.contains("SIGIL_SCRY_PROBE_SECS"), "{t}");
}
