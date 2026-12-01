//! Wording that must agree with the program: the singular "1 file" when a Tome holds one
//! file, and the top help's exit-code list (7 for a partly saved `unseal --salvage`, 2 also
//! for a mistyped command).
mod common;
use std::fs;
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

#[test]
fn one_file_is_not_called_one_files() {
    let d = common::scratch("wording-plural");
    fs::create_dir_all(d.join("one")).unwrap();
    fs::write(d.join("one/a.txt"), b"a\n").unwrap();
    fs::create_dir_all(d.join("two")).unwrap();
    fs::write(d.join("two/a.txt"), b"a\n").unwrap();
    fs::write(d.join("two/b.txt"), b"b\n").unwrap();
    for (dir, want) in [
        ("one", "de-scribed 1 file →"),
        ("two", "de-scribed 2 files →"),
    ] {
        let sg = format!("{dir}.sg1");
        let o = sigil(&d, &["seal", "-o", &sg, dir]);
        assert!(o.status.success(), "{}", text(&o));
        let out = format!("{dir}-out");
        let o = sigil(&d, &["unseal", "-o", &out, &sg]);
        assert!(o.status.success(), "{}", text(&o));
        assert!(text(&o).contains(want), "{}", text(&o));
    }
}

#[test]
fn top_help_lists_exit_code_seven() {
    let d = common::scratch("wording-help");
    let o = sigil(&d, &["--help"]);
    let t = text(&o);
    assert!(
        t.contains("7 `unseal --salvage` saved only part"),
        "exit 7 missing from the help: {t}"
    );
}
