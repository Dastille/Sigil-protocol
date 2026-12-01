//! CLI: everyday `inscribe` and `unseal` pick an output name when `-o` is left out, the
//! way `mend` does: next to the input, printed in the result line, never replacing a file
//! (a taken name is refused with exit 1 and a hint to use `-o`).
mod common;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn sigil(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .args(common::pass_via_file(args))
        .stdin(Stdio::null())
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

fn ok(dir: &Path, args: &[&str]) -> String {
    let o = sigil(dir, args);
    assert!(o.status.success(), "{args:?}: {}", text(&o));
    text(&o)
}

fn refused(dir: &Path, args: &[&str], needles: &[&str]) {
    let o = sigil(dir, args);
    assert_eq!(o.status.code(), Some(1), "{args:?}: {}", text(&o));
    for n in needles {
        assert!(
            text(&o).contains(n),
            "{args:?}: missing {n:?}: {}",
            text(&o)
        );
    }
}

#[test]
fn inscribe_and_unseal_a_file_without_o() {
    let d = common::scratch("default-names-file");
    fs::create_dir(d.join("sub")).expect("mkdir");
    fs::write(d.join("sub/photo.jpg"), vec![9u8; 40_000]).expect("write");
    let t = ok(&d, &["inscribe", "sub/photo.jpg"]);
    assert!(t.contains("sub/photo.jpg.sg1"), "{t}");
    assert!(d.join("sub/photo.jpg.sg1").is_file());
    // Taken: refused, the earlier Sigil is kept.
    let before = fs::read(d.join("sub/photo.jpg.sg1")).expect("read");
    refused(
        &d,
        &["inscribe", "sub/photo.jpg"],
        &["photo.jpg.sg1 already exists", "-o"],
    );
    assert_eq!(fs::read(d.join("sub/photo.jpg.sg1")).expect("read"), before);
    // De-scribe next to the archive under the stored name; refused while it exists.
    refused(
        &d,
        &["unseal", "sub/photo.jpg.sg1"],
        &["photo.jpg already exists", "-o"],
    );
    assert_eq!(
        fs::read(d.join("sub/photo.jpg")).expect("read"),
        vec![9u8; 40_000]
    );
    fs::rename(d.join("sub/photo.jpg.sg1"), d.join("sub/holiday.sg1")).expect("mv");
    fs::remove_file(d.join("sub/photo.jpg")).expect("rm");
    let t = ok(&d, &["unseal", "sub/holiday.sg1"]);
    assert!(t.contains("sub/photo.jpg"), "stored name is used: {t}");
    assert_eq!(
        fs::read(d.join("sub/photo.jpg")).expect("read"),
        vec![9u8; 40_000]
    );
}

#[test]
fn inscribe_and_unseal_a_folder_without_o() {
    let d = common::scratch("default-names-tome");
    fs::create_dir(d.join("album")).expect("mkdir");
    fs::write(d.join("album/a.txt"), b"alpha").expect("write");
    let t = ok(&d, &["inscribe", "album"]);
    assert!(t.contains("album.sg1"), "{t}");
    // The folder is still there: a default restore does not merge into it.
    fs::write(d.join("album/mine.txt"), b"mine").expect("write");
    refused(
        &d,
        &["unseal", "album.sg1"],
        &["album already exists", "-o"],
    );
    assert_eq!(fs::read(d.join("album/mine.txt")).expect("read"), b"mine");
    fs::rename(d.join("album"), d.join("old-album")).expect("mv");
    let t = ok(&d, &["unseal", "album.sg1"]);
    assert!(t.contains("album"), "{t}");
    assert_eq!(fs::read(d.join("album/a.txt")).expect("read"), b"alpha");
}

#[test]
fn locked_and_odd_names_fall_back_to_the_archive_name() {
    let d = common::scratch("default-names-odd");
    fs::write(d.join("secret.txt"), b"secret").expect("write");
    ok(
        &d,
        &["inscribe", "--pass", "pw", "-o", "vault.sg1", "secret.txt"],
    );
    fs::remove_file(d.join("secret.txt")).expect("rm");
    let t = ok(&d, &["unseal", "--pass", "pw", "vault.sg1"]);
    // A locked Sigil keeps its stored name private: the archive's name is used.
    assert!(t.contains("→ vault"), "{t}");
    assert!(!d.join("secret.txt").exists());
    assert_eq!(fs::read(d.join("vault")).expect("read"), b"secret");

    // A hidden stored name is not used as a default.
    let mut child = Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(&*d)
        .args(["seal", "-", "--stdin-name", ".profile", "-o", "h.sg1"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(b"hidden name")
        .expect("pipe");
    assert!(child.wait().expect("wait").success());
    ok(&d, &["unseal", "h.sg1"]);
    assert!(!d.join(".profile").exists());
    assert_eq!(fs::read(d.join("h")).expect("read"), b"hidden name");

    // Data on stdin still needs -o; so does --salvage.
    let o = sigil(&d, &["seal", "-"]);
    assert!(!o.status.success());
    assert!(text(&o).contains("-o"), "{}", text(&o));
    let o = sigil(&d, &["unseal", "--salvage", "h.sg1"]);
    assert!(text(&o).contains("--salvage needs -o"), "{}", text(&o));
}

#[test]
fn json_reports_the_picked_name() {
    let d = common::scratch("default-names-json");
    fs::write(d.join("n.txt"), b"notes").expect("write");
    let o = sigil(&d, &["inscribe", "--json", "n.txt"]);
    assert!(o.status.success(), "{}", text(&o));
    let j = String::from_utf8_lossy(&o.stdout);
    assert!(j.contains("\"output\":\"n.txt.sg1\""), "{j}");
    fs::rename(d.join("n.txt"), d.join("orig.txt")).expect("mv");
    let o = sigil(&d, &["unseal", "--json", "n.txt.sg1"]);
    assert!(o.status.success(), "{}", text(&o));
    let j = String::from_utf8_lossy(&o.stdout);
    assert!(j.contains("\"output\":\"n.txt\""), "{j}");
    assert_eq!(fs::read(d.join("n.txt")).expect("read"), b"notes");
}
