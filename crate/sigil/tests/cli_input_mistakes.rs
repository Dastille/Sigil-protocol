//! CLI: the most common input mistakes get a plain message that names the path and says
//! what to do, with the same exit codes as before: a missing input ("Can't find X. Check
//! the name", checked before any passphrase prompt), a missing output folder, a folder
//! where a Sigil file is expected (a Codex points to `sigil doctor`), an empty or
//! too-short file, a key or identity file given where a Sigil Archive is expected,
//! and a file that is not a Sigil file at all. A damaged but repairable archive is
//! never reworded: scry, mend and unseal behave exactly as before on it.
mod common;
use std::fs;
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

/// Runs `args`, checks the exit code and that every needle is in the output.
fn expect(dir: &Path, args: &[&str], code: i32, needles: &[&str]) -> String {
    let o = sigil(dir, args);
    let t = text(&o);
    assert_eq!(o.status.code(), Some(code), "{args:?}: {t}");
    for n in needles {
        assert!(t.contains(n), "{args:?}: missing {n:?} in: {t}");
    }
    assert!(
        !t.contains("(os error"),
        "{args:?}: raw system message: {t}"
    );
    t
}

fn seal_photo(d: &Path) {
    fs::write(d.join("photo.jpg"), b"\xff\xd8\xff\xe0 holiday picture\n").expect("write");
    expect(d, &["inscribe", "-o", "photo.jpg.sg1", "photo.jpg"], 0, &[]);
}

#[test]
fn missing_input_is_named_with_similar_names() {
    let d = common::scratch("mistake-missing");
    seal_photo(&d);
    for args in [
        vec!["inscribe", "-o", "x.sg1", "phot.jpg"],
        vec!["inscribe", "phot.jpg"],
    ] {
        expect(
            &d,
            &args,
            1,
            &["Can't find phot.jpg. Check the name", "photo.jpg"],
        );
    }
    for cmd in ["scry", "verify", "mend"] {
        expect(
            &d,
            &[cmd, "nosuch.sg1"],
            1,
            &["Can't find nosuch.sg1. Check the name"],
        );
    }
    expect(
        &d,
        &["unseal", "-o", "out.txt", "nosuch.sg1"],
        1,
        &["Can't find nosuch.sg1. Check the name"],
    );
    // A second copy given to mend is checked too.
    expect(
        &d,
        &["mend", "photo.jpg.sg1", "other.sg1"],
        1,
        &["Can't find other.sg1. Check the name"],
    );
    let t = expect(&d, &["scry", "--json", "nosuch.sg1"], 1, &[]);
    assert!(
        t.contains("\"ok\":false") && t.contains("\"error\":\"Can't find nosuch.sg1."),
        "{t}"
    );
    assert!(!d.join("x.sg1").exists() && !d.join("out.txt").exists());
}

#[test]
fn missing_input_is_refused_before_any_passphrase_is_asked() {
    let d = common::scratch("mistake-prompt");
    seal_photo(&d);
    for args in [
        vec!["unseal", "--pass", "-", "-o", "out.txt", "nosuch.sg1"],
        vec!["inscribe", "--pass", "-", "-o", "x.sg1", "phot.jpg"],
        vec!["scry", "--pass", "-", "nosuch.sg1"],
    ] {
        let t = expect(&d, &args, 1, &["Can't find "]);
        assert!(!t.to_lowercase().contains("passphrase"), "{args:?}: {t}");
    }
    // A passphrase file is not read either, so a pipe is never used up.
    let t = expect(
        &d,
        &["unseal", "--pass", "pw", "-o", "out.txt", "nosuch.sg1"],
        1,
        &["Can't find nosuch.sg1"],
    );
    assert!(!t.to_lowercase().contains("passphrase"), "{t}");
    // An input that exists still opens with a passphrase file, as before.
    expect(
        &d,
        &["inscribe", "--pass", "pw", "-o", "locked.sg1", "photo.jpg"],
        0,
        &[],
    );
    expect(
        &d,
        &["unseal", "--pass", "pw", "-o", "back.jpg", "locked.sg1"],
        0,
        &[],
    );
    assert_eq!(
        fs::read(d.join("back.jpg")).expect("read"),
        fs::read(d.join("photo.jpg")).expect("read")
    );
}

#[test]
fn missing_output_folder_is_named() {
    let d = common::scratch("mistake-outdir");
    seal_photo(&d);
    expect(
        &d,
        &["inscribe", "-o", "no-such-dir/m.sg1", "photo.jpg"],
        1,
        &["cannot write no-such-dir/m.sg1: the folder no-such-dir does not exist. Create it first"],
    );
    expect(
        &d,
        &["unseal", "-o", "no-such-dir/out.jpg", "photo.jpg.sg1"],
        1,
        &["the folder no-such-dir does not exist"],
    );
    assert!(!d.join("no-such-dir").exists());
}

#[test]
fn folder_input_says_so_and_a_codex_points_to_doctor() {
    let d = common::scratch("mistake-folder");
    fs::create_dir(d.join("album")).expect("mkdir");
    fs::write(d.join("album/a.txt"), b"a\n").expect("write");
    expect(
        &d,
        &["unseal", "-o", "out.txt", "album"],
        1,
        &["album is a folder, not a file", "sigil inscribe album"],
    );
    expect(
        &d,
        &["scry", "album"],
        1,
        &["album is a folder, not a file"],
    );
    fs::write(d.join("essay.txt"), b"essay\n").expect("write");
    expect(&d, &["vault", "track", "essay.txt"], 0, &[]);
    // scry / verify name the Codex and succeed; commands that need a .sg1 still
    // point at doctor.
    expect(
        &d,
        &["scry", "--json", "essay.txt.sigil"],
        0,
        &["\"ok\":true", "codex-vault"],
    );
    expect(
        &d,
        &["verify", "--json", "essay.txt.sigil"],
        0,
        &["\"ok\":true", "codex-vault"],
    );
    let codex = "This folder is a Codex. Check it with: sigil doctor essay.txt.sigil";
    expect(&d, &["mend", "essay.txt.sigil"], 1, &[codex]);
    expect(
        &d,
        &["unseal", "-o", "out2.txt", "essay.txt.sigil"],
        1,
        &[codex],
    );
    // The command the message suggests is the right one.
    expect(&d, &["doctor", "essay.txt.sigil"], 0, &["healthy"]);
}

#[test]
fn a_constellation_folder_still_opens() {
    let d = common::scratch("mistake-sky");
    seal_photo(&d);
    expect(&d, &["constellation", "add", "sky", "photo.jpg"], 0, &[]);
    expect(&d, &["scry", "sky"], 0, &["constellation"]);
    expect(&d, &["unseal", "-o", "skyout", "sky"], 0, &[]);
}

#[test]
fn a_file_that_is_not_a_sigil_archive_says_so() {
    let d = common::scratch("mistake-notsigil");
    seal_photo(&d);
    let msg = "photo.jpg is not a Sigil file (.sg1). To wrap it: sigil inscribe photo.jpg";
    for (args, code) in [
        (vec!["scry", "photo.jpg"], 1),
        (vec!["verify", "photo.jpg"], 1),
        (vec!["unseal", "-o", "out.jpg", "photo.jpg"], 1),
        (vec!["mend", "photo.jpg"], 2),
    ] {
        let t = expect(&d, &args, code, &[msg]);
        assert!(
            !t.contains("too damaged") && !t.contains("combine them"),
            "{args:?}: {t}"
        );
    }
    let t = expect(&d, &["mend", "--json", "photo.jpg"], 2, &[]);
    assert!(
        t.contains("\"error\":\"photo.jpg is not a Sigil file"),
        "{t}"
    );
}

/// The header (and its Keystone spares) zeroed in a real archive.
fn wipe_front(d: &Path, from: &str, to: &str, bytes: usize) {
    let mut f = fs::read(d.join(from)).expect("read");
    let n = bytes.min(f.len());
    f[..n].fill(0);
    fs::write(d.join(to), f).expect("write");
}

#[test]
fn a_damaged_but_repairable_archive_is_not_reworded() {
    let d = common::scratch("mistake-damaged");
    seal_photo(&d);
    // Header zeroed: the Keystone copy repairs it, under a Sigil name or any other name.
    for name in ["hdr0.sg1", "hdr0.jpg", "hdr0"] {
        wipe_front(&d, "photo.jpg.sg1", name, 160);
        let t = expect(
            &d,
            &["scry", name],
            0,
            &["needs repair", "headers=recovered"],
        );
        assert!(!t.contains("not a Sigil file"), "{t}");
        let out = format!("{name}.fixed");
        expect(&d, &["mend", "-o", &out, name], 0, &["mended"]);
        expect(&d, &["verify", &out], 0, &[]);
        let back = format!("{name}.back");
        expect(&d, &["unseal", "-o", &back, name], 0, &[]);
        assert_eq!(
            fs::read(d.join(&back)).expect("read"),
            fs::read(d.join("photo.jpg")).expect("read")
        );
    }
    // A Tome with its header zeroed.
    fs::create_dir(d.join("album")).expect("mkdir");
    fs::write(d.join("album/a.txt"), b"first file\n").expect("write");
    fs::write(d.join("album/b.txt"), b"second file\n").expect("write");
    expect(&d, &["inscribe", "-o", "album.sg1", "album"], 0, &[]);
    wipe_front(&d, "album.sg1", "album-hdr0.bin", 160);
    let o = sigil(&d, &["scry", "album-hdr0.bin"]);
    assert!(!text(&o).contains("not a Sigil file"), "{}", text(&o));
}

#[test]
fn a_wiped_sigil_file_keeps_its_damage_message() {
    let d = common::scratch("mistake-wiped");
    seal_photo(&d);
    let len = fs::metadata(d.join("photo.jpg.sg1")).expect("meta").len() as usize;
    wipe_front(&d, "photo.jpg.sg1", "wiped.sg1", len);
    let t = expect(
        &d,
        &["scry", "wiped.sg1"],
        1,
        &["no Keystone, trailer, or Ember"],
    );
    assert!(!t.contains("not a Sigil file"), "{t}");
    let t = expect(
        &d,
        &["mend", "wiped.sg1"],
        2,
        &["too damaged", "combine them"],
    );
    assert!(!t.contains("not a Sigil file"), "{t}");
    // Zero-filled under any name is damage too, not "not a Sigil file".
    wipe_front(&d, "photo.jpg.sg1", "wiped.dat", len);
    let t = expect(
        &d,
        &["scry", "wiped.dat"],
        1,
        &["no Keystone, trailer, or Ember"],
    );
    assert!(!t.contains("not a Sigil file"), "{t}");
    expect(
        &d,
        &["mend", "wiped.dat"],
        2,
        &["too damaged", "combine them"],
    );
}

/// Nothing in the output looks like a panic or a raw library / IO error.
fn assert_plain(args: &[&str], t: &str) {
    for raw in [
        "failed to fill whole buffer",
        "unexpected end of file",
        "UnexpectedEof",
        "os error",
        "thread 'main' panicked",
        "panicked at",
    ] {
        assert!(!t.contains(raw), "{args:?}: raw error {raw:?} in: {t}");
    }
}

/// scry / verify / unseal / mend on `name`: same exit 1, every needle, nothing
/// written, no raw IO.
fn refuse_as_archive(d: &Path, name: &str, needles: &[&str]) {
    let cases: [(&[&str], &str); 7] = [
        (&["scry", name], ""),
        (&["verify", name], ""),
        (&["unseal", "-o", "out.bin", name], "out.bin"),
        (&["mend", "-o", "fixed.sg1", name], "fixed.sg1"),
        (&["show", name], ""),
        (&["open", name], ""),
        (&["scatter", name, "-o", "pieces"], "pieces"),
    ];
    for (args, written) in cases {
        let t = expect(d, args, 1, needles);
        assert_plain(args, &t);
        assert!(!t.contains("Keystone"), "{args:?}: damage wording: {t}");
        assert!(!t.contains("too damaged"), "{args:?}: {t}");
        if !written.is_empty() {
            assert!(!d.join(written).exists(), "{args:?} wrote {written}");
        }
    }
}

#[test]
fn an_empty_file_is_named_as_empty() {
    let d = common::scratch("mistake-empty");
    fs::write(d.join("empty.dat"), b"").unwrap();
    refuse_as_archive(
        &d,
        "empty.dat",
        &["empty.dat is empty, so it is not a Sigil file."],
    );
    // doctor / gather were already plain; they still must not leak raw IO.
    let t = expect(&d, &["doctor", "empty.dat"], 3, &["nothing found"]);
    assert_plain(&["doctor", "empty.dat"], &t);
    let t = expect(
        &d,
        &["gather", "-o", "rebuilt.sg1", "empty.dat"],
        1,
        &["no pieces yet"],
    );
    assert_plain(&["gather", "-o", "rebuilt.sg1", "empty.dat"], &t);
}

#[test]
fn a_tiny_or_magic_only_file_is_too_short() {
    let d = common::scratch("mistake-tiny");
    fs::write(d.join("onebyte"), b"x").unwrap();
    refuse_as_archive(&d, "onebyte", &["onebyte is too short to be a Sigil file."]);
    fs::write(d.join("three"), b"ABC").unwrap();
    refuse_as_archive(&d, "three", &["three is too short to be a Sigil file."]);
    fs::write(d.join("magic-only"), b"SGIL").unwrap();
    refuse_as_archive(
        &d,
        "magic-only",
        &["magic-only is too short to be a Sigil file."],
    );
    let t = expect(&d, &["doctor", "onebyte"], 3, &["nothing found"]);
    assert_plain(&["doctor", "onebyte"], &t);
    let t = expect(
        &d,
        &["gather", "-o", "rebuilt.sg1", "onebyte"],
        1,
        &["no pieces yet"],
    );
    assert_plain(&["gather", "-o", "rebuilt.sg1", "onebyte"], &t);
}

#[test]
fn a_key_file_is_named_as_an_identity_not_an_archive() {
    let d = common::scratch("mistake-key");
    expect(&d, &["keygen", "-o", "me.sgk"], 0, &[]);
    assert!(d.join("me.sgk").is_file());
    assert!(d.join("me.sgk.pub").is_file());
    refuse_as_archive(
        &d,
        "me.sgk",
        &[
            "me.sgk is a key/identity file, not a Sigil Archive.",
            "Use --identity me.sgk when you open a file sealed to it.",
        ],
    );
    refuse_as_archive(
        &d,
        "me.sgk.pub",
        &[
            "me.sgk.pub is a key/identity file, not a Sigil Archive.",
            "Use --to me.sgk.pub when you seal a file to it.",
        ],
    );
    // Content, not the name: a renamed secret key is still a key file.
    fs::copy(d.join("me.sgk"), d.join("secret.bin")).unwrap();
    refuse_as_archive(
        &d,
        "secret.bin",
        &[
            "secret.bin is a key/identity file, not a Sigil Archive.",
            "Use --identity secret.bin when you open a file sealed to it.",
        ],
    );
    // A real archive named like a key is still an archive.
    fs::write(
        d.join("note.txt"),
        b"hello from a real seal
",
    )
    .unwrap();
    expect(&d, &["inscribe", "-o", "looks.sgk", "note.txt"], 0, &[]);
    expect(&d, &["scry", "looks.sgk"], 0, &[]);
    let t = expect(&d, &["doctor", "me.sgk"], 3, &["nothing found"]);
    assert_plain(&["doctor", "me.sgk"], &t);
    let t = expect(
        &d,
        &["gather", "-o", "rebuilt.sg1", "me.sgk"],
        1,
        &["no pieces yet"],
    );
    assert_plain(&["gather", "-o", "rebuilt.sg1", "me.sgk"], &t);
}

#[test]
fn a_folder_and_a_missing_path_stay_plain_and_write_nothing() {
    let d = common::scratch("mistake-plain-already");
    fs::create_dir(d.join("adir")).unwrap();
    for (args, code, needle) in [
        (vec!["scry", "adir"], 1, "is a folder, not a file"),
        (vec!["verify", "adir"], 1, "is a folder, not a file"),
        (
            vec!["unseal", "-o", "out.bin", "adir"],
            1,
            "is a folder, not a file",
        ),
        (
            vec!["mend", "-o", "fixed.sg1", "adir"],
            1,
            "is a folder, not a file",
        ),
        (vec!["scry", "gone.sg1"], 1, "Can't find gone.sg1"),
        (vec!["verify", "gone.sg1"], 1, "Can't find gone.sg1"),
        (
            vec!["unseal", "-o", "out.bin", "gone.sg1"],
            1,
            "Can't find gone.sg1",
        ),
        (
            vec!["mend", "-o", "fixed.sg1", "gone.sg1"],
            1,
            "Can't find gone.sg1",
        ),
        (vec!["doctor", "adir"], 3, "nothing found"),
        (vec!["doctor", "gone.sg1"], 3, "nothing found"),
        (
            vec!["gather", "-o", "rebuilt.sg1", "adir"],
            1,
            "no pieces yet",
        ),
        (
            vec!["gather", "-o", "rebuilt.sg1", "gone.sg1"],
            1,
            "no pieces yet",
        ),
        (vec!["show", "gone.sg1"], 1, "Can't find gone.sg1"),
        (vec!["open", "gone.sg1"], 1, "Can't find gone.sg1"),
        (vec!["open", "adir"], 1, "is a folder, not a file"),
        (
            vec!["scatter", "-o", "pieces", "gone.sg1"],
            1,
            "Can't find gone.sg1",
        ),
        (
            vec!["scatter", "-o", "pieces", "adir"],
            1,
            "is a folder, not a file",
        ),
    ] {
        let t = expect(&d, &args, code, &[needle]);
        assert_plain(&args, &t);
        assert!(!d.join("out.bin").exists(), "{args:?} wrote out.bin");
        assert!(!d.join("fixed.sg1").exists(), "{args:?} wrote fixed.sg1");
        assert!(
            !d.join("rebuilt.sg1").exists(),
            "{args:?} wrote rebuilt.sg1"
        );
        assert!(!d.join("pieces").exists(), "{args:?} wrote pieces");
    }
}
