//! CLI: no command replaces a file that is already there unless `--force` is given, and
//! none ever writes over its own input, not even with `--force`. A refusal exits 1, names
//! the file, suggests `-o` or `--force`, and leaves every existing file and the folder
//! exactly as they were (no part files or hidden work folders left behind).
mod common;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn sigil(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .args(common::pass_via_file(args))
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

fn ok(dir: &Path, args: &[&str]) -> Output {
    let o = sigil(dir, args);
    assert!(o.status.success(), "{args:?} failed: {}", text(&o));
    o
}

/// The command is refused with exit 1 and a message containing every `needles`.
fn refused(dir: &Path, args: &[&str], needles: &[&str]) {
    let o = sigil(dir, args);
    assert_eq!(o.status.code(), Some(1), "{args:?}: {}", text(&o));
    let t = text(&o);
    for n in needles {
        assert!(t.contains(n), "{args:?}: missing {n:?} in: {t}");
    }
}

/// Names in `dir` that a guarded write could leave behind.
fn leftovers(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .expect("read dir")
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains("sigil-out") || n.contains("sigil-part") || n.contains("-part"))
        .collect();
    v.sort();
    v
}

#[test]
fn inscribe_onto_its_own_input_is_refused_even_with_force() {
    let d = common::scratch("noclobber-self");
    fs::write(d.join("notes.txt"), b"my notes\n").expect("write");
    for alias in ["seal", "inscribe"] {
        refused(
            &d,
            &[alias, "-o", "notes.txt", "notes.txt"],
            &["same file as the input", "nothing was written"],
        );
        refused(
            &d,
            &[alias, "--force", "-o", "notes.txt", "notes.txt"],
            &["same file as the input", "not even with --force"],
        );
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("notes.txt", d.join("link.sg1")).expect("symlink");
        refused(
            &d,
            &["inscribe", "-f", "-o", "link.sg1", "notes.txt"],
            &["same file as the input"],
        );
        fs::remove_file(d.join("link.sg1")).expect("rm link");
    }
    assert_eq!(fs::read(d.join("notes.txt")).expect("read"), b"my notes\n");
    assert!(leftovers(&d).is_empty(), "{:?}", leftovers(&d));
}

#[test]
fn inscribe_over_an_existing_file_needs_force() {
    let d = common::scratch("noclobber-seal");
    fs::write(d.join("notes.txt"), b"my notes\n").expect("write");
    fs::write(d.join("existing.sg1"), b"precious").expect("write");
    refused(
        &d,
        &["inscribe", "-o", "existing.sg1", "notes.txt"],
        &["existing.sg1 already exists", "--force", "-o"],
    );
    assert_eq!(fs::read(d.join("existing.sg1")).expect("read"), b"precious");
    assert!(leftovers(&d).is_empty(), "{:?}", leftovers(&d));
    ok(
        &d,
        &["inscribe", "--force", "-o", "existing.sg1", "notes.txt"],
    );
    ok(&d, &["unseal", "-o", "back.txt", "existing.sg1"]);
    assert_eq!(fs::read(d.join("back.txt")).expect("read"), b"my notes\n");
    // A folder (Tome) and a locked Sigil go through the same guard.
    fs::create_dir(d.join("album")).expect("mkdir");
    fs::write(d.join("album/a.txt"), b"a").expect("write");
    refused(
        &d,
        &["inscribe", "-o", "existing.sg1", "album"],
        &["already exists"],
    );
    refused(
        &d,
        &[
            "inscribe",
            "--pass",
            "pw",
            "-o",
            "existing.sg1",
            "notes.txt",
        ],
        &["already exists"],
    );
    ok(&d, &["unseal", "--force", "-o", "back.txt", "existing.sg1"]);
    assert_eq!(fs::read(d.join("back.txt")).expect("read"), b"my notes\n");
    assert!(leftovers(&d).is_empty(), "{:?}", leftovers(&d));
}

#[test]
fn unseal_over_an_existing_file_needs_force() {
    let d = common::scratch("noclobber-unseal");
    fs::write(d.join("photo.jpg"), vec![7u8; 30_000]).expect("write");
    ok(&d, &["inscribe", "-o", "photo.sg1", "photo.jpg"]);
    fs::write(d.join("keep.txt"), b"MY IMPORTANT DIFFERENT FILE\n").expect("write");
    refused(
        &d,
        &["unseal", "-o", "keep.txt", "photo.sg1"],
        &["keep.txt already exists", "--force"],
    );
    assert_eq!(
        fs::read(d.join("keep.txt")).expect("read"),
        b"MY IMPORTANT DIFFERENT FILE\n"
    );
    // The archive itself is never the output, not even with --force.
    refused(
        &d,
        &["unseal", "--force", "-o", "photo.sg1", "photo.sg1"],
        &["same file as the input"],
    );
    assert!(leftovers(&d).is_empty(), "{:?}", leftovers(&d));
    ok(&d, &["unseal", "--force", "-o", "keep.txt", "photo.sg1"]);
    assert_eq!(
        fs::read(d.join("keep.txt")).expect("read"),
        vec![7u8; 30_000]
    );
    // -o - still streams to stdout.
    let o = ok(&d, &["unseal", "-o", "-", "photo.sg1"]);
    assert_eq!(o.stdout, vec![7u8; 30_000]);
    assert!(leftovers(&d).is_empty(), "{:?}", leftovers(&d));
}

#[test]
fn tome_restore_over_edited_files_lists_them_and_needs_force() {
    let d = common::scratch("noclobber-tome");
    fs::create_dir(d.join("album")).expect("mkdir");
    fs::write(d.join("album/pic1.jpg"), b"picture one").expect("write");
    fs::write(d.join("album/pic2.jpg"), b"picture two").expect("write");
    ok(&d, &["inscribe", "-o", "album.sg1", "album"]);
    ok(&d, &["unseal", "-o", "restored", "album.sg1"]);
    fs::write(d.join("restored/pic1.jpg"), b"MY EDIT").expect("edit");
    fs::write(d.join("restored/mine.txt"), b"mine").expect("add");
    refused(
        &d,
        &["unseal", "-o", "restored", "album.sg1"],
        &[
            "2 file(s)",
            "pic1.jpg",
            "pic2.jpg",
            "Nothing was restored",
            "--force",
        ],
    );
    assert_eq!(
        fs::read(d.join("restored/pic1.jpg")).expect("read"),
        b"MY EDIT"
    );
    assert!(leftovers(&d.join("restored")).is_empty());
    // --only restores just the named file, and only it is checked.
    refused(
        &d,
        &[
            "unseal",
            "--only",
            "pic1.jpg",
            "-o",
            "restored",
            "album.sg1",
        ],
        &["1 file(s)", "pic1.jpg"],
    );
    ok(&d, &["unseal", "--force", "-o", "restored", "album.sg1"]);
    assert_eq!(
        fs::read(d.join("restored/pic1.jpg")).expect("read"),
        b"picture one"
    );
    assert_eq!(
        fs::read(d.join("restored/mine.txt")).expect("read"),
        b"mine"
    );
    // A locked Tome (body sealed) is guarded the same way.
    ok(
        &d,
        &["inscribe", "--pass", "pw", "-o", "locked.sg1", "album"],
    );
    fs::write(d.join("restored/pic2.jpg"), b"EDIT TWO").expect("edit");
    refused(
        &d,
        &["unseal", "--pass", "pw", "-o", "restored", "locked.sg1"],
        &["pic2.jpg", "--force"],
    );
    assert_eq!(
        fs::read(d.join("restored/pic2.jpg")).expect("read"),
        b"EDIT TWO"
    );
    assert!(leftovers(&d.join("restored")).is_empty());
}

#[test]
fn tome_restore_never_replaces_the_archive_it_reads() {
    let d = common::scratch("noclobber-tome-self");
    fs::create_dir(d.join("src")).expect("mkdir");
    fs::write(
        d.join("src/pack.sg1"),
        b"a file that shares the archive's name",
    )
    .expect("write");
    fs::create_dir(d.join("out")).expect("mkdir");
    ok(&d, &["inscribe", "-o", "out/pack.sg1", "src"]);
    let before = fs::read(d.join("out/pack.sg1")).expect("read");
    refused(
        &d,
        &["unseal", "--force", "-o", "out", "out/pack.sg1"],
        &["same file as the input"],
    );
    assert_eq!(fs::read(d.join("out/pack.sg1")).expect("read"), before);
}

#[test]
fn gather_and_keygen_need_force_too() {
    let d = common::scratch("noclobber-misc");
    fs::write(d.join("photo.jpg"), vec![3u8; 20_000]).expect("write");
    ok(&d, &["inscribe", "-o", "photo.sg1", "photo.jpg"]);
    ok(&d, &["scatter", "-o", "pieces", "photo.sg1"]);
    fs::write(d.join("taken.sg1"), b"precious").expect("write");
    refused(
        &d,
        &["gather", "-o", "taken.sg1", "pieces"],
        &["taken.sg1 already exists"],
    );
    assert_eq!(fs::read(d.join("taken.sg1")).expect("read"), b"precious");
    ok(&d, &["gather", "--force", "-o", "taken.sg1", "pieces"]);
    assert_eq!(
        fs::read(d.join("taken.sg1")).expect("read"),
        fs::read(d.join("photo.sg1")).expect("read")
    );

    ok(&d, &["keygen", "-o", "me.sgk"]);
    let key = fs::read(d.join("me.sgk")).expect("read");
    let public = fs::read(d.join("me.sgk.pub")).expect("read");
    refused(
        &d,
        &["keygen", "-o", "me.sgk"],
        &["already exists", "--force"],
    );
    // Only the public half taken: still refused before anything is generated.
    refused(
        &d,
        &["keygen", "-o", "other.sgk", "--pub-out", "me.sgk.pub"],
        &["me.sgk.pub already exists"],
    );
    assert!(!d.join("other.sgk").exists());
    assert_eq!(fs::read(d.join("me.sgk")).expect("read"), key);
    assert_eq!(fs::read(d.join("me.sgk.pub")).expect("read"), public);
    ok(&d, &["keygen", "--force", "-o", "me.sgk"]);
    assert_ne!(fs::read(d.join("me.sgk")).expect("read"), key);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(d.join("me.sgk"))
            .expect("meta")
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "key file readable by others: {mode:o}");
    }
    assert!(leftovers(&d).is_empty(), "{:?}", leftovers(&d));
}

#[test]
fn folder_inscribe_into_the_folder_itself_still_works() {
    let d = common::scratch("noclobber-inside");
    fs::create_dir(d.join("album")).expect("mkdir");
    fs::write(d.join("album/a.txt"), b"a").expect("write");
    let o = ok(
        &d,
        &[
            "inscribe",
            "--fail-on-skip",
            "-o",
            "album/self.sg1",
            "album",
        ],
    );
    assert!(!text(&o).contains("not packed"), "{}", text(&o));
    assert!(leftovers(&d).is_empty() && leftovers(&d.join("album")).is_empty());
    ok(&d, &["unseal", "-o", "back", "album/self.sg1"]);
    assert_eq!(fs::read(d.join("back/a.txt")).expect("read"), b"a");
    assert!(!d.join("back/self.sg1").exists());
}
