//! CLI: `sigil scry` and `sigil verify` start with a plain "What it is" summary on stderr
//! (type, lock, signature, repair data, features, status) for every kind of Sigil file, read
//! without a key and without a passphrase prompt. The detailed report on stdout is unchanged,
//! and `--json` carries the same facts as `about`. A locked archive's name and size are never
//! shown without the key. Damaged, truncated and wrong-kind input fails closed (no panic).
mod common;
use std::fs;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn sigil(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .args(common::pass_via_file(args))
        .env("SIGIL_SUMMARY", "1")
        .stdin(Stdio::null())
        .output()
        .expect("run sigil")
}

fn ok(dir: &Path, args: &[&str]) {
    let o = sigil(dir, args);
    assert_eq!(o.status.code(), Some(0), "{args:?}: {}", err(&o));
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// `scry` on `file`: checks the exit code and that every needle is in the summary (stderr).
fn scry(dir: &Path, file: &str, code: i32, needles: &[&str]) -> Output {
    let o = sigil(dir, &["scry", file]);
    let e = err(&o);
    assert_eq!(o.status.code(), Some(code), "scry {file}: {e}{}", out(&o));
    assert!(e.contains("What it is:"), "scry {file}: no summary in: {e}");
    for n in needles {
        assert!(e.contains(n), "scry {file}: missing {n:?} in: {e}");
    }
    assert!(!e.contains("panicked"), "scry {file}: {e}");
    o
}

/// The value of one summary row.
fn row(o: &Output, key: &str) -> String {
    err(o)
        .lines()
        .find_map(|l| {
            l.strip_prefix(&format!("{key}:"))
                .map(|v| v.trim().to_string())
        })
        .unwrap_or_default()
}

fn photo(d: &Path, name: &str) {
    let mut b = b"\xff\xd8\xff\xe0 picture ".to_vec();
    b.extend((0..20_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8));
    fs::write(d.join(name), b).expect("write");
}

#[test]
fn single_file_styles_are_named() {
    let d = common::scratch("identify-styles");
    photo(&d, "photo.jpg");
    for (mode, file, style, repair) in [
        (
            "reflection",
            "r.sg1",
            "Reflection",
            "any 12 of its 16 pieces",
        ),
        ("seal", "s.sg1", "Seal", "any 8 of its 16 pieces"),
        (
            "glyph",
            "g.sg1",
            "Glyph",
            "none (Glyph: all 16 pieces are needed",
        ),
    ] {
        ok(&d, &["inscribe", "--mode", mode, "-o", file, "photo.jpg"]);
        let o = scry(
            &d,
            file,
            0,
            &[&format!("Sigil file ({style}) of photo.jpg"), "Status:"],
        );
        assert!(row(&o, "Repair data").contains(repair), "{}", err(&o));
        assert_eq!(row(&o, "Locked"), "no, anyone with the file can open it");
        assert_eq!(row(&o, "Opens without a key"), "yes");
        assert_eq!(row(&o, "Signed"), "no (no .sig file beside it)");
        assert_eq!(row(&o, "Status"), "healthy");
        // The detailed report scripts read stays first on stdout, unchanged.
        assert!(out(&o).starts_with("ok  v2"), "{}", out(&o));
        assert!(!out(&o).contains("What it is"), "{}", out(&o));
    }
}

#[test]
fn locks_are_named_without_a_key_and_hide_the_name() {
    let d = common::scratch("identify-locks");
    photo(&d, "secretname.jpg");
    ok(&d, &["keygen", "-o", "id.sgk"]);
    ok(
        &d,
        &[
            "inscribe",
            "--pass",
            "pw-one",
            "-o",
            "w.sg1",
            "secretname.jpg",
        ],
    );
    ok(
        &d,
        &[
            "inscribe",
            "--to",
            "id.sgk.pub",
            "-o",
            "t.sg1",
            "secretname.jpg",
        ],
    );
    ok(
        &d,
        &[
            "inscribe",
            "--to",
            "id.sgk.pub",
            "--pass",
            "pw-one",
            "-o",
            "pt.sg1",
            "secretname.jpg",
        ],
    );
    ok(
        &d,
        &[
            "inscribe",
            "--pass",
            "pw-one",
            "--pad",
            "bucket",
            "-o",
            "p.sg1",
            "secretname.jpg",
        ],
    );
    for (file, lock) in [
        ("w.sg1", "yes, Ward with a passphrase"),
        ("t.sg1", "yes, Ward to identity keys (encrypt-to, 1 key)"),
        (
            "pt.sg1",
            "yes, Ward: the passphrase OR an identity key opens it (encrypt-to, 1 key)",
        ),
        ("p.sg1", "yes, Ward with a passphrase"),
    ] {
        // No key given, stdin closed: it must not ask for a passphrase.
        let o = scry(
            &d,
            file,
            0,
            &[
                "name and size hidden inside the lock",
                "padding: hidden inside the lock",
            ],
        );
        assert!(row(&o, "Locked").starts_with(lock), "{file}: {}", err(&o));
        assert_eq!(row(&o, "Opens without a key"), "no, the key is needed");
        let all = format!("{}{}", out(&o), err(&o));
        assert!(!all.contains("secretname"), "{file}: name leaked: {all}");
        assert!(!all.to_lowercase().contains("enter passphrase"), "{all}");
        let j = sigil(&d, &["scry", "--json", file]);
        let js = out(&j);
        assert!(js.contains("\"about\":{\"schema\":1,\"what\":\"archive\",\"style\":\"reflection\",\"name\":null,\"size\":null,\"name_hidden\":true,\"locked\":true"), "{js}");
        assert!(!js.contains("secretname"), "{js}");
    }
    let j = out(&sigil(&d, &["scry", "--json", "pt.sg1"]));
    assert!(
        j.contains("\"lock\":\"passphrase-or-encrypt-to\",\"recipients\":1"),
        "{j}"
    );
}

#[test]
fn older_encrypted_archive_says_its_name_is_readable() {
    let fx = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let d = common::scratch("identify-old");
    fs::copy(fx.join("enc-v2/pass-v2.sg1"), d.join("old.sg1")).expect("copy");
    let o = scry(
        &d,
        "old.sg1",
        0,
        &["older lock: name and size are readable without the key"],
    );
    assert!(row(&o, "Locked").starts_with("yes, Ward with a passphrase"));
    fs::copy(fx.join("tome-v1/tome-v1-seal.sg1"), d.join("t1.sg1")).expect("copy");
    let o = scry(&d, "t1.sg1", 0, &["Tome (folder), 3 files"]);
    assert!(row(&o, "Features").contains("old layout"), "{}", err(&o));
    assert!(
        row(&o, "Repair data").starts_with("each file: Seal"),
        "{}",
        err(&o)
    );
}

#[test]
fn signature_is_checked_and_shown_in_full() {
    let d = common::scratch("identify-signed");
    photo(&d, "photo.jpg");
    ok(&d, &["keygen", "-o", "id.sgk"]);
    ok(&d, &["inscribe", "-o", "a.sg1", "photo.jpg"]);
    ok(&d, &["sign", "--key", "id.sgk", "a.sg1"]);
    // No --signer: an intact signature is NOT trusted, exit 8.
    let o = scry(&d, "a.sg1", 8, &[]);
    let s = row(&o, "Signed");
    let key = hex::encode(&fs::read(d.join("a.sg1.sig")).expect("sig")[4..36]);
    assert!(
        s.starts_with("signature valid for an embedded key that is NOT trusted"),
        "{s}"
    );
    assert!(s.contains(&key) && !s.contains('…'), "{s}");
    let j = out(&sigil(&d, &["scry", "--json", "a.sg1"]));
    assert!(j.contains("\"signed\":\"valid\",\"signer\":\""), "{j}");
    // A changed signature is reported, not trusted.
    let mut sig = fs::read(d.join("a.sg1.sig")).expect("sig");
    let last = sig.len() - 1;
    sig[last] ^= 1;
    fs::write(d.join("a.sg1.sig"), sig).expect("write");
    // A .sig that does not check out now fails the command (exit 1).
    let o = scry(&d, "a.sg1", 1, &[]);
    assert!(
        row(&o, "Signed").starts_with("signature does NOT match"),
        "{}",
        err(&o)
    );
}

#[test]
fn tome_layouts_are_named() {
    let d = common::scratch("identify-tome");
    fs::create_dir(d.join("album")).expect("mkdir");
    photo(&d.join("album"), "a.jpg");
    photo(&d.join("album"), "b.jpg");
    ok(&d, &["inscribe", "-o", "t.sg1", "album"]);
    ok(
        &d,
        &["inscribe", "--no-file-details", "-o", "nd.sg1", "album"],
    );
    ok(
        &d,
        &["inscribe", "--old-tome-layout", "-o", "old.sg1", "album"],
    );
    ok(
        &d,
        &["inscribe", "--pass", "pw-two", "-o", "w.sg1", "album"],
    );
    for (file, feature) in [
        ("t.sg1", "file details kept"),
        ("nd.sg1", "no file details"),
        (
            "old.sg1",
            "old layout (folder list outside the repair data)",
        ),
        ("w.sg1", "Warded (file names hidden inside the lock)"),
    ] {
        let o = scry(&d, file, 0, &["Tome (folder), 2 files"]);
        assert!(row(&o, "Features").contains(feature), "{file}: {}", err(&o));
        assert_eq!(row(&o, "Status"), "healthy");
    }
    let j = out(&sigil(&d, &["scry", "--json", "t.sg1"]));
    assert!(
        j.contains("\"what\":\"tome\",\"style\":\"reflection\",\"name\":null"),
        "{j}"
    );
    assert!(j.contains("\"tome_layout\":4,\"members\":2"), "{j}");
    let o = scry(&d, "w.sg1", 0, &[]);
    assert!(row(&o, "Locked").starts_with("yes, Ward with a passphrase"));
    assert!(!err(&o).contains("a.jpg"), "{}", err(&o));
    // A truncated Tome fails closed with the same exit code as before.
    let t = fs::read(d.join("t.sg1")).expect("read");
    fs::write(d.join("cut.sg1"), &t[..t.len() / 2]).expect("write");
    let o = sigil(&d, &["scry", "cut.sg1"]);
    assert_eq!(o.status.code(), Some(2), "{}", err(&o));
    assert!(!err(&o).contains("panicked"));
}

#[test]
fn large_file_archive_is_named() {
    let d = common::scratch("identify-large");
    let b: Vec<u8> = (0..300_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8)
        .collect();
    fs::write(d.join("movie.bin"), b).expect("write");
    ok(
        &d,
        &["inscribe", "--chunk", "65536", "-o", "m.sg1", "movie.bin"],
    );
    let o = scry(
        &d,
        "m.sg1",
        0,
        &["Sigil file (large file, 5 parts) of movie.bin, 293.0 KiB"],
    );
    assert!(
        row(&o, "Repair data").starts_with("each part: Reflection"),
        "{}",
        err(&o)
    );
    assert!(out(&o).starts_with("work"), "{}", out(&o));
    ok(
        &d,
        &[
            "inscribe",
            "--chunk",
            "65536",
            "--pass",
            "pw-3",
            "-o",
            "mw.sg1",
            "movie.bin",
        ],
    );
    let o = scry(&d, "mw.sg1", 0, &["name and size hidden inside the lock"]);
    assert!(!err(&o).contains("movie.bin"), "{}", err(&o));
}

#[test]
fn pieces_and_mana_are_named_not_called_damaged() {
    let d = common::scratch("identify-pieces");
    photo(&d, "photo.jpg");
    ok(&d, &["inscribe", "-o", "a.sg1", "photo.jpg"]);
    ok(&d, &["scatter", "-o", "pieces", "a.sg1"]);
    let o = scry(
        &d,
        "pieces/piece-002.sgp",
        0,
        &[
            "piece 3 of 16 of a Sigil file of photo.jpg",
            "any 12 pieces rebuild it",
            "checksum is good",
        ],
    );
    let e = err(&o);
    assert!(!e.contains("a piece is not a whole Sigil"), "{e}");
    assert!(!e.contains("the check below fails"), "{e}");
    assert!(!e.contains("NOT recoverable"), "{e}");
    assert!(!e.contains("too damaged"), "{e}");
    let j = out(&sigil(&d, &["scry", "--json", "pieces/piece-002.sgp"]));
    assert!(j.contains("\"ok\":true"), "{j}");
    assert!(j.contains("\"what\":\"piece\""), "{j}");
    assert!(
        j.contains(
            "\"piece\":{\"number\":3,\"total\":16,\"need\":12,\"intact\":true,\"complete\":false}"
        ),
        "{j}"
    );
    assert!(j.contains("\"complete\":false"), "{j}");
    assert!(!j.contains("\"error\":"), "{j}");
    // A damaged piece: said plainly; exit 1, no follow-on "NOT recoverable".
    let mut p = fs::read(d.join("pieces/piece-002.sgp")).expect("read");
    let mid = p.len() - 10;
    p[mid] ^= 0xff;
    fs::write(d.join("bad.sgp"), &p).expect("write");
    let o = sigil(&d, &["scry", "bad.sgp"]);
    assert!(err(&o).contains("this piece is damaged"), "{}", err(&o));
    assert!(!err(&o).contains("NOT recoverable"), "{}", err(&o));
    assert_eq!(o.status.code(), Some(1), "{}", err(&o));
    fs::write(d.join("cut.sgp"), &p[..40]).expect("write");
    let o = sigil(&d, &["scry", "cut.sgp"]);
    assert_eq!(o.status.code(), Some(1), "{}", err(&o));
    assert!(!err(&o).contains("NOT recoverable"), "{}", err(&o));

    ok(&d, &["deluge", "--channel", "-o", "mana", "a.sg1"]);
    let mut names: Vec<_> = fs::read_dir(d.join("mana"))
        .expect("ls")
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".mana"))
        .collect();
    names.sort();
    let first = format!("mana/{}", names[0]);
    let o = scry(
        &d,
        &first,
        0,
        &[
            "one Channel mana packet of a Sigil file of",
            "(any ones; a few extra make it near-certain)",
        ],
    );
    let e = err(&o);
    assert!(!e.contains("a packet is not a whole Sigil"), "{e}");
    assert!(!e.contains("header damaged"), "{e}");
    assert!(!e.contains("the check below fails"), "{e}");
    let j = out(&sigil(&d, &["scry", "--json", &first]));
    assert!(j.contains("\"ok\":true"), "{j}");
    assert!(j.contains("\"what\":\"mana\""), "{j}");
    assert!(j.contains("\"complete\":false"), "{j}");
    assert!(j.contains("\"archive_len\":"), "{j}");
    assert!(j.contains("\"source_symbols\":"), "{j}");
    assert!(!j.contains("\"error\":"), "{j}");

    // A Warded Channel packet is the same facts: the packet itself is not the lock.
    ok(
        &d,
        &["inscribe", "--pass", "pw-mana", "-o", "w.sg1", "photo.jpg"],
    );
    ok(&d, &["deluge", "--channel", "-o", "mana-ward", "w.sg1"]);
    let mut wnames: Vec<_> = fs::read_dir(d.join("mana-ward"))
        .expect("ls")
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".mana"))
        .collect();
    wnames.sort();
    let wfirst = format!("mana-ward/{}", wnames[0]);
    let o = scry(
        &d,
        &wfirst,
        0,
        &["one Channel mana packet of a Sigil file of"],
    );
    assert!(!err(&o).contains("header damaged"), "{}", err(&o));
    let j = out(&sigil(&d, &["scry", "--json", &wfirst]));
    assert!(
        j.contains("\"ok\":true") && j.contains("\"complete\":false"),
        "{j}"
    );

    let m = fs::read(d.join(&first)).expect("read");
    fs::write(d.join("cut.mana"), &m[..m.len() / 2]).expect("write");
    let o = scry(&d, "cut.mana", 1, &["damaged or unreadable"]);
    assert!(!err(&o).contains("header damaged"), "{}", err(&o));
    let j = out(&sigil(&d, &["scry", "--json", "cut.mana"]));
    assert!(j.contains("\"ok\":false"), "{j}");
    assert!(j.contains("damaged or unreadable"), "{j}");
    assert!(!j.contains("header damaged"), "{j}");
}

#[test]
fn codex_folders_are_named() {
    let d = common::scratch("identify-codex");
    photo(&d, "live.jpg");
    ok(&d, &["vault", "track", "live.jpg"]);
    let o = scry(
        &d,
        "live.jpg.sigil",
        0,
        &["Codex: vault of a file \"live.jpg\", 1 version"],
    );
    assert!(!err(&o).contains("is a folder"), "{}", err(&o));
    ok(&d, &["log", "init", "book"]);
    ok(&d, &["log", "append", "book.sigil", "live.jpg"]);
    let o = scry(
        &d,
        "book.sigil",
        0,
        &["Codex: segment log \"book\", 1 entry"],
    );
    assert_eq!(row(&o, "Signed"), "no (unsigned log)");
    ok(&d, &["constellation", "add", "sky.sigil", "live.jpg"]);
    let o = scry(
        &d,
        "sky.sigil",
        0,
        &["Codex: constellation \"sky\", 1 file"],
    );
    assert_eq!(row(&o, "Status"), "healthy");
}

#[test]
fn damaged_and_wrong_kind_input_fails_closed() {
    let d = common::scratch("identify-damaged");
    photo(&d, "photo.jpg");
    ok(&d, &["inscribe", "-o", "a.sg1", "photo.jpg"]);
    ok(
        &d,
        &["inscribe", "--pass", "pw-4", "-o", "w.sg1", "photo.jpg"],
    );
    let a = fs::read(d.join("a.sg1")).expect("read");
    fs::write(d.join("cut.sg1"), &a[..a.len() / 3]).expect("write");
    let o = scry(&d, "cut.sg1", 2, &[]);
    assert_eq!(row(&o, "Status"), "NOT recoverable from this copy alone");
    let w = fs::read(d.join("w.sg1")).expect("read");
    fs::write(d.join("wcut.sg1"), &w[..w.len() / 2]).expect("write");
    let o = scry(&d, "wcut.sg1", 2, &["name and size hidden inside the lock"]);
    assert!(row(&o, "Locked").starts_with("yes, Ward"));
    // Not a Sigil file at all: the plain message, no summary, same exit code.
    fs::write(d.join("notes.txt"), b"just text\n").expect("write");
    let o = sigil(&d, &["scry", "notes.txt"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(!err(&o).contains("What it is"), "{}", err(&o));
    // Hostile headers for every family never panic or hang.
    for magic in [&b"SGPC"[..], b"SGFT", b"SGDR", b"SGWK", b"SGIL", b"ATLS"] {
        for tail in [0usize, 3, 200, 5000] {
            let mut b = magic.to_vec();
            b.extend((0..tail).map(|i| (i * 37 + 11) as u8));
            fs::write(d.join("h.bin"), &b).expect("write");
            let o = sigil(&d, &["scry", "h.bin"]);
            assert_ne!(o.status.code(), Some(101), "{magic:?}/{tail}: {}", err(&o));
            assert!(!err(&o).contains("panicked"), "{}", err(&o));
        }
    }
}

#[test]
fn verify_shows_the_same_summary() {
    let d = common::scratch("identify-verify");
    photo(&d, "photo.jpg");
    ok(
        &d,
        &["inscribe", "--mode", "seal", "-o", "a.sg1", "photo.jpg"],
    );
    let o = sigil(&d, &["verify", "a.sg1"]);
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    assert!(
        err(&o).contains("What it is:          Sigil file (Seal) of photo.jpg"),
        "{}",
        err(&o)
    );
    let j = out(&sigil(&d, &["verify", "--json", "a.sg1"]));
    assert!(j.contains("\"about\":{\"schema\":1,\"what\":\"archive\",\"style\":\"seal\",\"name\":\"photo.jpg\""), "{j}");
}

#[test]
fn scripts_without_a_terminal_see_the_old_output() {
    let d = common::scratch("identify-quiet");
    photo(&d, "photo.jpg");
    ok(&d, &["inscribe", "-o", "a.sg1", "photo.jpg"]);
    let run = |v: Option<&str>| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_sigil"));
        c.current_dir(&*d)
            .args(["scry", "a.sg1"])
            .stdin(Stdio::null());
        match v {
            Some(v) => c.env("SIGIL_SUMMARY", v),
            None => c.env_remove("SIGIL_SUMMARY"),
        };
        c.output().expect("run sigil")
    };
    // Captured stderr is not a terminal: no summary unless SIGIL_SUMMARY=1.
    for v in [None, Some("0")] {
        let o = run(v);
        assert_eq!(o.status.code(), Some(0));
        assert!(!err(&o).contains("What it is"), "{}", err(&o));
        assert!(out(&o).starts_with("ok  v2"), "{}", out(&o));
    }
    assert!(err(&run(Some("1"))).starts_with("What it is:"));
    // --json carries the facts either way.
    let mut c = Command::new(env!("CARGO_BIN_EXE_sigil"));
    let o = c
        .current_dir(&*d)
        .args(["scry", "--json", "a.sg1"])
        .env_remove("SIGIL_SUMMARY")
        .stdin(Stdio::null())
        .output()
        .expect("run sigil");
    assert!(
        out(&o).contains("\"about\":{\"schema\":1,\"what\":\"archive\""),
        "{}",
        out(&o)
    );
}

/// `scry` with the card forced on (as at a terminal), in the given locale and color setting.
fn card_run(dir: &Path, file: &str, env: &[(&str, &str)]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_sigil"));
    c.current_dir(dir)
        .args(["scry", file])
        .env("SIGIL_SUMMARY", "card")
        .env("COLUMNS", "90")
        .env_remove("NO_COLOR")
        .env_remove("CLICOLOR_FORCE")
        .env_remove("SIGIL_ASCII")
        .env_remove("LC_CTYPE")
        .stdin(Stdio::null());
    for (k, v) in env {
        c.env(k, v);
    }
    c.output().expect("run sigil")
}

#[test]
fn the_card_names_the_kind_first_in_sections_and_falls_back_to_ascii() {
    let d = common::scratch("identify-card");
    photo(&d, "photo.jpg");
    ok(
        &d,
        &["inscribe", "--mode", "seal", "-o", "s.sg1", "photo.jpg"],
    );
    ok(
        &d,
        &["inscribe", "--pass", "pw-card", "-o", "w.sg1", "photo.jpg"],
    );
    let utf8 = [("LC_ALL", "C.UTF-8"), ("LANG", "C.UTF-8")];
    let o = card_run(&d, "s.sg1", &utf8);
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    let e = err(&o);
    let lines: Vec<&str> = e.lines().collect();
    // The piece counts are on the `pieces` row; the lead only says how it is.
    assert!(lines[0] == "s.sg1 is healthy.", "{e}");
    assert!(
        !e.contains("rebuild it") && !e.contains("pieces intact"),
        "piece counts are said once, on the pieces row: {e}"
    );
    assert_eq!(e.matches("8 needed").count(), 1, "{e}");
    // Spine, not the boxed card: title + hairline, no section names, each fact once.
    assert!(lines[1].is_empty(), "blank line after the lead: {e}");
    assert!(
        lines[2] == "SIGIL · Seal" || lines[2].starts_with("SIGIL · Seal"),
        "{e}"
    );
    assert!(
        !lines[2].contains("NO LOCK")
            && !lines[2].contains("HEALTHY")
            && !lines[2].contains("healthy"),
        "health and lock are not repeated on the title: {e}"
    );
    assert!(
        !e.contains("IDENTITY")
            && !e.contains("PROTECTION")
            && !e.contains("INTEGRITY")
            && !e.contains("FEATURES"),
        "{e}"
    );
    assert!(!e.contains('╭') && !e.contains("NO LOCK"), "{e}");
    // The file name is the `file` row (same language as default scry).
    assert!(row_has(&e, "file", "photo.jpg"), "{e}");
    assert!(row_has(&e, "lock", "none"), "{e}");
    assert_eq!(
        e.matches("healthy").count(),
        1,
        "health is said once, in the lead: {e}"
    );
    assert_eq!(
        e.lines()
            .filter(|l| l.trim_start().starts_with("lock"))
            .count(),
        1,
        "lock is said once: {e}"
    );
    assert!(!e.contains("anyone with the file"), "{e}");
    assert!(!e.contains("Signed") && !e.contains("not signed"), "{e}");
    assert!(!e.contains("no .sig file"), "{e}");
    assert!(!e.contains("Without key") && !e.contains("UNLOCKED"), "{e}");
    no_bare_yes_no(&e);
    assert!(
        e.lines()
            .any(|l| l.contains("label") && l.contains("4 copies + 1 in each piece")),
        "{e}"
    );
    assert!(!e.contains("Keystone") && !e.contains("Ember"), "{e}");
    assert!(!e.contains("More: sigil scry --details"), "{e}");
    assert!(!e.contains('\x1b'), "no color without a terminal: {e:?}");
    // The report scripts still read is unchanged on a pipe.
    assert!(out(&o).starts_with("ok  v2"), "{}", out(&o));

    // A locked archive: lock is the row, not a title badge; the name stays hidden.
    let o = card_run(&d, "w.sg1", &utf8);
    let e = err(&o);
    let title = e.lines().find(|l| l.contains("SIGIL ·")).unwrap_or("");
    assert!(
        title.contains("SIGIL ·") && !title.contains("LOCKED") && !title.contains("NO LOCK"),
        "{e}"
    );
    assert!(
        e.contains("(hidden)") || row_has(&e, "file", "(hidden)"),
        "{e}"
    );
    assert!(row_has(&e, "lock", "Ward"), "{e}");
    assert!(
        !e.contains("needed to open") && !e.contains("Talisman"),
        "{e}"
    );
    assert!(!e.contains("photo.jpg"), "{e}");
    no_bare_yes_no(&e);

    // No UTF-8 locale: pure ASCII; colour only when forced, and NO_COLOR wins over a terminal.
    let o = card_run(&d, "s.sg1", &[("LC_ALL", "C"), ("LANG", "C")]);
    let e = err(&o);
    assert!(e.is_ascii(), "{e}");
    assert!(
        e.starts_with("s.sg1 is healthy.\n") && e.contains("SIGIL - Seal"),
        "{e}"
    );
    assert!(
        !e.contains("+---") && !e.contains("[ok] HEALTHY") && !e.contains("HEALTHY"),
        "{e}"
    );
    assert!(e.contains("label") && e.contains("4 copies"), "{e}");
    let o = card_run(
        &d,
        "s.sg1",
        &[
            ("LC_ALL", "C.UTF-8"),
            ("CLICOLOR_FORCE", "1"),
            ("COLORTERM", "truecolor"),
            ("TERM", "xterm-256color"),
        ],
    );
    let e = err(&o);
    // Emerald on the bold SIGIL title (and the hairline), never a green HEALTHY or a lock badge.
    assert!(e.contains("\x1b[1;38;2;51;162;110m"), "{e:?}");
    assert!(!e.contains("\x1b[1;32m✔ HEALTHY\x1b[0m"), "{e:?}");
    assert!(!e.contains("HEALTHY") && !e.contains("NO LOCK"), "{e:?}");
    // The lead line is plain when the file is healthy; colour is only for a problem.
    let lead = e.lines().next().unwrap_or("");
    assert!(
        lead == "s.sg1 is healthy." && !lead.contains('\x1b'),
        "{lead:?}"
    );
    let lock = e
        .lines()
        .find(|l| l.trim_start().starts_with("lock"))
        .unwrap_or_default();
    assert!(
        !lock.contains("\x1b[32m") && !lock.contains("\x1b[38;5;214m"),
        "{lock:?}"
    );
    // Section names, if any, are not gold (the boxed card used 38;5;179).
    assert!(!e.contains("\x1b[38;5;179m"), "{e:?}");
    let o = card_run(
        &d,
        "s.sg1",
        &[("LC_ALL", "C.UTF-8"), ("NO_COLOR", "1"), ("TERM", "xterm")],
    );
    assert!(!err(&o).contains('\x1b'), "{:?}", err(&o));
}

#[test]
fn the_card_marks_damage_with_a_symbol_and_a_word() {
    let d = common::scratch("identify-card-damage");
    photo(&d, "photo.jpg");
    ok(&d, &["inscribe", "-o", "a.sg1", "photo.jpg"]);
    let a = fs::read(d.join("a.sg1")).expect("read");
    fs::write(d.join("cut.sg1"), &a[..a.len() / 3]).expect("write");
    let o = card_run(&d, "cut.sg1", &[("LC_ALL", "C.UTF-8")]);
    assert_eq!(o.status.code(), Some(2), "{}", err(&o));
    let e = err(&o);
    assert!(
        e.lines()
            .next()
            .is_some_and(|l| l == "cut.sg1 is not recoverable from this copy alone."),
        "{e}"
    );
    // The lead already said it; the title is not a second status badge.
    let title = e.lines().find(|l| l.contains("SIGIL ·")).unwrap_or("");
    assert!(
        title.contains("SIGIL ·")
            && !title.contains("NOT RECOVERABLE")
            && !title.contains("HEALTHY"),
        "{e}"
    );
    assert_eq!(
        e.matches("not recoverable from this copy alone").count(),
        1,
        "the verdict is said once: {e}"
    );
    ok(&d, &["scatter", "-o", "pieces", "a.sg1"]);
    let o = card_run(&d, "pieces/piece-002.sgp", &[("LC_ALL", "C.UTF-8")]);
    let e = err(&o);
    assert!(
        e.lines()
            .next()
            .is_some_and(|l| l == "piece-002.sgp is the 3rd of 16 pieces; any 12 rebuild it."),
        "{e}"
    );
    let title = e.lines().find(|l| l.contains("SIGIL ·")).unwrap_or("");
    assert!(
        title.contains("SIGIL · Piece") && !title.contains("PIECE OK"),
        "{e}"
    );
    // Same pieces depiction as default scry: a caret under this piece, not a second badge.
    assert!(e.contains("this piece (3rd)"), "{e}");
    assert!(!e.contains("checks it as if it were the whole file"), "{e}");
    // Command advice stays under "What you can try", not in the lead or the card.
    let card = e.split("What you can try").next().unwrap_or(&e);
    assert!(
        !card.contains("sigil gather") && !card.contains("run:"),
        "{e}"
    );
    assert!(!e.contains("checks out"), "{e}");
}

/// A card row `key` whose value starts with `value` (any spacing between them).
fn row_has(e: &str, key: &str, value: &str) -> bool {
    e.lines().any(|l| {
        let t = l.trim_start_matches(['│', '|', ' ']);
        t.strip_prefix(key)
            .is_some_and(|r| r.starts_with("  ") && r.trim_start().starts_with(value))
    })
}

/// No card value starts with a bare "yes" or "no".
fn no_bare_yes_no(e: &str) {
    for l in e.lines() {
        let t = l.trim_start_matches(['│', '|', ' ']);
        let value = t.split_once("  ").map(|x| x.1.trim_start()).unwrap_or("");
        assert!(
            !value.starts_with("yes") && !value.starts_with("no,") && !value.starts_with("no "),
            "bare yes/no in: {l}"
        );
    }
}

/// `scry` with the minimal view forced on (as at a terminal), in a UTF-8 locale.
fn minimal_run(dir: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_sigil"));
    c.current_dir(dir)
        .arg("scry")
        .args(args)
        .env("SIGIL_SUMMARY", "minimal")
        .env("COLUMNS", "80")
        .env("LC_ALL", "C.UTF-8")
        .env_remove("NO_COLOR")
        .env_remove("CLICOLOR_FORCE")
        .env_remove("SIGIL_ASCII")
        .stdin(Stdio::null());
    for (k, v) in env {
        c.env(k, v);
    }
    c.output().expect("run sigil")
}

#[test]
fn the_minimal_view_shows_kind_health_lock_and_a_true_structure() {
    let d = common::scratch("identify-minimal");
    photo(&d, "photo.jpg");
    ok(
        &d,
        &["inscribe", "--mode", "seal", "-o", "s.sg1", "photo.jpg"],
    );
    ok(
        &d,
        &["inscribe", "--pass", "pw-min", "-o", "w.sg1", "photo.jpg"],
    );
    let o = minimal_run(&d, &["s.sg1"], &[]);
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    let e = err(&o);
    let lines: Vec<&str> = e.lines().collect();
    assert!(
        lines[0].starts_with("SIGIL · Seal") && lines[0].ends_with("✔ healthy"),
        "{e}"
    );
    assert!(row_has(&e, "file", "photo.jpg"), "{e}");
    assert!(row_has(&e, "lock", "none"), "{e}");
    // Only what is needed: no tables, no "not signed", no technical report.
    for gone in [
        "IDENTITY",
        "PROTECTION",
        "Signed",
        "Details",
        "live=",
        "merkle",
    ] {
        assert!(!e.contains(gone), "{gone} in {e}");
    }
    assert!(
        out(&o).is_empty(),
        "report is behind --details: {}",
        out(&o)
    );
    // Structure from the header: Seal is 8 data + 8 spare, a Keystone label, Ember dots.
    let pieces = lines
        .iter()
        .find(|l| l.trim_start().starts_with("pieces"))
        .copied()
        .unwrap_or("");
    assert_eq!(pieces.matches('■').count(), 8, "{e}");
    assert_eq!(pieces.matches('□').count(), 8, "{e}");
    assert!(e.contains("8 needed · 8 spare"), "{e}");
    assert!(!e.contains("rebuild"), "{e}");
    // Squares are spaced; a healthy label is the default and gets no row.
    assert!(pieces.contains("■ ■ ■ ■ ■ ■ ■ ■ □ □ □ □ □ □ □ □"), "{e}");
    assert!(!e.contains('◈') && !e.contains('•'), "{e}");
    assert!(!lines.iter().any(|l| l.starts_with("label")), "{e}");
    assert!(e.contains("More: sigil scry --details <file>"), "{e}");
    assert!(lines.iter().all(|l| l.chars().count() <= 80), "{e}");

    // Ward: lock is named; the file name stays hidden.
    let o = minimal_run(&d, &["w.sg1"], &[]);
    let e = err(&o);
    assert!(row_has(&e, "lock", "Ward"), "{e}");
    assert!(!e.contains("┌─ Ward lock"), "{e}");
    assert!(e.contains("(hidden)"), "{e}");
    assert!(!e.contains("photo.jpg"), "{e}");

    // ASCII and no color.
    let o = minimal_run(&d, &["w.sg1"], &[("LC_ALL", "C"), ("COLUMNS", "56")]);
    let e = err(&o);
    assert!(e.is_ascii() && !e.contains('\x1b'), "{e}");
    assert!(
        e.contains("Ward")
            && e.contains("# # # # # # # # # # # # o o o o")
            && e.contains("12 needed - 4 spare")
            && !e.contains("LLLL"),
        "{e}"
    );
    assert!(e.lines().all(|l| l.len() <= 56), "{e}");

    // --details: a plain lead, the Spine view, and the report scripts still read on a pipe.
    let o = minimal_run(&d, &["--details", "s.sg1"], &[("SIGIL_SUMMARY", "card")]);
    let e = err(&o);
    assert!(
        e.lines().next().is_some_and(|l| l == "s.sg1 is healthy."),
        "{e}"
    );
    assert!(
        e.contains("SIGIL · Seal")
            && !e.contains("Archive")
            && !e.contains("IDENTITY")
            && !e.contains("NO LOCK")
            && !e.contains("HEALTHY")
            && e.contains("label")
            && e.contains("4 copies")
            && out(&o).starts_with("ok  v2"),
        "{e}"
    );
    assert_eq!(e.matches("healthy").count(), 1, "health once: {e}");
    // --json is unchanged.
    let o = minimal_run(&d, &["--json", "s.sg1"], &[]);
    assert!(out(&o).starts_with("{\"ok\":true"), "{}", out(&o));
}

#[test]
fn the_minimal_view_marks_damage_and_names_this_piece() {
    let d = common::scratch("identify-minimal-damage");
    photo(&d, "photo.jpg");
    ok(&d, &["inscribe", "-o", "a.sg1", "photo.jpg"]);
    let a = fs::read(d.join("a.sg1")).expect("read");
    fs::write(d.join("cut.sg1"), &a[..a.len() / 3]).expect("write");
    let o = minimal_run(&d, &["cut.sg1"], &[("CLICOLOR_FORCE", "1")]);
    assert_eq!(o.status.code(), Some(2), "exit code unchanged: {}", err(&o));
    let e = err(&o);
    assert!(
        e.lines()
            .next()
            .is_some_and(|l| l.contains("not recoverable")),
        "{e}"
    );
    let intact = e
        .lines()
        .find(|l| l.contains("intact") && l.contains('✗'))
        .unwrap_or("");
    assert!(
        intact.contains("\x1b[1;31m✗\x1b[0m"),
        "damaged cells in red: {intact:?}"
    );
    // The drawn crosses match the count scry measured.
    let damaged: usize = e
        .split(" damaged or missing")
        .next()
        .and_then(|s| s.rsplit(", ").next())
        .and_then(|n| n.trim().parse().ok())
        .unwrap_or(0);
    assert!(damaged > 4, "{e}");
    assert_eq!(intact.matches('✗').count(), damaged, "{intact:?}");
    assert_eq!(intact.matches('■').count(), 16 - damaged, "{intact:?}");
    // The default view states facts; the rescue options are behind --details.
    assert!(
        !e.contains("What you can try:") && !e.contains("run:"),
        "{e}"
    );
    assert!(!e.contains("too damaged to restore"), "{e}");

    ok(&d, &["scatter", "-o", "pieces", "a.sg1"]);
    let o = minimal_run(&d, &["pieces/piece-002.sgp"], &[]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "valid piece is facts only: {}",
        err(&o)
    );
    let e = err(&o);
    assert!(e.contains("▲ this piece (3rd)"), "{e}");
    assert!(e.contains("SIGIL · Piece"), "{e}");
    assert!(
        !e.lines()
            .next()
            .unwrap_or("")
            .to_ascii_lowercase()
            .contains("ok"),
        "{e}"
    );
    assert!(!e.contains("this piece is fine"), "{e}");
    assert!(
        !e.contains("NOT recoverable") && !e.contains("What you can try"),
        "{e}"
    );
    // The caret sits under the 3rd cell of the row.
    let row = e
        .lines()
        .find(|l| l.trim_start().starts_with("pieces"))
        .unwrap_or("");
    let caret = e.lines().find(|l| l.contains('▲')).unwrap_or("");
    let third = row
        .char_indices()
        .filter(|(_, c)| *c == '■')
        .nth(2)
        .map(|(i, _)| row[..i].chars().count());
    assert_eq!(
        third,
        caret.find('▲').map(|i| caret[..i].chars().count()),
        "{e}"
    );
}

#[test]
fn the_minimal_view_draws_every_codex_and_part_kind_from_real_facts() {
    let d = common::scratch("identify-minimal-kinds");
    fs::write(d.join("one.bin"), vec![7u8; 30_000]).expect("write");
    fs::write(d.join("two.bin"), vec![9u8; 50_000]).expect("write");

    // Constellation: one leaf per star, names and sizes from the manifest.
    ok(&d, &["constellation", "add", "sky.sigil", "one.bin"]);
    ok(&d, &["constellation", "add", "sky.sigil", "two.bin"]);
    let o = minimal_run(&d, &["sky.sigil"], &[]);
    let e = err(&o);
    assert!(e.starts_with("SIGIL · Constellation"), "{e}");
    assert!(e.contains("sky.sigil") && e.contains("2 stars"), "{e}");
    assert!(e.contains("star") && e.contains("one.bin"), "{e}");
    assert!(e.contains("two.bin"), "{e}");
    assert!(!e.contains("sky.sigil ›"), "{e}");
    assert!(e.contains("29.3 KiB"), "{e}");
    assert!(
        e.contains("needed") && e.contains("spare") && !e.contains("rebuild"),
        "{e}"
    );

    // Atlas bag: the same stars, packed in the one file.
    ok(&d, &["constellation", "atlas", "sky.sigil"]);
    let bag = fs::read_dir(d.join("sky.sigil"))
        .expect("dir")
        .flatten()
        .map(|x| x.path())
        .find(|p| p.extension().is_some_and(|x| x == "sga"))
        .expect("an .sga bag");
    let o = minimal_run(&d, &[bag.to_str().unwrap_or("")], &[]);
    let e = err(&o);
    assert!(e.starts_with("SIGIL · Atlas"), "{e}");
    assert!(
        e.contains("sky") && e.contains("2 stars") && !e.contains("bag of"),
        "{e}"
    );
    assert!(!e.contains("inside this bag"), "{e}");
    assert!(e.contains("one.bin") && e.contains("two.bin"), "{e}");

    // Segment log: one node per entry, from the log's head.
    ok(&d, &["log", "init", "book"]);
    ok(&d, &["log", "append", "book.sigil", "one.bin"]);
    ok(&d, &["log", "append", "book.sigil", "two.bin"]);
    let e = err(&minimal_run(&d, &["book.sigil"], &[]));
    assert!(e.contains("entries") && e.contains("#1 ── #2"), "{e}");
    assert!(!e.contains("#3"), "{e}");

    // Vault: a version timeline.
    ok(&d, &["vault", "track", "one.bin"]);
    let e = err(&minimal_run(&d, &["one.bin.sigil"], &[]));
    assert!(e.contains("versions") && e.contains("v1"), "{e}");

    // Mana: need about K, have the .mana files beside it (counted, not opened).
    ok(&d, &["inscribe", "-o", "a.sg1", "one.bin"]);
    ok(&d, &["deluge", "--channel", "-o", "mana", "a.sg1"]);
    let mana: Vec<_> = fs::read_dir(d.join("mana"))
        .expect("dir")
        .flatten()
        .map(|x| x.path())
        .filter(|p| p.extension().is_some_and(|x| x == "mana"))
        .collect();
    let first = mana.first().expect("mana files");
    let o = minimal_run(&d, &[first.to_str().unwrap_or("")], &[]);
    let e = err(&o);
    // A valid packet is facts only: title SIGIL · Mana, exit 0, no ✔ ok
    // paired with a failed open-as-Sigil check.
    assert!(e.starts_with("SIGIL · Mana"), "{e}");
    assert!(
        !e.lines()
            .next()
            .unwrap_or("")
            .to_ascii_lowercase()
            .contains("ok"),
        "{e}"
    );
    assert!(!e.contains("header damaged"), "{e}");
    assert_eq!(o.status.code(), Some(0), "{e}");
    assert!(e.contains("need") && e.contains('◆'), "{e}");
    assert!(
        e.contains("have") && e.contains(&format!("{} .mana files", mana.len())),
        "{e}"
    );
    assert!(!e.contains("What you can try"), "{e}");

    // Front label wiped: drawn as a crossed-out first copy, read from a spare.
    let mut a = fs::read(d.join("a.sg1")).expect("read");
    a[..160].fill(0);
    fs::write(d.join("wiped.sg1"), &a).expect("write");
    let e = err(&minimal_run(&d, &["wiped.sg1"], &[]));
    assert!(
        e.lines()
            .any(|l| l.starts_with("label")
                && l.contains("front copy damaged; read from a spare copy")),
        "{e}"
    );

    // Older Tome layout: each file has its own pieces.
    fs::create_dir_all(d.join("album")).expect("mkdir");
    fs::copy(d.join("one.bin"), d.join("album/one.bin")).expect("copy");
    ok(
        &d,
        &["inscribe", "--old-tome-layout", "-o", "old.sg1", "album"],
    );
    let e = err(&minimal_run(&d, &["old.sg1"], &[]));
    assert!(
        e.contains("└─") && e.contains("file") && e.contains("one.bin"),
        "{e}"
    );
    assert!(
        e.contains("needed") && e.contains("spare") && !e.contains("rebuild"),
        "{e}"
    );
}

#[test]
fn the_minimal_view_draws_a_nested_tome_and_a_constellation_of_tomes() {
    let d = common::scratch("identify-minimal-nested");
    for (dir, name) in [
        ("album/one", "a.bin"),
        ("album/two", "b.bin"),
        ("album/three/nested", "c.bin"),
    ] {
        fs::create_dir_all(d.join(dir)).expect("mkdir");
        fs::write(d.join(dir).join(name), vec![7u8; 20_000]).expect("write");
    }
    fs::create_dir_all(d.join("album/scratch")).expect("mkdir empty");
    ok(&d, &["inscribe", "-o", "album.sg1", "album"]);
    let e = err(&minimal_run(&d, &["album.sg1"], &[]));
    assert!(e.starts_with("SIGIL · Tome"), "{e}");
    assert!(!e.contains("folder archive"), "{e}");
    assert!(e.contains("album.sg1") && e.contains("Tome"), "{e}");
    assert!(!e.contains("restores as"), "{e}");
    assert!(
        !e.contains("contents") && !e.contains("the packed folder's name is not stored"),
        "{e}"
    );
    assert!(
        e.contains("folder")
            && e.contains("one")
            && e.contains("two")
            && e.contains("three")
            && e.contains("nested")
            && !e.contains("album.sg1 ›"),
        "{e}"
    );
    assert!(e.contains("(empty)") && e.contains("scratch"), "{e}");
    assert!(!e.contains("album/"), "{e}");

    // Locked Tome: the real file name is still the root; files stay hidden.
    ok(
        &d,
        &["inscribe", "--pass", "pw-lock", "-o", "locked.sg1", "album"],
    );
    let e = err(&minimal_run(&d, &["locked.sg1"], &[]));
    assert!(e.contains("locked.sg1"), "{e}");
    assert!(e.contains("(hidden)"), "{e}");
    assert!(!e.contains("album.sg1 › one"), "{e}");

    for season in ["summer", "winter", "spring"] {
        let root = d.join(season);
        fs::create_dir_all(root.join("photos")).expect("mkdir");
        fs::write(root.join("notes.txt"), format!("{season} notes")).expect("write");
        fs::write(root.join("cover.jpg"), vec![1u8; 10_000]).expect("write");
        fs::write(root.join("photos/01.jpg"), vec![2u8; 8_000]).expect("write");
    }
    ok(&d, &["inscribe", "-o", "summer.sg1", "summer"]);
    ok(&d, &["inscribe", "-o", "winter.sg1", "winter"]);
    ok(&d, &["inscribe", "-o", "spring.sg1", "spring"]);
    ok(&d, &["constellation", "add", "trips.sigil", "summer.sg1"]);
    ok(&d, &["constellation", "add", "trips.sigil", "winter.sg1"]);
    ok(&d, &["constellation", "add", "trips.sigil", "spring.sg1"]);
    let e = err(&minimal_run(&d, &["trips.sigil"], &[]));
    assert!(e.starts_with("SIGIL · Constellation"), "{e}");
    assert!(
        e.contains("summer.sg1")
            && e.contains("winter.sg1")
            && e.contains("spring.sg1")
            && !e.contains("trips.sigil ›"),
        "{e}"
    );
    assert!(e.contains("Tome") && !e.contains("Tome ·"), "{e}");
    assert!(
        e.contains("notes.txt") && e.contains("cover.jpg") && e.contains("photos"),
        "{e}"
    );

    ok(
        &d,
        &["constellation", "atlas", "trips.sigil", "-o", "trips.sga"],
    );
    let e = err(&minimal_run(&d, &["trips.sga"], &[]));
    assert!(e.starts_with("SIGIL · Atlas"), "{e}");
    assert!(
        e.contains("summer.sg1")
            && e.contains("winter.sg1")
            && e.contains("notes.txt")
            && !e.contains("trips.sga ›"),
        "{e}"
    );
}

#[test]
fn the_logo_is_only_for_help_and_version_at_a_terminal() {
    let d = common::scratch("identify-logo");
    // Piped (as here): clap's own text, no logo, no escape codes.
    let v = sigil(&d, &["--version"]);
    let t = out(&v);
    assert_eq!(t.lines().count(), 1, "{t}");
    assert!(t.starts_with("SIGIL ") && !t.contains('\x1b'), "{t}");
    let h = sigil(&d, &["--help"]);
    let t = out(&h);
    assert!(t.starts_with("Inscribe makes"), "{t}");
    assert!(!t.contains('╭') && !t.starts_with("SIGIL"), "{t}");
    // The scry view never carries a logo.
    photo(&d, "photo.jpg");
    ok(&d, &["inscribe", "-o", "a.sg1", "photo.jpg"]);
    let e = err(&sigil(&d, &["scry", "a.sg1"]));
    assert!(!e.contains('╭') && !e.starts_with("SIGIL"), "{e}");
}
