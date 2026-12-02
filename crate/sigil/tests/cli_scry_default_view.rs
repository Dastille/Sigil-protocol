//! Default `sigil scry` view: title is `SIGIL ·` and the type in use, no "Archive",
//! no long `parts [1] [2] … [N]` row, `More:` does not repeat the path, and a
//! large-file pack is checked by the pack head and first-part label only
//! (never called "healthy").
mod common;
use std::fs;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn scry_min(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .args(common::pass_via_file(&{
            let mut v = vec!["scry"];
            v.extend_from_slice(args);
            v
        }))
        .env("SIGIL_SUMMARY", "minimal")
        .env("COLUMNS", "80")
        .env("LC_ALL", "C.UTF-8")
        .env_remove("NO_COLOR")
        .stdin(Stdio::null())
        .output()
        .expect("run sigil")
}

fn sigil(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .args(common::pass_via_file(args))
        .stdin(Stdio::null())
        .output()
        .expect("run sigil")
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

/// Offsets of chunk stars in an SGWK pack.
fn spans(p: &[u8]) -> Vec<(usize, usize)> {
    let nlen = p[17] as usize;
    let mut off = 18 + nlen;
    let stars = u32::from_le_bytes(p[off..off + 4].try_into().unwrap());
    off += 4;
    if p[4] == 2 {
        off += 4;
    }
    (0..stars)
        .map(|_| {
            let len = u64::from_le_bytes(p[off..off + 8].try_into().unwrap()) as usize;
            off += 8;
            let s = (off, off + len);
            off += len;
            s
        })
        .collect()
}

fn header_span() -> usize {
    // KEYSTONE_SPAN = HEADER_SIZE * (1 + 3) = 640. Keep in lockstep with
    // `header::{HEADER_SIZE, KEYSTONE_SPAN}`.
    640
}

fn pack_of(dir: &Path, bytes: usize, chunk: &str, name: &str) -> Vec<(usize, usize)> {
    let mut x = 0x2545f4914f6cdd1du64;
    let data: Vec<u8> = (0..bytes)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 32) as u8
        })
        .collect();
    fs::write(dir.join("data.bin"), &data).unwrap();
    let o = sigil(
        dir,
        &[
            "inscribe",
            "--mode",
            "reflection",
            "--chunk",
            chunk,
            "-o",
            name,
            "data.bin",
        ],
    );
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    let pack = fs::read(dir.join(name)).unwrap();
    assert_eq!(&pack[0..4], b"SGWK");
    spans(&pack)
}

fn view_has_no_archive(e: &str) {
    for line in e.lines() {
        assert!(
            !line.contains("Archive") && !line.contains("ARCHIVE"),
            "Archive in scry view: {line}\n{e}"
        );
    }
}

#[test]
fn default_view_title_is_sigil_and_the_type() {
    let d = common::scratch("scry-title");
    fs::write(d.join("photo.jpg"), b"hello-photo").unwrap();
    let o = sigil(
        &d,
        &["inscribe", "--mode", "seal", "-o", "s.sg1", "photo.jpg"],
    );
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    let o = scry_min(&d, &["s.sg1"]);
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    let e = err(&o);
    let head = e.lines().next().unwrap_or("");
    assert!(
        head.starts_with("SIGIL · Seal") && head.ends_with("✔ healthy"),
        "{e}"
    );
    view_has_no_archive(&e);
    assert!(e.contains("More: sigil scry --details <file>"), "{e}");
    assert!(
        !e.contains("s.sg1")
            || e.lines()
                .all(|l| !l.starts_with("More:") || !l.contains("s.sg1")),
        "More: must not repeat the path: {e}"
    );
}

#[test]
fn large_file_default_view_omits_the_parts_list_and_does_not_say_healthy() {
    let d = common::scratch("scry-parts");
    let sp = pack_of(&d, 400_000, "65536", "pack.sg1");
    assert!(sp.len() >= 6, "need several parts, got {}", sp.len());
    let o = scry_min(&d, &["pack.sg1"]);
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    let e = err(&o);
    let head = e.lines().next().unwrap_or("");
    assert!(
        head.starts_with("SIGIL · Reflection") && head.contains("✔ label checks out"),
        "{e}"
    );
    assert!(!e.contains("healthy"), "{e}");
    view_has_no_archive(&e);
    assert!(
        !e.lines()
            .any(|l| l.trim_start().starts_with("parts") && l.contains("[1]")),
        "parts [1] [2] … row should be gone: {e}"
    );
    assert!(e.contains("More: sigil scry --details <file>"), "{e}");
    assert!(!e.contains("pack.sg1"), "must not repeat the path: {e}");
}

#[test]
fn default_scry_does_not_claim_healthy_when_only_headers_were_checked() {
    let d = common::scratch("scry-headers");
    let sp = pack_of(&d, 400_000, "65536", "pack.sg1");
    let mut pack = fs::read(d.join("pack.sg1")).unwrap();
    // Wipe the middle of a part body; the header stays intact.
    let (a, b) = sp[1];
    let mid = a + (b - a) / 2;
    pack[mid..mid + 256].fill(0);
    fs::write(d.join("pack.sg1"), &pack).unwrap();

    let o = scry_min(&d, &["pack.sg1"]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "label still checks out: {}",
        err(&o)
    );
    let e = err(&o);
    assert!(e.contains("✔ label checks out"), "{e}");
    assert!(!e.contains("healthy"), "{e}");

    // The full structural check still finds the damaged body. A torn pack that
    // still opens as-is keeps exit 0; `--json` `status.health` is needs-repair.
    let o = sigil(&d, &["verify", "--json", "pack.sg1"]);
    let t = format!("{}{}", out(&o), err(&o));
    assert!(
        t.contains("\"health\":\"needs-repair\"") && t.contains("needs repair"),
        "verify must see the damage: {t}"
    );
}

#[test]
fn default_scry_title_is_emerald_when_colour_is_on() {
    let d = common::scratch("scry-emerald");
    fs::write(d.join("photo.jpg"), b"hello-photo").unwrap();
    let o = sigil(
        &d,
        &["inscribe", "--mode", "seal", "-o", "s.sg1", "photo.jpg"],
    );
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    let o = Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(&d)
        .args(common::pass_via_file(&["scry", "s.sg1"]))
        .env("SIGIL_SUMMARY", "minimal")
        .env("COLUMNS", "80")
        .env("LC_ALL", "C.UTF-8")
        .env("TERM", "xterm-256color")
        .env("COLORTERM", "truecolor")
        .env("CLICOLOR_FORCE", "1")
        .env_remove("NO_COLOR")
        .stdin(Stdio::null())
        .output()
        .expect("run sigil");
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    let e = err(&o);
    assert!(
        e.contains("\x1b[1;38;2;51;162;110mSIGIL"),
        "default view title must be 24-bit emerald when colour is on: {e:?}"
    );
}

#[test]
fn default_scry_does_not_walk_later_part_headers() {
    let d = common::scratch("scry-label-only");
    let sp = pack_of(&d, 400_000, "65536", "pack.sg1");
    assert!(sp.len() >= 6, "need several parts, got {}", sp.len());
    let mut pack = fs::read(d.join("pack.sg1")).unwrap();
    // Wipe the last part's header region. A default view that still walks every
    // part header would refuse this pack; the label peek must not.
    let (a, _) = *sp.last().unwrap();
    let n = header_span();
    pack[a..a + n].fill(0);
    fs::write(d.join("pack.sg1"), &pack).unwrap();

    let o = scry_min(&d, &["pack.sg1"]);
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    let e = err(&o);
    assert!(e.contains("✔ label checks out"), "{e}");
    assert!(!e.contains("healthy"), "{e}");

    let o = sigil(&d, &["verify", "--json", "pack.sg1"]);
    let t = format!("{}{}", out(&o), err(&o));
    assert!(
        t.contains("\"health\":\"needs-repair\"")
            || t.contains("\"health\":\"unrecoverable\"")
            || !o.status.success(),
        "verify must see the damaged last header: {t}"
    );
}

#[test]
fn default_scry_sees_a_bad_first_part_label() {
    let d = common::scratch("scry-first-label");
    let sp = pack_of(&d, 400_000, "65536", "pack.sg1");
    let mut pack = fs::read(d.join("pack.sg1")).unwrap();
    let (a, _) = sp[0];
    let n = header_span();
    pack[a..a + n].fill(0);
    fs::write(d.join("pack.sg1"), &pack).unwrap();

    let o = scry_min(&d, &["pack.sg1"]);
    let e = err(&o);
    assert!(!e.contains("label checks out"), "{e}");
    assert!(!e.contains("healthy"), "{e}");
}
