//! CLI: `sigil keysplit` / `sigil keyjoin` (any k of n shares rebuild a key file; fewer, mixed,
//! damaged or forged shares are refused and nothing is written; share data never printed).
mod common;
use std::fs;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn sigil(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .args(args)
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

fn fails(dir: &Path, args: &[&str]) -> String {
    let o = sigil(dir, args);
    assert!(!o.status.success(), "{args:?} should fail: {}", text(&o));
    text(&o)
}

fn data_line(share: &Path) -> String {
    let t = fs::read_to_string(share).unwrap();
    t.lines()
        .find_map(|l| l.strip_prefix("data: "))
        .unwrap()
        .to_string()
}

#[test]
fn identity_split_and_joined_opens_a_sealed_file() {
    let s = common::scratch("keysplit-id");
    let d = s.path();
    fs::write(d.join("f.txt"), b"only the joined key opens this\n").unwrap();
    ok(d, &["keygen", "-o", "me.sgk", "--pub-out", "me.pub"]);
    ok(d, &["seal", "--to", "me.pub", "-o", "f.sg1", "f.txt"]);
    let out = ok(d, &["keysplit", "me.sgk", "--need", "3", "--of", "5"]);
    assert!(out.contains("SIGIL · Key split"), "{out}");
    assert!(out.contains("any 3 rebuild the key"), "{out}");
    for i in 1..=5 {
        let p = d.join(format!("me.sgk.share-{i}-of-5"));
        assert!(p.exists());
        // Share data is never printed.
        assert!(
            !out.contains(&data_line(&p)[..16]),
            "share {i} data printed"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
    let out = ok(
        d,
        &[
            "keyjoin",
            "me.sgk.share-5-of-5",
            "me.sgk.share-2-of-5",
            "me.sgk.share-4-of-5",
            "-o",
            "joined.sgk",
        ],
    );
    assert!(out.contains("SIGIL · Key join"), "{out}");
    assert_eq!(
        fs::read(d.join("joined.sgk")).unwrap(),
        fs::read(d.join("me.sgk")).unwrap()
    );
    ok(
        d,
        &[
            "unseal",
            "--identity",
            "joined.sgk",
            "-o",
            "back.txt",
            "f.sg1",
        ],
    );
    assert_eq!(
        fs::read(d.join("back.txt")).unwrap(),
        fs::read(d.join("f.txt")).unwrap()
    );
}

#[test]
fn passphrase_file_split_and_joined_opens_a_sealed_file() {
    let s = common::scratch("keysplit-pass");
    let d = s.path();
    fs::write(d.join("f.txt"), b"passphrase payload\n").unwrap();
    fs::write(d.join("pw"), b"a long passphrase for the family archive\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(d.join("pw"), fs::Permissions::from_mode(0o600)).unwrap();
    }
    ok(d, &["seal", "--pass-file", "pw", "-o", "f.sg1", "f.txt"]);
    fs::create_dir(d.join("sh")).unwrap();
    ok(
        d,
        &["keysplit", "pw", "--need", "2", "--of", "3", "-o", "sh"],
    );
    ok(
        d,
        &[
            "keyjoin",
            "sh/pw.share-1-of-3",
            "sh/pw.share-3-of-3",
            "-o",
            "pw2",
        ],
    );
    ok(
        d,
        &["unseal", "--pass-file", "pw2", "-o", "back.txt", "f.sg1"],
    );
    assert_eq!(
        fs::read(d.join("back.txt")).unwrap(),
        b"passphrase payload\n"
    );
}

#[test]
fn bad_share_sets_are_refused_and_write_nothing() {
    let s = common::scratch("keysplit-refuse");
    let d = s.path();
    fs::write(d.join("k"), [0x42u8; 32]).unwrap();
    fs::create_dir(d.join("a")).unwrap();
    fs::create_dir(d.join("b")).unwrap();
    ok(d, &["keysplit", "k", "-o", "a"]);
    ok(d, &["keysplit", "k", "-o", "b"]);
    let e = fails(
        d,
        &["keyjoin", "a/k.share-1-of-5", "a/k.share-2-of-5", "-o", "o"],
    );
    assert!(e.contains("need 3 different shares"), "{e}");
    let e = fails(
        d,
        &[
            "keyjoin",
            "a/k.share-1-of-5",
            "a/k.share-1-of-5",
            "a/k.share-2-of-5",
            "-o",
            "o",
        ],
    );
    assert!(e.contains("given twice"), "{e}");
    let e = fails(
        d,
        &[
            "keyjoin",
            "a/k.share-1-of-5",
            "a/k.share-2-of-5",
            "b/k.share-3-of-5",
            "-o",
            "o",
        ],
    );
    assert!(e.contains("different split"), "{e}");
    // One changed data digit: the share's own checksum refuses it, by file name.
    let p = d.join("a/k.share-3-of-5");
    let t = fs::read_to_string(&p).unwrap();
    let line = data_line(&p);
    let mut bad = line.clone().into_bytes();
    bad[0] = if bad[0] == b'0' { b'1' } else { b'0' };
    fs::write(
        d.join("bad"),
        t.replace(&line, std::str::from_utf8(&bad).unwrap()),
    )
    .unwrap();
    let e = fails(
        d,
        &[
            "keyjoin",
            "a/k.share-1-of-5",
            "a/k.share-2-of-5",
            "bad",
            "-o",
            "o",
        ],
    );
    assert!(e.contains("bad:") && e.contains("checksum"), "{e}");
    assert!(fails(
        d,
        &[
            "keyjoin",
            "k",
            "a/k.share-2-of-5",
            "a/k.share-1-of-5",
            "-o",
            "o"
        ]
    )
    .contains("not a Sigil key share"));
    assert!(!d.join("o").exists());
    // Existing output and existing shares are never replaced.
    fs::write(d.join("o"), b"keep").unwrap();
    let e = fails(
        d,
        &[
            "keyjoin",
            "a/k.share-1-of-5",
            "a/k.share-2-of-5",
            "a/k.share-3-of-5",
            "-o",
            "o",
        ],
    );
    assert!(e.contains("already exists"), "{e}");
    assert_eq!(fs::read(d.join("o")).unwrap(), b"keep");
    let e = fails(d, &["keysplit", "k", "-o", "a"]);
    assert!(e.contains("already exists"), "{e}");
    let e = fails(d, &["keysplit", "k", "--need", "1", "--of", "3", "-o", "b"]);
    assert!(e.contains("at least 2"), "{e}");
}
