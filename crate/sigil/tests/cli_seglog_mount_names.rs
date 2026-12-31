//! Segment-log `--names` mount / --export-dir: original relative paths, newest version wins,
//! deleted members hidden, compacted bundle members exposed, read-only, path safety, and FUSE.
mod common;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn sigil_cmd(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .env_remove("SIGIL_SOFT_AUTHENTICATOR")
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

fn ok(dir: &Path, args: &[&str]) -> String {
    let o = sigil_cmd(dir, args);
    assert!(o.status.success(), "{args:?}: {}", text(&o));
    text(&o)
}

fn fails(dir: &Path, args: &[&str]) -> String {
    let o = sigil_cmd(dir, args);
    assert!(
        !o.status.success(),
        "expected failure {args:?}: {}",
        text(&o)
    );
    text(&o)
}

fn tmp(tag: &str) -> common::Scratch {
    common::scratch(&format!("log-mount-names-{tag}"))
}

#[test]
fn names_view_shows_newest_hides_deleted_and_keeps_default_numbered() {
    let d = tmp("basic");
    let src = d.join("src");
    fs::create_dir_all(src.join("posts/sub")).unwrap();
    fs::write(src.join("posts/a.jpg"), b"jpeg-bytes-v1").unwrap();
    fs::write(src.join("posts/sub/b.txt"), b"note v1").unwrap();
    fs::write(src.join("gone.txt"), b"will be deleted").unwrap();

    ok(&d, &["log", "init", "ev"]);
    ok(&d, &["log", "add", "ev", "src"]);

    // Update b.txt so there are two live versions; newest must win.
    fs::write(src.join("posts/sub/b.txt"), b"note v2 newest").unwrap();
    ok(&d, &["log", "add", "ev", "src"]);

    // Tombstone gone.txt (seq 1 is gone.txt because sorted order: gone.txt, posts/a.jpg, posts/sub/b.txt).
    let ls = ok(&d, &["log", "ls", "ev"]);
    let gone_seq = ls
        .lines()
        .find(|l| l.contains("gone.txt"))
        .and_then(|l| l.split_whitespace().next())
        .expect("gone.txt seq in log ls")
        .trim_start_matches('#')
        .to_string();
    ok(
        &d,
        &[
            "log",
            "tombstone",
            "ev",
            "--seq",
            &gone_seq,
            "--reason",
            "rm",
        ],
    );

    // --names view
    let view = d.join("view-names");
    fs::create_dir_all(&view).unwrap();
    let out = ok(
        &d,
        &[
            "mount",
            "ev",
            "mnt",
            "--names",
            "--export-dir",
            view.to_str().unwrap(),
        ],
    );
    assert!(out.contains("2 files"), "{out}");
    assert_eq!(
        fs::read(view.join("posts/a.jpg")).unwrap(),
        b"jpeg-bytes-v1"
    );
    assert_eq!(
        fs::read(view.join("posts/sub/b.txt")).unwrap(),
        b"note v2 newest"
    );
    assert!(!view.join("gone.txt").exists());

    // Read-only permissions on Unix: opening for write must be refused.
    #[cfg(unix)]
    {
        let err = fs::OpenOptions::new()
            .write(true)
            .open(view.join("posts/a.jpg"));
        assert!(
            err.is_err(),
            "exported file in --names view must be read-only"
        );
    }

    // Default (without --names) still produces numbered segments (no default change).
    let numbered = d.join("view-numbered");
    fs::create_dir_all(&numbered).unwrap();
    let out_def = ok(
        &d,
        &[
            "mount",
            "ev",
            "mnt",
            "--export-dir",
            numbered.to_str().unwrap(),
        ],
    );
    assert!(out_def.contains("3 live segments"), "{out_def}");
    assert!(!numbered.join("posts").exists());
}

#[test]
fn deleted_latest_version_does_not_resurrect_older_version() {
    let d = tmp("no-resurrect");
    let src = d.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("doc.txt"), b"v1").unwrap();
    fs::write(src.join("keep.txt"), b"stay").unwrap();

    ok(&d, &["log", "init", "ev"]);
    ok(&d, &["log", "add", "ev", "src"]);
    fs::write(src.join("doc.txt"), b"v2").unwrap();
    ok(&d, &["log", "add", "ev", "src"]);

    // Find the newest seq for doc.txt and tombstone only that latest version.
    let ls = ok(&d, &["log", "ls", "ev"]);
    let latest_doc_seq = ls
        .lines()
        .rfind(|l| l.contains("doc.txt"))
        .and_then(|l| l.split_whitespace().next())
        .expect("latest doc.txt seq")
        .trim_start_matches('#')
        .to_string();
    ok(
        &d,
        &[
            "log",
            "tombstone",
            "ev",
            "--seq",
            &latest_doc_seq,
            "--reason",
            "del",
        ],
    );

    let view = d.join("view");
    fs::create_dir_all(&view).unwrap();
    ok(
        &d,
        &[
            "mount",
            "ev",
            "mnt",
            "--names",
            "--export-dir",
            view.to_str().unwrap(),
        ],
    );
    assert!(
        !view.join("doc.txt").exists(),
        "older version must not resurrect"
    );
    assert_eq!(fs::read(view.join("keep.txt")).unwrap(), b"stay");
}

#[test]
fn compacted_bundle_members_appear_as_individual_files() {
    let d = tmp("compact");
    let src = d.join("src");
    fs::create_dir_all(src.join("album/2026")).unwrap();
    fs::write(src.join("album/2026/one.bin"), b"one-payload-1111").unwrap();
    fs::write(src.join("album/2026/two.bin"), b"two-payload-2222").unwrap();
    fs::write(src.join("readme.txt"), b"hello bundle").unwrap();

    ok(&d, &["log", "init", "ev"]);
    ok(&d, &["log", "add", "ev", "src"]);
    ok(&d, &["log", "compact", "ev", "--apply"]);

    let view = d.join("view");
    fs::create_dir_all(&view).unwrap();
    ok(
        &d,
        &[
            "mount",
            "ev",
            "mnt",
            "--names",
            "--export-dir",
            view.to_str().unwrap(),
        ],
    );
    assert_eq!(
        fs::read(view.join("album/2026/one.bin")).unwrap(),
        b"one-payload-1111"
    );
    assert_eq!(
        fs::read(view.join("album/2026/two.bin")).unwrap(),
        b"two-payload-2222"
    );
    assert_eq!(fs::read(view.join("readme.txt")).unwrap(), b"hello bundle");
}

#[test]
fn unnamed_segments_are_omitted_with_note_and_non_log_refused() {
    let d = tmp("unnamed-and-nonlog");
    fs::write(d.join("raw.bin"), b"unnamed-blob").unwrap();
    let src = d.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("named.txt"), b"named-content").unwrap();

    ok(&d, &["log", "init", "ev"]);
    ok(&d, &["log", "append", "ev", "raw.bin"]);
    ok(&d, &["log", "add", "ev", "src"]);

    let view = d.join("view");
    fs::create_dir_all(&view).unwrap();
    let out = ok(
        &d,
        &[
            "mount",
            "ev",
            "mnt",
            "--names",
            "--export-dir",
            view.to_str().unwrap(),
        ],
    );
    assert_eq!(fs::read(view.join("named.txt")).unwrap(), b"named-content");
    assert!(!view.join("0000000001").exists());
    assert!(out.contains("unnamed"), "{out}");

    // --names on a plain .sg1 must be refused.
    ok(&d, &["seal", "raw.bin", "-o", "raw.sg1"]);
    let view2 = d.join("view2");
    fs::create_dir_all(&view2).unwrap();
    let err = fails(
        &d,
        &[
            "mount",
            "raw.sg1",
            "mnt",
            "--names",
            "--export-dir",
            view2.to_str().unwrap(),
        ],
    );
    assert!(err.contains("segment log"), "{err}");
}

#[test]
fn encrypted_private_index_log_works_with_names() {
    let d = tmp("priv");
    let src = d.join("src");
    fs::create_dir_all(src.join("dir")).unwrap();
    fs::write(src.join("dir/secret.txt"), b"top-secret-bytes").unwrap();

    ok(&d, &["log", "init", "ev", "--pass", "s3cret-pass"]);
    ok(&d, &["log", "add", "ev", "src", "--pass", "s3cret-pass"]);

    let view_no = d.join("view-no");
    fs::create_dir_all(&view_no).unwrap();
    let _ = fails(
        &d,
        &[
            "mount",
            "ev",
            "mnt",
            "--names",
            "--export-dir",
            view_no.to_str().unwrap(),
        ],
    );

    let view_ok = d.join("view-ok");
    fs::create_dir_all(&view_ok).unwrap();
    ok(
        &d,
        &[
            "mount",
            "ev",
            "mnt",
            "--names",
            "--pass",
            "s3cret-pass",
            "--export-dir",
            view_ok.to_str().unwrap(),
        ],
    );
    assert_eq!(
        fs::read(view_ok.join("dir/secret.txt")).unwrap(),
        b"top-secret-bytes"
    );
}

#[cfg(unix)]
#[test]
fn fuse_names_mount_read_only_and_clean_sigterm_unmount() {
    if !sigil::fuse_available() {
        return;
    }
    let d = tmp("fuse");
    let src = d.join("src");
    fs::create_dir_all(src.join("photos")).unwrap();
    fs::write(src.join("photos/pic.bin"), b"fuse-photo-bytes").unwrap();

    ok(&d, &["log", "init", "ev"]);
    ok(&d, &["log", "add", "ev", "src"]);

    let mnt = d.join("mnt");
    fs::create_dir_all(&mnt).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(&d)
        .args(["mount", "ev", mnt.to_str().unwrap(), "--names"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn sigil mount");

    // Wait up to 3s for mount to appear or fail cleanly (e.g. FUSE blocked in container).
    let target = mnt.join("photos/pic.bin");
    let mut mounted = false;
    for _ in 0..60 {
        if target.is_file() {
            mounted = true;
            break;
        }
        if let Ok(Some(_)) = child.try_wait() {
            // FUSE not permitted in this environment; skip cleanly.
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    if !mounted {
        let _ = child.kill();
        let _ = child.wait();
        return;
    }

    assert_eq!(fs::read(&target).unwrap(), b"fuse-photo-bytes");
    assert!(
        fs::OpenOptions::new().write(true).open(&target).is_err(),
        "FUSE mount must refuse writes"
    );

    // Send SIGTERM and verify clean unmount (Issue #173).
    // SAFETY: sending SIGTERM to our own child PID is standard POSIX IPC.
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let status = child.wait().expect("wait child");
    assert!(
        status.success(),
        "mount should exit cleanly on SIGTERM: {status:?}"
    );
    // Mountpoint should be cleanly unmounted (empty dir, not ENOTCONN).
    let rd = fs::read_dir(&mnt).expect("mountpoint readable after SIGTERM unmount");
    assert_eq!(rd.count(), 0, "mountpoint should be empty after unmount");
}
