//! CLI: a named pipe (FIFO), a socket or a device node given where a Sigil Archive is
//! expected is refused by its file type, before anything opens it, with one message
//! ("X is not a regular file", exit 1) on every command that reads an archive. Opening a
//! pipe with no writer waits forever, so each run here has a time limit. `/dev/null` is a
//! device and gets the same refusal; a `/proc` file is a regular file and keeps its
//! earlier message. A symlink to a regular file is still followed.
#![cfg(unix)]
mod common;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Seconds a command may take before it counts as hung.
const LIMIT: Duration = Duration::from_secs(10);

/// Runs `sigil args` in `dir` with stdin closed and a time limit.
/// Returns (exit code, combined output); a run that hits the limit fails the test.
fn run(dir: &Path, args: &[&str]) -> (Option<i32>, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sigil");
    let start = Instant::now();
    loop {
        if child.try_wait().expect("wait").is_some() {
            break;
        }
        if start.elapsed() > LIMIT {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{args:?}: still running after {LIMIT:?} (hung on its input)");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let o = child.wait_with_output().expect("output");
    let t = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    (o.status.code(), t)
}

fn mkfifo(path: &Path) {
    let st = Command::new("mkfifo").arg(path).status().expect("mkfifo");
    assert!(st.success(), "mkfifo {}", path.display());
}

/// Every command that reads an archive, with the extra arguments it needs to start.
fn readers(input: &str) -> Vec<Vec<&str>> {
    vec![
        vec!["scry", input],
        vec!["verify", input],
        vec!["unseal", input],
        vec!["mend", input],
        vec!["show", input],
        vec!["open", input],
        vec!["overture", input],
        vec!["scatter", "--output", "scatter.out", input],
        vec!["path", input],
        vec!["drill", input],
    ]
}

fn assert_refused(dir: &Path, args: &[&str], name: &str) {
    let (code, t) = run(dir, args);
    assert_eq!(code, Some(1), "{args:?}: {t}");
    assert!(
        t.contains(&format!("{name} is not a regular file")),
        "{args:?}: {t}"
    );
}

#[test]
fn fifo_is_refused_by_every_reading_command() {
    let d = common::scratch("fifo-readers");
    mkfifo(&d.join("pipe"));
    for args in readers("pipe") {
        assert_refused(d.path(), &args, "pipe");
    }
    // mend with the pipe as a second copy in the pool
    std::fs::write(d.join("a.txt"), b"hello").unwrap();
    let (code, t) = run(d.path(), &["seal", "a.txt", "-o", "a.sg1"]);
    assert_eq!(code, Some(0), "{t}");
    assert_refused(d.path(), &["mend", "a.sg1", "pipe"], "pipe");
    // a symlink to a pipe is refused like the pipe itself
    std::os::unix::fs::symlink("pipe", d.join("linkpipe")).unwrap();
    assert_refused(d.path(), &["scry", "linkpipe"], "linkpipe");
    assert!(!d.join("scatter.out").exists(), "nothing written");
}

#[test]
fn socket_is_refused_by_every_reading_command() {
    let d = common::scratch("socket-readers");
    let _sock = std::os::unix::net::UnixListener::bind(d.join("sock")).expect("bind");
    for args in readers("sock") {
        assert_refused(d.path(), &args, "sock");
    }
}

#[test]
fn dev_null_is_refused_by_every_reading_command() {
    let d = common::scratch("devnull-readers");
    for args in readers("/dev/null") {
        assert_refused(d.path(), &args, "/dev/null");
    }
}

#[test]
fn proc_file_and_symlink_to_regular_file_keep_their_behaviour() {
    let d = common::scratch("proc-readers");
    // A /proc file is a regular file: not refused as a special file.
    let (code, t) = run(d.path(), &["scry", "/proc/self/status"]);
    assert_eq!(code, Some(1), "{t}");
    assert!(!t.contains("is not a regular file"), "{t}");
    assert!(t.contains("/proc/self/status is empty"), "{t}");
    // A symlink to a regular file is followed and read as that file.
    std::fs::write(d.join("plain.txt"), b"not a sigil file at all, just text").unwrap();
    std::os::unix::fs::symlink("plain.txt", d.join("lnk")).unwrap();
    let (code, t) = run(d.path(), &["scry", "lnk"]);
    assert_eq!(code, Some(1), "{t}");
    assert!(!t.contains("is not a regular file"), "{t}");
}

#[test]
fn seal_refuses_a_fifo_or_socket_but_still_seals_dev_null() {
    let d = common::scratch("fifo-seal");
    mkfifo(&d.join("pipe"));
    let _sock = std::os::unix::net::UnixListener::bind(d.join("sock")).expect("bind");
    for name in ["pipe", "sock"] {
        let (code, t) = run(d.path(), &["seal", name, "-o", "sealed.sg1"]);
        assert_eq!(code, Some(1), "{name}: {t}");
        assert!(
            t.contains(&format!("{name} is a named pipe or socket")),
            "{name}: {t}"
        );
        assert!(!d.join("sealed.sg1").exists(), "{name}: nothing written");
    }
    let (code, t) = run(d.path(), &["seal", "/dev/null", "-o", "null.sg1"]);
    assert_eq!(code, Some(0), "{t}");
    assert!(d.join("null.sg1").is_file());
}

#[test]
fn fifo_argument_is_refused_by_other_commands_too() {
    let d = common::scratch("fifo-others");
    mkfifo(&d.join("pipe"));
    let (code, t) = run(d.path(), &["log", "init", "lg"]);
    assert_eq!(code, Some(0), "{t}");
    let cases: Vec<Vec<&str>> = vec![
        vec!["log", "append", "lg", "pipe"],
        vec!["deluge", "--output", "d.out", "pipe"],
        vec!["import-pgp", "pipe"],
        vec!["identity", "info", "pipe"],
        vec!["keysplit", "pipe"],
        vec!["log", "check-card", "pipe"],
    ];
    for args in cases {
        let (code, t) = run(d.path(), &args);
        assert_eq!(code, Some(1), "{args:?}: {t}");
        assert!(t.contains("pipe is not a regular file"), "{args:?}: {t}");
    }
    assert!(!d.join("d.out").exists(), "nothing written");
}

#[test]
fn pass_file_that_is_a_fifo_with_no_writer_is_refused_but_a_pipe_still_works() {
    let d = common::scratch("fifo-pass");
    mkfifo(&d.join("pipe"));
    std::fs::write(d.join("plain.txt"), b"hello").unwrap();
    let (code, t) = run(
        d.path(),
        &["seal", "plain.txt", "-o", "p.sg1", "--pass-file", "pipe"],
    );
    assert_eq!(code, Some(2), "{t}");
    assert!(t.contains("named pipe that nobody is writing to"), "{t}");
    assert!(!d.join("p.sg1").exists(), "nothing written");

    // A passphrase read from a pipe with a writer (as `<(...)` gives) still works.
    let mut child = Command::new("sh")
        .arg("-c")
        .arg("printf 'pw-123' | \"$0\" seal plain.txt -o q.sg1 --pass-file /dev/stdin")
        .arg(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(d.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let start = Instant::now();
    loop {
        if child.try_wait().expect("wait").is_some() {
            break;
        }
        if start.elapsed() > LIMIT {
            let _ = child.kill();
            panic!("pass-file from a pipe hung");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let o = child.wait_with_output().expect("output");
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    let (code, t) = run(
        d.path(),
        &[
            "unseal",
            "q.sg1",
            "-o",
            "q.out",
            "--pass-file",
            "/dev/stdin",
        ],
    );
    // stdin is closed here, so the passphrase cannot be read: this only checks no hang.
    let _ = (code, t);
}
