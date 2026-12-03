//! Regression (follow-up to the `staging::TempDir` fix): test scratch folders are exclusive and unguessable.
//! Integration tests used `temp_dir()/sigil-<tag>-<pid>`, wiping and reusing whatever
//! already sat at that name. A folder planted there is now neither used nor removed.
//!
//! Drop restores write permission, does not follow symbolic links, never panics,
//! and is bounded (see `test_tmp`).
mod common;

use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};

#[test]
fn scratch_is_fresh_private_and_ignores_planted_old_names() {
    let pid = std::process::id();
    let planted: Vec<_> = ["sigil-cli-blank", "sigil-pretty", "sigil-encpath"]
        .iter()
        .map(|t| std::env::temp_dir().join(format!("{t}-{pid}")))
        .collect();
    for p in &planted {
        fs::create_dir_all(p).expect("plant");
        fs::write(p.join("planted.txt"), b"attacker").expect("plant file");
    }
    let _reap: Vec<_> = planted
        .iter()
        .cloned()
        .map(common::Scratch::adopt)
        .collect();

    let a = common::scratch("cli-blank");
    let b = common::scratch("cli-blank");
    assert_ne!(a.path(), b.path());
    for s in [&a, &b] {
        assert!(!planted.iter().any(|p| p == s.path()));
        assert_eq!(
            fs::read_dir(s.path()).expect("read").count(),
            0,
            "starts empty"
        );
        #[cfg(unix)]
        {
            let mode = fs::metadata(s.path()).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
    }
    let gone = a.path().to_path_buf();
    drop(a);
    assert!(!gone.exists(), "removed on drop");

    for p in &planted {
        assert!(p.join("planted.txt").exists(), "planted folder left alone");
    }
}

#[test]
fn drop_removes_a_read_only_tree() {
    let d = common::scratch("readonly-tree");
    let sub = d.join("docs");
    fs::create_dir(&sub).unwrap();
    let f = sub.join("locked.txt");
    fs::write(&f, b"x").unwrap();
    fs::set_permissions(&f, fs::Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o555)).unwrap();
    let path = d.path().to_path_buf();
    drop(d);
    assert!(!path.exists(), "read-only tree removed on drop");
}

#[test]
fn drop_unlinks_a_symlink_and_does_not_follow_it() {
    let outside = common::scratch("symlink-target");
    let target = outside.join("keep-me.txt");
    fs::write(&target, b"stay").unwrap();
    let d = common::scratch("symlink-src");
    let link = d.join("alias");
    symlink(&target, &link).unwrap();
    let src = d.path().to_path_buf();
    drop(d);
    assert!(!src.exists(), "scratch folder removed");
    assert!(!link.exists(), "symlink unlinked");
    assert_eq!(fs::read(&target).unwrap(), b"stay", "target left intact");
}

#[test]
fn drop_does_not_panic_if_the_folder_is_already_gone() {
    let d = common::scratch("already-gone");
    fs::remove_dir_all(d.path()).unwrap();
    drop(d); // must not panic
}

#[test]
fn remove_tree_is_bounded() {
    let d = common::scratch("bounded");
    fs::write(d.join("a"), b"1").unwrap();
    fs::write(d.join("b"), b"2").unwrap();
    // root + two files = 3 entries; a limit of 1 visits only the root and
    // cannot remove the children, so the folder remains.
    let path = d.path().to_path_buf();
    common::remove_tree_nofollow(&path, 64, 1).unwrap();
    assert!(path.exists(), "bound stops the walk");
    // A later Drop (or a full walk) still cleans the rest and must not panic.
}

#[cfg(unix)]
#[test]
fn drop_removes_a_fifo() {
    let d = common::scratch("fifo");
    let pipe = d.join("photos/pipe");
    fs::create_dir_all(pipe.parent().unwrap()).unwrap();
    let st = std::process::Command::new("mkfifo")
        .arg(&pipe)
        .status()
        .expect("mkfifo");
    assert!(st.success(), "mkfifo");
    assert!(pipe.exists());
    let path = d.path().to_path_buf();
    drop(d);
    assert!(!path.exists(), "scratch with a fifo removed on drop");
}
