//! `deluge --channel` with no `--loss` or `--extra` plans for 10% packet loss, and every
//! Channel run says in plain words how much loss its spare packets survive. Reproduces
//! the usability-review case: the old default (16 spare packets for a 3 MB file, about
//! 6.5%) failed after an ordinary 20% loss and needed a resend even at 10%.
mod common;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn sigil(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run sigil")
}

fn ok(dir: &Path, args: &[&str]) -> String {
    let o = sigil(dir, args);
    let t = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(o.status.success(), "{args:?}: {t}");
    t
}

fn noise(n: usize, mut x: u64) -> Vec<u8> {
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

fn mana(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<_> = fs::read_dir(dir)
        .expect("read dir")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("mana"))
        .collect();
    v.sort();
    v
}

/// Drop every `n`th packet (a fixed loss of 1/n, spread out).
fn lose_every(dir: &Path, n: usize) -> usize {
    let mut lost = 0;
    for (i, p) in mana(dir).iter().enumerate() {
        if i % n == 0 {
            fs::remove_file(p).expect("rm");
            lost += 1;
        }
    }
    lost
}

#[test]
fn default_channel_survives_ten_percent_loss() {
    let d = common::scratch("channel-default");
    fs::write(d.join("photo.jpg"), noise(3_000_000, 7)).expect("write");
    ok(&d, &["seal", "-o", "photo.sg1", "photo.jpg"]);

    let t = ok(&d, &["deluge", "--channel", "-o", "mana", "photo.sg1"]);
    assert!(
        t.contains("planning for 10% packet loss (the default"),
        "{t}"
    );
    assert!(t.contains("survives losing about 10."), "{t}");
    assert!(t.contains("spare packets beyond the"), "{t}");
    let sent = mana(&d.join("mana")).len();
    let lost = lose_every(&d.join("mana"), 10);
    assert!(lost * 10 >= sent, "lost {lost} of {sent}");
    ok(&d, &["gather", "-o", "got.sg1", "mana"]);
    assert_eq!(
        fs::read(d.join("got.sg1")).expect("got"),
        fs::read(d.join("photo.sg1")).expect("src")
    );
}

#[test]
fn explicit_extra_is_kept_and_its_spare_is_spelled_out() {
    let d = common::scratch("channel-extra");
    fs::write(d.join("photo.jpg"), noise(3_000_000, 9)).expect("write");
    ok(&d, &["seal", "-o", "photo.sg1", "photo.jpg"]);
    let t = ok(
        &d,
        &[
            "deluge",
            "--channel",
            "--extra",
            "16",
            "-o",
            "m16",
            "photo.sg1",
        ],
    );
    assert!(!t.contains("planning for 10%"), "{t}");
    assert!(t.contains("16 spare packets beyond the"), "{t}");
    assert!(t.contains("survives losing about"), "{t}");
    // --loss still plans for what it is given.
    let t = ok(
        &d,
        &[
            "deluge",
            "--channel",
            "--loss",
            "20%",
            "-o",
            "m20",
            "photo.sg1",
        ],
    );
    assert!(!t.contains("planning for 10%"), "{t}");
    assert!(t.contains("survives losing about 20."), "{t}");
    assert!(mana(&d.join("m20")).len() > mana(&d.join("m16")).len());
}

#[test]
fn plain_deluge_keeps_sixteen_extra_pieces() {
    let d = common::scratch("channel-plain-deluge");
    fs::write(d.join("a.bin"), noise(40_000, 5)).expect("write");
    ok(&d, &["seal", "-o", "a.sg1", "a.bin"]);
    let t = ok(&d, &["deluge", "-o", "rain", "a.sg1"]);
    assert!(t.contains("deluge 32 pieces"), "{t}");
}
