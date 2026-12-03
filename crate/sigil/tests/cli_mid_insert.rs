//! A mid-file insertion of junk used to make `scry` report `live >= need` and
//! "needs repair", while `unseal` and `mend` refused: later Ember maps sat past
//! the header's recorded body end and `ensure_single_seal` treated them as a
//! second seal. Those maps belong to this seal (same merkle and shard length);
//! `unseal` / `mend` now recover the original bytes. A second, different seal
//! still in the tail is still refused. Tampering after the insertion stays
//! fail-closed.
mod common;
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
    let t = text(&o);
    assert!(o.status.success(), "{args:?}: {t}");
    t
}

fn data(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

fn mid_insert(buf: &mut Vec<u8>, junk: &[u8]) {
    let off = buf.len() / 2;
    buf.splice(off..off, junk.iter().copied());
}

#[test]
fn mid_file_junk_is_unsealed_and_mended() {
    let s = common::scratch("mid-insert-junk");
    let d = s.path();
    let gold = data(120_000, 42);
    std::fs::write(d.join("photo.bin"), &gold).expect("write");
    for mode in ["reflection", "seal"] {
        ok(
            d,
            &["seal", "--mode", mode, "-f", "-o", "m.sg1", "photo.bin"],
        );
        let healthy = std::fs::read(d.join("m.sg1")).expect("read");
        for &nbytes in &[1usize, 512, 4096, 64 * 1024] {
            let mut torn = healthy.clone();
            mid_insert(&mut torn, &data(nbytes, 9 + nbytes as u64));
            std::fs::write(d.join("torn.sg1"), &torn).expect("write");

            let scry = sigil(d, &["scry", "torn.sg1"]);
            assert_eq!(
                scry.status.code(),
                Some(0),
                "scry {mode} +{nbytes}: {}",
                text(&scry)
            );
            let st = text(&scry);
            assert!(
                st.contains("needs repair") && st.contains("shards intact"),
                "scry: {st}"
            );

            let _ = std::fs::remove_file(d.join("out.bin"));
            let un = sigil(d, &["unseal", "-o", "out.bin", "torn.sg1"]);
            assert!(un.status.success(), "unseal: {}", text(&un));
            assert_eq!(std::fs::read(d.join("out.bin")).expect("read"), gold);

            let _ = std::fs::remove_file(d.join("mended.sg1"));
            let mend = sigil(d, &["mend", "torn.sg1", "-o", "mended.sg1"]);
            assert!(mend.status.success(), "mend: {}", text(&mend));
            let _ = std::fs::remove_file(d.join("out2.bin"));
            ok(d, &["unseal", "-o", "out2.bin", "mended.sg1"]);
            assert_eq!(std::fs::read(d.join("out2.bin")).expect("read"), gold);
        }
    }
}

#[test]
fn two_different_seals_back_to_back_are_refused() {
    let s = common::scratch("mid-insert-concat");
    let d = s.path();
    std::fs::write(d.join("a.bin"), data(8_000, 1)).expect("write");
    std::fs::write(d.join("b.bin"), data(8_000, 2)).expect("write");
    ok(d, &["seal", "--mode", "seal", "-o", "a.sg1", "a.bin"]);
    ok(d, &["seal", "--mode", "seal", "-o", "b.sg1", "b.bin"]);
    let mut both = std::fs::read(d.join("a.sg1")).expect("read");
    both.extend(std::fs::read(d.join("b.sg1")).expect("read"));
    std::fs::write(d.join("both.sg1"), &both).expect("write");

    let un = sigil(d, &["unseal", "-o", "out.bin", "both.sg1"]);
    assert!(!un.status.success(), "concat must refuse: {}", text(&un));
    assert!(text(&un).contains("more than one seal"), "{}", text(&un));
    assert!(!d.join("out.bin").exists(), "unseal wrote output");

    let mend = sigil(d, &["mend", "both.sg1", "-o", "mended.sg1"]);
    assert!(!mend.status.success(), "mend must refuse: {}", text(&mend));
    assert!(!d.join("mended.sg1").exists(), "mend wrote output");
}

#[test]
fn mid_insert_then_truncation_or_bit_flips_stay_fail_closed() {
    let s = common::scratch("mid-insert-tamper");
    let d = s.path();
    let gold = data(80_000, 7);
    std::fs::write(d.join("photo.bin"), &gold).expect("write");
    ok(d, &["seal", "--mode", "seal", "-o", "m.sg1", "photo.bin"]);
    let healthy = std::fs::read(d.join("m.sg1")).expect("read");
    let mut inserted = healthy.clone();
    mid_insert(&mut inserted, &data(4096, 11));

    // Truncation: drop the second half of the already-shifted file.
    let cut = inserted.len() / 2;
    std::fs::write(d.join("cut.sg1"), &inserted[..cut]).expect("write");
    let _ = std::fs::remove_file(d.join("out.bin"));
    let un = sigil(d, &["unseal", "-o", "out.bin", "cut.sg1"]);
    assert!(!un.status.success(), "truncated unseal: {}", text(&un));
    assert!(!d.join("out.bin").exists(), "truncated unseal wrote output");
    let mend = sigil(d, &["mend", "cut.sg1", "-o", "mended.sg1"]);
    assert!(!mend.status.success(), "truncated mend: {}", text(&mend));
    assert!(
        !d.join("mended.sg1").exists(),
        "truncated mend wrote output"
    );

    // Wipe most of the file so not enough pieces remain for a repair.
    let mut flipped = inserted.clone();
    let start = flipped.len() / 10;
    flipped[start..].fill(0);
    std::fs::write(d.join("flip.sg1"), &flipped).expect("write");
    let _ = std::fs::remove_file(d.join("out.bin"));
    let un = sigil(d, &["unseal", "-o", "out.bin", "flip.sg1"]);
    assert!(!un.status.success(), "flipped unseal: {}", text(&un));
    assert!(!d.join("out.bin").exists(), "flipped unseal wrote output");
    let mend = sigil(d, &["mend", "flip.sg1", "-o", "mended.sg1"]);
    assert!(!mend.status.success(), "flipped mend: {}", text(&mend));
    assert!(!d.join("mended.sg1").exists(), "flipped mend wrote output");
}

#[test]
fn warded_mid_insert_refuses_the_wrong_pass() {
    let s = common::scratch("mid-insert-warded");
    let d = s.path();
    let gold = data(40_000, 3);
    std::fs::write(d.join("secret.bin"), &gold).expect("write");
    ok(
        d,
        &[
            "seal",
            "--mode",
            "seal",
            "--pass",
            "correct-horse",
            "-o",
            "w.sg1",
            "secret.bin",
        ],
    );
    let healthy = std::fs::read(d.join("w.sg1")).expect("read");
    let mut torn = healthy;
    mid_insert(&mut torn, &data(4096, 5));
    std::fs::write(d.join("torn.sg1"), &torn).expect("write");

    let _ = std::fs::remove_file(d.join("out.bin"));
    let wrong = sigil(
        d,
        &[
            "unseal",
            "--pass",
            "wrong-pass",
            "-o",
            "out.bin",
            "torn.sg1",
        ],
    );
    assert!(!wrong.status.success(), "wrong pass: {}", text(&wrong));
    assert!(!d.join("out.bin").exists(), "wrong pass wrote output");

    ok(
        d,
        &[
            "unseal",
            "--pass",
            "correct-horse",
            "-o",
            "out.bin",
            "torn.sg1",
        ],
    );
    assert_eq!(std::fs::read(d.join("out.bin")).expect("read"), gold);
}
