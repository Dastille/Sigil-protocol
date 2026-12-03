//! A mid-file swap of two adjacent blocks can leave official piece placements
//! short of `need` (`live=8/16 need=12`) while `crate::verify` still finds
//! enough Ember copies by hunting. `unseal` uses the official layout and
//! refuses; `mend` uses the hunt and repairs. `scry` must not lead with `ok`
//! or exit 0 in that case: documented exit 5 is "damaged, mend repairs it,
//! cannot open as-is". A swap that leaves `live >= need` (the file still
//! opens) stays exit 0 with leading `ok` and a `needs repair` line.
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

/// Swap two adjacent mid-file blocks of `block` bytes (D4 `swap_blocks`).
fn swap_blocks(buf: &mut [u8], block: usize) {
    assert!(
        buf.len() >= 2 * block,
        "file too small for a {block}-byte swap"
    );
    // Mid-file: start of the first swapped block, leaving a block of room after.
    let start = (buf.len() / 2).saturating_sub(block) / block * block;
    let a = start;
    let b = start + block;
    assert!(b + block <= buf.len());
    let left = buf[a..a + block].to_vec();
    buf.copy_within(b..b + block, a);
    buf[b..b + block].copy_from_slice(&left);
}

fn first_word(s: &str) -> &str {
    s.split_whitespace().next().unwrap_or("")
}

fn assert_repairable(dir: &Path, mark: &str, gold: &[u8], pass: &[&str], label: &str) {
    let mut scry_args = vec!["scry", mark];
    scry_args.extend_from_slice(pass);
    let scry = sigil(dir, &scry_args);
    let st = text(&scry);
    assert_eq!(scry.status.code(), Some(5), "{label} scry exit: {st}");
    assert_eq!(
        first_word(&st),
        "damaged",
        "{label} must not lead with ok: {st}"
    );
    assert!(
        st.contains("mend") || st.contains("needs repair") || st.contains("repair"),
        "{label} should point at mend: {st}"
    );

    let mut json_args = vec!["scry", "--json", mark];
    json_args.extend_from_slice(pass);
    let js = sigil(dir, &json_args);
    let jt = text(&js);
    assert_eq!(js.status.code(), Some(5), "{label} json exit: {jt}");
    assert!(
        !jt.contains("opens as it is"),
        "{label} json must not claim it opens as-is: {jt}"
    );
    assert!(
        jt.contains("\"exit\":5") || jt.contains("\"exit\": 5"),
        "{label} json exit field: {jt}"
    );

    let out = dir.join("out.bin");
    let _ = std::fs::remove_file(&out);
    let mut un_args = vec!["unseal", "-o", "out.bin", mark];
    un_args.extend_from_slice(pass);
    let un = sigil(dir, &un_args);
    assert!(
        !un.status.success(),
        "{label} unseal must fail: {}",
        text(&un)
    );
    assert!(!out.exists(), "{label} unseal wrote output");

    let mended = dir.join("mended.sg1");
    let _ = std::fs::remove_file(&mended);
    let mend = sigil(dir, &["mend", mark, "-o", "mended.sg1"]);
    assert!(mend.status.success(), "{label} mend: {}", text(&mend));
    let _ = std::fs::remove_file(&out);
    let mut un2 = vec!["unseal", "-o", "out.bin", "mended.sg1"];
    un2.extend_from_slice(pass);
    ok(dir, &un2);
    assert_eq!(
        std::fs::read(&out).expect("read"),
        gold,
        "{label} mended bytes"
    );
}

fn assert_torn_opens(dir: &Path, mark: &str, gold: &[u8], pass: &[&str], label: &str) {
    let mut scry_args = vec!["scry", mark];
    scry_args.extend_from_slice(pass);
    let scry = sigil(dir, &scry_args);
    let st = text(&scry);
    assert_eq!(
        scry.status.code(),
        Some(0),
        "{label} scry exit (torn, opens as-is): {st}"
    );
    assert_eq!(
        first_word(&st),
        "ok",
        "{label} should still lead with ok: {st}"
    );
    assert!(
        st.contains("needs repair"),
        "{label} should still say needs repair: {st}"
    );

    let out = dir.join("out.bin");
    let _ = std::fs::remove_file(&out);
    let mut un_args = vec!["unseal", "-o", "out.bin", mark];
    un_args.extend_from_slice(pass);
    let un = sigil(dir, &un_args);
    assert!(
        un.status.success(),
        "{label} unseal should open: {}",
        text(&un)
    );
    assert_eq!(
        std::fs::read(&out).expect("read"),
        gold,
        "{label} unsealed bytes"
    );
}

/// Classify by unseal/mend (the documented contract), then check scry's exit.
fn assert_scry_matches_openability(
    dir: &Path,
    mark: &str,
    gold: &[u8],
    pass: &[&str],
    label: &str,
) -> &'static str {
    let out = dir.join("probe-out.bin");
    let _ = std::fs::remove_file(&out);
    let mut un_args = vec!["unseal", "-o", "probe-out.bin", mark];
    un_args.extend_from_slice(pass);
    let un = sigil(dir, &un_args);
    if un.status.success() {
        assert_eq!(
            std::fs::read(&out).expect("read"),
            gold,
            "{label} unsealed bytes"
        );
        let _ = std::fs::remove_file(&out);
        assert_torn_opens(dir, mark, gold, pass, label);
        return "torn";
    }
    assert!(!out.exists(), "{label} failed unseal wrote output");
    let mended = dir.join("probe-mended.sg1");
    let _ = std::fs::remove_file(&mended);
    let mend = sigil(dir, &["mend", mark, "-o", "probe-mended.sg1"]);
    assert!(
        mend.status.success(),
        "{label} unseal failed and mend should repair: {}",
        text(&mend)
    );
    let _ = std::fs::remove_file(&mended);
    assert_repairable(dir, mark, gold, pass, label);
    "repairable"
}

#[test]
fn mid_block_swap_short_of_need_is_exit_5() {
    let s = common::scratch("scry-swap-short");
    let d = s.path();
    // Incompressible, large enough that a 64 KiB mid-file swap on a Reflection
    // mark drops official live below need (D4 NASA-style). A 4 KiB swap on the
    // same file stays at live >= need (torn, opens as-is). Seal mode has a
    // lower `need`, so the same 64 KiB swap may still open; the assertion
    // follows unseal, not the block size.
    let gold = data(251_823, 0xC0FFEE);
    std::fs::write(d.join("n.bin"), &gold).expect("write");
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(d.join("p"))
            .expect("pass file");
        std::io::Write::write_all(&mut f, b"throwaway-pass-for-scry-swap\n").expect("pass");
    }

    let mut saw_repairable = false;
    let mut saw_torn = false;
    for mode in ["reflection", "seal"] {
        ok(d, &["seal", "--mode", mode, "-f", "-o", "u.sg1", "n.bin"]);
        let healthy = std::fs::read(d.join("u.sg1")).expect("read");
        for &(block, tag) in &[(64 * 1024, "64k"), (4 * 1024, "4k")] {
            let mut torn = healthy.clone();
            swap_blocks(&mut torn, block);
            std::fs::write(d.join("u-swap.sg1"), &torn).expect("write");
            let kind = assert_scry_matches_openability(
                d,
                "u-swap.sg1",
                &gold,
                &[],
                &format!("unlocked {mode} {tag}"),
            );
            if kind == "repairable" {
                saw_repairable = true;
            } else {
                saw_torn = true;
            }
        }

        ok(
            d,
            &[
                "seal",
                "--mode",
                mode,
                "-f",
                "--pass-file",
                "p",
                "-o",
                "w.sg1",
                "n.bin",
            ],
        );
        let healthy = std::fs::read(d.join("w.sg1")).expect("read");
        let pass = ["--pass-file", "p"];
        for &(block, tag) in &[(64 * 1024, "64k"), (4 * 1024, "4k")] {
            let mut torn = healthy.clone();
            swap_blocks(&mut torn, block);
            std::fs::write(d.join("w-swap.sg1"), &torn).expect("write");
            let kind = assert_scry_matches_openability(
                d,
                "w-swap.sg1",
                &gold,
                &pass,
                &format!("warded {mode} {tag}"),
            );
            if kind == "repairable" {
                saw_repairable = true;
            } else {
                saw_torn = true;
            }
        }
    }
    assert!(
        saw_repairable,
        "test fixture never produced a live < need, unseal-fails, mend-repairs case"
    );
    assert!(
        saw_torn,
        "test fixture never produced a live >= need torn case that still opens"
    );
}
