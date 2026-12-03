//! `deluge --channel`: random RaptorQ symbol IDs by default, `--sequential` for the
//! old order, version-1 mana still gather, `.rq` files are not read, damaged/stray packet files are
//! skipped, and a short folder says how many more packets are needed.
mod common;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn sigil(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .args(common::pass_via_file(args))
        .output()
        .expect("run sigil")
}

fn ok(dir: &Path, args: &[&str]) -> (String, String) {
    let o = sigil(dir, args);
    let (a, b) = (
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    );
    assert!(o.status.success(), "{args:?}: {a}{b}");
    (a, b)
}

fn scratch(tag: &str) -> common::Scratch {
    let d = common::scratch(&format!("cli-ft-{tag}"));
    d
}

fn fx() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fountain-v1")
}

fn rq(d: &Path) -> Vec<PathBuf> {
    let mut v: Vec<_> = std::fs::read_dir(d)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("mana"))
        .collect();
    v.sort();
    v
}

#[test]
fn old_v1_packets_still_gather() {
    let d = scratch("v1");
    let rain = fx().join("mana");
    ok(&d, &["gather", "-o", "back.sg1", rain.to_str().unwrap()]);
    assert_eq!(
        std::fs::read(d.join("back.sg1")).unwrap(),
        std::fs::read(fx().join("mark.sg1")).unwrap()
    );
    ok(&d, &["unseal", "-o", "plain.bin", "back.sg1"]);
    assert_eq!(
        std::fs::read(d.join("plain.bin")).unwrap(),
        std::fs::read(fx().join("plain.bin")).unwrap()
    );
    // Old and new packets of the same file pool together.
    let mix = d.join("mix");
    std::fs::create_dir_all(&mix).unwrap();
    for p in rq(&rain).iter().take(3) {
        std::fs::copy(p, mix.join(p.file_name().unwrap())).unwrap();
    }
    let mark = fx().join("mark.sg1");
    ok(
        &d,
        &[
            "deluge",
            mark.to_str().unwrap(),
            "--channel",
            "--extra",
            "0",
            "-o",
            "new",
        ],
    );
    for p in rq(&d.join("new")).iter().take(5) {
        std::fs::copy(p, mix.join(p.file_name().unwrap())).unwrap();
    }
    ok(&d, &["gather", "-o", "mixed.sg1", "mix"]);
    assert_eq!(
        std::fs::read(d.join("mixed.sg1")).unwrap(),
        std::fs::read(&mark).unwrap()
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn default_is_random_sequential_is_old_order_and_short_folders_say_how_many() {
    let d = scratch("cli");
    let mark = fx().join("mark.sg1");
    let m = mark.to_str().unwrap();
    let (o, _) = ok(&d, &["deluge", m, "--channel", "--extra", "2", "-o", "r"]);
    assert!(o.contains("random symbol IDs"), "{o}");
    let names: Vec<String> = rq(&d.join("r"))
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names.len(), 8);
    assert!(
        names.iter().all(|n| n.starts_with("mana-000-")),
        "{names:?}"
    );
    let (o, _) = ok(
        &d,
        &[
            "deluge",
            m,
            "--channel",
            "--sequential",
            "--extra",
            "2",
            "-o",
            "s",
        ],
    );
    assert!(o.contains("sequential"), "{o}");
    assert!(d.join("s/mana-00000.mana").is_file() && d.join("s/mana-00007.mana").is_file());
    // --sequential without --channel is refused.
    assert!(!sigil(&d, &["deluge", m, "--sequential", "-o", "x"])
        .status
        .success());

    // Short: keep 4 of the 6 needed.
    let short = d.join("short");
    std::fs::create_dir_all(&short).unwrap();
    for p in rq(&d.join("r")).iter().take(4) {
        std::fs::copy(p, short.join(p.file_name().unwrap())).unwrap();
    }
    std::fs::write(short.join("notes.mana"), b"not a packet").unwrap();
    let o = sigil(&d, &["gather", "-o", "no.sg1", "short"]);
    assert!(!o.status.success());
    let e = String::from_utf8_lossy(&o.stderr);
    assert!(e.contains("have 4 of 6 needed, need 2 more"), "{e}");
    assert!(e.contains("skipped packet files: 1 damaged"), "{e}");
    assert!(!d.join("no.sg1").exists());
    // Topped up from the other (sequential) sender: rebuilds, and names the skipped file.
    for p in rq(&d.join("s")).iter().take(4) {
        std::fs::copy(p, short.join(p.file_name().unwrap())).unwrap();
    }
    let (_, e) = ok(&d, &["gather", "-o", "yes.sg1", "short"]);
    assert!(e.contains("notes.mana"), "{e}");
    assert_eq!(
        std::fs::read(d.join("yes.sg1")).unwrap(),
        std::fs::read(&mark).unwrap()
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn extra_is_a_target_top_up_not_an_increment() {
    let d = scratch("topup");
    let mark = fx().join("mark.sg1");
    let m = mark.to_str().unwrap();
    // mark.sg1 has 6 source symbols: --extra 2 = 8 packets.
    let (o, _) = ok(&d, &["deluge", m, "--channel", "--extra", "2", "-o", "r"]);
    assert!(o.contains("channel 8 mana"), "{o}");
    assert!(
        !o.contains("topped up") && !o.contains("nothing written"),
        "{o}"
    );
    let (o, _) = ok(&d, &["deluge", m, "--channel", "--extra", "5", "-o", "r"]);
    assert!(o.contains("channel 11 mana"), "{o}");
    assert!(o.contains("kept 8 already there, wrote 3 new"), "{o}");
    assert_eq!(rq(&d.join("r")).len(), 11);
    let (o, _) = ok(&d, &["deluge", m, "--channel", "--extra", "5", "-o", "r"]);
    assert!(o.contains("nothing written"), "{o}");
    assert_eq!(rq(&d.join("r")).len(), 11);
    // Old v1 packets of the same file count toward the target too.
    let v1 = d.join("v1");
    std::fs::create_dir_all(&v1).unwrap();
    for p in rq(&fx().join("mana")) {
        std::fs::copy(&p, v1.join(p.file_name().unwrap())).unwrap();
    }
    std::fs::write(v1.join("junk.mana"), b"not a packet").unwrap();
    let (o, e) = ok(&d, &["deluge", m, "--channel", "--extra", "2", "-o", "v1"]);
    assert!(o.contains("nothing written"), "{o}");
    assert!(e.contains("not counted") && e.contains("junk.mana"), "{e}");
    ok(&d, &["gather", "-o", "back.sg1", "r"]);
    assert_eq!(
        std::fs::read(d.join("back.sg1")).unwrap(),
        std::fs::read(&mark).unwrap()
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn loss_picks_the_packet_count_and_bad_values_are_refused() {
    let d = scratch("loss");
    // 82 source symbols of 16 KiB (one source block), deterministic bytes.
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let data: Vec<u8> = (0..1_336_608)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect();
    std::fs::write(d.join("f.bin"), &data).unwrap();
    // K=82 at 10% loss, target 1e-4: 23 extra (exact-rational reference in fountain_loss).
    let (out, _) = ok(
        &d,
        &["deluge", "f.bin", "-o", "r", "--channel", "--loss", "10%"],
    );
    assert!(out.contains("23 extra packets per block"), "{out}");
    assert_eq!(rq(&d.join("r")).len(), 105);
    let (out, _) = ok(
        &d,
        &[
            "deluge",
            "f.bin",
            "-o",
            "s",
            "--channel",
            "--sequential",
            "--loss",
            "0.1",
        ],
    );
    assert!(out.contains("measured, not guaranteed"), "{out}");
    assert_eq!(rq(&d.join("s")).len(), 105);
    // Ten packets lost (under 10%): rebuilds the exact bytes.
    let files = rq(&d.join("r"));
    for f in files.iter().step_by(10) {
        std::fs::remove_file(f).unwrap();
    }
    ok(&d, &["gather", "r", "-o", "back.bin"]);
    assert_eq!(std::fs::read(d.join("back.bin")).unwrap(), data);
    // Fewer than K left: refuses and writes nothing.
    for f in rq(&d.join("r")).iter().skip(81) {
        std::fs::remove_file(f).unwrap();
    }
    let o = sigil(&d, &["gather", "r", "-o", "short.bin"]);
    assert!(!o.status.success());
    assert!(!d.join("short.bin").exists());
    // Refused: no --channel, with --extra, a bare 10, 100%, negative, junk.
    for args in [
        &["deluge", "f.bin", "-o", "x", "--loss", "0.1"][..],
        &[
            "deluge",
            "f.bin",
            "-o",
            "x",
            "--channel",
            "--loss",
            "0.1",
            "--extra",
            "5",
        ],
        &["deluge", "f.bin", "-o", "x", "--channel", "--loss", "10"],
        &["deluge", "f.bin", "-o", "x", "--channel", "--loss", "100%"],
        &["deluge", "f.bin", "-o", "x", "--channel", "--loss", "-0.1"],
        &["deluge", "f.bin", "-o", "x", "--channel", "--loss", "nan"],
    ] {
        let o = sigil(&d, args);
        assert!(!o.status.success(), "{args:?} should be refused");
        assert!(!d.join("x").exists(), "{args:?} wrote packets");
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// `gather --report` prints one short line; `deluge --channel --answer` sends exactly
/// what it lists, and a report for another file is refused with nothing written.
#[test]
fn gather_report_then_deluge_answer_fills_the_gap() {
    let dir = common::scratch("cli-nak");
    std::fs::create_dir_all(dir.join("rx")).unwrap();
    let mut x = 0x2545_f491_4f6c_dd1du64;
    let data: Vec<u8> = (0..150_000u32)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect();
    std::fs::write(dir.join("in.bin"), &data).unwrap();
    let run = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_sigil"))
            .current_dir(&dir)
            .args(args)
            .output()
            .unwrap()
    };
    assert!(run(&["inscribe", "-o", "a.sg1", "in.bin"]).status.success());
    assert!(
        run(&["deluge", "--channel", "--extra", "0", "-o", "tx", "a.sg1"])
            .status
            .success()
    );
    let mut pkts: Vec<_> = std::fs::read_dir(dir.join("tx"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .collect();
    pkts.sort();
    for p in pkts.iter().take(3) {
        std::fs::copy(p, dir.join("rx").join(p.file_name().unwrap())).unwrap();
    }
    let rep = run(&["gather", "--report", "rx"]);
    assert!(
        rep.status.success(),
        "{}",
        String::from_utf8_lossy(&rep.stderr)
    );
    let line = String::from_utf8(rep.stdout).unwrap().trim().to_string();
    assert!(line.starts_with("SGNAK1 ") && line.len() <= 1024, "{line}");
    assert!(pkts.len() > 3, "{} packets", pkts.len());
    let missing = pkts.len() - 3;
    assert!(run(&[
        "deluge",
        "--channel",
        "--answer",
        &line,
        "-o",
        "rx",
        "a.sg1"
    ])
    .status
    .success());
    let n = std::fs::read_dir(dir.join("rx")).unwrap().count();
    assert_eq!(n, 3 + missing);
    std::fs::write(dir.join("b.bin"), b"some other file entirely").unwrap();
    assert!(run(&["inscribe", "-o", "b.sg1", "b.bin"]).status.success());
    assert!(!run(&[
        "deluge",
        "--channel",
        "--answer",
        &line,
        "-o",
        "rx2",
        "b.sg1"
    ])
    .status
    .success());
    assert!(!dir.join("rx2").exists() || std::fs::read_dir(dir.join("rx2")).unwrap().count() == 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rq_files_are_not_read_and_fountain_is_an_alias_of_channel() {
    let d = scratch("rqgone");
    // The same packet bytes under the retired .rq name are not Channel mana.
    let old = d.join("old");
    std::fs::create_dir_all(&old).unwrap();
    for p in std::fs::read_dir(fx().join("mana")).unwrap().flatten() {
        let n = p.file_name().to_string_lossy().replace(".mana", ".rq");
        std::fs::copy(p.path(), old.join(n)).unwrap();
    }
    let o = sigil(&d, &["gather", "-o", "no.sg1", "old"]);
    assert!(!o.status.success());
    assert!(!d.join("no.sg1").exists());
    // --fountain still works and writes .mana, like --channel.
    let mark = fx().join("mark.sg1");
    let m = mark.to_str().unwrap();
    let (o, _) = ok(&d, &["deluge", m, "--fountain", "--extra", "2", "-o", "f"]);
    assert!(o.contains("channel 8 mana"), "{o}");
    assert_eq!(rq(&d.join("f")).len(), 8);
    ok(&d, &["gather", "-o", "back.sg1", "f"]);
    assert_eq!(
        std::fs::read(d.join("back.sg1")).unwrap(),
        std::fs::read(&mark).unwrap()
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// `--from`, `--only-rain` and `--watch` steer the numbered-piece rain only. With
/// `--channel` they used to be silently ignored; now they are refused before anything
/// is written, and the same flags without `--channel` still work.
#[test]
fn piece_rain_flags_are_refused_with_channel_not_ignored() {
    let d = scratch("refuse");
    let mark = fx().join("mark.sg1");
    let m = mark.to_str().unwrap();
    for (flags, name) in [
        (&["--from", "40"][..], "--from"),
        (&["--only-rain"][..], "--only-rain"),
        (&["--watch"][..], "--watch"),
    ] {
        for ch in ["--channel", "--fountain"] {
            let mut args = vec!["deluge", m, ch, "-o", "r"];
            args.extend_from_slice(flags);
            let o = sigil(&d, &args);
            let e = String::from_utf8_lossy(&o.stderr);
            assert!(!o.status.success(), "{args:?} should be refused");
            assert!(e.contains(name) && e.contains("cannot be used with"), "{e}");
            assert!(!d.join("r").exists(), "{args:?} wrote output");
        }
    }
    // Without --channel, --from still works (numbered pieces from part 40).
    ok(
        &d,
        &["deluge", m, "--from", "40", "--extra", "2", "-o", "p"],
    );
    assert!(std::fs::read_dir(d.join("p")).unwrap().count() > 0);
    let _ = std::fs::remove_dir_all(&d);
}

/// A Channel folder that holds complete mana for two different files must not
/// silently gather one of them (exit 0). Incomplete stray packets of a second
/// file are still skipped, as before.
#[test]
fn complete_mana_from_two_files_is_refused_and_writes_nothing() {
    let d = scratch("twofiles");
    // Incompressible and large enough that one packet is not a complete second file.
    fn noise(n: usize, seed: u64) -> Vec<u8> {
        let mut x = seed;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }
    std::fs::write(d.join("a.bin"), noise(80_000, 0x9e37_79b9_7f4a_7c15)).unwrap();
    std::fs::write(d.join("b.bin"), noise(90_000, 0x2545_f491_4f6c_dd1d)).unwrap();
    ok(&d, &["inscribe", "-o", "a.sg1", "a.bin"]);
    ok(&d, &["inscribe", "-o", "b.sg1", "b.bin"]);
    ok(
        &d,
        &["deluge", "a.sg1", "--channel", "--extra", "2", "-o", "ra"],
    );
    ok(
        &d,
        &["deluge", "b.sg1", "--channel", "--extra", "2", "-o", "rb"],
    );
    let mix = d.join("mix");
    std::fs::create_dir_all(&mix).unwrap();
    for (pref, src) in [("a", "ra"), ("b", "rb")] {
        for p in rq(&d.join(src)) {
            let name = format!("{pref}-{}", p.file_name().unwrap().to_string_lossy());
            std::fs::copy(&p, mix.join(name)).unwrap();
        }
    }

    let o = sigil(&d, &["gather", "-o", "out.sg1", "mix"]);
    let (out, err) = (
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    );
    assert_eq!(o.status.code(), Some(2), "stdout={out} stderr={err}");
    assert!(
        err.contains("complete Channel mana for more than one file"),
        "{out}{err}"
    );
    assert!(err.contains("nothing was written"), "{err}");
    assert!(!d.join("out.sg1").exists(), "gather wrote a file");

    let o = sigil(&d, &["gather", "--report", "mix"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(2), "{err}");
    assert!(
        err.contains("complete Channel mana for more than one file"),
        "{err}"
    );

    let o = sigil(&d, &["gather", "--partial", "-o", "part.sg1", "mix"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(!d.join("part.sg1").exists());

    let o = sigil(&d, &["gather", "--watch", "-o", "w.sg1", "mix"]);
    let (out, err) = (
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    );
    assert_eq!(o.status.code(), Some(2), "{out}{err}");
    assert!(
        !out.contains("watching") && !err.contains("watching"),
        "watch announced itself before refusing: {out}{err}"
    );
    assert!(!d.join("w.sg1").exists(), "watch wrote a file");

    // One complete file plus a stray packet of another: still rebuilds, names the stray.
    let one = d.join("one");
    std::fs::create_dir_all(&one).unwrap();
    for p in rq(&d.join("ra")) {
        std::fs::copy(&p, one.join(p.file_name().unwrap())).unwrap();
    }
    let stray = &rq(&d.join("rb"))[0];
    std::fs::copy(stray, one.join("zz-stray.mana")).unwrap();
    assert!(
        rq(&d.join("rb")).len() > 2,
        "second file must need more than one packet, got {}",
        rq(&d.join("rb")).len()
    );
    let (_, e) = ok(&d, &["gather", "-o", "only-a.sg1", "one"]);
    assert!(e.contains("belongs to another file"), "{e}");
    assert_eq!(
        std::fs::read(d.join("only-a.sg1")).unwrap(),
        std::fs::read(d.join("a.sg1")).unwrap()
    );

    let _ = std::fs::remove_dir_all(&d);
}
