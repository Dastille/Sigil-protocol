//! CLI: `sigil mend --bad-map MAPFILE` (a GNU ddrescue mapfile). A good map is used, a wrong or
//! hostile one is refused before anything is written, and kinds it does not cover are refused.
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

fn data(n: usize) -> Vec<u8> {
    let mut x = 0x2545_f491_u32;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

#[test]
fn good_map_mends_and_bad_maps_write_nothing() {
    let s = common::scratch("bad-map");
    let d = s.path();
    let orig = data(300_000);
    fs::write(d.join("f.bin"), &orig).unwrap();
    let o = sigil(d, &["seal", "--mode", "reflection", "-o", "f.sg1", "f.bin"]);
    assert!(o.status.success(), "{}", text(&o));
    let mut torn = fs::read(d.join("f.sg1")).unwrap();
    let len = torn.len();
    let (a, l) = (len / 2 / 512 * 512, 4096usize);
    torn[a..a + l].fill(0);
    fs::write(d.join("torn.sg1"), &torn).unwrap();
    fs::write(
        d.join("good.map"),
        format!(
            "# Mapfile. Created by GNU ddrescue version 1.27\n0x{a:x} +  1\n0x0 0x{a:x} +\n0x{a:x} 0x{l:x} -\n0x{:x} 0x{:x} +\n",
            a + l,
            len - a - l
        ),
    )
    .unwrap();
    let o = sigil(
        d,
        &["mend", "--bad-map", "good.map", "-o", "m.sg1", "torn.sg1"],
    );
    let t = text(&o);
    assert!(o.status.success(), "{t}");
    assert!(t.contains("bad-sector map: 4.0 KiB not read"), "{t}");
    let o = sigil(d, &["unseal", "-o", "back.bin", "m.sg1"]);
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(fs::read(d.join("back.bin")).unwrap(), orig);

    let hostile = [
        (
            "past.map",
            format!("0 +\n0 {} -\n", len + 512),
            "past the end",
        ),
        (
            "order.map",
            "0 +\n4096 512 -\n0 512 -\n".to_string(),
            "out of order",
        ),
        ("junk.map", "not a map\n".to_string(), "status line"),
        ("status.map", "0 +\n0 512 Q\n".to_string(), "unknown status"),
    ];
    for (name, body, want) in hostile {
        fs::write(d.join(name), body).unwrap();
        let out = format!("{name}.sg1");
        let o = sigil(d, &["mend", "--bad-map", name, "-o", &out, "torn.sg1"]);
        let t = text(&o);
        assert!(!o.status.success(), "{name}: {t}");
        assert!(
            t.contains(want) && t.contains("nothing was written"),
            "{name}: {t}"
        );
        assert!(!d.join(&out).exists(), "{name}: output written");
    }
    // A missing map file is refused by name.
    let o = sigil(
        d,
        &["mend", "--bad-map", "nope.map", "-o", "x.sg1", "torn.sg1"],
    );
    assert!(!o.status.success());
    assert!(text(&o).contains("nope.map"), "{}", text(&o));
    // Several copies, --scan and --hard-only do not combine with a map.
    for extra in [&["f.sg1"][..], &["--scan"][..], &["--hard-only"][..]] {
        let mut args = vec!["mend", "--bad-map", "good.map", "torn.sg1"];
        args.extend_from_slice(extra);
        assert!(!sigil(d, &args).status.success(), "{extra:?}");
    }
}

#[test]
fn large_file_pack_mends_with_map_and_tome_is_refused() {
    let s = common::scratch("bad-map-pack");
    let d = s.path();
    // Over 4 MiB: sealed as a large-file pack (a row of parts at their own offsets).
    let orig = data(6_000_000);
    fs::write(d.join("big.bin"), &orig).unwrap();
    let o = sigil(
        d,
        &[
            "seal",
            "--mode",
            "reflection",
            "--standard-repair",
            "-o",
            "big.sg1",
            "big.bin",
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    let mut torn = fs::read(d.join("big.sg1")).unwrap();
    assert_eq!(&torn[..4], b"SGWK", "expected a large-file pack");
    let len = torn.len();
    let (a, l) = (len * 3 / 4 / 512 * 512, 8192usize);
    torn[a..a + l].fill(0);
    fs::write(d.join("torn.sg1"), &torn).unwrap();
    fs::write(
        d.join("big.map"),
        format!(
            "0x0 +\n0x0 0x{a:x} +\n0x{a:x} 0x{l:x} -\n0x{:x} 0x{:x} +\n",
            a + l,
            len - a - l
        ),
    )
    .unwrap();
    let o = sigil(
        d,
        &["mend", "--bad-map", "big.map", "-o", "m.sg1", "torn.sg1"],
    );
    assert!(o.status.success(), "{}", text(&o));
    let o = sigil(d, &["unseal", "-o", "back.bin", "m.sg1"]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(fs::read(d.join("back.bin")).unwrap() == orig);

    // A Tome is refused before anything is written.
    fs::create_dir(d.join("dir")).unwrap();
    fs::write(d.join("dir/a.txt"), b"hello").unwrap();
    let o = sigil(d, &["seal", "-o", "t.sg1", "dir"]);
    assert!(o.status.success(), "{}", text(&o));
    let tl = fs::metadata(d.join("t.sg1")).unwrap().len();
    fs::write(d.join("t.map"), format!("0 +\n0 {tl} +\n")).unwrap();
    let o = sigil(d, &["mend", "--bad-map", "t.map", "-o", "tm.sg1", "t.sg1"]);
    let t = text(&o);
    assert!(!o.status.success(), "{t}");
    assert!(
        t.contains("not a Tome") && t.contains("Nothing was written"),
        "{t}"
    );
    assert!(!d.join("tm.sg1").exists());
}
