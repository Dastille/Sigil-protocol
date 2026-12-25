//! `sigil gather` pools Channel packets from several sources and fails over when
//! one source is missing, empty, unreadable, or filled with junk.
mod common;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn sigil(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .args(common::pass_via_file(args))
        .output()
        .expect("run sigil")
}

fn scratch(tag: &str) -> common::Scratch {
    common::scratch(&format!("cli-pool-{tag}"))
}

fn mark() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fountain-v1/mark.sg1")
}

fn rq(d: &Path) -> Vec<PathBuf> {
    let mut v: Vec<_> = fs::read_dir(d)
        .expect("ls")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("mana"))
        .collect();
    v.sort();
    v
}

fn rain(d: &Path, extra: &str) {
    let m = mark();
    let o = sigil(
        d,
        &[
            "deluge",
            m.to_str().expect("p"),
            "--channel",
            "--extra",
            extra,
            "-o",
            "rain",
        ],
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
}

fn copy_take(from: &Path, to: &Path, skip: usize, take: usize) {
    fs::create_dir_all(to).expect("mkdir");
    for p in rq(from).into_iter().skip(skip).take(take) {
        fs::copy(&p, to.join(p.file_name().expect("n"))).expect("cp");
    }
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn json_line(o: &Output) -> String {
    let s = String::from_utf8_lossy(&o.stdout);
    assert_eq!(s.lines().count(), 1, "stdout must be one JSON line: {s}");
    let line = s.lines().next().unwrap_or("").to_string();
    assert!(line.starts_with('{') && line.ends_with('}'), "{line}");
    line
}

/// Rain 8 packets (6 needed). Split into three folders of 3, 3 and 2.
fn three_partials(d: &Path) -> (PathBuf, PathBuf, PathBuf) {
    rain(d, "2");
    let rain_dir = d.join("rain");
    let a = d.join("a");
    let b = d.join("b");
    let c = d.join("c");
    copy_take(&rain_dir, &a, 0, 3);
    copy_take(&rain_dir, &b, 3, 3);
    copy_take(&rain_dir, &c, 6, 2);
    (a, b, c)
}

#[test]
fn single_input_gather_stays_the_same() {
    let d = scratch("single");
    rain(&d, "2");
    let o = sigil(&d, &["gather", "rain", "-o", "back.sg1"]);
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(
        fs::read(d.join("back.sg1")).expect("r"),
        fs::read(mark()).expect("r")
    );
    let human = String::from_utf8_lossy(&o.stdout);
    assert!(
        human.contains("gathered Sigil"),
        "single-input wording stays: {human}"
    );
}

#[test]
fn two_and_three_partial_sources_rebuild_the_original() {
    let d = scratch("partials");
    let (a, b, c) = three_partials(&d);
    // None of the three folders is enough on its own.
    for src in ["a", "b", "c"] {
        let o = sigil(&d, &["gather", src, "-o", &format!("{src}-alone.sg1")]);
        assert!(
            !o.status.success(),
            "{src} alone must be short: {}",
            text(&o)
        );
        assert!(!d.join(format!("{src}-alone.sg1")).exists());
    }
    let o = sigil(
        &d,
        &[
            "gather",
            a.to_str().unwrap(),
            b.to_str().unwrap(),
            "-o",
            "two.sg1",
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(
        fs::read(d.join("two.sg1")).expect("r"),
        fs::read(mark()).expect("r")
    );
    let o = sigil(
        &d,
        &[
            "gather",
            a.to_str().unwrap(),
            b.to_str().unwrap(),
            c.to_str().unwrap(),
            "-o",
            "three.sg1",
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(
        fs::read(d.join("three.sg1")).expect("r"),
        fs::read(mark()).expect("r")
    );
    let human = text(&o);
    assert!(
        human.contains("used") || human.contains("sources"),
        "pool summary names sources: {human}"
    );
}

#[test]
fn failover_skips_missing_empty_and_unreadable_first_source() {
    let d = scratch("fail");
    let (a, b, _c) = three_partials(&d);
    fs::create_dir_all(d.join("empty")).expect("mkdir");
    let unread = d.join("unread");
    fs::create_dir_all(&unread).expect("mkdir");
    copy_take(&d.join("rain"), &unread, 0, 3);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&unread, fs::Permissions::from_mode(0o000)).expect("chmod");
    }

    let o = sigil(
        &d,
        &[
            "gather",
            "no-such-source",
            a.to_str().unwrap(),
            b.to_str().unwrap(),
            "-o",
            "miss.sg1",
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(
        fs::read(d.join("miss.sg1")).expect("r"),
        fs::read(mark()).expect("r")
    );
    let human = text(&o);
    assert!(
        human.contains("no-such-source") || human.contains("skipped"),
        "skipped missing source is named: {human}"
    );

    let o = sigil(
        &d,
        &[
            "gather",
            "empty",
            a.to_str().unwrap(),
            b.to_str().unwrap(),
            "-o",
            "empty.sg1",
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(
        fs::read(d.join("empty.sg1")).expect("r"),
        fs::read(mark()).expect("r")
    );

    #[cfg(unix)]
    {
        let o = sigil(
            &d,
            &[
                "gather",
                unread.to_str().unwrap(),
                a.to_str().unwrap(),
                b.to_str().unwrap(),
                "-o",
                "unread.sg1",
            ],
        );
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&unread, fs::Permissions::from_mode(0o700));
        assert!(o.status.success(), "{}", text(&o));
        assert_eq!(
            fs::read(d.join("unread.sg1")).expect("r"),
            fs::read(mark()).expect("r")
        );
    }
}

#[test]
fn poisoned_source_does_not_block_honest_partials() {
    let d = scratch("poison");
    let (a, b, _c) = three_partials(&d);
    let poison = d.join("poison");
    fs::create_dir_all(&poison).expect("mkdir");
    fs::write(poison.join("junk.mana"), b"not a packet").expect("w");
    fs::write(poison.join("cut.mana"), b"SGFT").expect("w");
    // Foreign packets of another file.
    fs::write(d.join("other.bin"), vec![9u8; 4000]).expect("w");
    assert!(sigil(&d, &["seal", "other.bin", "-o", "other.sg1"])
        .status
        .success());
    assert!(sigil(&d, &["deluge", "other.sg1", "--channel", "-o", "of"])
        .status
        .success());
    for (i, p) in rq(&d.join("of")).iter().enumerate() {
        fs::copy(p, poison.join(format!("zz-foreign-{i}.mana"))).expect("cp");
    }
    // Damaged copy of a real packet (checksum fails) plus a truncated one.
    let victim = rq(&d.join("rain"))[0].clone();
    let damaged = poison.join("damaged.mana");
    fs::copy(&victim, &damaged).expect("cp");
    let mut body = fs::read(&damaged).expect("r");
    body[60] ^= 0xFF;
    fs::write(&damaged, body).expect("w");

    let o = sigil(
        &d,
        &[
            "gather",
            poison.to_str().unwrap(),
            a.to_str().unwrap(),
            b.to_str().unwrap(),
            "-o",
            "clean.sg1",
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(
        fs::read(d.join("clean.sg1")).expect("r"),
        fs::read(mark()).expect("r")
    );
}

#[test]
fn all_offline_or_still_short_fails_closed_report_and_partial() {
    let d = scratch("closed");
    let (a, _b, _c) = three_partials(&d);

    let o = sigil(
        &d,
        &["gather", "gone-a", "gone-b", "-o", "none.sg1", "--json"],
    );
    assert!(!o.status.success(), "{}", text(&o));
    assert!(!d.join("none.sg1").exists());
    let j = json_line(&o);
    assert!(j.contains("\"ok\":false"), "{j}");

    let o = sigil(
        &d,
        &["gather", a.to_str().unwrap(), "gone-b", "-o", "short.sg1"],
    );
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(!d.join("short.sg1").exists());

    let o = sigil(&d, &["gather", "--report", a.to_str().unwrap(), "gone-b"]);
    assert!(o.status.success(), "{}", text(&o));
    let line = String::from_utf8_lossy(&o.stdout);
    assert!(line.starts_with("SGNAK1 "), "{line}");
    // 3 packets kept, 6 needed: the report names the gap.
    assert!(line.contains("3/6") || line.contains("need"), "{line}");

    let o = sigil(
        &d,
        &[
            "gather",
            a.to_str().unwrap(),
            "gone-b",
            "-o",
            "p.sg1",
            "--partial",
        ],
    );
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(!d.join("p.sg1").exists());
    let receipt = fs::read_to_string(d.join("p.sg1.partial.json")).expect("receipt");
    assert!(receipt.contains("\"packets_accepted\":3"), "{receipt}");
    assert!(receipt.contains("\"packets_needed\":6"), "{receipt}");

    let o = sigil(
        &d,
        &[
            "gather",
            a.to_str().unwrap(),
            "gone-b",
            "-o",
            "j.sg1",
            "--partial",
            "--json",
        ],
    );
    assert_eq!(o.status.code(), Some(2));
    let j = json_line(&o);
    assert!(
        j.contains("\"ok\":false") && j.contains("\"packets_accepted\":3"),
        "{j}"
    );
    assert!(!d.join("j.sg1").exists());
}

#[test]
fn sources_file_bom_comments_blanks_missing_and_duplicates() {
    let d = scratch("list");
    let (a, b, c) = three_partials(&d);
    let mut list = Vec::from(&b"\xef\xbb\xbf"[..]);
    list.extend_from_slice(b"# pool list\n\n");
    list.extend_from_slice(a.to_str().unwrap().as_bytes());
    list.extend_from_slice(b"\n  \n# skip\n");
    list.extend_from_slice(b.to_str().unwrap().as_bytes());
    list.extend_from_slice(b"\n");
    list.extend_from_slice(a.to_str().unwrap().as_bytes()); // duplicate
    list.extend_from_slice(b"\nmissing-from-list\n");
    list.extend_from_slice(c.to_str().unwrap().as_bytes());
    list.extend_from_slice(b"\n");
    fs::write(d.join("sources.txt"), list).expect("w");

    let o = sigil(
        &d,
        &[
            "gather",
            a.to_str().unwrap(),
            "--sources",
            "sources.txt",
            "-o",
            "from-list.sg1",
            "--json",
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(
        fs::read(d.join("from-list.sg1")).expect("r"),
        fs::read(mark()).expect("r")
    );
    let j = json_line(&o);
    assert!(j.contains("\"ok\":true"), "{j}");
    assert!(
        j.contains("sources") || j.contains("used"),
        "json names the pool: {j}"
    );
}

#[test]
fn json_success_is_one_line_and_names_sources() {
    let d = scratch("json");
    let (a, b, _c) = three_partials(&d);
    let o = sigil(
        &d,
        &[
            "gather",
            a.to_str().unwrap(),
            b.to_str().unwrap(),
            "-o",
            "j.sg1",
            "--json",
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    let j = json_line(&o);
    assert!(
        j.contains("\"ok\":true") && j.contains("\"cmd\":\"gather\""),
        "{j}"
    );
}

#[test]
fn piece_folders_pool_across_sources() {
    let d = scratch("pieces");
    fs::write(d.join("f.bin"), vec![3u8; 8000]).expect("w");
    assert!(sigil(&d, &["seal", "f.bin", "-o", "f.sg1"])
        .status
        .success());
    assert!(sigil(&d, &["scatter", "f.sg1", "-o", "pcs"])
        .status
        .success());
    let pcs: Vec<_> = fs::read_dir(d.join("pcs"))
        .expect("ls")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("sgp"))
        .collect();
    assert!(pcs.len() >= 4, "{}", pcs.len());
    fs::create_dir_all(d.join("p1")).expect("mkdir");
    fs::create_dir_all(d.join("p2")).expect("mkdir");
    let mid = pcs.len() / 2;
    for p in pcs.iter().take(mid) {
        fs::copy(p, d.join("p1").join(p.file_name().unwrap())).expect("cp");
    }
    for p in pcs.iter().skip(mid) {
        fs::copy(p, d.join("p2").join(p.file_name().unwrap())).expect("cp");
    }
    let o = sigil(&d, &["gather", "p1", "-o", "half.sg1"]);
    // A half folder may or may not rebuild depending on k; pooling both must.
    let _ = o;
    let o = sigil(&d, &["gather", "p1", "p2", "-o", "both.sg1"]);
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(
        fs::read(d.join("both.sg1")).expect("r"),
        fs::read(d.join("f.sg1")).expect("r")
    );
}
