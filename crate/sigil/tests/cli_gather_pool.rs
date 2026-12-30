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
    rain_with(d, extra, false);
}

/// Rain with sequential symbol IDs: the first K packets are the source symbols,
/// so exactly K packets always decode. Random symbol IDs sometimes do not decode
/// from exactly K packets. Other tests keep using random IDs through `rain`.
fn rain_sequential(d: &Path, extra: &str) {
    rain_with(d, extra, true);
}

fn rain_with(d: &Path, extra: &str, sequential: bool) {
    let m = mark();
    let m = m.to_str().expect("p");
    let mut args = vec!["deluge", m, "--channel"];
    if sequential {
        args.push("--sequential");
    }
    args.extend_from_slice(&["--extra", extra, "-o", "rain"]);
    let o = sigil(d, &args);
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

/// Rain 8 sequential packets (6 needed). Split into three folders of 3, 3 and 2.
/// Folders `a` and `b` together hold exactly the 6 source symbols.
fn three_partials(d: &Path) -> (PathBuf, PathBuf, PathBuf) {
    rain_sequential(d, "2");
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
    // One stray packet of another file. A *complete* set of another file's packets
    // makes the pool ambiguous, and pooled gather refuses it (see
    // `pooled_gather_refuses_when_another_file_is_complete_and_honest_packets_do_not_decode`).
    copy_one_foreign_packet(&d, &poison);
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

/// Rewrite one packet's symbol and recompute its (unkeyed) checksum.
fn forge(p: &Path) {
    forge_variant(p, 0);
}

/// Same as [`forge`], but each `salt` yields a distinct forged payload.
fn forge_variant(p: &Path, salt: u8) {
    let b = fs::read(p).expect("r");
    let end = b.len() - 32;
    let mut body = b[..end].to_vec();
    body[60] ^= 0xFF;
    if body.len() > 61 {
        body[61] ^= salt.wrapping_add(1);
    }
    body.extend_from_slice(&sigil::sha256(&body));
    fs::write(p, body).expect("w");
}

fn fixture_sha() -> [u8; 32] {
    sigil::sha256(&fs::read(mark()).expect("r"))
}

fn rebuilt_matches(d: &Path, name: &str) {
    let got = fs::read(d.join(name)).expect("rebuilt");
    assert_eq!(sigil::sha256(&got), fixture_sha());
    assert_eq!(got, fs::read(mark()).expect("r"));
}

fn have_of_needed(s: &str) -> Option<(u32, u32)> {
    let rest = s.split("have ").nth(1)?;
    let (have, rest) = rest.split_once(" of ")?;
    let needed = rest.split_whitespace().next()?;
    Some((have.parse().ok()?, needed.parse().ok()?))
}

fn report_have_needed(line: &str) -> Option<(u32, u32)> {
    let part = line.split_whitespace().nth(3)?;
    let (h, n) = part.split_once('/')?;
    Some((h.parse().ok()?, n.parse().ok()?))
}

fn json_usize(j: &str, key: &str) -> usize {
    let pat = format!("\"{key}\":");
    let rest = j.split(&pat).nth(1).unwrap_or("");
    rest.chars()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .parse()
        .unwrap_or(usize::MAX)
}

/// mixedpoison holds honest partial `a` plus forged copies of those packets named
/// `000-*` so they sort first. Pooling with honest `b` must still rebuild.
#[test]
fn forged_duplicates_named_first_do_not_hide_honest_packets() {
    let d = scratch("mixedpoison");
    let (a, b, _c) = three_partials(&d);
    let mixed = d.join("mixedpoison");
    fs::create_dir_all(&mixed).expect("mkdir");
    for p in rq(&a) {
        fs::copy(&p, mixed.join(p.file_name().unwrap())).expect("cp");
    }
    for (i, p) in rq(&a).iter().enumerate() {
        let forged = mixed.join(format!("000-{i}.mana"));
        fs::copy(p, &forged).expect("cp");
        forge(&forged);
    }

    let o = sigil(
        &d,
        &[
            "gather",
            mixed.to_str().unwrap(),
            b.to_str().unwrap(),
            "-o",
            "mixed.sg1",
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    rebuilt_matches(&d, "mixed.sg1");

    let o = sigil(
        &d,
        &[
            "gather",
            "--report",
            mixed.to_str().unwrap(),
            b.to_str().unwrap(),
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    let line = String::from_utf8_lossy(&o.stdout);
    assert!(line.starts_with("SGNAK1 "), "{line}");
    // After a verified rebuild the report may say 6/6; it must not claim that
    // while the counted symbols are unverified.
    if let Some((have, needed)) = report_have_needed(line.trim()) {
        if have == needed {
            rebuilt_matches(&d, "mixed.sg1");
        }
    }
}

/// Two folders of forged copies plus honest `a` and `b` must rebuild.
#[test]
fn two_forged_folders_plus_honest_partials_rebuild() {
    let d = scratch("twoforge");
    let (a, b, _c) = three_partials(&d);
    let fa = d.join("forge-a");
    let fb = d.join("forge-b");
    fs::create_dir_all(&fa).expect("mkdir");
    fs::create_dir_all(&fb).expect("mkdir");
    for (i, p) in rq(&a).iter().enumerate() {
        let dst = fa.join(format!("000-{i}.mana"));
        fs::copy(p, &dst).expect("cp");
        forge(&dst);
    }
    for (i, p) in rq(&b).iter().enumerate() {
        let dst = fb.join(format!("000-{i}.mana"));
        fs::copy(p, &dst).expect("cp");
        forge(&dst);
    }

    let o = sigil(
        &d,
        &[
            "gather",
            fa.to_str().unwrap(),
            fb.to_str().unwrap(),
            a.to_str().unwrap(),
            b.to_str().unwrap(),
            "-o",
            "twoforge.sg1",
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    rebuilt_matches(&d, "twoforge.sg1");
}

/// A complete set of forged packets must not make --report / --partial claim 6/6
/// or 0 more needed.
#[test]
fn report_and_partial_do_not_claim_complete_when_object_check_fails() {
    let d = scratch("forged-complete");
    rain(&d, "2");
    let forged = d.join("forged");
    fs::create_dir_all(&forged).expect("mkdir");
    for (i, p) in rq(&d.join("rain")).iter().take(6).enumerate() {
        let dst = forged.join(format!("p-{i}.mana"));
        fs::copy(p, &dst).expect("cp");
        forge(&dst);
    }
    let empty = d.join("empty-b");
    fs::create_dir_all(&empty).expect("mkdir");

    let o = sigil(
        &d,
        &[
            "gather",
            forged.to_str().unwrap(),
            empty.to_str().unwrap(),
            "-o",
            "bad.sg1",
        ],
    );
    assert!(!o.status.success(), "{}", text(&o));
    assert!(!d.join("bad.sg1").exists());

    let o = sigil(
        &d,
        &[
            "gather",
            "--report",
            forged.to_str().unwrap(),
            empty.to_str().unwrap(),
        ],
    );
    let line = String::from_utf8_lossy(&o.stdout);
    if o.status.success() {
        let (have, needed) = report_have_needed(line.trim()).expect(&line);
        assert!(
            have < needed,
            "unverified forged symbols must not report {have}/{needed}: {line}"
        );
    }

    let o = sigil(
        &d,
        &[
            "gather",
            forged.to_str().unwrap(),
            empty.to_str().unwrap(),
            "-o",
            "badp.sg1",
            "--partial",
        ],
    );
    assert!(!o.status.success(), "{}", text(&o));
    let receipt = fs::read_to_string(d.join("badp.sg1.partial.json")).expect("receipt");
    assert!(
        !receipt.contains("\"packets_more\":0")
            || receipt.contains("\"packets_verified\":false")
            || receipt.contains("unverified")
            || receipt.contains("failed"),
        "partial must not claim 0 more needed for unverified symbols: {receipt}"
    );
}

/// Short-pool stderr, --report and --partial must name the same full-pool count.
#[test]
fn short_pool_stderr_report_and_partial_agree_on_counts() {
    let d = scratch("short-agree");
    let (a, _b, c) = three_partials(&d);

    let o = sigil(
        &d,
        &["gather", a.to_str().unwrap(), "gone-b", "-o", "short.sg1"],
    );
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    let err = text(&o);
    let (have, needed) = have_of_needed(&err).expect(&err);
    assert_eq!((have, needed), (3, 6), "{err}");

    let o = sigil(&d, &["gather", "--report", a.to_str().unwrap(), "gone-b"]);
    assert!(o.status.success(), "{}", text(&o));
    let line = String::from_utf8_lossy(&o.stdout);
    assert_eq!(report_have_needed(line.trim()), Some((3, 6)), "{line}");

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
    let receipt = fs::read_to_string(d.join("p.sg1.partial.json")).expect("receipt");
    assert!(receipt.contains("\"packets_accepted\":3"), "{receipt}");
    assert!(receipt.contains("\"packets_needed\":6"), "{receipt}");

    let o = sigil(
        &d,
        &[
            "gather",
            a.to_str().unwrap(),
            c.to_str().unwrap(),
            "-o",
            "ac.sg1",
        ],
    );
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    let err = text(&o);
    let (have, needed) = have_of_needed(&err).expect(&err);
    assert_eq!((have, needed), (5, 6), "{err}");

    let o = sigil(
        &d,
        &[
            "gather",
            "--report",
            a.to_str().unwrap(),
            c.to_str().unwrap(),
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    let line = String::from_utf8_lossy(&o.stdout);
    assert_eq!(report_have_needed(line.trim()), Some((5, 6)), "{line}");

    let o = sigil(
        &d,
        &[
            "gather",
            a.to_str().unwrap(),
            c.to_str().unwrap(),
            "-o",
            "acp.sg1",
            "--partial",
        ],
    );
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    let receipt = fs::read_to_string(d.join("acp.sg1.partial.json")).expect("receipt");
    assert!(receipt.contains("\"packets_accepted\":5"), "{receipt}");
}

/// Put one packet of another, larger file into `poison`. One packet is not enough
/// for that file, so it is a stray and does not make the pool ambiguous.
fn copy_one_foreign_packet(d: &Path, poison: &Path) {
    // Incompressible bytes, so the other file needs more than one packet.
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let noise: Vec<u8> = (0..80_000)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect();
    fs::write(d.join("other.bin"), noise).expect("w");
    assert!(sigil(d, &["seal", "other.bin", "-o", "other.sg1"])
        .status
        .success());
    assert!(sigil(d, &["deluge", "other.sg1", "--channel", "-o", "of"])
        .status
        .success());
    let foreign = rq(&d.join("of"));
    assert!(
        foreign.len() > 2,
        "the other file must need more than one packet, got {}",
        foreign.len()
    );
    fs::copy(&foreign[0], poison.join("zz-foreign-0.mana")).expect("cp");
}

fn poison_folder(d: &Path) -> PathBuf {
    let poison = d.join("poison");
    fs::create_dir_all(&poison).expect("mkdir");
    fs::write(poison.join("junk.mana"), b"not a packet").expect("w");
    copy_one_foreign_packet(d, &poison);
    poison
}

fn forgeonly_folder(d: &Path, a: &Path) -> PathBuf {
    let forgeonly = d.join("forgeonly");
    fs::create_dir_all(&forgeonly).expect("mkdir");
    for (i, p) in rq(a).iter().enumerate() {
        let dst = forgeonly.join(format!("000-{i}.mana"));
        fs::copy(p, &dst).expect("cp");
        forge(&dst);
    }
    forgeonly
}

fn assert_json_matches_human(d: &Path, sources: &[&str], out: &str) {
    let mut human_args = vec!["gather"];
    human_args.extend_from_slice(sources);
    human_args.extend_from_slice(&["-o", out]);
    let human = sigil(d, &human_args);
    assert!(human.status.success(), "{}", text(&human));
    let summary = text(&human);
    let used_h = summary
        .split(" used, ")
        .next()
        .and_then(|s| s.rsplit(' ').next())
        .and_then(|s| s.parse::<usize>().ok());
    let skipped_h = summary
        .split(" used, ")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .and_then(|s| s.parse::<usize>().ok());

    let json_out = format!("{out}.json.sg1");
    let mut json_args = vec!["gather"];
    json_args.extend_from_slice(sources);
    json_args.extend_from_slice(&["-o", &json_out, "--json"]);
    let o = sigil(d, &json_args);
    assert!(o.status.success(), "{}", text(&o));
    let j = json_line(&o);
    let used = json_usize(&j, "sources_used");
    let skipped = json_usize(&j, "sources_skipped");
    if let (Some(uh), Some(sh)) = (used_h, skipped_h) {
        assert_eq!(used, uh, "json {j} vs human {summary}");
        assert_eq!(skipped, sh, "json {j} vs human {summary}");
    }
    assert_eq!(used + skipped, sources.len(), "{j}");
    assert!(
        used < sources.len(),
        "poisoned source must not count as used: {j}"
    );
}

#[test]
fn json_sources_used_matches_human_summary_on_poisoned_source() {
    let d = scratch("json-used");
    let (a, b, _c) = three_partials(&d);
    let poison = poison_folder(&d);
    assert_json_matches_human(
        &d,
        &[
            poison.to_str().unwrap(),
            a.to_str().unwrap(),
            b.to_str().unwrap(),
        ],
        "poison-ab.sg1",
    );

    let forgeonly = forgeonly_folder(&d, &a);
    assert_json_matches_human(
        &d,
        &[
            forgeonly.to_str().unwrap(),
            a.to_str().unwrap(),
            b.to_str().unwrap(),
        ],
        "forge-ab.sg1",
    );
}

#[test]
fn unreadable_piece_folder_is_skipped_not_used() {
    let d = scratch("punread");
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
    fs::create_dir_all(d.join("p1")).expect("mkdir");
    fs::create_dir_all(d.join("p2")).expect("mkdir");
    let mid = pcs.len() / 2;
    for p in pcs.iter().take(mid) {
        fs::copy(p, d.join("p1").join(p.file_name().unwrap())).expect("cp");
    }
    for p in pcs.iter().skip(mid) {
        fs::copy(p, d.join("p2").join(p.file_name().unwrap())).expect("cp");
    }
    let unread = d.join("punread");
    fs::create_dir_all(&unread).expect("mkdir");
    for p in pcs.iter().take(2) {
        fs::copy(p, unread.join(p.file_name().unwrap())).expect("cp");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&unread, fs::Permissions::from_mode(0o000)).expect("chmod");
        let o = sigil(
            &d,
            &[
                "gather",
                unread.to_str().unwrap(),
                "p1",
                "p2",
                "-o",
                "punread.sg1",
            ],
        );
        let human = text(&o);
        let json = sigil(
            &d,
            &[
                "gather",
                unread.to_str().unwrap(),
                "p1",
                "p2",
                "-o",
                "punread-j.sg1",
                "--json",
            ],
        );
        let _ = fs::set_permissions(&unread, fs::Permissions::from_mode(0o700));
        assert!(o.status.success(), "{human}");
        assert!(
            !human.contains("used ")
                || !human
                    .lines()
                    .any(|l| l.contains("used") && l.contains("punread")),
            "unreadable folder must not be labeled used: {human}"
        );
        assert!(
            human.contains("skipped") && human.contains("punread"),
            "unreadable folder must be reported skipped: {human}"
        );
        assert!(json.status.success(), "{}", text(&json));
        let j = json_line(&json);
        assert!(
            json_usize(&j, "sources_skipped") >= 1,
            "json must count the unreadable folder as skipped: {j}"
        );
        assert_eq!(
            json_usize(&j, "sources_used") + json_usize(&j, "sources_skipped"),
            3,
            "{j}"
        );
    }
}

#[test]
fn sources_file_strips_doubled_utf8_bom() {
    let d = scratch("bom2");
    let (a, b, _c) = three_partials(&d);
    let mut list = Vec::from(&b"\xef\xbb\xbf\xef\xbb\xbf"[..]);
    list.extend_from_slice(a.to_str().unwrap().as_bytes());
    list.extend_from_slice(b"\n");
    list.extend_from_slice(b.to_str().unwrap().as_bytes());
    list.extend_from_slice(b"\n");
    fs::write(d.join("sources.txt"), list).expect("w");
    // INPUT is a missing path so a rebuild depends on both listed folders.
    // A leftover BOM on the first listed path would skip `a` and leave the pool short.
    let o = sigil(
        &d,
        &[
            "gather",
            "missing-input",
            "--sources",
            "sources.txt",
            "-o",
            "bom2.sg1",
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    rebuilt_matches(&d, "bom2.sg1");
}

#[test]
fn missing_sources_file_names_the_path() {
    let d = scratch("nosrc");
    let (a, _b, _c) = three_partials(&d);
    let o = sigil(
        &d,
        &[
            "gather",
            a.to_str().unwrap(),
            "--sources",
            "no-such-sources.txt",
            "-o",
            "nosrc.sg1",
        ],
    );
    assert!(!o.status.success(), "{}", text(&o));
    let err = text(&o);
    assert!(
        err.contains("no-such-sources.txt"),
        "missing --sources file must name the path: {err}"
    );
    assert!(
        err.to_lowercase().contains("sources")
            || err.to_lowercase().contains("cannot read")
            || err.to_lowercase().contains("not found"),
        "plain-language error expected: {err}"
    );
}

fn copy_forge(from: &Path, to: &Path) {
    fs::copy(from, to).expect("cp");
    forge(to);
}

fn copy_forge_variant(from: &Path, to: &Path, salt: u8) {
    fs::copy(from, to).expect("cp");
    forge_variant(to, salt);
}

/// st1 holds a forged copy of a-symbol 1 (`000-*`) plus honest a-symbols 2 and 3.
/// st2 holds honest a-symbol 1 plus forged copies of a-symbols 2 and 3 (`zzz-*`).
/// Honest packets of `a` are split across the two folders, so mixed copy positions
/// are required. `b` supplies the rest of the needed symbols.
fn staggered_forged_folders(d: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let (a, b, _c) = three_partials(d);
    let a_pkts = rq(&a);
    assert_eq!(a_pkts.len(), 3, "partial a holds three packets");
    let st1 = d.join("st1");
    let st2 = d.join("st2");
    fs::create_dir_all(&st1).expect("mkdir");
    fs::create_dir_all(&st2).expect("mkdir");
    copy_forge(&a_pkts[0], &st1.join("000-a1.mana"));
    fs::copy(&a_pkts[1], st1.join(a_pkts[1].file_name().unwrap())).expect("cp");
    fs::copy(&a_pkts[2], st1.join(a_pkts[2].file_name().unwrap())).expect("cp");
    fs::copy(&a_pkts[0], st2.join(a_pkts[0].file_name().unwrap())).expect("cp");
    copy_forge(&a_pkts[1], &st2.join("zzz-a2.mana"));
    copy_forge(&a_pkts[2], &st2.join("zzz-a3.mana"));
    (st1, st2, b)
}

fn assert_report_partial_agree_success(d: &Path, sources: &[&str], out: &str) {
    let mut report_args = vec!["gather", "--report"];
    report_args.extend_from_slice(sources);
    let o = sigil(d, &report_args);
    assert!(o.status.success(), "{}", text(&o));
    let line = String::from_utf8_lossy(&o.stdout);
    assert!(line.starts_with("SGNAK1 "), "{line}");
    if let Some((have, needed)) = report_have_needed(line.trim()) {
        assert_eq!(
            have, needed,
            "verified rebuild must let --report count a complete set: {line}"
        );
    }

    let partial_out = format!("{out}.partial-check.sg1");
    let mut partial_args = vec!["gather"];
    partial_args.extend_from_slice(sources);
    partial_args.extend_from_slice(&["-o", &partial_out, "--partial"]);
    let o = sigil(d, &partial_args);
    assert!(o.status.success(), "{}", text(&o));
    rebuilt_matches(d, &partial_out);
    assert!(
        !d.join(format!("{partial_out}.partial.json")).exists(),
        "successful --partial must not write a short receipt"
    );
}

/// Staggered forged copies across two folders must rebuild in either source order.
#[test]
fn staggered_forged_copies_rebuild_in_either_folder_order() {
    let d = scratch("stagger");
    let (st1, st2, b) = staggered_forged_folders(&d);

    let o = sigil(
        &d,
        &[
            "gather",
            st1.to_str().unwrap(),
            st2.to_str().unwrap(),
            b.to_str().unwrap(),
            "-o",
            "st12.sg1",
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    rebuilt_matches(&d, "st12.sg1");
    assert_report_partial_agree_success(
        &d,
        &[
            st1.to_str().unwrap(),
            st2.to_str().unwrap(),
            b.to_str().unwrap(),
        ],
        "st12",
    );

    let o = sigil(
        &d,
        &[
            "gather",
            st2.to_str().unwrap(),
            st1.to_str().unwrap(),
            b.to_str().unwrap(),
            "-o",
            "st21.sg1",
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    rebuilt_matches(&d, "st21.sg1");
    assert_report_partial_agree_success(
        &d,
        &[
            st2.to_str().unwrap(),
            st1.to_str().unwrap(),
            b.to_str().unwrap(),
        ],
        "st21",
    );
}

/// Honest copy at the documented copy cap still rebuilds.
#[test]
fn retry_at_copy_cap_rebuilds() {
    let d = scratch("cap-at");
    rain(&d, "2");
    let rain_dir = d.join("rain");
    let pkts = rq(&rain_dir);
    assert!(pkts.len() >= 6);
    let folder = d.join("at-cap");
    fs::create_dir_all(&folder).expect("mkdir");
    for p in &pkts {
        fs::copy(p, folder.join(p.file_name().unwrap())).expect("cp");
    }
    // 15 distinct forged copies sort first; the honest packet is copy 16 (the cap).
    for i in 0..15 {
        copy_forge_variant(&pkts[0], &folder.join(format!("000-{i:02}.mana")), i as u8);
    }
    let o = sigil(&d, &["gather", "at-cap", "-o", "at-cap.sg1"]);
    assert!(o.status.success(), "{}", text(&o));
    rebuilt_matches(&d, "at-cap.sg1");
    let human = text(&o);
    assert!(
        human.contains("gathered Sigil"),
        "single-input wording stays: {human}"
    );
}

/// Honest copy past the copy cap is ignored; gather fails closed quickly.
#[test]
fn retry_past_copy_cap_fails_closed_quickly() {
    let d = scratch("cap-past");
    rain(&d, "2");
    let rain_dir = d.join("rain");
    let pkts = rq(&rain_dir);
    assert!(pkts.len() >= 6);
    let folder = d.join("past-cap");
    fs::create_dir_all(&folder).expect("mkdir");
    for p in pkts.iter().skip(1) {
        fs::copy(p, folder.join(p.file_name().unwrap())).expect("cp");
    }
    // 16 distinct forged copies fill the cap; the honest packet sorts last and is past it.
    for i in 0..16 {
        copy_forge_variant(&pkts[0], &folder.join(format!("000-{i:02}.mana")), i as u8);
    }
    fs::copy(&pkts[0], folder.join("zzz-honest.mana")).expect("cp");
    // Extra forged copies must not cause unbounded work.
    for i in 0..40 {
        copy_forge_variant(
            &pkts[0],
            &folder.join(format!("zzz-x-{i:02}.mana")),
            (i as u8).wrapping_add(16),
        );
    }

    let started = std::time::Instant::now();
    let o = sigil(&d, &["gather", "past-cap", "-o", "past-cap.sg1"]);
    let elapsed = started.elapsed();
    assert!(!o.status.success(), "{}", text(&o));
    assert!(!d.join("past-cap.sg1").exists());
    assert!(
        elapsed.as_secs() < 20,
        "past-cap retry must fail closed quickly, took {elapsed:?}"
    );

    let o = sigil(&d, &["gather", "past-cap", "-o", "past-p.sg1", "--partial"]);
    assert!(!o.status.success(), "{}", text(&o));
    assert!(!d.join("past-p.sg1").exists());
    let receipt = fs::read_to_string(d.join("past-p.sg1.partial.json")).expect("receipt");
    assert!(
        receipt.contains("\"packets_verified\":false"),
        "partial must not mark a past-cap unverified set as verified: {receipt}"
    );
}

/// Pool at the copy cap still rebuilds when the honest copy is the 16th try.
#[test]
fn pool_retry_at_copy_cap_rebuilds() {
    let d = scratch("pool-cap-at");
    let (a, b, _c) = three_partials(&d);
    let forged = d.join("cap-forged");
    fs::create_dir_all(&forged).expect("mkdir");
    let victim = rq(&a)[0].clone();
    for i in 0..15 {
        copy_forge_variant(&victim, &forged.join(format!("000-{i:02}.mana")), i as u8);
    }
    let o = sigil(
        &d,
        &[
            "gather",
            forged.to_str().unwrap(),
            a.to_str().unwrap(),
            b.to_str().unwrap(),
            "-o",
            "pool-at-cap.sg1",
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    rebuilt_matches(&d, "pool-at-cap.sg1");
}

/// A pool of many forged copies and no honest packets fails closed quickly.
#[test]
fn pool_past_retry_cap_with_many_forgeries_fails_closed_quickly() {
    let d = scratch("cap-many");
    rain(&d, "2");
    let forged = d.join("many-forged");
    fs::create_dir_all(&forged).expect("mkdir");
    for (j, p) in rq(&d.join("rain")).iter().take(6).enumerate() {
        for i in 0..20 {
            copy_forge_variant(p, &forged.join(format!("000-{j}-{i:02}.mana")), i as u8);
        }
    }
    let empty = d.join("empty-many");
    fs::create_dir_all(&empty).expect("mkdir");

    let started = std::time::Instant::now();
    let o = sigil(
        &d,
        &[
            "gather",
            forged.to_str().unwrap(),
            empty.to_str().unwrap(),
            "-o",
            "many.sg1",
        ],
    );
    let elapsed = started.elapsed();
    assert!(!o.status.success(), "{}", text(&o));
    assert!(!d.join("many.sg1").exists());
    assert!(
        elapsed.as_secs() < 20,
        "many forged copies must fail closed quickly, took {elapsed:?}"
    );

    let o = sigil(
        &d,
        &[
            "gather",
            "--report",
            forged.to_str().unwrap(),
            empty.to_str().unwrap(),
        ],
    );
    let line = String::from_utf8_lossy(&o.stdout);
    if o.status.success() {
        let (have, needed) = report_have_needed(line.trim()).expect(&line);
        assert!(
            have < needed,
            "unverified forged symbols must not report {have}/{needed}: {line}"
        );
    }

    let o = sigil(
        &d,
        &[
            "gather",
            forged.to_str().unwrap(),
            empty.to_str().unwrap(),
            "-o",
            "many-p.sg1",
            "--partial",
        ],
    );
    assert!(!o.status.success(), "{}", text(&o));
    assert!(!d.join("many-p.sg1").exists());
}

/// Single-folder gather retries honest packets hidden behind `000-*` forged copies.
#[test]
fn single_folder_forged_duplicates_rebuild() {
    let d = scratch("single-dup");
    rain(&d, "2");
    let rain_dir = d.join("rain");
    let folder = d.join("one");
    fs::create_dir_all(&folder).expect("mkdir");
    for p in rq(&rain_dir) {
        fs::copy(&p, folder.join(p.file_name().unwrap())).expect("cp");
    }
    for (i, p) in rq(&rain_dir).iter().enumerate() {
        copy_forge(p, &folder.join(format!("000-{i}.mana")));
    }

    let o = sigil(&d, &["gather", "one", "-o", "one.sg1"]);
    assert!(o.status.success(), "{}", text(&o));
    rebuilt_matches(&d, "one.sg1");
    let human = text(&o);
    assert!(
        human.contains("gathered Sigil"),
        "single-input wording stays: {human}"
    );

    let o = sigil(&d, &["gather", "--report", "one"]);
    assert!(o.status.success(), "{}", text(&o));
    let line = String::from_utf8_lossy(&o.stdout);
    assert!(line.starts_with("SGNAK1 "), "{line}");

    let o = sigil(&d, &["gather", "one", "-o", "one-p.sg1", "--partial"]);
    assert!(o.status.success(), "{}", text(&o));
    rebuilt_matches(&d, "one-p.sg1");
}

fn rain_extra(d: &Path, extra: &str) -> Vec<PathBuf> {
    rain(d, extra);
    rq(&d.join("rain"))
}

/// `--extra` rain, then: packet 0 has 1 leading forgery, packet 1 has 2, every
/// later packet keeps its honest copy first and adds 15 trailing `zzz-*` copies.
fn trailing_dup_folder(d: &Path, extra: &str, dest: &Path) -> Vec<PathBuf> {
    let pkts = rain_extra(d, extra);
    fs::create_dir_all(dest).expect("mkdir");
    for p in &pkts {
        fs::copy(p, dest.join(p.file_name().unwrap())).expect("cp");
    }
    copy_forge_variant(&pkts[0], &dest.join("000-s0.mana"), 1);
    copy_forge_variant(&pkts[1], &dest.join("000-s1a.mana"), 2);
    copy_forge_variant(&pkts[1], &dest.join("000-s1b.mana"), 3);
    for (i, p) in pkts.iter().enumerate().skip(2) {
        for j in 0..15 {
            copy_forge_variant(p, &dest.join(format!("zzz-{i}-{j:02}.mana")), j as u8);
        }
    }
    pkts
}

fn poison_symbol_range(pkts: &[PathBuf], dest: &Path, lead_a: usize, lead_b: usize, ids: &[usize]) {
    fs::create_dir_all(dest).expect("mkdir");
    for &i in ids {
        fs::copy(&pkts[i], dest.join(pkts[i].file_name().unwrap())).expect("cp");
    }
    copy_forge_variant(&pkts[lead_a], &dest.join(format!("000-s{lead_a}.mana")), 1);
    copy_forge_variant(&pkts[lead_b], &dest.join(format!("000-s{lead_b}a.mana")), 2);
    copy_forge_variant(&pkts[lead_b], &dest.join(format!("000-s{lead_b}b.mana")), 3);
    for &i in ids {
        if i == lead_a || i == lead_b {
            continue;
        }
        for j in 0..15 {
            copy_forge_variant(
                &pkts[i],
                &dest.join(format!("zzz-{i}-{j:02}.mana")),
                j as u8,
            );
        }
    }
}

/// Trailing `zzz-*` copies on most symbols must not exhaust the retry budget
/// before the two leading-forgery symbols are retried together.
#[test]
fn trailing_duplicates_do_not_starve_mixed_copy_retry() {
    let d = scratch("trail-single");
    let folder = d.join("big10-single");
    let pkts = trailing_dup_folder(&d, "10", &folder);
    assert_eq!(pkts.len(), 16, "extra 10 rain holds 16 packets");
    let o = sigil(&d, &["gather", "big10-single", "-o", "trail.sg1"]);
    assert!(o.status.success(), "{}", text(&o));
    rebuilt_matches(&d, "trail.sg1");
}

/// Same trailing-duplicate layout with 36 symbols still rebuilds.
#[test]
fn trailing_duplicates_rebuild_with_thirty_six_symbols() {
    let d = scratch("trail-36");
    let folder = d.join("big30-single");
    let pkts = trailing_dup_folder(&d, "30", &folder);
    assert_eq!(pkts.len(), 36, "extra 30 rain holds 36 packets");
    let o = sigil(&d, &["gather", "big30-single", "-o", "trail36.sg1"]);
    assert!(o.status.success(), "{}", text(&o));
    rebuilt_matches(&d, "trail36.sg1");
}

/// The 16-symbol trailing-duplicate layout split across two folders rebuilds
/// in either source order.
#[test]
fn trailing_duplicates_pool_rebuilds_in_either_folder_order() {
    let d = scratch("trail-pool");
    let pkts = rain_extra(&d, "10");
    assert_eq!(pkts.len(), 16);
    let p1 = d.join("big10-p1");
    let p2 = d.join("big10-p2");
    poison_symbol_range(&pkts, &p1, 0, 1, &(0..10).collect::<Vec<_>>());
    poison_symbol_range(&pkts, &p2, 6, 7, &(6..16).collect::<Vec<_>>());

    let o = sigil(
        &d,
        &[
            "gather",
            p1.to_str().unwrap(),
            p2.to_str().unwrap(),
            "-o",
            "tp12.sg1",
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    rebuilt_matches(&d, "tp12.sg1");

    let o = sigil(
        &d,
        &[
            "gather",
            p2.to_str().unwrap(),
            p1.to_str().unwrap(),
            "-o",
            "tp21.sg1",
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    rebuilt_matches(&d, "tp21.sg1");
}

/// Reverse-order pool: `p2` holds `zzz-*` forgeries and `p1` holds honest copies,
/// so six symbols have the honest copy at position 16 when `p2` is listed first.
#[test]
fn reverse_order_pool_honest_copies_behind_trailing_forgeries_rebuild() {
    let d = scratch("trail-rev");
    let pkts = rain_extra(&d, "2");
    assert_eq!(pkts.len(), 8, "extra 2 rain holds 8 packets");
    let p1 = d.join("big2-p1");
    let p2 = d.join("big2-p2");
    fs::create_dir_all(&p1).expect("mkdir");
    fs::create_dir_all(&p2).expect("mkdir");
    // Split honest copies so neither folder is a complete set on its own.
    // p2 lists 15 zzz-* copies of p1's symbols, so in p2 p1 order those honest
    // copies sit at position 16, inside the 16-copy cap. p2's own honest packets
    // keep a leading 000-* forgery, so copy 0 is a forged packet.
    for p in pkts.iter().take(4) {
        fs::copy(p, p1.join(p.file_name().unwrap())).expect("cp");
    }
    for (i, p) in pkts.iter().enumerate().skip(4) {
        fs::copy(p, p2.join(p.file_name().unwrap())).expect("cp");
        copy_forge_variant(p, &p2.join(format!("000-{i}.mana")), 1);
    }
    // Four symbols have honest copies only in p1, behind 15 zzz-* copies in p2.
    for (i, p) in pkts.iter().take(4).enumerate() {
        for j in 0..15 {
            copy_forge_variant(p, &p2.join(format!("zzz-{i}-{j:02}.mana")), j as u8);
        }
    }
    // Two further symbols that p2 also holds get trailing copies so a uniform
    // high copy index cannot pick every honest packet at once.
    for (i, p) in pkts.iter().enumerate().skip(6) {
        for j in 0..14 {
            copy_forge_variant(
                p,
                &p2.join(format!("zzz-{i}-{j:02}.mana")),
                (j as u8).wrapping_add(20),
            );
        }
    }

    let o = sigil(
        &d,
        &[
            "gather",
            p1.to_str().unwrap(),
            p2.to_str().unwrap(),
            "-o",
            "rv12.sg1",
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    rebuilt_matches(&d, "rv12.sg1");

    let o = sigil(
        &d,
        &[
            "gather",
            p2.to_str().unwrap(),
            p1.to_str().unwrap(),
            "-o",
            "rv21.sg1",
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    rebuilt_matches(&d, "rv21.sg1");
}

/// N == K: mixed honest positions plus trailing duplicates still rebuild.
#[test]
fn exact_needed_mixed_positions_with_trailing_duplicates_rebuild() {
    let d = scratch("trail-nk");
    rain_sequential(&d, "0");
    let pkts = rq(&d.join("rain"));
    assert_eq!(pkts.len(), 6, "exactly the 6 needed packets");
    let folder = d.join("nk");
    fs::create_dir_all(&folder).expect("mkdir");
    for p in &pkts {
        fs::copy(p, folder.join(p.file_name().unwrap())).expect("cp");
    }
    copy_forge_variant(&pkts[0], &folder.join("000-s0.mana"), 1);
    copy_forge_variant(&pkts[1], &folder.join("000-s1a.mana"), 2);
    copy_forge_variant(&pkts[1], &folder.join("000-s1b.mana"), 3);
    for (i, p) in pkts.iter().enumerate().skip(2) {
        for j in 0..15 {
            copy_forge_variant(p, &folder.join(format!("zzz-{i}-{j:02}.mana")), j as u8);
        }
    }
    let o = sigil(&d, &["gather", "nk", "-o", "nk.sg1"]);
    assert!(o.status.success(), "{}", text(&o));
    rebuilt_matches(&d, "nk.sg1");
}

/// A pool that keeps only forged copies still fails closed quickly with thousands of packets.
#[test]
fn pool_all_forged_thousands_fails_closed_quickly() {
    let d = scratch("trail-2k");
    let pkts = rain_extra(&d, "2");
    let forged = d.join("all-forged");
    fs::create_dir_all(&forged).expect("mkdir");
    let mut n = 0usize;
    for (j, p) in pkts.iter().enumerate() {
        for i in 0..250 {
            copy_forge_variant(
                p,
                &forged.join(format!("000-{j}-{i:03}.mana")),
                (i % 250) as u8,
            );
            n += 1;
        }
    }
    assert!(n >= 2000, "{n}");
    let empty = d.join("empty-2k");
    fs::create_dir_all(&empty).expect("mkdir");
    let started = std::time::Instant::now();
    let o = sigil(
        &d,
        &[
            "gather",
            forged.to_str().unwrap(),
            empty.to_str().unwrap(),
            "-o",
            "two-k.sg1",
        ],
    );
    let elapsed = started.elapsed();
    assert!(!o.status.success(), "{}", text(&o));
    assert!(!d.join("two-k.sg1").exists());
    assert!(
        elapsed.as_secs() < 20,
        "all-forged pool must fail closed quickly, took {elapsed:?}"
    );
}

/// `p1` holds leading forgeries of symbols 0 and 1 plus honest copies of 2..N-1.
/// `p2` holds honest copies of 0 and 1 plus 15 trailing `zzz-*` forgeries of 2..N-1.
fn split_leading_vs_trailing_pool(d: &Path, extra: &str, n: usize) -> (PathBuf, PathBuf) {
    let pkts = rain_extra(d, extra);
    assert_eq!(pkts.len(), n, "extra {extra} rain holds {n} packets");
    let p1 = d.join("lead-p1");
    let p2 = d.join("lead-p2");
    fs::create_dir_all(&p1).expect("mkdir");
    fs::create_dir_all(&p2).expect("mkdir");
    copy_forge_variant(&pkts[0], &p1.join("000-s0.mana"), 1);
    copy_forge_variant(&pkts[1], &p1.join("000-s1a.mana"), 2);
    copy_forge_variant(&pkts[1], &p1.join("000-s1b.mana"), 3);
    for p in pkts.iter().skip(2) {
        fs::copy(p, p1.join(p.file_name().unwrap())).expect("cp");
    }
    fs::copy(&pkts[0], p2.join(pkts[0].file_name().unwrap())).expect("cp");
    fs::copy(&pkts[1], p2.join(pkts[1].file_name().unwrap())).expect("cp");
    for (i, p) in pkts.iter().enumerate().skip(2) {
        for j in 0..15 {
            copy_forge_variant(p, &p2.join(format!("zzz-{i}-{j:02}.mana")), j as u8);
        }
    }
    (p1, p2)
}

fn gather_pool_both_orders(d: &Path, p1: &Path, p2: &Path, tag: &str) {
    let o = sigil(
        d,
        &[
            "gather",
            p1.to_str().unwrap(),
            p2.to_str().unwrap(),
            "-o",
            &format!("{tag}12.sg1"),
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    rebuilt_matches(d, &format!("{tag}12.sg1"));

    let o = sigil(
        d,
        &[
            "gather",
            p2.to_str().unwrap(),
            p1.to_str().unwrap(),
            "-o",
            &format!("{tag}21.sg1"),
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    rebuilt_matches(d, &format!("{tag}21.sg1"));
}

/// Split pool of leading forgeries versus trailing forgeries rebuilds in either folder order.
#[test]
fn split_pool_leading_forgeries_rebuild_in_either_folder_order() {
    let d = scratch("lead-pool-2");
    let (p1, p2) = split_leading_vs_trailing_pool(&d, "2", 8);
    gather_pool_both_orders(&d, &p1, &p2, "lp2");

    let d = scratch("lead-pool-10");
    let (p1, p2) = split_leading_vs_trailing_pool(&d, "10", 16);
    gather_pool_both_orders(&d, &p1, &p2, "lp10");
}

/// Single folder: symbol 0's honest copy sits behind `L` leading forgeries; every
/// other symbol keeps its honest copy first and adds 15 trailing `zzz-*` copies.
fn single_leading_honest_behind_trailing_dups(d: &Path, lead: usize) {
    let pkts = rain_extra(d, "10");
    assert_eq!(pkts.len(), 16, "extra 10 rain holds 16 packets");
    let folder = d.join(format!("lead-{lead}"));
    fs::create_dir_all(&folder).expect("mkdir");
    for p in &pkts {
        fs::copy(p, folder.join(p.file_name().unwrap())).expect("cp");
    }
    for j in 0..lead {
        copy_forge_variant(
            &pkts[0],
            &folder.join(format!("000-s0-{j:02}.mana")),
            j as u8,
        );
    }
    for (i, p) in pkts.iter().enumerate().skip(1) {
        for j in 0..15 {
            copy_forge_variant(p, &folder.join(format!("zzz-{i}-{j:02}.mana")), j as u8);
        }
    }
    let out = format!("lead-{lead}.sg1");
    let o = sigil(d, &["gather", folder.to_str().unwrap(), "-o", &out]);
    assert!(o.status.success(), "L={lead}: {}", text(&o));
    rebuilt_matches(d, &out);
}

/// Honest copy of one symbol at index 2, 5, or 15 must still rebuild when the
/// other symbols carry trailing duplicates.
#[test]
fn single_symbol_honest_copy_behind_leading_forgeries_rebuilds() {
    for lead in [2usize, 5, 15] {
        let d = scratch(&format!("lead-single-{lead}"));
        single_leading_honest_behind_trailing_dups(&d, lead);
    }
}

/// Saved Channel packets from a run where pooled gather wrote the wrong file.
/// `a` and `b` hold 3 + 3 packets of `mark.sg1` (6 needed) whose symbol IDs do not
/// decode. `poison` holds junk, a cut-off packet, a damaged packet of `mark.sg1`,
/// and a complete set of packets of `other.sg1`.
fn pool_mixed_fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pool-mixed-v2")
}

fn copy_fixture_dir(name: &str, to: &Path) {
    fs::create_dir_all(to).expect("mkdir");
    for e in fs::read_dir(pool_mixed_fixture().join(name))
        .expect("ls")
        .flatten()
    {
        fs::copy(e.path(), to.join(e.file_name())).expect("cp");
    }
}

/// Pooled gather must not write `other.sg1` when the packets of `mark.sg1` are
/// present but do not decode: two files have enough packets, so refuse (exit 2)
/// and write nothing, as a single folder with the same packets already does.
#[test]
fn pooled_gather_refuses_when_another_file_is_complete_and_honest_packets_do_not_decode() {
    let d = scratch("pool-mixed");
    for name in ["poison", "a", "b"] {
        copy_fixture_dir(name, &d.join(name));
    }
    let fx = pool_mixed_fixture();

    // The saved honest packets really are undecodable on their own.
    let o = sigil(&d, &["gather", "a", "b", "-o", "ab.sg1"]);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(!d.join("ab.sg1").exists());

    // All packets in one folder: refused.
    let mix = d.join("mix");
    for name in ["poison", "a", "b"] {
        copy_fixture_dir(name, &mix);
    }
    let o = sigil(&d, &["gather", "mix", "-o", "mix.sg1"]);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(!d.join("mix.sg1").exists());

    // The same packets pooled from three sources: also refused, nothing written.
    for extra in [&[][..], &["--json"][..], &["--partial"][..]] {
        let _ = fs::remove_file(d.join("pooled.sg1"));
        let mut args = vec!["gather", "poison", "a", "b", "-o", "pooled.sg1"];
        args.extend_from_slice(extra);
        let o = sigil(&d, &args);
        let wrote = fs::read(d.join("pooled.sg1")).ok();
        assert!(
            wrote.as_deref() != Some(fs::read(fx.join("other.sg1")).expect("r").as_slice()),
            "pooled gather wrote the other file ({extra:?})"
        );
        assert_eq!(o.status.code(), Some(2), "{extra:?}: {}", text(&o));
        assert!(
            text(&o).contains("complete Channel mana for more than one file"),
            "{extra:?}: {}",
            text(&o)
        );
        assert!(wrote.is_none(), "pooled gather wrote output ({extra:?})");
    }
    let o = sigil(&d, &["gather", "--report", "poison", "a", "b"]);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
}

/// The old poisoned setup: a complete set of another file's packets in the poison
/// folder, plus honest partials that do decode. Both files are complete, so pooled
/// gather, `--report` and `--partial` refuse and write nothing, and the error says
/// which sources hold which file. Gathering only the chosen files' sources rebuilds.
#[test]
fn pooled_gather_refuses_complete_foreign_set_even_when_honest_partials_decode() {
    let d = scratch("poison-complete");
    let m = mark();
    let o = sigil(
        &d,
        &[
            "deluge",
            m.to_str().expect("p"),
            "--channel",
            "--sequential",
            "--extra",
            "2",
            "-o",
            "rain",
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    let a = d.join("a");
    let b = d.join("b");
    copy_take(&d.join("rain"), &a, 0, 3);
    copy_take(&d.join("rain"), &b, 3, 3);

    let poison = d.join("poison");
    fs::create_dir_all(&poison).expect("mkdir");
    fs::write(poison.join("junk.mana"), b"not a packet").expect("w");
    fs::write(poison.join("cut.mana"), b"SGFT").expect("w");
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

    // Both parts decode on their own: the refusal is about mixing, not decoding.
    let o = sigil(&d, &["gather", "a", "b", "-o", "honest.sg1"]);
    assert!(o.status.success(), "{}", text(&o));
    rebuilt_matches(&d, "honest.sg1");
    let o = sigil(&d, &["gather", "poison", "-o", "foreign.sg1"]);
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(
        fs::read(d.join("foreign.sg1")).expect("r"),
        fs::read(d.join("other.sg1")).expect("r")
    );

    let id = |path: &Path| -> String {
        sigil::sha256(&fs::read(path).expect("r"))[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    let other_id = id(&d.join("other.sg1"));
    let mark_id = id(&mark());
    let expected = format!("poison: file {other_id}; a: file {mark_id}; b: file {mark_id}");

    let runs: [&[&str]; 5] = [
        &["gather", "poison", "a", "b", "-o", "pooled.sg1"],
        &["gather", "poison", "a", "b", "-o", "pooled.sg1", "--json"],
        &[
            "gather",
            "poison",
            "a",
            "b",
            "-o",
            "pooled.sg1",
            "--partial",
        ],
        &[
            "gather",
            "poison",
            "a",
            "b",
            "-o",
            "pooled.sg1",
            "--partial",
            "--json",
        ],
        &["gather", "--report", "poison", "a", "b"],
    ];
    for args in runs {
        let o = sigil(&d, args);
        assert_eq!(o.status.code(), Some(2), "{args:?}: {}", text(&o));
        let out = text(&o);
        assert!(
            out.contains("complete Channel mana for more than one file"),
            "{args:?}: {out}"
        );
        assert!(out.contains(&expected), "{args:?}: want {expected}: {out}");
        assert!(!d.join("pooled.sg1").exists(), "{args:?}: wrote output");
        assert!(
            !d.join("pooled.sg1.partial.json").exists(),
            "{args:?}: wrote a partial receipt"
        );
    }
}
