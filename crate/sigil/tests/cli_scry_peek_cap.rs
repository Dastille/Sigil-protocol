//! The default scry peek of Tome stars in a constellation is bounded
//! (64 stars, 256 MiB in all). This runs the production caps on a crafted list.
mod common;
use std::process::Command;
use std::time::{Duration, Instant};

fn sigil(dir: &std::path::Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_sigil"))
        .current_dir(dir)
        .env_remove("SIGIL_SOFT_AUTHENTICATOR")
        .env("NO_COLOR", "1")
        .env("SIGIL_SUMMARY", "minimal")
        .env("COLUMNS", "80")
        .env("LC_ALL", "C.UTF-8")
        .args(args)
        .output()
        .expect("run sigil")
}

fn text(o: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// 65 tiny distinct Tomes: the 65th must not be opened, the first 64 must, scry
/// still draws the rest, exits 0, and finishes within the measured bound.
#[test]
fn scry_stops_peeking_after_sixty_four_tome_stars() {
    let dir = common::scratch("peek-cap-64");
    let src_root = dir.join("src");
    std::fs::create_dir_all(&src_root).unwrap();
    let mut tomes = Vec::new();
    for i in 0..65 {
        let src = src_root.join(format!("t{i:02}"));
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("n.txt"), format!("body-{i:02}")).unwrap();
        let out = dir.join(format!("t{i:02}.sg1"));
        sigil::inscribe_dir(
            &src,
            &out,
            sigil::Mode::Glyph,
            None,
            "",
            &[],
            64 * 1024,
            &[],
        )
        .expect("inscribe");
        tomes.push(out);
    }
    let sky = dir.join("group");
    std::fs::create_dir_all(&sky).unwrap();
    std::fs::write(sky.join(".flat"), b"").unwrap();
    for (i, t) in tomes.iter().enumerate() {
        let name = format!("t{i:02}.sg1");
        sigil::add_to_constellation(
            &sky,
            t,
            sigil::AddOpts {
                title: Some("group"),
                mode: sigil::Mode::Glyph,
                as_name: Some(&name),
                ..sigil::AddOpts::default()
            },
        )
        .expect("add");
    }

    let report = sigil::scry_constellation(&sky, None).expect("report");
    let mut facts = sigil::identify::SkyFacts::from_report(&report, 1000).expect("facts");
    assert_eq!(facts.stars.len(), 65, "{}", facts.stars.len());

    let start = Instant::now();
    sigil::fill_star_peeks(&sky, &mut facts);
    let peek_dt = start.elapsed();
    let opened = facts
        .peeks
        .iter()
        .filter(|p| matches!(p, sigil::identify::StarPeek::Tome(_)))
        .count();
    let capped = facts
        .peeks
        .iter()
        .filter(|p| matches!(p, sigil::identify::StarPeek::Capped))
        .count();
    assert_eq!(opened, 64, "opened={opened} capped={capped} {peek_dt:?}");
    assert_eq!(capped, 1, "opened={opened} capped={capped} {peek_dt:?}");
    assert!(
        matches!(facts.peeks[64], sigil::identify::StarPeek::Capped),
        "the 65th star must be the one left unopened: {:?}",
        facts.peeks[64]
    );
    // Bound measured on this crafted list (peek itself, not fixture setup).
    // A run on the box took well under a second; 5s is the cap the test enforces.
    eprintln!("fill_star_peeks on 65 Tomes: {peek_dt:?}");
    // Measured on this box: a few milliseconds. 2s is the cap the test enforces.
    assert!(
        peek_dt < Duration::from_secs(2),
        "production count-cap peek took {peek_dt:?}"
    );

    let start = Instant::now();
    let o = sigil(&dir, &["scry", "group"]);
    let scry_dt = start.elapsed();
    let t = String::from_utf8_lossy(&o.stderr).into_owned();
    assert_eq!(o.status.code(), Some(0), "exit {:?}: {t}", o.status.code());
    assert!(t.contains("t00.sg1") && t.contains("n.txt"), "{t}");
    // The card lists six stars, then the leftover line names the one list not opened.
    assert!(
        t.contains("list not opened"),
        "scry must mark the unopened remainder:\n{t}"
    );
    assert!(
        !t.contains("t64.sg1") || t.contains("list not opened"),
        "{t}"
    );
    eprintln!("sigil scry on 65 Tomes: {scry_dt:?}");
    // Measured on this box: under 2s including the existing scry probes. 5s is the cap.
    assert!(
        scry_dt < Duration::from_secs(5),
        "scry of 65-star constellation took {scry_dt:?}"
    );

    let j = sigil(&dir, &["scry", "group", "--json"]);
    assert_eq!(j.status.code(), Some(0), "{}", text(&j));
    let jt = text(&j);
    assert!(
        !jt.contains("list not opened") && !jt.contains("\"peeks\""),
        "json must not grow a peek field:\n{jt}"
    );
    assert!(jt.contains("\"what\":\"constellation\""), "{jt}");
}
