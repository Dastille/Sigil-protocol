//! `sigil unseal --salvage`: save what passes its own checks from a damaged Tome. Never a
//! wrong file under a real name, never an overwrite; exit 0 / 7 / 2 as documented.
//! A v1 list name is used only when the member's own header confirms all of it.
mod common;
use std::collections::BTreeMap;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn sigil_env(dir: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_sigil"));
    c.current_dir(dir)
        .args(common::pass_via_file(args))
        .stdin(Stdio::null())
        .env_remove("SIGIL_OLD_TOME_LAYOUT");
    for (k, v) in env {
        c.env(k, v);
    }
    c.output().expect("run sigil")
}

fn sigil(dir: &Path, args: &[&str]) -> Output {
    sigil_env(dir, args, &[])
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn code(o: &Output) -> i32 {
    o.status.code().expect("exit code")
}

fn noise(n: usize, seed: u64) -> Vec<u8> {
    let mut x: u64 = 0x2545_f491_4f6c_dd1d ^ seed;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

fn tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).expect("read_dir") {
            let p = e.expect("entry").path();
            if p.is_dir() {
                stack.push(p);
            } else {
                let rel = p
                    .strip_prefix(root)
                    .expect("rel")
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, std::fs::read(&p).expect("read"));
            }
        }
    }
    out
}

/// Ten files, one with a long deep name.
fn src(d: &Path) -> BTreeMap<String, Vec<u8>> {
    let s = d.join("src");
    std::fs::create_dir_all(s.join("sub/level00-folder-with-a-long-name")).expect("mkdir");
    for i in 0..8u64 {
        std::fs::write(
            s.join(format!("sub/f{i}.bin")),
            noise(2_000 + 3_000 * i as usize, i),
        )
        .expect("w");
    }
    std::fs::write(s.join("a.txt"), b"alpha\n").expect("w");
    std::fs::write(
        s.join("sub/level00-folder-with-a-long-name/document-final.dat"),
        noise(50_000, 99),
    )
    .expect("w");
    tree(&s)
}

/// Every written file is right: under its own name with its bytes, or under
/// recovered-names/ with the bytes of some source file. Returns (named, recovered).
fn all_right(out: &Path, want: &BTreeMap<String, Vec<u8>>) -> (usize, usize) {
    let (mut named, mut rec) = (0, 0);
    for (k, v) in tree(out) {
        if k.starts_with("recovered-names/") {
            assert!(
                want.values().any(|w| *w == v),
                "recovered {k} matches no source file"
            );
            rec += 1;
        } else {
            assert_eq!(want.get(&k), Some(&v), "{k} is wrong or unexpected");
            named += 1;
        }
    }
    (named, rec)
}

fn seal(d: &Path, out: &str, extra: &[&str], old: bool) {
    let mut a = vec!["seal", "src", "-o", out];
    a.extend_from_slice(extra);
    let o = sigil_env(
        d,
        &a,
        &[("SIGIL_OLD_TOME_LAYOUT", if old { "1" } else { "0" })],
    );
    assert!(o.status.success(), "{}", text(&o));
}

/// Offset of the list entry for `name` in a v1 Tome.
fn entry_of(raw: &[u8], name: &str) -> usize {
    let n = u32::from_le_bytes(raw[5..9].try_into().expect("4")) as usize;
    let mut off = 9;
    for _ in 0..n {
        let nl = u16::from_le_bytes([raw[off], raw[off + 1]]) as usize;
        let sl =
            u64::from_le_bytes(raw[off + 2 + nl..off + 10 + nl].try_into().expect("8")) as usize;
        if &raw[off + 2..off + 2 + nl] == name.as_bytes() {
            return off;
        }
        off += 10 + nl + sl;
    }
    panic!("no entry {name}");
}

#[test]
fn clean_tomes_salvage_exactly_and_long_v1_names_are_marked() {
    let d = common::scratch("salvage-clean");
    let want = src(&d);
    seal(&d, "v1.sg1", &[], true);
    seal(&d, "v3.sg1", &[], false);
    seal(&d, "v2.sg1", &["--pass", "pw"], false);
    // An undamaged plain v1 Tome: its list cannot prove a name past the 16 bytes each
    // member's header keeps, so the long name goes under recovered-names/ (exit 7) and
    // the report says plain unseal restores it with every name.
    let o = sigil(&d, &["unseal", "--salvage", "v1.sg1", "-o", "o-v1"]);
    let msg = text(&o);
    assert_eq!(code(&o), 7, "{msg}");
    assert_eq!(all_right(&d.join("o-v1"), &want), (9, 1), "{msg}");
    let rep = std::fs::read_to_string(d.join("o-v1.salvage-report.txt")).expect("report");
    assert!(rep.contains("no damage was found"), "{rep}");
    for (t, key) in [("v3.sg1", false), ("v2.sg1", true)] {
        let out = format!("o-{t}");
        let mut a = vec!["unseal", "--salvage", t, "-o", out.as_str()];
        if key {
            a.extend_from_slice(&["--pass", "pw"]);
        }
        let o = sigil(&d, &a);
        assert_eq!(code(&o), 0, "{t}: {}", text(&o));
        assert_eq!(tree(&d.join(&out)), want, "{t}");
        let rep =
            std::fs::read_to_string(d.join(format!("{out}.salvage-report.txt"))).expect("report");
        assert!(rep.contains("restored 10, renamed 0, lost 0"), "{rep}");
    }
    // A key given for an unlocked Tome does not get in the way.
    let o = sigil(
        &d,
        &["unseal", "--salvage", "v3.sg1", "-o", "o-k", "--pass", "pw"],
    );
    assert_eq!(code(&o), 0, "{}", text(&o));
}

#[test]
fn damaged_v1_list_saves_every_member_and_marks_unconfirmed_names() {
    let d = common::scratch("salvage-list");
    let want = src(&d);
    seal(&d, "v1.sg1", &[], true);
    let raw = std::fs::read(d.join("v1.sg1")).expect("r");
    // Plain unseal refuses a broken name length; salvage finds the data anyway.
    let mut a = raw.clone();
    a[entry_of(&raw, "a.txt")] ^= 0x40;
    std::fs::write(d.join("len.sg1"), &a).expect("w");
    // A changed name inside the 16 bytes the member's header keeps.
    let mut b = raw.clone();
    let e = entry_of(&raw, "sub/f3.bin");
    b[e + 2 + 5] = b'9';
    std::fs::write(d.join("name.sg1"), &b).expect("w");
    for t in ["len.sg1", "name.sg1"] {
        let out = format!("o-{t}");
        let o = sigil(&d, &["unseal", "--salvage", t, "-o", out.as_str()]);
        let msg = text(&o);
        assert_eq!(code(&o), 7, "{t}: {msg}");
        // Every member saved. A name the member's own header cannot confirm in full (the
        // long one here) goes under recovered-names/ as well.
        let (named, rec) = all_right(&d.join(&out), &want);
        assert_eq!((named, rec), (8, 2), "{t}: {msg}");
        assert!(msg.contains("cannot confirm its whole name"), "{msg}");
        assert!(
            msg.contains("renamed") && msg.contains("recovered-names/"),
            "{msg}"
        );
        assert!(
            !d.join(&out).join("sub/f9.bin").exists(),
            "a wrong name was used"
        );
    }
    let rep = std::fs::read_to_string(d.join("o-name.sg1.salvage-report.txt")).expect("report");
    assert!(rep.contains("sub/f9.bin -> recovered-names/"), "{rep}");
}

#[test]
fn a_damaged_stored_length_is_not_taken_for_a_cut_off_end() {
    let d = common::scratch("salvage-len");
    let want = src(&d);
    seal(&d, "v1.sg1", &[], true);
    let mut raw = std::fs::read(d.join("v1.sg1")).expect("r");
    let e = entry_of(&raw, "a.txt");
    // The top byte of a.txt's stored length: it now runs far past the end of the file.
    raw[e + 2 + 5 + 7] ^= 0x10;
    std::fs::write(d.join("x.sg1"), &raw).expect("w");
    let o = sigil(&d, &["unseal", "--salvage", "x.sg1", "-o", "o"]);
    let msg = text(&o);
    assert_eq!(code(&o), 7, "{msg}");
    let (named, rec) = all_right(&d.join("o"), &want);
    assert_eq!(named + rec, 10, "every member saved: {msg}");
}

#[test]
fn truncated_tomes_save_what_is_whole_and_report_the_rest() {
    let d = common::scratch("salvage-trunc");
    let want = src(&d);
    seal(&d, "v1.sg1", &[], true);
    seal(&d, "v3.sg1", &[], false);
    for t in ["v1.sg1", "v3.sg1"] {
        let raw = std::fs::read(d.join(t)).expect("r");
        let cut = format!("cut-{t}");
        std::fs::write(d.join(&cut), &raw[..raw.len() * 99 / 100]).expect("w");
        let out = format!("o-{cut}");
        let o = sigil(
            &d,
            &["unseal", "--salvage", cut.as_str(), "-o", out.as_str()],
        );
        let msg = text(&o);
        // v3 repairs a 1% cut when the repair data allow it (then everything is saved).
        let (named, rec) = all_right(&d.join(&out), &want);
        if code(&o) == 0 {
            assert_eq!(named, 10, "{t}: {msg}");
        } else {
            assert_eq!(code(&o), 7, "{t}: {msg}");
            assert!(named + rec >= 1 && msg.contains("lost"), "{t}: {msg}");
        }
    }
}

#[test]
fn a_cut_off_chunked_body_gives_back_the_files_in_its_front() {
    let d = common::scratch("salvage-chunked");
    let want = src(&d);
    // Small chunks: the body is a chunked pack, so its front opens chunk by chunk.
    seal(&d, "v3.sg1", &["--chunk", "65536"], false);
    seal(&d, "v2.sg1", &["--chunk", "65536", "--pass", "pw"], false);
    for (t, key) in [("v3.sg1", false), ("v2.sg1", true)] {
        let raw = std::fs::read(d.join(t)).expect("r");
        assert_eq!(&raw[17..21], b"SGWK", "{t}: body is chunked");
        let cut = format!("cut-{t}");
        std::fs::write(d.join(&cut), &raw[..raw.len() * 6 / 10]).expect("w");
        let out = format!("o-{t}");
        let mut a = vec!["unseal", "--salvage", cut.as_str(), "-o", out.as_str()];
        if key {
            a.extend_from_slice(&["--pass", "pw"]);
        }
        let o = sigil(&d, &a);
        let msg = text(&o);
        assert_eq!(code(&o), 7, "{t}: {msg}");
        let (named, rec) = all_right(&d.join(&out), &want);
        assert!(named >= 1 && rec == 0, "{t}: {msg}");
        assert!(msg.contains("lost"), "{t}: {msg}");
    }
}

#[test]
fn never_overwrites_and_renames_with_a_clear_suffix() {
    let d = common::scratch("salvage-taken");
    let want = src(&d);
    seal(&d, "v3.sg1", &[], false);
    std::fs::create_dir_all(d.join("out/sub")).expect("mkdir");
    std::fs::write(d.join("out/a.txt"), b"mine").expect("w");
    std::fs::write(d.join("out.salvage-report.txt"), b"old report").expect("w");
    let o = sigil(&d, &["unseal", "--salvage", "v3.sg1", "-o", "out"]);
    let msg = text(&o);
    assert_eq!(code(&o), 7, "{msg}");
    assert_eq!(std::fs::read(d.join("out/a.txt")).expect("r"), b"mine");
    assert_eq!(
        std::fs::read(d.join("out/a.txt.salvaged-1")).expect("r"),
        want["a.txt"]
    );
    assert_eq!(
        std::fs::read(d.join("out.salvage-report.txt")).expect("r"),
        b"old report"
    );
    let rep = std::fs::read_to_string(d.join("out.salvage-report-1.txt")).expect("report");
    assert!(
        rep.contains("a.txt -> a.txt.salvaged-1 (that name was already taken"),
        "{rep}"
    );
    // A file standing where a folder must go: the member is kept under a recovered name.
    std::fs::create_dir_all(d.join("out2")).expect("mkdir");
    std::fs::write(d.join("out2/sub"), b"a file").expect("w");
    let o = sigil(&d, &["unseal", "--salvage", "v3.sg1", "-o", "out2"]);
    let msg = text(&o);
    assert_eq!(code(&o), 7, "{msg}");
    assert_eq!(std::fs::read(d.join("out2/sub")).expect("r"), b"a file");
    assert!(
        msg.contains("its own folder path could not be made"),
        "{msg}"
    );
}

#[test]
fn warded_tome_needs_its_key_and_refusals_leave_nothing() {
    let d = common::scratch("salvage-key");
    src(&d);
    seal(&d, "v2.sg1", &["--pass", "pw"], false);
    let o = sigil(&d, &["unseal", "--salvage", "v2.sg1", "-o", "nokey"]);
    assert_eq!(code(&o), 1, "{}", text(&o));
    assert!(!d.join("nokey").exists());
    assert!(!d.join("nokey.salvage-report.txt").exists());
    std::fs::write(d.join("not.sg1"), b"hello, not a Tome").expect("w");
    let o = sigil(&d, &["unseal", "--salvage", "not.sg1", "-o", "x"]);
    assert_eq!(code(&o), 1, "{}", text(&o));
    assert!(!d.join("x").exists());
    // Wrong key on a damaged-beyond-repair body: nothing saved, exit 2, never 0.
    let raw = std::fs::read(d.join("v2.sg1")).expect("r");
    std::fs::write(d.join("cut.sg1"), &raw[..raw.len() / 2]).expect("w");
    let o = sigil(
        &d,
        &[
            "unseal",
            "--salvage",
            "cut.sg1",
            "-o",
            "half",
            "--pass",
            "pw",
        ],
    );
    assert_eq!(code(&o), 2, "{}", text(&o));
    assert!(tree(&d.join("half")).is_empty());
}

#[test]
fn a_limit_stops_and_reports_never_guesses() {
    let d = common::scratch("salvage-limit");
    src(&d);
    seal(&d, "v1.sg1", &[], true);
    let o = sigil(
        &d,
        &[
            "unseal",
            "--salvage",
            "v1.sg1",
            "-o",
            "o",
            "--max-secs",
            "0",
        ],
    );
    let msg = text(&o);
    assert_ne!(code(&o), 0, "{msg}");
    assert!(
        msg.contains("STOPPED") && msg.contains("--max-secs"),
        "{msg}"
    );
    assert!(tree(&d.join("o")).is_empty());
    // --max-secs needs --salvage; --salvage refuses options it cannot honour.
    let o = sigil(&d, &["unseal", "v1.sg1", "-o", "p", "--max-secs", "5"]);
    assert_ne!(code(&o), 0);
    let o = sigil(
        &d,
        &[
            "unseal",
            "--salvage",
            "--only",
            "a.txt",
            "v1.sg1",
            "-o",
            "p",
        ],
    );
    assert_ne!(code(&o), 0);
}

#[test]
fn per_file_wards_open_during_salvage() {
    let d = common::scratch("salvage-ward");
    let want = src(&d);
    seal(
        &d,
        "w.sg1",
        &["--ward", "a.txt=wpw", "--ward-names-visible"],
        false,
    );
    let wf = d.join("wpw.txt");
    std::fs::write(&wf, b"wpw\n").expect("w");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&wf, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    let o = sigil(
        &d,
        &[
            "unseal",
            "--salvage",
            "w.sg1",
            "-o",
            "o",
            "--ward-file",
            "a.txt=wpw.txt",
        ],
    );
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert_eq!(tree(&d.join("o")), want);
    // Without the Ward the warded file is lost (reported), the rest saved: exit 7.
    let o = sigil(&d, &["unseal", "--salvage", "w.sg1", "-o", "o2"]);
    let msg = text(&o);
    assert_eq!(code(&o), 7, "{msg}");
    assert!(msg.contains("lost") && msg.contains("a.txt"), "{msg}");
    assert!(!d.join("o2/a.txt").exists());
}

/// A big member (two large-file chunks) whose pack head and list name are damaged:
/// salvage can find its first chunk alone. That chunk is the front of the file, not the
/// file, so it is never written (not under its name, not under recovered-names/), and
/// the report never says it was saved. Zeroes a stretch near the end of the Tome at
/// several places, as the RAR/PAR2 comparison did.
#[test]
fn a_lone_chunk_of_a_big_member_is_never_written_as_saved() {
    let d = common::scratch("salvage-lone-chunk");
    let s = d.join("src/blobs");
    std::fs::create_dir_all(&s).expect("mkdir");
    std::fs::write(s.join("random-8m.bin"), noise(8 << 20, 7)).expect("w");
    for i in 0..6u64 {
        std::fs::write(s.join(format!("s{i}.bin")), noise(3_000, 100 + i)).expect("w");
    }
    let want = tree(&d.join("src"));
    seal(&d, "t.sg1", &["--mode", "reflection"], false);
    let raw = std::fs::read(d.join("t.sg1")).expect("r");
    let total = raw.len();
    let mut runs = 0;
    for frac in [20usize, 10] {
        for k in 32..40usize {
            let a = total * k / 40;
            let n = total / frac;
            if a + n > total {
                continue;
            }
            runs += 1;
            let mut b = raw.clone();
            b[a..a + n].fill(0);
            let name = format!("d-{frac}-{k}.sg1");
            std::fs::write(d.join(&name), &b).expect("w");
            let out = format!("o-{frac}-{k}");
            let o = sigil(
                &d,
                &["unseal", "--salvage", name.as_str(), "-o", out.as_str()],
            );
            let msg = text(&o);
            assert!(matches!(code(&o), 0 | 2 | 7), "{name}: {msg}");
            let p = d.join(&out);
            if p.is_dir() {
                for (k2, v) in tree(&p) {
                    assert!(
                        want.values().any(|w| *w == v),
                        "{name}: {k2} ({} bytes) is not a whole source file\n{msg}",
                        v.len()
                    );
                }
            }
        }
    }
    assert!(runs >= 10, "{runs}");
}

/// One well-formed JSON object on one line: balanced outside strings, no raw control
/// characters (every one escaped).
fn one_json_line(o: &Output) -> String {
    let s = String::from_utf8(o.stdout.clone()).expect("utf-8 stdout");
    assert!(s.ends_with('\n') && s.matches('\n').count() == 1, "{s:?}");
    let j = s.trim_end().to_string();
    assert!(!j.chars().any(|c| (c as u32) < 0x20), "{j:?}");
    let (mut depth, mut in_str, mut esc) = (0i32, false, false);
    for c in j.chars() {
        match (in_str, esc, c) {
            (true, true, _) => esc = false,
            (true, false, '\\') => esc = true,
            (true, false, '"') => in_str = false,
            (false, _, '"') => in_str = true,
            (false, _, '{' | '[') => depth += 1,
            (false, _, '}' | ']') => depth -= 1,
            _ => {}
        }
        assert!(depth >= 0, "{j}");
    }
    assert_eq!((depth, in_str), (0, false), "{j}");
    assert!(j.starts_with('{') && j.ends_with('}'), "{j}");
    j
}

#[test]
fn salvage_json_reports_one_line_with_the_same_exit_codes() {
    let d = common::scratch("salvage-json");
    let mut want = src(&d);
    // A hostile member name: quote, newline and a control character (a backslash is a
    // path separator to Inscribe, so the output folder name carries one instead).
    #[cfg(unix)]
    {
        let hostile = "q\"b\nd\u{1}e";
        std::fs::write(d.join("src").join(hostile), b"h").expect("w");
        want.insert(hostile.to_string(), b"h".to_vec());
    }
    seal(&d, "v3.sg1", &[], false);
    // Clean: exit 0, every file restored; text mode keeps stdout empty.
    let out = "o\\x";
    let o = sigil(&d, &["unseal", "--salvage", "--json", "v3.sg1", "-o", out]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    let j = one_json_line(&o);
    assert!(
        j.starts_with(
            r#"{"ok":true,"cmd":"unseal","salvage":true,"exit":0,"input":"v3.sg1","output":"o\\x","#
        ),
        "{j}"
    );
    let n = want.len();
    assert!(
        j.contains(&format!(
            r#""restored":{n},"renamed":0,"lost":0,"listed":{n},"#
        )),
        "{j}"
    );
    assert!(
        j.contains(
            r#""stopped":null,"not_tried":0,"not_found":0,"report":"o\\x.salvage-report.txt""#
        ),
        "{j}"
    );
    assert!(
        j.contains(r#"{"status":"restored","name":"a.txt","path":"a.txt"}"#),
        "{j}"
    );
    #[cfg(unix)]
    assert!(j.contains(r#""name":"q\"b\nd\u0001e""#), "{j}");
    assert_eq!(tree(&d.join(out)), want);
    assert!(d.join("o\\x.salvage-report.txt").is_file());
    let o = sigil(&d, &["unseal", "--salvage", "v3.sg1", "-o", "plain"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert!(o.stdout.is_empty(), "text mode stays on stderr");

    // Damaged (a Ward missing): exit 7, the lost member listed with its reason.
    seal(
        &d,
        "w.sg1",
        &["--ward", "a.txt=wpw", "--ward-names-visible"],
        false,
    );
    let o = sigil(&d, &["unseal", "--salvage", "--json", "w.sg1", "-o", "o7"]);
    assert_eq!(code(&o), 7, "{}", text(&o));
    let j = one_json_line(&o);
    assert!(
        j.starts_with(r#"{"ok":false,"cmd":"unseal","salvage":true,"exit":7,"#),
        "{j}"
    );
    assert!(
        j.contains(r#"{"status":"lost","name":"a.txt","path":null,"reason":"#),
        "{j}"
    );
    assert!(
        j.contains(&format!(r#""restored":{},"renamed":0,"lost":1,"#, n - 1)),
        "{j}"
    );
    assert!(
        !d.join("o7/a.txt").exists(),
        "a file that fails its checks is never written"
    );
    assert!(d.join("o7.salvage-report.txt").is_file());

    // Nothing saved: exit 2.
    seal(&d, "v2.sg1", &["--pass", "pw"], false);
    let raw = std::fs::read(d.join("v2.sg1")).expect("r");
    std::fs::write(d.join("cut.sg1"), &raw[..raw.len() / 2]).expect("w");
    let o = sigil(
        &d,
        &[
            "unseal",
            "--salvage",
            "--json",
            "cut.sg1",
            "-o",
            "half",
            "--pass",
            "pw",
        ],
    );
    assert_eq!(code(&o), 2, "{}", text(&o));
    let j = one_json_line(&o);
    assert!(
        j.contains(r#""exit":2,"#) && j.contains(r#""restored":0,"renamed":0,"#),
        "{j}"
    );
    assert!(tree(&d.join("half")).is_empty());

    // A limit: says it stopped and how many listed files were not tried.
    let o = sigil(
        &d,
        &[
            "unseal",
            "--salvage",
            "--json",
            "v3.sg1",
            "-o",
            "lim",
            "--max-secs",
            "0",
        ],
    );
    let j = one_json_line(&o);
    assert!(j.contains(&format!(r#""exit":{},"#, code(&o))), "{j}");
    assert!(
        j.contains(r#""stopped":"time limit of 0 s reached (--max-secs)"#),
        "{j}"
    );
    assert!(
        j.contains(&format!(r#""not_tried":{n},"not_found":0,"#)),
        "{j}"
    );

    // Refused before it starts: the usual --json error line, nothing written.
    for (args, gone) in [
        (vec!["-o", "-"], "-"),
        (vec!["-o", "m", "--mds", "cauchy"], "m"),
    ] {
        let mut a = vec!["unseal", "--salvage", "--json", "v3.sg1"];
        a.extend_from_slice(&args);
        let o = sigil(&d, &a);
        assert_eq!(code(&o), 1, "{}", text(&o));
        let j = one_json_line(&o);
        assert!(
            j.starts_with(r#"{"ok":false,"cmd":"unseal","exit":1,"error":"#),
            "{j}"
        );
        if gone != "-" {
            assert!(!d.join(gone).exists());
        }
    }
}
