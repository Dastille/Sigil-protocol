//! Privacy check for public files: fails `cargo test` when a text file in the
//! repository matches a rule in `scripts/privacy-denylist.txt` (format
//! documented there) or in the optional local file named by
//! `SIGIL_PRIVACY_DENY_EXTRA`.
//!
//! Text files are scanned line by line. PDFs are scanned through `pdftotext`
//! (poppler-utils); if it is missing the check fails and says so, unless
//! `SIGIL_PRIVACY_SKIP_PDF=1` is set, which skips PDFs with a warning written
//! straight to stderr (so `cargo test` shows it even when the test passes).
//! JPEG and PNG files are scanned in their metadata segments (EXIF, XMP, ICC,
//! comments, text chunks, including compressed zTXt/iTXt), not their pixel data.

mod common;

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

#[derive(Default)]
struct Rules {
    deny: Vec<String>,
    allow: Vec<String>,
    allow_file: Vec<String>,
}

fn parse_rules(text: &str, rules: &mut Rules) {
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(t) = line.strip_prefix("deny ") {
            rules.deny.push(t.trim().to_lowercase());
        } else if let Some(t) = line.strip_prefix("allow ") {
            rules.allow.push(t.trim().to_string());
        } else if let Some(t) = line.strip_prefix("allow-file ") {
            rules.allow_file.push(t.trim().to_string());
        } else {
            panic!("privacy denylist: unknown rule line: {raw}");
        }
    }
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn load_rules() -> Rules {
    let mut rules = tracked_rules();
    if let Ok(extra) = std::env::var("SIGIL_PRIVACY_DENY_EXTRA") {
        if !extra.is_empty() {
            let text = fs::read_to_string(&extra).expect("read SIGIL_PRIVACY_DENY_EXTRA");
            parse_rules(&text, &mut rules);
        }
    }
    rules
}

fn is_word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// Case-insensitive search for `term` in `line`, whole-word at alphanumeric edges.
fn contains_term(line: &str, term: &str) -> bool {
    let hay = line.to_lowercase();
    let (h, t) = (hay.as_bytes(), term.as_bytes());
    if t.is_empty() || t.len() > h.len() {
        return false;
    }
    let mut start = 0;
    while let Some(off) = hay[start..].find(term) {
        let i = start + off;
        let before_ok = !is_word(t[0]) || i == 0 || !is_word(h[i - 1]);
        let j = i + t.len();
        let after_ok = !is_word(t[t.len() - 1]) || j == h.len() || !is_word(h[j]);
        if before_ok && after_ok {
            return true;
        }
        start = i + 1;
        while !hay.is_char_boundary(start) {
            start += 1;
        }
    }
    false
}

/// A UUID-shaped token (8-4-4-4-12 hex) anywhere in the line.
fn has_uuid(line: &str) -> bool {
    let b = line.as_bytes();
    let groups = [8, 4, 4, 4, 12];
    let total = 36;
    if b.len() < total {
        return false;
    }
    'outer: for s in 0..=b.len() - total {
        if s > 0 && b[s - 1].is_ascii_hexdigit() {
            continue;
        }
        let mut p = s;
        for (gi, g) in groups.iter().enumerate() {
            for _ in 0..*g {
                if !b[p].is_ascii_hexdigit() {
                    continue 'outer;
                }
                p += 1;
            }
            if gi < 4 {
                if b[p] != b'-' {
                    continue 'outer;
                }
                p += 1;
            }
        }
        if p == b.len() || !b[p].is_ascii_hexdigit() {
            return true;
        }
    }
    false
}

/// Blank out each allowed span (case-sensitive) so the rest of the line is still scanned.
fn mask_allowed(line: &str, rules: &Rules) -> String {
    let mut out = line.to_string();
    for a in &rules.allow {
        if !a.is_empty() {
            out = out.replace(a.as_str(), &" ".repeat(a.len()));
        }
    }
    out
}

fn scan_text(label: &str, text: &str, rules: &Rules, hits: &mut Vec<String>) {
    for (n, raw) in text.lines().enumerate() {
        // A climb (`..`) right after the placeholder must not hide behind the allowed placeholder.
        for a in &rules.allow {
            if a.ends_with('/') && raw.contains(&format!("{a}..")) {
                hits.push(format!("{label}:{}: path climbs out of {a:?}", n + 1));
            }
        }
        let masked = mask_allowed(raw, rules);
        let line = masked.as_str();
        for term in &rules.deny {
            if contains_term(line, term) {
                hits.push(format!("{label}:{}: denied term {term:?}", n + 1));
            }
        }
        if line.to_lowercase().contains("machine") && has_uuid(line) {
            hits.push(format!("{label}:{}: machine id-shaped UUID", n + 1));
        }
    }
}

fn walk(dir: &Path, root: &Path, rules: &Rules, hits: &mut Vec<String>) {
    let mut entries: Vec<_> = fs::read_dir(dir).unwrap().flatten().collect();
    entries.sort_by_key(|e| e.path());
    for e in entries {
        let p = e.path();
        let name = e.file_name();
        let name = name.to_string_lossy();
        let ft = e.file_type().unwrap();
        if ft.is_symlink() || name == ".git" {
            continue; // `.git` is a folder, or a file in a worktree
        }
        if ft.is_dir() {
            if matches!(name.as_ref(), "target" | "node_modules") {
                continue;
            }
            walk(&p, root, rules, hits);
            continue;
        }
        let rel = p
            .strip_prefix(root)
            .unwrap_or(&p)
            .to_string_lossy()
            .replace('\\', "/");
        if rules.allow_file.contains(&rel) {
            continue;
        }
        let Ok(bytes) = fs::read(&p) else { continue };
        scan_bytes(&p, &rel, bytes, rules, hits);
    }
}

fn ext_of(p: &Path) -> String {
    p.extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default()
}

fn scan_bytes(p: &Path, label: &str, bytes: Vec<u8>, rules: &Rules, hits: &mut Vec<String>) {
    match ext_of(p).as_str() {
        "pdf" => scan_pdf(p, label, rules, hits),
        "jpg" | "jpeg" => scan_text(label, &printable_runs(&jpeg_metadata(&bytes)), rules, hits),
        "png" => scan_text(label, &printable_runs(&png_metadata(&bytes)), rules, hits),
        _ => {
            if bytes.contains(&0) {
                return; // other binary (test fixtures, fonts): not scanned
            }
            if let Ok(text) = String::from_utf8(bytes) {
                scan_text(label, &text, rules, hits);
            }
        }
    }
}

/// PDF text through `pdftotext`. Fails closed when the tool is missing.
fn scan_pdf(p: &Path, label: &str, rules: &Rules, hits: &mut Vec<String>) {
    if std::env::var("SIGIL_PRIVACY_SKIP_PDF").as_deref() == Ok("1") {
        // Written to the real stderr, not through `eprintln!`, which the test
        // harness captures and hides for a passing test.
        let _ = writeln!(
            std::io::stderr(),
            "privacy check: WARNING: SIGIL_PRIVACY_SKIP_PDF=1, not scanning {label}"
        );
        return;
    }
    match std::process::Command::new("pdftotext")
        .args(["-q", "-enc", "UTF-8"])
        .arg(p)
        .arg("-")
        .output()
    {
        Ok(out) if out.status.success() => {
            scan_text(label, &String::from_utf8_lossy(&out.stdout), rules, hits);
            let meta = std::process::Command::new("pdfinfo").arg(p).output();
            if let Ok(m) = meta {
                scan_text(
                    &format!("{label} (metadata)"),
                    &String::from_utf8_lossy(&m.stdout),
                    rules,
                    hits,
                );
            }
        }
        Ok(out) => hits.push(format!(
            "{label}: pdftotext failed ({}); cannot check this PDF",
            out.status
        )),
        Err(e) => hits.push(format!(
            "{label}: cannot scan PDF text: pdftotext not found ({e}). Install poppler-utils, \
             or set SIGIL_PRIVACY_SKIP_PDF=1 to skip PDFs knowingly"
        )),
    }
}

/// Runs of 4+ printable ASCII bytes, one per line.
fn printable_runs(b: &[u8]) -> String {
    let mut out = String::new();
    let mut cur = String::new();
    for &c in b {
        if (0x20..0x7f).contains(&c) {
            cur.push(c as char);
        } else {
            if cur.len() >= 4 {
                out.push_str(&cur);
                out.push('\n');
            }
            cur.clear();
        }
    }
    if cur.len() >= 4 {
        out.push_str(&cur);
        out.push('\n');
    }
    out
}

/// JPEG APPn and COM segments before the image data (EXIF, XMP, ICC, comments).
fn jpeg_metadata(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if b.len() < 4 || b[0] != 0xFF || b[1] != 0xD8 {
        return b.to_vec(); // not a JPEG: scan everything
    }
    let mut i = 2;
    while i + 4 <= b.len() && b[i] == 0xFF {
        let marker = b[i + 1];
        if marker == 0xDA || marker == 0xD9 {
            break; // start of scan / end of image
        }
        let len = u16::from_be_bytes([b[i + 2], b[i + 3]]) as usize;
        let end = (i + 2 + len).min(b.len());
        if (0xE0..=0xEF).contains(&marker) || marker == 0xFE {
            out.extend_from_slice(&b[i + 4..end]);
            out.push(0);
        }
        i = end;
    }
    // Anything after the end-of-image marker is also metadata-like.
    if let Some(pos) = b.windows(2).rposition(|w| w == [0xFF, 0xD9]) {
        out.extend_from_slice(&b[pos + 2..]);
    }
    out
}

/// PNG chunks that are not image data (text, EXIF, ICC, time).
fn png_metadata(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if b.len() < 8 || &b[..8] != b"\x89PNG\r\n\x1a\n" {
        return b.to_vec();
    }
    let mut i = 8;
    while i + 8 <= b.len() {
        let len = u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]) as usize;
        let kind = &b[i + 4..i + 8];
        let end = (i + 8 + len).min(b.len());
        if kind != b"IDAT" {
            let data = &b[(i + 8).min(end)..end];
            out.extend_from_slice(data);
            out.push(0);
            if let Some(text) = png_compressed_text(kind, data) {
                out.extend_from_slice(&text);
                out.push(0);
            }
        }
        i = end + 4;
    }
    out
}

/// Inflated text of a zTXt chunk, or of an iTXt chunk with its compression flag set.
fn png_compressed_text(kind: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let key_end = data.iter().position(|&c| c == 0)?;
    let rest = &data[key_end + 1..];
    let compressed = match kind {
        b"zTXt" => rest.get(1..)?,
        b"iTXt" => {
            if *rest.first()? != 1 {
                return None;
            }
            let after = rest.get(2..)?;
            let lang_end = after.iter().position(|&c| c == 0)?;
            let after = &after[lang_end + 1..];
            let tr_end = after.iter().position(|&c| c == 0)?;
            &after[tr_end + 1..]
        }
        _ => return None,
    };
    let mut out = Vec::new();
    flate2::read::ZlibDecoder::new(compressed)
        .take(16 << 20)
        .read_to_end(&mut out)
        .ok()?;
    Some(out)
}

fn scan_path(p: &Path, root: &Path, rules: &Rules, hits: &mut Vec<String>) {
    if p.is_dir() {
        walk(p, root, rules, hits);
    } else if let Ok(bytes) = fs::read(p) {
        scan_bytes(p, &p.to_string_lossy(), bytes, rules, hits);
    }
}

#[test]
fn public_files_carry_no_private_details() {
    let rules = load_rules();
    let root = repo_root();
    let mut hits = Vec::new();
    walk(&root, &root, &rules, &mut hits);
    if let Ok(extra) = std::env::var("SIGIL_PRIVACY_SCAN_EXTRA") {
        for p in extra.split(':').filter(|s| !s.is_empty()) {
            let p = Path::new(p);
            scan_path(p, p, &rules, &mut hits);
        }
    }
    assert!(
        hits.is_empty(),
        "privacy check failed ({} {}); see scripts/privacy-denylist.txt:\n{}",
        hits.len(),
        if hits.len() == 1 { "hit" } else { "hits" },
        hits.join("\n")
    );
}

fn tracked_rules() -> Rules {
    let mut rules = Rules::default();
    let path = repo_root().join("scripts/privacy-denylist.txt");
    parse_rules(
        &fs::read_to_string(&path).expect("read denylist"),
        &mut rules,
    );
    rules
}

fn scan_temp(files: &[(&str, String)], rules: &Rules) -> Vec<String> {
    let dir = common::scratch("privacy");
    for (name, body) in files {
        fs::write(dir.join(name), body).unwrap();
    }
    let mut hits = Vec::new();
    walk(&dir, &dir, rules, &mut hits);
    hits
}

#[test]
fn planted_file_is_caught_and_clean_file_passes() {
    let rules = tracked_rules();
    // Built at run time so this source file itself stays clean.
    let home = ["/ho", "me/someone/"].concat();
    let ws = ["/work", "space/"].concat();
    let m = "machine";
    let id = "0a1b2c3d-0000-4000-8000-00000000abcd";
    let hits = scan_temp(
        &[
            ("home.md", format!("Archive at {home}backup.sigil\n")),
            ("ws.md", format!("Receipt in {ws}receipts\n")),
            ("id.md", format!("{m} {id}\n")),
            ("clean.md", "Archive at /home/me/backup.sigil\n".to_string()),
            (
                "mixed-home.md",
                format!("Example /home/me/x; real copy at {home}x\n"),
            ),
            ("mixed-ws.md", format!("Example /home/me/x and {ws}x\n")),
            (
                "climb.md",
                format!("Archive at /home/me/{}/someone/x\n", ".."),
            ),
        ],
        &rules,
    );
    assert!(hits.iter().any(|h| h.starts_with("home.md:1:")), "{hits:?}");
    assert!(hits.iter().any(|h| h.starts_with("ws.md:1:")), "{hits:?}");
    assert!(hits.iter().any(|h| h.starts_with("id.md:1:")), "{hits:?}");
    assert!(!hits.iter().any(|h| h.starts_with("clean.md")), "{hits:?}");
    // An allowed placeholder exempts only itself, not the rest of the line.
    assert!(
        hits.iter().any(|h| h.starts_with("mixed-home.md:1:")),
        "{hits:?}"
    );
    assert!(
        hits.iter().any(|h| h.starts_with("mixed-ws.md:1:")),
        "{hits:?}"
    );
    assert!(
        hits.iter().any(|h| h.starts_with("climb.md:1:")),
        "{hits:?}"
    );
}

fn png_with(kind: &[u8], data: &[u8]) -> Vec<u8> {
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.extend_from_slice(&(data.len() as u32).to_be_bytes());
    png.extend_from_slice(kind);
    png.extend_from_slice(data);
    png.extend_from_slice(&[0, 0, 0, 0]); // CRC is not checked
    png
}

#[test]
fn compressed_png_text_is_scanned() {
    let rules = tracked_rules();
    let home = ["/ho", "me/someone/"].concat();
    let deflate = |t: &str| {
        let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(t.as_bytes()).unwrap();
        e.finish().unwrap()
    };
    let mut z = b"Comment\0\0".to_vec();
    z.extend_from_slice(&deflate(&format!("saved from {home}pic.png")));
    let mut it = b"Comment\0\x01\0en\0\0".to_vec();
    it.extend_from_slice(&deflate(&format!("saved from {home}pic.png")));
    let mut clean = b"Comment\0\0".to_vec();
    clean.extend_from_slice(&deflate("made with a drawing program"));
    let dir = common::scratch("privacy-png");
    fs::write(dir.join("z.png"), png_with(b"zTXt", &z)).unwrap();
    fs::write(dir.join("i.png"), png_with(b"iTXt", &it)).unwrap();
    fs::write(dir.join("clean.png"), png_with(b"zTXt", &clean)).unwrap();
    let mut hits = Vec::new();
    walk(&dir, &dir, &rules, &mut hits);
    assert!(hits.iter().any(|h| h.starts_with("z.png:")), "{hits:?}");
    assert!(hits.iter().any(|h| h.starts_with("i.png:")), "{hits:?}");
    assert!(!hits.iter().any(|h| h.starts_with("clean.png")), "{hits:?}");
}

#[test]
fn image_metadata_is_scanned_but_pixels_are_not() {
    let rules = tracked_rules();
    let home = ["/ho", "me/someone/"].concat();
    // Minimal JPEG: SOI, COM segment with a path, SOS, "pixel" bytes, EOI.
    let mut leak = vec![0xFF, 0xD8, 0xFF, 0xFE];
    let com = format!("saved from {home}pic.jpg");
    leak.extend_from_slice(&((com.len() + 2) as u16).to_be_bytes());
    leak.extend_from_slice(com.as_bytes());
    leak.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x02]);
    let mut pixels = vec![0xFF, 0xD8, 0xFF, 0xDA, 0x00, 0x02];
    pixels.extend_from_slice(home.as_bytes()); // inside image data: ignored
    pixels.extend_from_slice(&[0xFF, 0xD9]);
    leak.extend_from_slice(&[0xFF, 0xD9]);
    let dir = common::scratch("privacy-img");
    fs::write(dir.join("leak.jpg"), &leak).unwrap();
    fs::write(dir.join("pixels.jpg"), &pixels).unwrap();
    let mut hits = Vec::new();
    walk(&dir, &dir, &rules, &mut hits);
    assert!(hits.iter().any(|h| h.starts_with("leak.jpg:")), "{hits:?}");
    assert!(
        !hits.iter().any(|h| h.starts_with("pixels.jpg")),
        "{hits:?}"
    );
}

#[test]
fn extra_rules_add_terms_and_exemptions() {
    let mut rules = tracked_rules();
    parse_rules("deny examplehost\nallow credit: examplehost\n", &mut rules);
    let hits = scan_temp(
        &[
            ("a.md", "Timed on ExampleHost.\n".to_string()),
            ("b.md", "credit: examplehost\n".to_string()),
            (
                "d.md",
                "credit: examplehost, also examplehost\n".to_string(),
            ),
            ("c.md", "examplehosts is another word\n".to_string()),
        ],
        &rules,
    );
    assert!(hits.iter().any(|h| h.starts_with("a.md:1:")), "{hits:?}");
    assert!(!hits.iter().any(|h| h.starts_with("b.md")), "{hits:?}");
    assert!(hits.iter().any(|h| h.starts_with("d.md:1:")), "{hits:?}");
    assert!(!hits.iter().any(|h| h.starts_with("c.md")), "{hits:?}");
}

#[test]
fn word_edges() {
    let ws = ["/work", "space/"].concat();
    assert!(contains_term("on ExampleHost/Linux", "examplehost"));
    assert!(!contains_term("examplehosts", "examplehost"));
    assert!(contains_term(&format!("x {ws}receipts"), &ws));
    assert!(has_uuid("id 0a1b2c3d-0000-4000-8000-00000000abcd."));
    assert!(!has_uuid("0a1b2c3d-0000-4000-8000"));
}

#[derive(Debug)]
struct FailureRow {
    date: String,
    files: String,
    pattern: String,
    guard: String,
    fix: String,
}

fn strip_ticks(cell: &str) -> String {
    cell.replace('`', "").trim().to_string()
}

/// Split a markdown table line into trimmed cells. A trailing pipe is optional.
fn table_cells(line: &str) -> Option<Vec<String>> {
    let trimmed = line.trim();
    if !trimmed.starts_with('|') {
        return None;
    }
    let trimmed = trimmed.strip_prefix('|').unwrap_or(trimmed);
    let trimmed = trimmed.strip_suffix('|').unwrap_or(trimmed);
    Some(trimmed.split('|').map(|c| c.trim().to_string()).collect())
}

fn is_header(cells: &[String]) -> bool {
    cells.len() == 5
        && cells[0] == "Date"
        && cells[1] == "Files"
        && cells[2] == "Failure pattern"
        && cells[3] == "Guarding test"
        && cells[4] == "Fix"
}

fn is_separator(cells: &[String]) -> bool {
    !cells.is_empty()
        && cells
            .iter()
            .all(|c| !c.is_empty() && c.chars().all(|ch| ch == '-' || ch == ':') && c.contains('-'))
}

fn parse_failure_memory(text: &str) -> Result<Vec<FailureRow>, String> {
    let mut rows = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let Some(cells) = table_cells(line) else {
            continue;
        };
        if is_header(&cells) || is_separator(&cells) {
            continue;
        }
        if cells.len() != 5 {
            return Err(format!(
                "line {}: expected 5 cells, found {}",
                n + 1,
                cells.len()
            ));
        }
        if strip_ticks(&cells[4]).is_empty() {
            return Err(format!("line {}: Fix cell is empty", n + 1));
        }
        rows.push(FailureRow {
            date: cells[0].clone(),
            files: strip_ticks(&cells[1]),
            pattern: cells[2].clone(),
            guard: strip_ticks(&cells[3]),
            fix: strip_ticks(&cells[4]),
        });
    }
    if rows.is_empty() {
        return Err("failure memory table has no rows".to_string());
    }
    Ok(rows)
}

fn rust_sources(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = fs::read_dir(&dir).unwrap_or_else(|e| panic!("read {}: {e}", dir.display()));
        for entry in entries {
            let entry = entry.unwrap_or_else(|e| panic!("dirent: {e}"));
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                let text = fs::read_to_string(&path)
                    .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
                out.push(text);
            }
        }
    }
    out
}

/// `true` when `#[test]` sits above `fn_at`, with only attributes, doc comments,
/// and blank lines between them.
fn fn_has_test_attr(text: &str, fn_at: usize) -> bool {
    let line_start = text[..fn_at].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let mut rest = &text[..line_start];
    let mut saw_test = false;
    loop {
        let trimmed = rest.trim_end();
        if trimmed.is_empty() {
            break;
        }
        let start = trimmed.rfind('\n').map(|i| i + 1).unwrap_or(0);
        let line = trimmed[start..].trim();
        if line.starts_with("///") || line.starts_with("//!") {
            rest = &trimmed[..start];
            continue;
        }
        if let Some(inner) = line.strip_prefix("#[").and_then(|s| s.strip_suffix(']')) {
            if inner.trim() == "test" {
                saw_test = true;
            }
            rest = &trimmed[..start];
            continue;
        }
        break;
    }
    saw_test
}

/// `fn name` as a whole word, so `fn seal` does not match `fn seal_ex`.
fn sources_have_fn(sources: &[String], name: &str) -> bool {
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return false;
    }
    let needle = format!("fn {name}");
    for text in sources {
        let bytes = text.as_bytes();
        let mut from = 0;
        while let Some(rel) = text[from..].find(&needle) {
            let at = from + rel;
            let end = at + needle.len();
            let before_ok =
                at == 0 || (!bytes[at - 1].is_ascii_alphanumeric() && bytes[at - 1] != b'_');
            let after_ok =
                end == bytes.len() || (!bytes[end].is_ascii_alphanumeric() && bytes[end] != b'_');
            if before_ok && after_ok && fn_has_test_attr(text, at) {
                return true;
            }
            from = at + 1;
        }
    }
    false
}

fn agents_has_heading(root: &Path, guard: &str) -> bool {
    let heading = format!("## {guard}");
    let text = fs::read_to_string(root.join("AGENTS.md"))
        .unwrap_or_else(|e| panic!("read AGENTS.md: {e}"));
    text.lines().any(|line| line.trim() == heading)
}

fn check_failure_rows(root: &Path, rows: &[FailureRow], sources: &[String]) -> Result<(), String> {
    for (i, row) in rows.iter().enumerate() {
        let at = format!("row {}", i + 1);
        if row.pattern.is_empty() {
            return Err(format!("{at}: Failure pattern cell is empty"));
        }
        if row.files == "process" {
            if row.guard.is_empty() {
                return Err(format!("{at}: Guarding test cell is empty"));
            }
            if !agents_has_heading(root, &row.guard) {
                return Err(format!("{at}: AGENTS.md has no heading `## {}`", row.guard));
            }
            continue;
        }
        if row.files.is_empty() {
            return Err(format!("{at}: Files cell is empty"));
        }
        for path in row.files.split(',') {
            let path = path.trim();
            if path.is_empty() || !root.join(path).exists() {
                return Err(format!("{at}: Files path does not exist: {path}"));
            }
        }
        if !sources_have_fn(sources, &row.guard) {
            return Err(format!(
                "{at}: Guarding test `{0}` has no #[test] fn {0} under crate/sigil/",
                row.guard
            ));
        }
    }
    for i in 0..rows.len() {
        for j in (i + 1)..rows.len() {
            let (a, b) = (&rows[i], &rows[j]);
            if a.date == b.date
                && a.files == b.files
                && a.pattern == b.pattern
                && a.guard == b.guard
                && a.fix == b.fix
            {
                return Err(format!("duplicate row {} and {}", i + 1, j + 1));
            }
        }
    }
    Ok(())
}

fn expect_parse_err(text: &str, needle: &str) {
    let err = parse_failure_memory(text).expect_err(text);
    assert!(
        err.contains(needle),
        "error `{err}` does not contain `{needle}`"
    );
}

fn expect_rows_ok(root: &Path, sources: &[String], text: &str, n: usize) {
    let rows = parse_failure_memory(text).unwrap_or_else(|e| panic!("{text}: {e}"));
    assert_eq!(rows.len(), n, "{text}");
    check_failure_rows(root, &rows, sources).unwrap_or_else(|e| panic!("{text}: {e}"));
}

/// The failure-memory table names files and tests that exist. Lives in this
/// program so the suite does not gain another test binary.
///
/// Header and separator rows are skipped. Extra spaces, backticks around names
/// and paths, and a trailing pipe are all accepted. A prose line that contains
/// a pipe is not a row. An empty table, a row with the wrong number of cells,
/// an empty Fix cell, a missing file, or a guarding test with no `fn` under
/// `crate/sigil/` fails, as does a helper `fn` with no `#[test]`, an empty
/// Failure pattern, or two rows whose five cells match after trimming. A
/// process row (Files is the word `process`) names an `AGENTS.md` heading
/// (`##` plus the cell) and does not need a function.
#[test]
fn failure_memory_rows_match_the_tree() {
    let root = repo_root();
    let sources = rust_sources(&root.join("crate/sigil"));
    let text = fs::read_to_string(root.join("docs/FAILURE-MEMORY.md"))
        .unwrap_or_else(|e| panic!("read docs/FAILURE-MEMORY.md: {e}"));
    let rows =
        parse_failure_memory(&text).unwrap_or_else(|e| panic!("docs/FAILURE-MEMORY.md: {e}"));
    check_failure_rows(&root, &rows, &sources)
        .unwrap_or_else(|e| panic!("docs/FAILURE-MEMORY.md: {e}"));

    // A name that is only a prefix of a real function is not that function.
    assert!(sources_have_fn(&sources, "word_edges"));
    assert!(!sources_have_fn(&sources, "sea"));
    assert!(!sources_have_fn(&sources, "strip_ticks"));
    assert!(!sources_have_fn(&sources, "wait_exit"));
    assert!(!sources_have_fn(
        &sources,
        "padding_shard_with_rotten_crc_is_not_unrecoverab"
    ));

    let good = "\
| Date | Files | Failure pattern | Guarding test | Fix |
| --- | --- | --- | --- | --- |
| :--- | :--- | :--- | :--- | :--- |
|  2026-01-01  |  `crate/sigil/src/lib.rs`  |  one pattern.  |  `word_edges`  |  #1  |
| 2026-01-02 | crate/sigil/src/lib.rs | one pattern. | word_edges | #1
| 2026-01-03 | `process` | one pattern. | Scope | #1 |
";
    expect_rows_ok(&root, &sources, good, 3);

    expect_parse_err("", "no rows");
    expect_parse_err(
        "| Date | Files | Failure pattern | Guarding test | Fix |\n| --- | --- | --- | --- | --- |\n",
        "no rows",
    );
    expect_parse_err(
        "| 2026-01-01 | crate/sigil/src/lib.rs | one pattern. | seal |\n",
        "expected 5 cells, found 4",
    );
    expect_parse_err(
        "| 2026-01-01 | crate/sigil/src/lib.rs | one pattern. | seal |  |\n",
        "Fix cell is empty",
    );

    let missing_fn = "\
| 2026-01-01 | `crate/sigil/src/lib.rs` | one pattern. | `this_test_does_not_exist` | #1 |
";
    let rows = parse_failure_memory(missing_fn).unwrap();
    let err = check_failure_rows(&root, &rows, &sources).unwrap_err();
    assert!(err.contains("this_test_does_not_exist"), "{err}");

    let missing_path = "\
| 2026-01-01 | crate/sigil/src/no-such-file.rs | one pattern. | word_edges | #1 |
";
    let rows = parse_failure_memory(missing_path).unwrap();
    let err = check_failure_rows(&root, &rows, &sources).unwrap_err();
    assert!(err.contains("no-such-file.rs"), "{err}");

    // The shortest repeated cell is not a path, not a function, and not `process`.
    let same = "| x | x | x | x | x |\n";
    let rows = parse_failure_memory(same).unwrap();
    let err = check_failure_rows(&root, &rows, &sources).unwrap_err();
    assert!(err.contains("does not exist"), "{err}");

    // A row of single dashes is a separator, not a broken data row.
    expect_parse_err("prose without a table\n| - | - | - | - | - |\n", "no rows");

    // A prose line that contains a pipe is not a table row.
    let prose = "\
see a | b in the text
| Date | Files | Failure pattern | Guarding test | Fix |
| --- | --- | --- | --- | --- |
| 2026-01-01 | crate/sigil/src/lib.rs | one pattern. | word_edges | #1 |
see a | b in the text
";
    expect_rows_ok(&root, &sources, prose, 1);

    let empty_guard = "\
| 2026-01-01 | process | one pattern. |  | #1 |
";
    let rows = parse_failure_memory(empty_guard).unwrap();
    let err = check_failure_rows(&root, &rows, &sources).unwrap_err();
    assert!(err.contains("empty"), "{err}");

    let missing_section = "\
| 2026-01-01 | `process` | one pattern. | `No Such Section` | #1 |
";
    let rows = parse_failure_memory(missing_section).unwrap();
    let err = check_failure_rows(&root, &rows, &sources).unwrap_err();
    assert!(err.contains("No Such Section"), "{err}");

    let helper = "\
| 2026-01-01 | crate/sigil/src/lib.rs | one pattern. | strip_ticks | #1 |
";
    let rows = parse_failure_memory(helper).unwrap();
    let err = check_failure_rows(&root, &rows, &sources).unwrap_err();
    assert!(err.contains("strip_ticks"), "{err}");

    let helper = "\
| 2026-01-01 | crate/sigil/src/lib.rs | one pattern. | wait_exit | #1 |
";
    let rows = parse_failure_memory(helper).unwrap();
    let err = check_failure_rows(&root, &rows, &sources).unwrap_err();
    assert!(err.contains("wait_exit"), "{err}");

    let blank_pattern = "\
| 2026-01-01 | crate/sigil/src/lib.rs |  | word_edges | #1 |
";
    let rows = parse_failure_memory(blank_pattern).unwrap();
    let err = check_failure_rows(&root, &rows, &sources).unwrap_err();
    assert!(err.contains("Failure pattern"), "{err}");

    let dup = "\
| 2026-01-01 | crate/sigil/src/lib.rs | one pattern. | word_edges | #1 |
| 2026-01-01 | crate/sigil/src/lib.rs | one pattern. | word_edges | #1 |
";
    let rows = parse_failure_memory(dup).unwrap();
    let err = check_failure_rows(&root, &rows, &sources).unwrap_err();
    assert!(err.contains("duplicate"), "{err}");
}
