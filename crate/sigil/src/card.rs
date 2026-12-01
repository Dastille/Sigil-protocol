//! The "What it is" card that `sigil scry` and `sigil verify` show a person at a terminal.
//!
//! It holds the same keyless facts as [`crate::identify::rows`] (no new reads), laid out so
//! the kind of file is the first thing seen:
//!
//! ```text
//! ╭──────────────────────────────────────────────────────────────╮
//! │ SIGIL ARCHIVE · Seal                     NO LOCK  ✓ HEALTHY  │
//! ├─ IDENTITY ───────────────────────────────────────────────────┤
//! │   Type         Sigil Archive, one file                       │
//! │   Name         photo.jpg                                     │
//! ├─ PROTECTION ─────────────────────────────────────────────────┤
//! │   Lock         none (anyone with the file can open it)       │
//! ...
//! ╰──────────────────────────────────────────────────────────────╯
//! ── Details (technical) ─────────────────────────────────────────
//! ```
//!
//! Sections are always Identity, Protection, Integrity, then Features as a bullet list.
//! Each row states one fact in words (no bare "yes" or "no", no row repeating another).
//! Every status carries a symbol and a word, so it reads without color; color is only for
//! health (green healthy, amber needs repair, red not recoverable) and only when asked
//! for. Being locked or not is neither good nor bad, so the lock is never colored.
//! Without a UTF-8 locale (or with `SIGIL_ASCII=1`) the frame is plain ASCII.
//! Stored names are shown escaped ([`crate::shown::name`]), so they cannot style the card.

use crate::identify::{About, Label, Lock, Signed, TomePeek, Tone, What};
use std::collections::BTreeMap;

/// Narrowest and widest card, in terminal columns.
pub const MIN_WIDTH: usize = 56;
/// Widest card: wider than this is harder to read, not easier.
pub const MAX_WIDTH: usize = 100;
/// Width of the key column inside a section.
const KEY_W: usize = 15;

/// How to draw the card.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CardStyle {
    /// Emit ANSI color codes.
    pub color: bool,
    /// Unicode frame and symbols; `false` gives pure ASCII.
    pub unicode: bool,
    /// Total width in columns (clamped to [`MIN_WIDTH`]..=[`MAX_WIDTH`]).
    pub width: usize,
}

impl CardStyle {
    /// From the environment: color when `stderr_tty`, `NO_COLOR` is unset or empty and
    /// `TERM` is not `dumb` (or whenever `CLICOLOR_FORCE` is a non-`0` value); Unicode when
    /// the locale (`LC_ALL`, else `LC_CTYPE`, else `LANG`) is UTF-8 and `SIGIL_ASCII` is
    /// not set; `cols` is the terminal width when known.
    pub fn from_env(stderr_tty: bool, cols: Option<usize>) -> CardStyle {
        let var = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        let on = |k: &str| var(k).is_some_and(|v| v != "0");
        let no_color = var("NO_COLOR").is_some();
        let dumb = var("TERM").as_deref() == Some("dumb");
        let locale = var("LC_ALL")
            .or_else(|| var("LC_CTYPE"))
            .or_else(|| var("LANG"))
            .unwrap_or_default()
            .to_ascii_lowercase();
        let utf8 = locale.contains("utf-8") || locale.contains("utf8");
        CardStyle {
            color: on("CLICOLOR_FORCE") || (stderr_tty && !no_color && !dumb),
            unicode: utf8 && !on("SIGIL_ASCII"),
            width: cols.unwrap_or(MAX_WIDTH),
        }
    }
}

/// One `key  value` line in a section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub key: &'static str,
    pub value: String,
    /// Colors the value when set.
    pub tone: Option<Tone>,
    /// Put the tone's symbol (✓ ⚠ ✗) before the value.
    pub mark: bool,
}

/// The card's content, before drawing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Card {
    /// Kind, in capitals: `SIGIL ARCHIVE · Seal`, `TOME`, `VAULT`.
    pub title: String,
    /// Short badges on the title line: lock state, then status. `true` puts the tone's
    /// symbol before the word.
    pub badges: Vec<(String, Tone, bool)>,
    pub identity: Vec<Row>,
    pub protection: Vec<Row>,
    pub integrity: Vec<Row>,
    pub features: Vec<String>,
    /// A short note on the Details rule (what the technical check below looks at).
    pub details_note: Option<&'static str>,
}

fn row(key: &'static str, value: impl Into<String>) -> Row {
    Row {
        key,
        value: value.into(),
        tone: None,
        mark: false,
    }
}

fn toned(key: &'static str, value: impl Into<String>, tone: Tone) -> Row {
    Row {
        key,
        value: value.into(),
        tone: Some(tone),
        mark: true,
    }
}

fn size_text(n: u64) -> String {
    let human = crate::pretty::human_bytes(n);
    if n < 1024 {
        return human;
    }
    let digits = n.to_string();
    let mut grouped = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            grouped.push(',');
        }
        grouped.push(c);
    }
    format!("{human} ({grouped} bytes)")
}

fn name_text(n: &str) -> String {
    let shown = crate::shown::name(n);
    if n.len() >= 16 {
        format!("{shown} (the label keeps only the first 16 bytes of a name)")
    } else {
        shown
    }
}

fn count(n: u64, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

/// Repair data in plain words: how many pieces it can lose, and the style that sets it.
fn repair_text(l: &Label) -> String {
    let style = crate::identify::style_name(l.mode);
    let spare = l.total.saturating_sub(l.need);
    if spare == 0 {
        return format!(
            "none ({style} style: all {} pieces are needed, so any damage loses data)",
            l.total
        );
    }
    let pct = (u64::from(spare) * 100 + u64::from(l.total) / 2) / u64::from(l.total.max(1));
    format!(
        "survives losing up to {spare} of {} pieces (about {pct}%); {style} style",
        l.total
    )
}

/// Plain-word features of a label (Keystone and Ember explained). Facts already shown in
/// another row (the lock, hidden name and size) are not repeated here.
fn label_features(l: &Label, archive: bool, out: &mut Vec<String>) {
    if l.compressed {
        out.push("compressed".into());
    }
    if l.keystone {
        out.push("Keystone: spare copies of the label, so a damaged front still reads".into());
    }
    if l.ember {
        out.push("Ember: a copy of the label inside every piece".into());
    }
    if l.covenant {
        out.push("covenant attached".into());
    }
    if l.private_label && archive {
        out.push("whether it is padded is inside the lock too".into());
    }
    if l.from_spare {
        out.push("front label damaged: read from a spare copy (Keystone)".into());
    }
}

fn keys(n: u32) -> String {
    count(u64::from(n), "key", "keys")
}

/// One `Lock` row that says what opens it, in the normal text color (being locked or not
/// is neither good nor bad), and a neutral badge.
fn lock_row(l: &Label, c: &mut Card) {
    let older = l.encrypted && !l.private_label;
    let tail = if older {
        "; this older lock leaves the name and size readable"
    } else {
        ""
    };
    let text = match l.lock {
        Lock::None => "none (anyone with the file can open it)".to_string(),
        Lock::Passphrase => {
            format!("Ward passphrase, needed to open (a Talisman key file works too){tail}")
        }
        Lock::Recipients(n) => {
            format!(
                "identity key (encrypt-to, {}) needed to open{tail}",
                keys(n)
            )
        }
        Lock::PassOrRecipients(n) => {
            format!("passphrase OR identity key ({}) opens it{tail}", keys(n))
        }
        Lock::Locked => "locked; which kind of key could not be read".to_string(),
        Lock::Unknown => "unknown (label unreadable)".to_string(),
    };
    c.protection.push(row("Lock", text));
    match l.lock {
        Lock::None => c.badges.push(("NO LOCK".into(), Tone::Neutral, false)),
        Lock::Unknown => {}
        _ => c.badges.push(("LOCKED".into(), Tone::Neutral, false)),
    }
}

/// Lay out the facts of `a` as a card (no drawing yet). `file` is the file name as given
/// on the command line, used to name a piece the way its file is named.
pub fn card(a: &About, file: Option<&str>) -> Card {
    let mut c = Card {
        title: String::new(),
        badges: Vec::new(),
        identity: Vec::new(),
        protection: Vec::new(),
        integrity: Vec::new(),
        features: Vec::new(),
        details_note: None,
    };
    let l = a
        .label
        .as_ref()
        .or_else(|| a.piece.as_ref().and_then(|p| p.label.as_ref()));
    let id_name_size = |c: &mut Card, name: Option<&str>, size: Option<u64>, hidden: bool| match (
        name.filter(|n| !n.is_empty()),
        size,
    ) {
        (None, None) if hidden => c.identity.push(row(
            "Name, size",
            "hidden inside the lock (the fingerprint too)",
        )),
        (n, s) => {
            if let Some(n) = n {
                c.identity.push(row("Name", name_text(n)));
            }
            if let Some(s) = s {
                c.identity.push(row("Size", size_text(s)));
            }
        }
    };
    let mut part_status: Option<String> = None;
    match a.what {
        What::Archive => {
            let style = l.map(|l| crate::identify::style_name(l.mode));
            c.title = match style {
                Some(s) => format!("SIGIL ARCHIVE · {s}"),
                None => "SIGIL ARCHIVE".into(),
            };
            match l {
                Some(l) => {
                    c.identity.push(row("Type", "Sigil Archive, one file"));
                    id_name_size(&mut c, l.name.as_deref(), l.size, l.private_label);
                    if l.name.as_deref() == Some(crate::identify::TOME_BODY_NAME) {
                        c.identity.push(row(
                            "Note",
                            "a Tome keeps its inside under that name: this may be a Tome whose head is damaged",
                        ));
                    }
                }
                None => {
                    c.identity
                        .push(row("Type", "Sigil Archive (its label could not be read)"));
                }
            }
        }
        What::LargeFile => {
            let lf = a.large.as_ref();
            let style = l.map(|l| crate::identify::style_name(l.mode));
            c.title = match style {
                Some(st) => format!("SIGIL ARCHIVE · {st}"),
                None => "SIGIL ARCHIVE".into(),
            };
            let parts = lf.map(|f| count(u64::from(f.parts), "part", "parts"));
            c.identity.push(row(
                "Type",
                match &parts {
                    Some(p) => format!("Sigil Archive, one large file in {p}"),
                    None => "Sigil Archive, one large file".into(),
                },
            ));
            if let Some(f) = lf {
                id_name_size(&mut c, f.name.as_deref(), f.size, f.name.is_none());
            }
        }
        What::Tome => {
            c.title = "TOME".into();
            c.identity
                .push(row("Type", "Tome, a whole folder in one file"));
            if let Some(n) = a.members {
                c.identity.push(row("Files", count(n, "file", "files")));
            }
            let (layout, details) = crate::identify::tome_layout(a.tome_version);
            let layout = if layout == "folder list inside the repair data" {
                "folder list kept inside the repair data, so it can be rebuilt too"
            } else {
                layout
            };
            c.identity.push(row("Layout", layout));
            if let Some(d) = details {
                c.features.push(d.into());
            }
        }
        What::Constellation => {
            let codex = a.codex.as_ref();
            c.title = "CONSTELLATION".into();
            c.identity
                .push(row("Type", "constellation, a named list of archived files"));
            if let Some(n) = codex.and_then(|c| c.name.as_deref()) {
                c.identity.push(row("Name", crate::shown::name(n)));
            }
            if let Some(n) = a.members {
                c.identity.push(row("Files", count(n, "file", "files")));
            }
        }
        What::Atlas => {
            c.title = "ATLAS".into();
            c.identity.push(row(
                "Type",
                "atlas bag, a constellation packed into one file",
            ));
            if let Some(n) = a.members {
                c.identity.push(row("Files", count(n, "file", "files")));
            }
        }
        What::CodexVault => {
            let x = a.codex.clone().unwrap_or_default();
            c.title = "VAULT".into();
            let of = x.vault_of.unwrap_or("file or folder");
            c.identity.push(row(
                "Type",
                format!("Codex vault, the saved versions of one {of}"),
            ));
            if let Some(n) = &x.name {
                c.identity.push(row("Name", crate::shown::name(n)));
            }
            if let Some(n) = x.count {
                c.identity.push(row("Versions", n.to_string()));
            }
            match x.recipients {
                Some(0) => c.protection.push(row(
                    "Lock",
                    "each version can have its own lock; a new version is unlocked unless you ask",
                )),
                Some(n) => c.protection.push(row(
                    "Lock",
                    format!(
                        "new versions are locked to {}",
                        count(n, "remembered identity key", "remembered identity keys")
                    ),
                )),
                None => {}
            }
            c.features.extend(x.features.iter().map(|s| s.to_string()));
        }
        What::CodexLog => {
            let x = a.codex.clone().unwrap_or_default();
            c.title = "SEGMENT LOG".into();
            c.identity
                .push(row("Type", "Codex segment log, entries added over time"));
            if let Some(n) = &x.name {
                c.identity.push(row("Name", crate::shown::name(n)));
            }
            if let Some(n) = x.count {
                c.identity.push(row("Entries", n.to_string()));
            }
            c.integrity.push(match x.signer {
                Some(pk) => row(
                    "Signed",
                    format!(
                        "every write must be signed by key {} (checked by `sigil log verify`, not here)",
                        crate::identify::short_key(&pk)
                    ),
                ),
                None => row("Signed", "unsigned log (writes carry no signature)"),
            });
            c.features.extend(x.features.iter().map(|s| s.to_string()));
        }
        What::Piece => {
            c.title = "PIECE".into();
            c.details_note = Some("checks it as if it were a whole archive");
            match &a.piece {
                Some(p) => {
                    let nth = ordinal(p.number);
                    let which = if p.number <= p.total {
                        format!("the {nth} of {} pieces", p.total)
                    } else {
                        format!("an extra piece (Deluge), number {}", p.number)
                    };
                    let shown_file = file.map(crate::shown::name);
                    c.identity.push(row(
                        "Piece",
                        match &shown_file {
                            Some(f) => format!("file {f}, {which}"),
                            None => which.clone(),
                        },
                    ));
                    if let Some(pl) = &p.label {
                        match pl.name.as_deref().filter(|n| !n.is_empty()) {
                            Some(n) => c.identity.push(row("Archive of", name_text(n))),
                            None if pl.private_label => c
                                .identity
                                .push(row("Archive of", "name and size hidden inside the lock")),
                            None => {}
                        }
                        if let Some(s) = pl.size {
                            c.identity.push(row("Original size", size_text(s)));
                        }
                    }
                    let gather = format!(
                        "any {} of the {} rebuild the archive (`sigil gather`)",
                        p.need, p.total
                    );
                    part_status = Some(match p.intact {
                        Some(true) => format!("this piece is fine: {gather}"),
                        Some(false) => {
                            format!("this piece is damaged: use other pieces; {gather}")
                        }
                        None => format!("this piece could not be checked: {gather}"),
                    });
                }
                None => c.identity.push(row(
                    "Piece",
                    "one piece of a Sigil Archive (its header could not be read)",
                )),
            }
        }
        What::Mana => {
            c.title = "MANA PACKET".into();
            c.details_note = Some("checks it as if it were a whole archive");
            match &a.mana {
                Some(m) => {
                    c.identity.push(row(
                        "Type",
                        "one Channel mana packet, made by `sigil deluge --channel`",
                    ));
                    c.identity
                        .push(row("Archive size", size_text(m.info.archive_len)));
                    let about_n = count(m.info.source_symbols, "packet", "packets");
                    part_status = Some(format!(
                        "this packet is fine: about {about_n} (any ones; a few extra make it near-certain) rebuild the archive (`sigil gather`)"
                    ));
                }
                None => c.identity.push(row(
                    "Type",
                    "one Channel mana packet (its header could not be read)",
                )),
            }
        }
    }
    if let Some(l) = l {
        if !matches!(a.what, What::CodexVault | What::CodexLog) {
            lock_row(l, &mut c);
        }
        if !matches!(a.what, What::Constellation | What::Piece) {
            let line = repair_text(l);
            let line = match a.what {
                What::LargeFile => format!("each part {line}"),
                What::Tome if a.large.is_some() => format!("each part {line}"),
                What::Tome if a.tome_version == Some(1) => format!("each file {line}"),
                _ => line,
            };
            c.integrity.insert(0, row("Repair data", line));
        }
        label_features(l, a.what == What::Archive, &mut c.features);
    } else if matches!(a.what, What::Archive | What::LargeFile | What::Tome) {
        c.protection.push(row("Lock", "unknown (label unreadable)"));
    }
    match &a.signed {
        Signed::None => c
            .integrity
            .push(row("Signed", "not signed (no .sig file beside it)")),
        Signed::Valid(pk) => c.integrity.push(row(
            "Signed",
            format!(
                "signature matches this file (key {}; check that you trust this key)",
                crate::identify::short_key(pk)
            ),
        )),
        Signed::Invalid(why) => c.integrity.push(toned(
            "Signed",
            format!("signature does NOT match this file: {why}"),
            Tone::Bad,
        )),
        Signed::NotChecked => {}
    }
    if let Some(s) = &a.status {
        // A piece or packet that checks out is described as itself; the whole-archive
        // check stays under Details.
        let part = matches!(a.what, What::Piece | What::Mana);
        let text = match (&part_status, a.tone) {
            (Some(p), Tone::Good) => p.clone(),
            (Some(p), _) if a.what == What::Piece => p.clone(),
            _ => s.clone(),
        };
        c.integrity.push(toned("Status", text, a.tone));
        let word = match (a.tone, part, a.what) {
            (Tone::Good, false, _) => "HEALTHY",
            (Tone::Good, true, What::Mana) => "PACKET OK",
            (Tone::Good, true, _) => "PIECE OK",
            (Tone::Warn, _, _) => "NEEDS REPAIR",
            (Tone::Bad, false, _) => "NOT RECOVERABLE",
            (Tone::Bad, true, _) => "DAMAGED",
            (Tone::Neutral, _, _) => "NOT CHECKED",
        };
        c.badges
            .push((word.into(), a.tone, a.tone != Tone::Neutral));
    }
    if c.features.is_empty() && matches!(a.what, What::Archive | What::LargeFile) {
        c.features.push("none beyond the basics".into());
    }
    c
}

/// `1st`, `2nd`, `3rd`, `4th`, ... `11th`, `12th`, `13th`, `21st`.
fn ordinal(n: u32) -> String {
    let suffix = match (n % 10, n % 100) {
        (_, 11..=13) => "th",
        (1, _) => "st",
        (2, _) => "nd",
        (3, _) => "rd",
        _ => "th",
    };
    format!("{n}{suffix}")
}

struct Glyphs {
    tl: &'static str,
    tr: &'static str,
    bl: &'static str,
    br: &'static str,
    h: &'static str,
    v: &'static str,
    lt: &'static str,
    rt: &'static str,
    bullet: &'static str,
}

const UNI: Glyphs = Glyphs {
    tl: "╭",
    tr: "╮",
    bl: "╰",
    br: "╯",
    h: "─",
    v: "│",
    lt: "├",
    rt: "┤",
    bullet: "•",
};

const ASCII: Glyphs = Glyphs {
    tl: "+",
    tr: "+",
    bl: "+",
    br: "+",
    h: "-",
    v: "|",
    lt: "+",
    rt: "+",
    bullet: "*",
};

/// Symbol for a tone: each reads on its own, without color.
fn mark(t: Tone, unicode: bool) -> &'static str {
    match (t, unicode) {
        (Tone::Good, true) => "✓",
        (Tone::Warn, true) => "⚠",
        (Tone::Bad, true) => "✗",
        (Tone::Neutral, true) => "·",
        (Tone::Good, false) => "[ok]",
        (Tone::Warn, false) => "[!]",
        (Tone::Bad, false) => "[x]",
        (Tone::Neutral, false) => "[-]",
    }
}

fn sgr(t: Tone) -> &'static str {
    match t {
        Tone::Good => "32",
        Tone::Warn => "38;5;214",
        Tone::Bad => "1;31",
        Tone::Neutral => "0",
    }
}

/// Terminal columns a string takes (wide East Asian and emoji count 2).
pub fn cols(s: &str) -> usize {
    s.chars()
        .map(|c| {
            let u = c as u32;
            let wide = matches!(u,
                0x1100..=0x115F | 0x2E80..=0x303E | 0x3041..=0xA4CF | 0xAC00..=0xD7A3
                | 0xF900..=0xFAFF | 0xFE30..=0xFE4F | 0xFF00..=0xFF60 | 0xFFE0..=0xFFE6
                | 0x1F300..=0x1F64F | 0x1F900..=0x1F9FF | 0x20000..=0x3FFFD);
            if wide {
                2
            } else {
                1
            }
        })
        .sum()
}

/// Split `s` into lines of at most `w` columns, at spaces where possible.
fn fit(s: &str, w: usize, ell: &str) -> String {
    if cols(s) <= w {
        return s.to_string();
    }
    let keep = w.saturating_sub(cols(ell));
    let mut out = String::new();
    for ch in s.chars() {
        let next = format!("{out}{ch}");
        if cols(&next) > keep {
            break;
        }
        out = next;
    }
    out.push_str(ell);
    out
}

pub fn wrap(s: &str, w: usize) -> Vec<String> {
    let w = w.max(8);
    let mut out = Vec::new();
    let mut cur = String::new();
    for word in s.split(' ') {
        let mut word = word.to_string();
        loop {
            let need = if cur.is_empty() {
                cols(&word)
            } else {
                cols(&cur) + 1 + cols(&word)
            };
            if need <= w {
                if !cur.is_empty() {
                    cur.push(' ');
                }
                cur.push_str(&word);
                break;
            }
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
                continue;
            }
            // One word longer than the line: cut it.
            let mut head = String::new();
            let mut rest = word.chars();
            for ch in rest.by_ref() {
                if cols(&head) + cols(&ch.to_string()) > w {
                    out.push(std::mem::take(&mut head));
                    head.push(ch);
                    break;
                }
                head.push(ch);
            }
            word = format!("{head}{}", rest.as_str());
            if cols(&word) <= w {
                cur = word;
                break;
            }
        }
    }
    if !cur.is_empty() || out.is_empty() {
        out.push(cur);
    }
    out
}

/// A line made of `(text, SGR code)` pieces; width comes from the text only.
struct Out<'a> {
    st: &'a CardStyle,
    s: String,
}

impl Out<'_> {
    fn paint(&self, code: &str, text: &str) -> String {
        if self.st.color && !code.is_empty() && code != "0" && !text.is_empty() {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }
    fn push(&mut self, code: &str, text: &str) {
        let t = self.paint(code, text);
        self.s.push_str(&t);
    }
}

const FRAME: &str = "38;5;242";
const GOLD: &str = "38;5;179";
const DIM: &str = "2";
/// Row keys: a quiet gray, so the gold section names and colored statuses stand out.
const KEY: &str = "38;5;248";

/// The card's own separators in ASCII when the frame is ASCII (stored names are kept).
fn fold(s: &str, unicode: bool) -> String {
    if unicode {
        s.to_string()
    } else {
        s.replace(" · ", " - ").replace('…', "...")
    }
}

/// Draw `c` with `st`. Every line of the frame is exactly the card width.
pub fn draw(c: &Card, st: &CardStyle) -> String {
    let g = if st.unicode { &UNI } else { &ASCII };
    let folded;
    let c = if st.unicode {
        c
    } else {
        let f = |s: &String| fold(s, false);
        let fr = |rs: &Vec<Row>| {
            rs.iter()
                .map(|r| Row {
                    value: fold(&r.value, false),
                    ..r.clone()
                })
                .collect()
        };
        folded = Card {
            title: f(&c.title),
            badges: c.badges.clone(),
            identity: fr(&c.identity),
            protection: fr(&c.protection),
            integrity: fr(&c.integrity),
            features: c.features.iter().map(f).collect(),
            details_note: c.details_note,
        };
        &folded
    };
    let w = st.width.clamp(MIN_WIDTH, MAX_WIDTH);
    let inner = w - 4;
    let mut o = Out {
        st,
        s: String::new(),
    };
    let rule = |n: usize| g.h.repeat(n);
    // Top.
    o.push(FRAME, &format!("{}{}{}", g.tl, rule(w - 2), g.tr));
    o.s.push('\n');
    // Title line: kind on the left, badges on the right.
    let badges: Vec<(String, Tone)> = c
        .badges
        .iter()
        .map(|(b, t, marked)| {
            let m = if *marked {
                format!("{} {b}", mark(*t, st.unicode))
            } else {
                b.clone()
            };
            (m, *t)
        })
        .collect();
    let bw: usize =
        badges.iter().map(|(b, _)| cols(b)).sum::<usize>() + 2 * badges.len().saturating_sub(1);
    let title_room = inner.saturating_sub(bw + 2).max(8);
    let titles = wrap(&c.title, title_room);
    for (i, t) in titles.iter().enumerate() {
        o.push(FRAME, g.v);
        o.s.push(' ');
        o.push("1", t);
        let mut used = cols(t);
        if i == 0 && !badges.is_empty() {
            let pad = inner.saturating_sub(used + bw);
            o.s.push_str(&" ".repeat(pad));
            for (j, (b, tone)) in badges.iter().enumerate() {
                if j > 0 {
                    o.s.push_str("  ");
                }
                let code = if *tone == Tone::Bad {
                    "1;31"
                } else {
                    sgr(*tone)
                };
                // A neutral badge (LOCKED, NO LOCK, NOT CHECKED) is plain bold text:
                // color is kept for health only.
                if *tone == Tone::Neutral {
                    o.push("1", b);
                } else {
                    o.push(&format!("1;{code}"), b);
                }
            }
            used += pad + bw;
        }
        o.s.push_str(&" ".repeat(inner.saturating_sub(used)));
        o.s.push(' ');
        o.push(FRAME, g.v);
        o.s.push('\n');
    }
    let section = |o: &mut Out<'_>, name: &str| {
        o.push(FRAME, &format!("{}{} ", g.lt, g.h));
        o.push(&format!("1;{GOLD}"), name);
        o.push(
            FRAME,
            &format!(" {}{}", rule(w.saturating_sub(5 + cols(name))), g.rt),
        );
        o.s.push('\n');
    };
    let rows = |o: &mut Out<'_>, rows: &[Row]| {
        for r in rows {
            let (prefix, code) = match r.tone {
                Some(t) if t != Tone::Neutral && r.mark => {
                    (format!("{} ", mark(t, st.unicode)), sgr(t))
                }
                Some(t) => (String::new(), sgr(t)),
                None => (String::new(), "0"),
            };
            // "│   " + key column + value + "│" is the card width.
            let room = inner.saturating_sub(1 + KEY_W);
            let text = format!("{prefix}{}", r.value);
            for (i, line) in wrap(&text, room).iter().enumerate() {
                o.push(FRAME, g.v);
                o.s.push_str("   ");
                let key = if i == 0 { r.key } else { "" };
                o.push(KEY, &format!("{key:<KEY_W$}"));
                o.push(code, line);
                o.s.push_str(&" ".repeat(room.saturating_sub(cols(line))));
                o.push(FRAME, g.v);
                o.s.push('\n');
            }
        }
    };
    for (name, rs) in [
        ("IDENTITY", &c.identity),
        ("PROTECTION", &c.protection),
        ("INTEGRITY", &c.integrity),
    ] {
        if !rs.is_empty() {
            section(&mut o, name);
            rows(&mut o, rs);
        }
    }
    if !c.features.is_empty() {
        section(&mut o, "FEATURES");
        for f in &c.features {
            // "│   • " + text + "│" is the card width.
            let room = inner.saturating_sub(3);
            for (i, line) in wrap(f, room).iter().enumerate() {
                o.push(FRAME, g.v);
                o.s.push_str("   ");
                if i == 0 {
                    o.push(GOLD, g.bullet);
                } else {
                    o.s.push(' ');
                }
                o.s.push(' ');
                o.s.push_str(line);
                o.s.push_str(&" ".repeat(room.saturating_sub(cols(line))));
                o.push(FRAME, g.v);
                o.s.push('\n');
            }
        }
    }
    o.push(FRAME, &format!("{}{}{}", g.bl, rule(w - 2), g.br));
    o.s.push('\n');
    // The technical report scripts read follows on stdout, under a dimmed rule.
    let label = match c.details_note {
        Some(n) => format!(" Details (technical; {n}) "),
        None => " Details (technical) ".to_string(),
    };
    o.push(
        DIM,
        &format!(
            "{}{label}{}",
            rule(2),
            rule(w.saturating_sub(2 + cols(&label)))
        ),
    );
    o.s
}

/// The card for `a`, drawn with `st`; `file` is the file name as given (see [`card`]).
pub fn render(a: &About, st: &CardStyle, file: Option<&str>) -> String {
    draw(&card(a, file), st)
}

// ---------------------------------------------------------------------------------------
// The minimal view: what `sigil scry` shows by default at a terminal.
// ---------------------------------------------------------------------------------------

/// Symbols of the structure diagram; each has an ASCII stand-in.
struct Sym {
    data: &'static str,
    spare: &'static str,
    bad: &'static str,
    label: &'static str,
    ember: &'static str,
    caret: &'static str,
    pkt: &'static str,
    pkt_this: &'static str,
    h: &'static str,
    v: &'static str,
    tl: &'static str,
    tr: &'static str,
    bl: &'static str,
    br: &'static str,
    tee: &'static str,
    last: &'static str,
    arrow: &'static str,
    dot: &'static str,
    ell: &'static str,
    crumb: &'static str,
}

const SYM_UNI: Sym = Sym {
    data: "■",
    spare: "□",
    bad: "✗",
    label: "⌂",
    ember: "•",
    caret: "▲",
    pkt: "◇",
    pkt_this: "◆",
    h: "─",
    v: "│",
    tl: "┌",
    tr: "┐",
    bl: "└",
    br: "┘",
    tee: "├─",
    last: "└─",
    arrow: "→",
    dot: "·",
    ell: "…",
    crumb: " › ",
};

const SYM_ASCII: Sym = Sym {
    data: "#",
    spare: "o",
    bad: "x",
    label: "L",
    ember: ".",
    caret: "^",
    pkt: "o",
    pkt_this: "*",
    h: "-",
    v: "|",
    tl: "+",
    tr: "+",
    bl: "+",
    br: "+",
    tee: "|-",
    last: "`-",
    arrow: "->",
    dot: "-",
    ell: "...",
    crumb: " > ",
};

/// Width of the left column of the diagram (`pieces  `).
const LEFT: usize = 12;

/// A drawn line: the plain text (for widths) and the styled text.
struct Ln {
    plain: String,
    styled: String,
}

impl Ln {
    fn new() -> Ln {
        Ln {
            plain: String::new(),
            styled: String::new(),
        }
    }
    fn add(&mut self, st: &CardStyle, code: &str, text: &str) -> &mut Ln {
        self.plain.push_str(text);
        if st.color && !code.is_empty() && code != "0" && !text.is_empty() {
            self.styled.push_str(&format!("\x1b[{code}m{text}\x1b[0m"));
        } else {
            self.styled.push_str(text);
        }
        self
    }
    fn pad_to(&mut self, col: usize) -> &mut Ln {
        let n = col.saturating_sub(cols(&self.plain));
        let sp = " ".repeat(n);
        self.plain.push_str(&sp);
        self.styled.push_str(&sp);
        self
    }
}

/// End `ln` with a dim `text`: on the same line when it fits in `w`, else on the lines
/// below it, under the diagram.
fn caption(out: &mut Vec<Ln>, mut ln: Ln, st: &CardStyle, text: &str, w: usize) {
    if !ln.plain.is_empty() && cols(&ln.plain) + 2 + cols(text) <= w {
        ln.add(st, DIM, &format!("  {text}"));
        out.push(ln);
        return;
    }
    if !ln.plain.is_empty() {
        out.push(ln);
    }
    for part in wrap(text, w.saturating_sub(LEFT)) {
        let mut l = Ln::new();
        l.pad_to(LEFT);
        l.add(st, DIM, &part);
        out.push(l);
    }
}

/// Bounds for a Tome tree drawn as the main structure.
const TREE_DEPTH: usize = 4;
const TREE_PER: usize = 8;
/// Tighter bounds when a Tome is nested under a constellation star.
const PEEK_DEPTH: usize = 3;
const PEEK_PER: usize = 3;

struct TNode {
    name: String,
    is_dir: bool,
    empty: bool,
    size: u64,
    files: u64,
    kids: BTreeMap<String, TNode>,
}

impl TNode {
    fn new(name: String, is_dir: bool) -> Self {
        Self {
            name,
            is_dir,
            empty: false,
            size: 0,
            files: 0,
            kids: BTreeMap::new(),
        }
    }
}

fn build_folder_tree(files: &[(String, u64)], empty: &[String]) -> TNode {
    let mut root = TNode::new(String::new(), true);
    for (path, size) in files {
        let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        if parts.is_empty() {
            continue;
        }
        root.size = root.size.saturating_add(*size);
        root.files = root.files.saturating_add(1);
        let mut cur = &mut root;
        for (i, part) in parts.iter().enumerate() {
            let last = i + 1 == parts.len();
            cur = cur
                .kids
                .entry((*part).to_string())
                .or_insert_with(|| TNode::new((*part).to_string(), !last));
            if last {
                cur.is_dir = false;
                cur.empty = false;
                cur.size = *size;
                cur.files = 1;
            } else {
                cur.is_dir = true;
                cur.size = cur.size.saturating_add(*size);
                cur.files = cur.files.saturating_add(1);
            }
        }
    }
    for path in empty {
        let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        if parts.is_empty() {
            continue;
        }
        let mut cur = &mut root;
        for (i, part) in parts.iter().enumerate() {
            let last = i + 1 == parts.len();
            cur = cur
                .kids
                .entry((*part).to_string())
                .or_insert_with(|| TNode::new((*part).to_string(), true));
            cur.is_dir = true;
            if last && cur.kids.is_empty() && cur.files == 0 {
                cur.empty = true;
            }
        }
    }
    root
}

/// Width of the right-aligned size column on a tree line.
const SIZE_W: usize = 10;

/// Fixed width of the leading type word (`folder`, `Tome`, `file`, `star`, `(empty)`).
const TYPE_W: usize = 7;

/// The path as the user typed it, escaped. No invented extension, no added slash.
fn archive_path(file: Option<&str>) -> String {
    let raw = file
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("tome.sg1");
    crate::shown::name(raw)
}

fn path_file_name(path: &str) -> String {
    std::path::Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .map(crate::shown::name)
        .unwrap_or_else(|| crate::shown::name(path))
}

/// Stem used when a Tome is restored (the folder is named after the file).
fn restore_stem(file_name: &str) -> String {
    let stem = file_name
        .strip_suffix(".sg1")
        .or_else(|| file_name.strip_suffix(".sga"))
        .unwrap_or(file_name);
    if stem.is_empty() {
        file_name.to_string()
    } else {
        crate::shown::name(stem)
    }
}

/// Join breadcrumb parts with the style's separator (` › ` or ` > `).
fn crumb(y: &Sym, parts: &[String]) -> String {
    parts
        .iter()
        .filter(|p| !p.is_empty())
        .cloned()
        .collect::<Vec<_>>()
        .join(y.crumb)
}

/// Truncate the middle of a path or breadcrumb, keeping the last component when it fits.
fn fit_middle(s: &str, w: usize, ell: &str) -> String {
    if w == 0 {
        return String::new();
    }
    if cols(s) <= w {
        return s.to_string();
    }
    let budget = w.saturating_sub(cols(ell));
    if budget < 2 {
        return fit(s, w, ell);
    }
    let sep_at = s
        .rfind(" › ")
        .or_else(|| s.rfind(" > "))
        .or_else(|| s.rfind('/'));
    let tail = match sep_at {
        Some(i) => {
            let skip = if s[i..].starts_with(" › ") {
                " › ".len()
            } else if s[i..].starts_with(" > ") {
                " > ".len()
            } else {
                1
            };
            &s[i + skip..]
        }
        None => "",
    };
    let tail_w = cols(tail);
    if tail_w > 0 && tail_w <= budget.saturating_sub(1) {
        let head_budget = budget - tail_w;
        let mut head = String::new();
        for ch in s.chars() {
            let next = format!("{head}{ch}");
            if cols(&next) > head_budget {
                break;
            }
            head = next;
        }
        return format!("{head}{ell}{tail}");
    }
    let tail_budget = (budget / 2).max(1);
    let head_budget = budget.saturating_sub(tail_budget).max(1);
    let mut head = String::new();
    for ch in s.chars() {
        let next = format!("{head}{ch}");
        if cols(&next) > head_budget {
            break;
        }
        head = next;
    }
    let mut end = String::new();
    for ch in s.chars().rev() {
        let next = format!("{ch}{end}");
        if cols(&next) > tail_budget {
            break;
        }
        end = next;
    }
    format!("{head}{ell}{end}")
}

/// One tree line: a fixed-width dim type word, then the path or name, with
/// the size right-aligned in a shared column when present.
#[allow(clippy::too_many_arguments)]
fn tree_line(
    out: &mut Vec<Ln>,
    st: &CardStyle,
    y: &Sym,
    w: usize,
    branch: &str,
    kind: &str,
    name: &str,
    extra: &str,
    size: Option<u64>,
    note: &str,
) {
    let mut ln = Ln::new();
    ln.pad_to(LEFT);
    if !branch.is_empty() {
        ln.add(st, FRAME, branch);
        ln.add(st, "", " ");
    }
    if !kind.is_empty() {
        ln.add(st, DIM, &format!("{kind:<kw$}", kw = TYPE_W));
        ln.add(st, "", " ");
    }
    let reserve = if size.is_some() { SIZE_W + 1 } else { 0 };
    let room = w.saturating_sub(cols(&ln.plain) + reserve);
    let shown = fit_middle(&format!("{name}{extra}"), room, y.ell);
    ln.add(st, "", &shown);
    if !note.is_empty() && cols(&ln.plain) + 1 + cols(note) + reserve <= w {
        ln.add(st, DIM, &format!(" {note}"));
    }
    if let Some(b) = size {
        ln.pad_to(w.saturating_sub(SIZE_W));
        ln.add(
            st,
            DIM,
            &format!("{:>w$}", crate::pretty::human_bytes(b), w = SIZE_W),
        );
    }
    out.push(ln);
}

/// Draw a Tome as a tree whose root is the archive's real path, with a type
/// word on each node and breadcrumbs on folders (`holiday.sg1 › one`).
#[allow(clippy::too_many_arguments)]
fn draw_tome_contents(
    out: &mut Vec<Ln>,
    st: &CardStyle,
    y: &Sym,
    w: usize,
    root_name: &str,
    files: &[(String, u64)],
    empty: &[String],
    members: u64,
    hidden: bool,
    max_depth: usize,
    max_per: usize,
) {
    let n = if members > 0 {
        members
    } else {
        files.len() as u64
    };
    let bytes: u64 = files.iter().map(|(_, b)| *b).sum();
    if hidden {
        tree_line(
            out,
            st,
            y,
            w,
            "",
            "Tome",
            root_name,
            &format!(
                " {} {} (files hidden inside the lock)",
                y.dot,
                count(n, "file", "files")
            ),
            None,
            "",
        );
        return;
    }
    tree_line(
        out,
        st,
        y,
        w,
        "",
        "Tome",
        root_name,
        &format!(" {} {}", y.dot, count(n, "file", "files")),
        Some(bytes),
        "",
    );
    let mut note = Ln::new();
    note.pad_to(LEFT);
    note.add(
        st,
        DIM,
        &format!(
            "(restores as a folder named {})",
            restore_stem(&path_file_name(root_name))
        ),
    );
    out.push(note);
    let root = build_folder_tree(files, empty);
    if root.kids.is_empty() && empty.is_empty() {
        return;
    }
    let trail = vec![path_file_name(root_name)];
    draw_tree_kids(out, st, y, w, &root, "", &trail, 1, max_depth, max_per);
}

fn folder_extra(y: &Sym, files: u64, empty: bool) -> String {
    if empty {
        String::new()
    } else {
        format!(" {} {}", y.dot, count(files, "file", "files"))
    }
}

/// A Tome star as a `Tome` node named with the breadcrumb so far
/// (`seasons.sigil › winter.sg1`).
#[allow(clippy::too_many_arguments)]
fn draw_tome_star(
    out: &mut Vec<Ln>,
    st: &CardStyle,
    y: &Sym,
    w: usize,
    branch: &str,
    trail: &[String],
    peek: &TomePeek,
    child_prefix: &str,
) {
    let n = peek.members.max(peek.files.len() as u64);
    let bytes: u64 = peek.files.iter().map(|(_, b)| *b).sum();
    let name = crumb(y, trail);
    if peek.hidden {
        tree_line(
            out,
            st,
            y,
            w,
            branch,
            "Tome",
            &name,
            &format!(
                " {} {} (files hidden inside the lock)",
                y.dot,
                count(n, "file", "files")
            ),
            None,
            "",
        );
        return;
    }
    if peek.files.is_empty() && peek.empty.is_empty() {
        tree_line(
            out,
            st,
            y,
            w,
            branch,
            "Tome",
            &name,
            " (open the star to list its files)",
            None,
            "",
        );
        return;
    }
    tree_line(
        out,
        st,
        y,
        w,
        branch,
        "Tome",
        &name,
        &folder_extra(y, n, false),
        Some(bytes),
        "",
    );
    let root = build_folder_tree(&peek.files, &peek.empty);
    draw_tree_kids(
        out,
        st,
        y,
        w,
        &root,
        child_prefix,
        trail,
        1,
        PEEK_DEPTH,
        PEEK_PER,
    );
}

/// Draw `node`'s children as a tree. Folders show the breadcrumb from `trail`;
/// files show only their own name. No trailing slashes.
#[allow(clippy::too_many_arguments)]
fn draw_tree_kids(
    out: &mut Vec<Ln>,
    st: &CardStyle,
    y: &Sym,
    w: usize,
    node: &TNode,
    prefix: &str,
    trail: &[String],
    depth: usize,
    max_depth: usize,
    max_per: usize,
) {
    if depth > max_depth {
        let n = node.kids.len();
        if n == 0 {
            return;
        }
        let mut ln = Ln::new();
        ln.pad_to(LEFT);
        ln.add(st, FRAME, prefix);
        ln.add(
            st,
            DIM,
            &format!("{} {} more inside", y.ell, count(n as u64, "item", "items")),
        );
        out.push(ln);
        return;
    }
    let kids: Vec<&TNode> = node.kids.values().collect();
    let show = kids.len().min(max_per);
    let more = kids.len().saturating_sub(show);
    for (i, kid) in kids.iter().take(show).enumerate() {
        let last = i + 1 == show && more == 0;
        let branch = if last { y.last } else { y.tee };
        let mut kid_trail = trail.to_vec();
        kid_trail.push(crate::shown::name(&kid.name));
        let empty_dir = kid.is_dir && kid.empty && kid.kids.is_empty();
        let kind = if empty_dir {
            "(empty)"
        } else if kid.is_dir {
            "folder"
        } else {
            "file"
        };
        let name = if kid.is_dir {
            crumb(y, &kid_trail)
        } else {
            crate::shown::name(&kid.name)
        };
        let extra = if kid.is_dir {
            folder_extra(y, kid.files, empty_dir)
        } else {
            String::new()
        };
        let size = if empty_dir { None } else { Some(kid.size) };
        tree_line(
            out,
            st,
            y,
            w,
            &format!("{prefix}{branch}"),
            kind,
            &name,
            &extra,
            size,
            "",
        );
        if kid.is_dir && !kid.kids.is_empty() {
            let bar = y.v_pad();
            let next = format!("{prefix}{}", if last { "   " } else { &bar });
            draw_tree_kids(
                out,
                st,
                y,
                w,
                kid,
                &next,
                &kid_trail,
                depth + 1,
                max_depth,
                max_per,
            );
        }
    }
    if more > 0 {
        let mut ln = Ln::new();
        ln.pad_to(LEFT);
        ln.add(st, FRAME, &format!("{prefix}{}", y.last));
        ln.add(st, DIM, &format!(" {} {more} more", y.ell));
        out.push(ln);
    }
}

impl Sym {
    fn v_pad(&self) -> String {
        // Vertical bar plus two spaces, so "│  └─" lines up under "├─ name".
        format!("{}  ", self.v)
    }
}

/// How a row of pieces is drawn: one cell per piece, spaced when it fits.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Cells {
    Spaced,
    Tight,
    /// Too many pieces for the line: counts only (`■×200 □×55`).
    Counts,
}

fn cells_mode(total: u32, room: usize) -> Cells {
    let t = total as usize;
    if t * 2 <= room + 1 {
        Cells::Spaced
    } else if t <= room {
        Cells::Tight
    } else {
        Cells::Counts
    }
}

/// Column of cell `i` (0-based) in a row drawn with `mode`.
fn cell_col(i: usize, mode: Cells) -> usize {
    match mode {
        Cells::Spaced => i * 2,
        _ => i,
    }
}

/// The cells of one row: `kinds[i]` is the code of piece `i` (`d` data, `s` spare,
/// `x` damaged). Returns the row's width.
fn draw_cells(ln: &mut Ln, st: &CardStyle, y: &Sym, kinds: &[(char, &str)], mode: Cells) -> usize {
    let start = cols(&ln.plain);
    if mode == Cells::Counts {
        let mut runs: Vec<(char, &str, usize)> = Vec::new();
        for (k, code) in kinds {
            match runs.last_mut() {
                Some((rk, _, n)) if rk == k => *n += 1,
                _ => runs.push((*k, code, 1)),
            }
        }
        for (i, (k, code, n)) in runs.iter().enumerate() {
            if i > 0 {
                ln.add(st, "", " ");
            }
            let g = match k {
                'd' => y.data,
                's' => y.spare,
                _ => y.bad,
            };
            ln.add(st, code, &format!("{g}×{n}"));
        }
        return cols(&ln.plain) - start;
    }
    for (i, (k, code)) in kinds.iter().enumerate() {
        if i > 0 && mode == Cells::Spaced {
            ln.add(st, "", " ");
        }
        let g = match k {
            'd' => y.data,
            's' => y.spare,
            _ => y.bad,
        };
        ln.add(st, code, g);
    }
    cols(&ln.plain) - start
}

fn health_code(t: Tone) -> &'static str {
    match t {
        Tone::Good => "32",
        Tone::Warn => "38;5;214",
        Tone::Bad => "1;31",
        Tone::Neutral => "0",
    }
}

/// The pieces of one archive body, as diagram lines: an optional label line (Keystone),
/// the piece row (in a Ward frame when locked), an Ember line, a health line when
/// pieces are damaged, and a caret under `this` (a piece's own number, 1-based).
#[allow(clippy::too_many_arguments)]
fn pieces_block(
    out: &mut Vec<Ln>,
    st: &CardStyle,
    y: &Sym,
    l: &Label,
    left: &str,
    caption_text: &str,
    live: Option<u32>,
    tone: Tone,
    this: Option<(u32, String)>,
    width: usize,
    used: &mut Vec<&'static str>,
) {
    let total = l.total.max(1);
    let need = l.need.min(total);
    let locked = l.lock != Lock::None && l.lock != Lock::Unknown;
    // Keystone: the front label plus its spare copies.
    if l.keystone {
        let mut ln = Ln::new();
        ln.add(st, KEY, &format!("  {:<w$}", "label", w = LEFT - 2));
        let copies = 1 + crate::header::KEYSTONE_COPIES;
        if l.from_spare {
            // The front label did not read: it was taken from a spare copy.
            ln.add(st, health_code(Tone::Bad), y.bad);
            ln.add(st, "", &format!(" {}", vec![y.label; copies - 1].join(" ")));
            used.push("bad");
        } else {
            ln.add(st, "", &vec![y.label; copies].join(" "));
        }
        let each = if caption_text.contains("rebuild a part") {
            " in each part"
        } else {
            ""
        };
        let text = if l.from_spare {
            format!("front label damaged; read from a spare copy{each} (Keystone)")
        } else {
            format!("front label + {} spare copies{each} (Keystone)", copies - 1)
        };
        caption(out, ln, st, &text, width);
        used.push("label");
    }
    let frame_pad = if locked { 4 } else { 0 };
    let room = width.saturating_sub(LEFT + frame_pad + 2);
    let mode = cells_mode(total, room);
    let kinds: Vec<(char, &str)> = (0..total)
        .map(|i| if i < need { ('d', "") } else { ('s', DIM) })
        .collect();
    used.push("data");
    if need < total {
        used.push("spare");
    }
    let mut row = Ln::new();
    row.add(st, KEY, &format!("  {:<w$}", left, w = LEFT - 2));
    if locked {
        row.add(st, FRAME, y.v).add(st, "", " ");
    }
    let rw = draw_cells(&mut row, st, y, &kinds, mode);
    if locked {
        row.add(st, "", " ").add(st, FRAME, y.v);
    }
    if locked {
        let label = " Ward lock ";
        let inner = rw + 2;
        let mut top = Ln::new();
        top.pad_to(LEFT);
        let fill = inner.saturating_sub(cols(label) + 1);
        top.add(
            st,
            FRAME,
            &format!("{}{}{label}{}{}", y.tl, y.h, y.h.repeat(fill), y.tr),
        );
        out.push(top);
    }
    caption(out, row, st, caption_text, width);
    if locked {
        let mut bot = Ln::new();
        bot.pad_to(LEFT);
        bot.add(
            st,
            FRAME,
            &format!("{}{}{}", y.bl, y.h.repeat(rw + 2), y.br),
        );
        out.push(bot);
    }
    let off = LEFT + frame_pad / 2;
    if l.ember && mode != Cells::Counts {
        let mut ln = Ln::new();
        ln.pad_to(off);
        let dots: Vec<(char, &str)> = (0..total).map(|_| ('e', GOLD)).collect();
        for (i, (_, code)) in dots.iter().enumerate() {
            if i > 0 && mode == Cells::Spaced {
                ln.add(st, "", " ");
            }
            ln.add(st, code, y.ember);
        }
        caption(out, ln, st, "Ember: a label copy inside every piece", width);
        used.push("ember");
    } else if l.ember {
        let mut ln = Ln::new();
        ln.pad_to(off);
        ln.add(st, DIM, "Ember: a label copy inside every piece");
        out.push(ln);
    }
    if let Some((n, what)) = this {
        if n >= 1 && n <= total && mode != Cells::Counts {
            let mut ln = Ln::new();
            let col = off + cell_col(n as usize - 1, mode);
            ln.pad_to(col);
            ln.add(st, "1", y.caret);
            if col + 2 + cols(&what) <= width {
                ln.add(st, "1", &format!(" {what}"));
                out.push(ln);
            } else {
                out.push(ln);
                for part in wrap(&what, width.saturating_sub(LEFT)) {
                    let mut l = Ln::new();
                    l.pad_to(LEFT);
                    l.add(st, "1", &part);
                    out.push(l);
                }
            }
        } else {
            let mut ln = Ln::new();
            ln.pad_to(off);
            ln.add(st, "1", &what);
            out.push(ln);
        }
    }
    if let Some(live) = live.filter(|&v| v < total) {
        let bad = total - live;
        let code = health_code(tone);
        let kinds: Vec<(char, &str)> = (0..total)
            .map(|i| if i < live { ('d', "") } else { ('x', code) })
            .collect();
        let mut ln = Ln::new();
        ln.add(st, KEY, &format!("  {:<w$}", "intact", w = LEFT - 2));
        if locked {
            ln.add(st, "", "  ");
        }
        draw_cells(&mut ln, st, y, &kinds, mode);
        let text = format!("{live} intact, {bad} damaged or missing; {need} needed");
        caption(out, ln, st, &text, width);
        used.push("bad");
    }
}

/// The minimal default view of `a` for a person at a terminal: kind and health, name and
/// size, the lock, a structure diagram drawn from header facts only, and a hint to
/// `--details`. `file` is the path as given on the command line.
pub fn minimal(a: &About, st: &CardStyle, file: Option<&str>) -> String {
    let full = card(
        a,
        file.and_then(|f| std::path::Path::new(f).file_name()?.to_str()),
    );
    let y = if st.unicode { &SYM_UNI } else { &SYM_ASCII };
    let w = st.width.clamp(MIN_WIDTH, MAX_WIDTH);
    let mut out: Vec<Ln> = Vec::new();
    let mut used: Vec<&'static str> = Vec::new();
    let title = fold(&full.title, st.unicode);

    // Header: kind (bold) and the one health badge.
    let badge = full
        .badges
        .iter()
        .rev()
        .find(|(b, _, _)| b != "LOCKED" && b != "NO LOCK");
    let mut head = Ln::new();
    head.add(st, "1", &title);
    if let Some((b, t, marked)) = badge {
        let text = if *marked {
            format!("{} {b}", mark(*t, st.unicode))
        } else {
            b.clone()
        };
        head.pad_to(w.saturating_sub(cols(&text)));
        let code = if *t == Tone::Neutral {
            "1".to_string()
        } else {
            format!("1;{}", health_code(*t))
        };
        head.add(st, &code, &text);
    }
    out.push(head);
    let mut rule = Ln::new();
    rule.add(st, FRAME, &y.h.repeat(w));
    out.push(rule);

    let l = a
        .label
        .as_ref()
        .or_else(|| a.piece.as_ref().and_then(|p| p.label.as_ref()));
    // One line: what it holds.
    let what_line: Option<String> = match a.what {
        What::Archive => l.map(|l| match (&l.name, l.size) {
            (Some(n), Some(s)) if !n.is_empty() => {
                format!(
                    "{} {} {}",
                    name_text(n),
                    y.dot,
                    crate::pretty::human_bytes(s)
                )
            }
            _ if l.private_label => "name, size and any padding hidden inside the lock".into(),
            _ => "name and size not in the label".into(),
        }),
        What::LargeFile => a.large.as_ref().map(|f| match (&f.name, f.size) {
            (Some(n), Some(s)) => format!(
                "{} {} {} {} {} parts",
                name_text(n),
                y.dot,
                crate::pretty::human_bytes(s),
                y.arrow,
                f.parts
            ),
            _ => format!(
                "name and size hidden inside the lock {} {} parts",
                y.dot, f.parts
            ),
        }),
        What::Piece => a.piece.as_ref().and_then(|p| {
            let pl = p.label.as_ref()?;
            Some(match (&pl.name, pl.size) {
                (Some(n), Some(s)) if !n.is_empty() => format!(
                    "{} {} {}",
                    name_text(n),
                    y.dot,
                    crate::pretty::human_bytes(s)
                ),
                _ => "an archive whose name and size are hidden inside the lock".into(),
            })
        }),
        What::Mana => a.mana.as_ref().map(|m| {
            format!(
                "a {} archive",
                crate::pretty::human_bytes(m.info.archive_len)
            )
        }),
        What::CodexVault | What::CodexLog | What::Constellation => a
            .codex
            .as_ref()
            .and_then(|c| c.name.as_deref())
            .map(crate::shown::name),
        What::Tome | What::Atlas => None,
    };
    let row = |key: &str, val: &str, code: &str, out: &mut Vec<Ln>| {
        for (i, part) in wrap(val, w.saturating_sub(LEFT)).iter().enumerate() {
            let mut ln = Ln::new();
            let k = if i == 0 { key } else { "" };
            ln.add(st, KEY, &format!("  {:<kw$}", k, kw = LEFT - 2));
            ln.add(st, code, part);
            out.push(ln);
        }
    };
    if let Some(wl) = what_line {
        let key = match a.what {
            What::Piece | What::Mana => "Of",
            What::CodexVault | What::CodexLog | What::Constellation => "Name",
            _ => "File",
        };
        row(key, &fold(&wl, st.unicode), "", &mut out);
    }
    if a.what == What::Atlas {
        row(
            "Lock",
            "this bag has no lock of its own; each star keeps the lock it had",
            "",
            &mut out,
        );
    }
    for r in &full.protection {
        row(r.key, &fold(&r.value, st.unicode), "", &mut out);
    }
    if let Signed::Valid(_) | Signed::Invalid(_) = a.signed {
        if let Some(r) = full.integrity.iter().find(|r| r.key == "Signed") {
            let code = if matches!(a.signed, Signed::Invalid(_)) {
                health_code(Tone::Bad)
            } else {
                ""
            };
            row("Signed", &fold(&r.value, st.unicode), code, &mut out);
        }
    }
    if out.len() > 2 {
        out.push(Ln::new());
    }

    // Structure.
    let tone = a.tone;
    match a.what {
        What::Archive => {
            if let Some(l) = l {
                let cap = repair_caption(l, "rebuild it");
                pieces_block(
                    &mut out, st, y, l, "pieces", &cap, a.live, tone, None, w, &mut used,
                );
            }
        }
        What::Tome => {
            let hidden = matches!(a.tome_version, Some(2) | Some(5)) && a.tome_files.is_empty();
            let n = a.members.unwrap_or(a.tome_files.len() as u64);
            draw_tome_contents(
                &mut out,
                st,
                y,
                w,
                &archive_path(file),
                &a.tome_files,
                &a.tome_empty,
                n,
                hidden,
                TREE_DEPTH,
                TREE_PER,
            );
            if let Some(l) = l {
                let what = if a.large.is_some() {
                    "rebuild each part"
                } else if a.tome_version == Some(1) {
                    "rebuild each file (old layout: one archive per file)"
                } else {
                    "rebuild the whole folder"
                };
                let cap = repair_caption(l, what);
                pieces_block(
                    &mut out, st, y, l, "pieces", &cap, a.live, tone, None, w, &mut used,
                );
            }
        }
        What::LargeFile => {
            if let Some(f) = &a.large {
                let mut ln = Ln::new();
                ln.add(st, KEY, &format!("  {:<kw$}", "parts", kw = LEFT - 2));
                let room = w.saturating_sub(LEFT);
                let boxes: Vec<String> = (1..=f.parts).map(|i| format!("[{i}]")).collect();
                let all = boxes.join(" ");
                let text = if cols(&all) <= room {
                    all
                } else {
                    let tail = format!(" {} [{}]", y.ell, f.parts);
                    let mut s = String::new();
                    for b in &boxes {
                        if cols(&s) + cols(b) + 1 + cols(&tail) > room {
                            break;
                        }
                        if !s.is_empty() {
                            s.push(' ');
                        }
                        s.push_str(b);
                    }
                    format!("{s}{tail}")
                };
                ln.add(st, "1", &text);
                out.push(ln);
            }
            if let Some(l) = l {
                let cap = repair_caption(l, "rebuild a part");
                pieces_block(
                    &mut out, st, y, l, "pieces", &cap, None, tone, None, w, &mut used,
                );
            }
        }
        What::Piece => {
            if let (Some(p), Some(l)) = (&a.piece, l) {
                let file_name = file
                    .and_then(|f| std::path::Path::new(f).file_name()?.to_str())
                    .map(crate::shown::name);
                let what = match &file_name {
                    Some(f) => format!("this piece ({}, file {f})", ordinal(p.number)),
                    None => format!("this piece ({})", ordinal(p.number)),
                };
                let cap = repair_caption(l, "rebuild the archive");
                pieces_block(
                    &mut out,
                    st,
                    y,
                    l,
                    "pieces",
                    &cap,
                    None,
                    tone,
                    Some((p.number, what)),
                    w,
                    &mut used,
                );
            }
        }
        What::Mana => {
            if let Some(m) = &a.mana {
                let k = m.info.source_symbols.max(1);
                let mut ln = Ln::new();
                ln.add(st, KEY, &format!("  {:<kw$}", "need", kw = LEFT - 2));
                let room = w.saturating_sub(LEFT + 2);
                if (k as usize) * 2 <= room + 1 {
                    ln.add(st, "1", y.pkt_this);
                    for _ in 1..k {
                        ln.add(st, "", " ").add(st, DIM, y.pkt);
                    }
                } else {
                    ln.add(st, "1", y.pkt_this);
                    ln.add(st, DIM, &format!(" + {}×{}", y.pkt, k - 1));
                }
                let text = format!(
                    "about {} (any ones; a few extra make it near-certain)",
                    count(k, "packet", "packets")
                );
                caption(&mut out, ln, st, &text, w);
                if let Some(n) = a.mana_beside {
                    let enough = if n >= k {
                        "at least the number needed"
                    } else {
                        "fewer than needed"
                    };
                    let text = format!(
                        "{} in this folder, this one included ({enough}; `sigil gather` checks which belong)",
                        count(n, ".mana file", ".mana files")
                    );
                    for (i, part) in wrap(&text, w.saturating_sub(LEFT)).iter().enumerate() {
                        let mut l2 = Ln::new();
                        let key = if i == 0 { "have" } else { "" };
                        l2.add(st, KEY, &format!("  {key:<kw$}", kw = LEFT - 2));
                        l2.add(st, "", part);
                        out.push(l2);
                    }
                }
                used.push("pkt");
            }
        }
        What::CodexVault | What::CodexLog => {
            let x = a.codex.clone().unwrap_or_default();
            let (key, pre) = if a.what == What::CodexVault {
                ("versions", "v")
            } else {
                ("entries", "#")
            };
            let n = x.count.unwrap_or(0);
            let mut ln = Ln::new();
            ln.add(st, KEY, &format!("  {:<kw$}", key, kw = LEFT - 2));
            if n == 0 {
                ln.add(st, DIM, "none yet");
                out.push(ln);
            } else {
                let link = format!(" {} ", y.h.repeat(2));
                let nodes: Vec<String> = if n <= 8 {
                    (1..=n).map(|i| format!("{pre}{i}")).collect()
                } else {
                    vec![
                        format!("{pre}1"),
                        format!("{pre}2"),
                        y.ell.to_string(),
                        format!("{pre}{}", n - 1),
                        format!("{pre}{n}"),
                    ]
                };
                let last = nodes.len() - 1;
                for (i, node) in nodes.iter().enumerate() {
                    if i > 0 {
                        ln.add(st, FRAME, &link);
                    }
                    ln.add(st, if i == last { "1" } else { "" }, node);
                }
                let note = if a.what == What::CodexVault {
                    "(latest)"
                } else {
                    "(newest; names and sizes: sigil log ls)"
                };
                caption(&mut out, ln, st, note, w);
            }
        }
        What::Constellation | What::Atlas => {
            match &a.sky {
                Some(sky) => {
                    if a.what == What::Atlas && !sky.title.is_empty() {
                        let mut ln = Ln::new();
                        ln.add(st, KEY, &format!("  {:<kw$}", "bag of", kw = LEFT - 2));
                        ln.add(
                            st,
                            "",
                            &format!("constellation \"{}\"", crate::shown::name(&sky.title)),
                        );
                        caption(
                            &mut out,
                            ln,
                            st,
                            "(all its stars packed in this one file)",
                            w,
                        );
                    }
                    let root = archive_path(file);
                    let base = path_file_name(&root);
                    let extra = if sky.unique < sky.total {
                        format!(
                            " {} {}  ({} distinct contents: stars with the same content are stored once)",
                            y.dot,
                            count(sky.total, "star", "stars"),
                            sky.unique
                        )
                    } else {
                        format!(" {} {}", y.dot, count(sky.total, "star", "stars"))
                    };
                    tree_line(&mut out, st, y, w, "", "", &root, &extra, None, "");
                    if sky.peeks.iter().any(|p| p.is_some()) {
                        let mut note = Ln::new();
                        note.pad_to(LEFT);
                        note.add(
                            st,
                            DIM,
                            "(a Tome restores as a folder named after the file)",
                        );
                        out.push(note);
                    }
                    const SHOW: usize = 6;
                    let shown = sky.stars.iter().take(SHOW).collect::<Vec<_>>();
                    for (i, (kind, name, size)) in shown.iter().enumerate() {
                        let last = i + 1 == shown.len() && sky.stars.len() <= SHOW;
                        let branch = if last { y.last } else { y.tee };
                        let peek = sky.peeks.get(i).and_then(|p| p.as_ref());
                        let mut trail = vec![base.clone()];
                        trail.push(crate::shown::name(name));
                        if let Some(p) = peek {
                            let bar = y.v_pad();
                            let child = if last { "   ".to_string() } else { bar };
                            draw_tome_star(&mut out, st, y, w, branch, &trail, p, &child);
                            continue;
                        }
                        let missing = kind == "MISSING";
                        let bytes = size
                            .strip_suffix(" bytes")
                            .and_then(|b| b.parse::<u64>().ok());
                        let wh = match kind.as_str() {
                            "star" => "its own archive, found",
                            "packed" => "packed inside the card",
                            "atlas" => "inside this bag",
                            _ => "MISSING: its archive was not found",
                        };
                        tree_line(
                            &mut out,
                            st,
                            y,
                            w,
                            branch,
                            "star",
                            &crumb(y, &trail),
                            "",
                            if missing { None } else { bytes },
                            wh,
                        );
                        if missing {
                            used.push("bad");
                        }
                    }
                    if sky.stars.len() > SHOW {
                        let mut ln = Ln::new();
                        ln.pad_to(LEFT);
                        ln.add(st, FRAME, y.last);
                        ln.add(
                            st,
                            DIM,
                            &format!(" {} and {} more", y.ell, sky.stars.len() - SHOW),
                        );
                        out.push(ln);
                    }
                }
                None => {
                    let mut ln = Ln::new();
                    ln.add(st, KEY, &format!("  {:<kw$}", "stars", kw = LEFT - 2));
                    match a.members {
                        Some(n) => ln.add(
                            st,
                            "",
                            &format!(
                                "{} (the list could not be read here)",
                                count(n, "star", "stars")
                            ),
                        ),
                        None => ln.add(st, DIM, "the list could not be read without the key"),
                    };
                    out.push(ln);
                }
            }
            if let (What::Constellation, Some(l)) = (a.what, l) {
                pieces_block(
                    &mut out,
                    st,
                    y,
                    l,
                    "card",
                    &repair_caption(
                        l,
                        "rebuild the card (the list; each star has its own pieces)",
                    ),
                    a.live,
                    tone,
                    None,
                    w,
                    &mut used,
                );
            }
        }
    }

    // What to do, when there is something to do (or a part to explain).
    if let Some(s) = full.integrity.iter().find(|r| r.key == "Status") {
        let part = matches!(a.what, What::Piece | What::Mana);
        if tone != Tone::Good || part {
            out.push(Ln::new());
            let text = match (a.what, tone) {
                (What::Piece, Tone::Good) => {
                    "this piece is fine; `sigil gather` rebuilds the archive from enough pieces"
                        .to_string()
                }
                (What::Mana, Tone::Good) => {
                    "this packet is fine; `sigil gather` rebuilds the archive from enough packets"
                        .to_string()
                }
                _ => fold(&s.value, st.unicode),
            };
            let prefix = if tone == Tone::Neutral {
                String::new()
            } else {
                format!("{} ", mark(tone, st.unicode))
            };
            for (i, part) in wrap(&format!("{prefix}{text}"), w).iter().enumerate() {
                let mut ln = Ln::new();
                let code = if i == 0 || tone != Tone::Neutral {
                    health_code(tone)
                } else {
                    ""
                };
                ln.add(st, code, part);
                out.push(ln);
            }
        }
    }

    // Legend: only the symbols drawn above, in plain words.
    let mut legend: Vec<String> = Vec::new();
    let has = |k: &str| used.contains(&k);
    if has("data") {
        legend.push(format!("{} data piece", y.data));
    }
    if has("spare") {
        legend.push(format!("{} spare piece", y.spare));
    }
    if has("bad") {
        legend.push(format!("{} damaged or missing", y.bad));
    }
    if has("label") {
        legend.push(format!("{} label copy", y.label));
    }
    if has("ember") {
        legend.push(format!("{} label inside a piece", y.ember));
    }
    if has("pkt") {
        legend.push(format!(
            "{} this packet  {} other packets",
            y.pkt_this, y.pkt
        ));
    }
    out.push(Ln::new());
    if !legend.is_empty() {
        for part in wrap(&legend.join("   "), w) {
            let mut ln = Ln::new();
            ln.add(st, DIM, &part);
            out.push(ln);
        }
    }
    let hint = match file {
        Some(f) => format!("More: sigil scry --details {}", crate::shown::name(f)),
        None => "More: sigil scry --details <file>".to_string(),
    };
    for part in wrap(&hint, w) {
        let mut ln = Ln::new();
        ln.add(st, DIM, &part);
        out.push(ln);
    }
    out.into_iter()
        .map(|l| l.styled.trim_end().to_string())
        .collect::<Vec<_>>()
        .join("\n")
}

/// "any 12 of 16 rebuild it", or why there is no spare.
fn repair_caption(l: &Label, what: &str) -> String {
    if l.need >= l.total {
        format!("all {} pieces are needed (no spare)", l.total)
    } else {
        format!("any {} of {} {what}", l.need, l.total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strip(s: &str) -> String {
        let mut out = String::new();
        let mut it = s.chars().peekable();
        while let Some(c) = it.next() {
            if c == '\x1b' {
                for d in it.by_ref() {
                    if d == 'm' {
                        break;
                    }
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    fn sample() -> Card {
        Card {
            title: "SIGIL ARCHIVE · Seal".into(),
            badges: vec![
                ("NO LOCK".into(), Tone::Neutral, false),
                ("HEALTHY".into(), Tone::Good, true),
            ],
            identity: vec![row("Type", "Sigil Archive, one file"), row("Name", "photo.jpg")],
            protection: vec![row("Lock", "none (anyone with the file can open it)")],
            integrity: vec![
                row("Repair data", "Seal: any 8 of its 16 pieces rebuild it (8 spare, so it survives losing about 50%)"),
                toned("Status", "healthy", Tone::Good),
            ],
            features: vec![
                "compressed".into(),
                "Keystone: spare copies of the label, so a damaged front still reads".into(),
            ],
            details_note: None,
        }
    }

    #[test]
    fn every_frame_line_has_the_card_width() {
        for unicode in [true, false] {
            for color in [true, false] {
                for width in [40, 56, 80, 100, 200] {
                    let st = CardStyle {
                        color,
                        unicode,
                        width,
                    };
                    let s = strip(&draw(&sample(), &st));
                    let want = width.clamp(MIN_WIDTH, MAX_WIDTH);
                    for line in s.lines() {
                        assert_eq!(cols(line), want, "{unicode} {color} {width}: {line:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn ascii_and_no_color_are_plain() {
        let s = draw(
            &sample(),
            &CardStyle {
                color: false,
                unicode: false,
                width: 80,
            },
        );
        assert!(s.is_ascii(), "{s}");
        assert!(!s.contains('\x1b'), "{s}");
        assert!(s.contains("[ok] HEALTHY"), "{s}");
        assert!(s.contains("* Keystone: spare copies of the label"), "{s}");
        let u = draw(
            &sample(),
            &CardStyle {
                color: true,
                unicode: true,
                width: 80,
            },
        );
        assert!(u.contains("\x1b[1;32m✓ HEALTHY\x1b[0m"), "{u}");
        assert!(u.contains("╭") && u.contains("├─ "), "{u}");
    }

    #[test]
    fn wrap_keeps_words_and_cuts_only_long_ones() {
        assert_eq!(wrap("aaaa bbbb cc", 8), vec!["aaaa", "bbbb cc"]);
        let long = "x".repeat(30);
        let w = wrap(&long, 10);
        assert!(w.iter().all(|l| cols(l) <= 10), "{w:?}");
        assert_eq!(w.concat(), long);
        assert_eq!(wrap("", 10), vec![String::new()]);
    }

    #[test]
    fn names_cannot_carry_terminal_controls_into_the_card() {
        let mut c = sample();
        c.identity.push(row("Name", name_text("a\x1b[31mb")));
        let s = draw(
            &c,
            &CardStyle {
                color: false,
                unicode: true,
                width: 80,
            },
        );
        assert!(!s.contains('\x1b'), "{s:?}");
    }

    fn label(need: u32, total: u32, lock: Lock) -> Label {
        Label {
            version: 2,
            mode: crate::Mode::Reflection,
            need,
            total,
            encrypted: lock != Lock::None,
            private_label: lock != Lock::None,
            compressed: true,
            keystone: true,
            ember: true,
            covenant: false,
            name: (lock == Lock::None).then(|| "photo.jpg".to_string()),
            size: (lock == Lock::None).then_some(3_000_000),
            lock,
            from_spare: false,
        }
    }

    fn about(what: What, l: Option<Label>) -> About {
        About {
            what,
            label: l,
            large: None,
            tome_version: None,
            members: None,
            codex: None,
            piece: None,
            mana: None,
            signed: Signed::None,
            status: Some("healthy".into()),
            tone: Tone::Good,
            live: None,
            tome_files: Vec::new(),
            tome_empty: Vec::new(),
            sky: None,
            mana_beside: None,
        }
    }

    fn plain(width: usize, unicode: bool) -> CardStyle {
        CardStyle {
            color: false,
            unicode,
            width,
        }
    }

    fn line_of<'a>(s: &'a str, key: &str) -> &'a str {
        s.lines()
            .find(|l| l.trim_start().starts_with(key))
            .unwrap_or("")
    }

    #[test]
    fn minimal_piece_counts_come_from_the_header() {
        for (need, total) in [(12, 16), (8, 16), (16, 16), (3, 5), (1, 2)] {
            let a = about(What::Archive, Some(label(need, total, Lock::None)));
            let s = minimal(&a, &plain(100, true), Some("a.sg1"));
            let row = line_of(&s, "pieces");
            assert_eq!(row.matches('■').count() as u32, need, "{s}");
            assert_eq!(row.matches('□').count() as u32, total - need, "{s}");
            let dots = s.lines().find(|l| l.contains("Ember:")).unwrap_or("");
            assert_eq!(dots.matches('•').count() as u32, total, "{s}");
            assert!(!s.contains("Signed") && !s.contains("IDENTITY"), "{s}");
        }
        // Too many pieces for a line: counts, still true.
        let a = about(What::Archive, Some(label(200, 255, Lock::None)));
        let s = minimal(&a, &plain(56, true), None);
        assert!(line_of(&s, "pieces").contains("■×200 □×55"), "{s}");
    }

    #[test]
    fn minimal_fits_every_width_in_ascii_and_unicode_without_color() {
        let mut tome = about(What::Tome, Some(label(12, 16, Lock::None)));
        tome.members = Some(9);
        tome.tome_version = Some(4);
        tome.tome_files = (0..9)
            .map(|i| {
                (
                    format!("a-very-long-folder-name/photo-{i:03}-with-a-long-name.jpg"),
                    1234,
                )
            })
            .collect();
        let mut large = about(What::LargeFile, Some(label(12, 16, Lock::None)));
        large.large = Some(crate::identify::LargeFacts {
            parts: 300,
            name: Some("video.mp4".into()),
            size: Some(1 << 33),
        });
        let mut vault = about(What::CodexVault, None);
        vault.codex = Some(crate::identify::CodexFacts {
            name: Some("notes.txt".into()),
            count: Some(12),
            vault_of: Some("file"),
            recipients: Some(0),
            ..Default::default()
        });
        let mut piece = about(What::Piece, None);
        piece.piece = Some(crate::identify::PieceFacts {
            number: 16,
            total: 16,
            need: 12,
            label: Some(label(12, 16, Lock::Passphrase)),
            intact: Some(true),
        });
        let mut hurt = about(
            What::Archive,
            Some(label(12, 16, Lock::PassOrRecipients(2))),
        );
        hurt.live = Some(13);
        hurt.tone = Tone::Warn;
        for a in [tome, large, vault, piece, hurt] {
            for unicode in [true, false] {
                for width in [40, 56, 72, 100, 180] {
                    let s = minimal(&a, &plain(width, unicode), Some("some/dir/file-name.sg1"));
                    let max = width.clamp(MIN_WIDTH, MAX_WIDTH);
                    for l in s.lines() {
                        assert!(cols(l) <= max, "{width} {unicode}: {l:?}\n{s}");
                    }
                    assert!(!s.contains('\x1b'), "{s}");
                    if !unicode {
                        assert!(s.is_ascii(), "{s}");
                    }
                }
            }
        }
    }

    #[test]
    fn minimal_tome_large_file_vault_and_damage_are_drawn_true() {
        let mut t = about(What::Tome, Some(label(12, 16, Lock::None)));
        t.members = Some(3);
        t.tome_version = Some(4);
        t.tome_files = vec![
            ("a.jpg".into(), 10),
            ("b.jpg".into(), 20),
            ("c.jpg".into(), 30),
        ];
        let s = minimal(&t, &plain(80, true), Some("album.sg1"));
        assert!(
            s.contains("Tome")
                && s.contains("album.sg1")
                && s.contains("3 files")
                && s.contains("file")
                && s.contains("a.jpg")
                && s.contains("c.jpg")
                && s.contains("restores as a folder named album")
                && !s.contains("contents")
                && !s.contains("the packed folder's name is not stored")
                && !s.contains("album/"),
            "{s}"
        );
        // Warded Tome: root still uses the real file name; files stay hidden.
        let mut h = about(What::Tome, Some(label(12, 16, Lock::Passphrase)));
        h.members = Some(7);
        h.tome_version = Some(5);
        let s = minimal(&h, &plain(80, true), Some("secret.sg1"));
        assert!(
            s.contains("secret.sg1")
                && s.contains("7 files (files hidden inside the lock)")
                && !s.contains("├─"),
            "{s}"
        );
        assert!(s.contains("┌─ Ward lock"), "{s}");

        let mut lf = about(What::LargeFile, Some(label(12, 16, Lock::None)));
        lf.large = Some(crate::identify::LargeFacts {
            parts: 5,
            name: Some("v.mp4".into()),
            size: Some(10),
        });
        let s = minimal(&lf, &plain(80, true), None);
        assert!(
            s.contains("[1] [2] [3] [4] [5]") && !s.contains("[6]"),
            "{s}"
        );
        assert!(s.contains("any 12 of 16 rebuild a part"), "{s}");

        let mut v = about(What::CodexVault, None);
        v.codex = Some(crate::identify::CodexFacts {
            count: Some(3),
            ..Default::default()
        });
        v.tone = Tone::Neutral;
        let s = minimal(&v, &plain(80, true), None);
        assert!(s.contains("v1 ── v2 ── v3  (latest)"), "{s}");
        v.codex = Some(crate::identify::CodexFacts {
            count: Some(40),
            ..Default::default()
        });
        let s = minimal(&v, &plain(80, true), None);
        assert!(s.contains("v1 ── v2 ── … ── v39 ── v40"), "{s}");

        let mut d = about(What::Archive, Some(label(12, 16, Lock::None)));
        d.live = Some(14);
        d.tone = Tone::Warn;
        d.status = Some("opens as it is, but needs repair (run: sigil mend a.sg1)".into());
        let s = minimal(
            &d,
            &CardStyle {
                color: true,
                unicode: true,
                width: 100,
            },
            None,
        );
        let row = line_of(&strip(&s), "intact").to_string();
        assert_eq!(row.matches('✗').count(), 2, "{s}");
        assert_eq!(row.matches('■').count(), 14, "{s}");
        assert!(
            s.contains("\x1b[38;5;214m✗\x1b[0m"),
            "amber when repairable: {s:?}"
        );
        assert!(
            strip(&s).contains("⚠ opens as it is, but needs repair"),
            "{s}"
        );
        // The lock line is never colored.
        let lock = s.lines().find(|l| l.contains("Lock")).unwrap_or("");
        assert!(
            !lock.contains("\x1b[32m") && !lock.contains("\x1b[38;5;214m"),
            "{lock:?}"
        );
    }

    #[test]
    fn minimal_tome_tree_is_recursive_and_bounded() {
        let mut t = about(What::Tome, Some(label(12, 16, Lock::None)));
        t.members = Some(4);
        t.tome_version = Some(4);
        t.tome_files = vec![
            ("one/a.jpg".into(), 100),
            ("one/b.jpg".into(), 200),
            ("two/c.jpg".into(), 300),
            ("three/nested/d.jpg".into(), 400),
        ];
        t.tome_empty = vec!["scratch".into()];
        let s = minimal(&t, &plain(80, true), Some("holiday.sg1"));
        assert!(s.starts_with("TOME"), "{s}");
        assert!(!s.contains("folder archive"), "{s}");
        assert!(
            s.contains("Tome") && s.contains("holiday.sg1") && s.contains("4 files"),
            "{s}"
        );
        assert!(s.contains("restores as a folder named holiday"), "{s}");
        assert!(
            !s.contains("contents") && !s.contains("the packed folder's name is not stored"),
            "{s}"
        );
        assert!(
            s.contains("holiday.sg1 › one") && s.contains("2 files"),
            "{s}"
        );
        assert!(
            s.contains("holiday.sg1 › two")
                && s.contains("holiday.sg1 › three")
                && s.contains("holiday.sg1 › three › nested"),
            "{s}"
        );
        assert!(
            s.contains("(empty)") && s.contains("holiday.sg1 › scratch"),
            "{s}"
        );
        assert!(s.contains("a.jpg") && s.contains("d.jpg"), "{s}");
        assert!(!s.contains("holiday/") && !s.contains("one/"), "{s}");
        let ascii = minimal(&t, &plain(80, false), Some("holiday.sg1"));
        assert!(ascii.is_ascii(), "{ascii}");
        assert!(
            ascii.contains("holiday.sg1 > one") && ascii.contains("holiday.sg1 > three > nested"),
            "{ascii}"
        );

        // Hostile wide and deep list: caps at TREE_PER per level and TREE_DEPTH.
        let mut h = about(What::Tome, Some(label(12, 16, Lock::None)));
        h.tome_version = Some(4);
        let mut files = Vec::new();
        for i in 0..20 {
            files.push((format!("wide/f{i:02}.bin"), 10));
        }
        let mut path = String::new();
        for i in 0..10 {
            if !path.is_empty() {
                path.push('/');
            }
            path.push_str(&format!("d{i}"));
            files.push((format!("{path}/x.bin"), 1));
        }
        h.tome_files = files;
        let s = minimal(&h, &plain(80, true), Some("wide.sg1"));
        assert!(
            s.contains("wide.sg1") && s.contains("wide.sg1 › wide") && s.contains("d0"),
            "{s}"
        );
        assert!(!s.contains("d8"), "{s}");
        let listed = (0..20)
            .filter(|i| s.contains(&format!("f{i:02}.bin")))
            .count();
        assert!(listed <= TREE_PER, "listed {listed}: {s}");
        assert!(s.contains("more"), "{s}");

        // A constellation star that is a Tome: nested peek, tighter cap.
        let mut sky = about(What::Constellation, Some(label(8, 16, Lock::None)));
        sky.sky = Some(crate::identify::SkyFacts {
            title: "trips".into(),
            stars: vec![("star".into(), "summer.sg1".into(), "1000 bytes".into())],
            peeks: vec![Some(crate::identify::TomePeek {
                files: vec![
                    ("beach.jpg".into(), 100),
                    ("pier.jpg".into(), 200),
                    ("more/x.jpg".into(), 50),
                    ("more/y.jpg".into(), 50),
                    ("more/z.jpg".into(), 50),
                ],
                empty: vec![],
                members: 5,
                hidden: false,
            })],
            total: 1,
            unique: 1,
        });
        let s = minimal(&sky, &plain(80, true), Some("trips.sigil"));
        assert!(s.starts_with("CONSTELLATION"), "{s}");
        assert!(
            s.contains("trips.sigil") && s.contains("trips.sigil › summer.sg1"),
            "{s}"
        );
        assert!(s.contains("Tome") && s.contains("beach.jpg"), "{s}");
        assert!(s.contains("trips.sigil › summer.sg1 › more"), "{s}");
        assert!(!s.contains("summer/") && !s.contains("Tome ·"), "{s}");
        let ascii = minimal(&sky, &plain(80, false), Some("trips.sigil"));
        assert!(ascii.is_ascii(), "{ascii}");
        assert!(ascii.contains("trips.sigil > summer.sg1"), "{ascii}");
        // PEEK_PER is 3, so not every file under more/ is listed.
        let under = ["x.jpg", "y.jpg", "z.jpg"]
            .iter()
            .filter(|n| s.contains(*n))
            .count();
        assert!(under <= PEEK_PER, "under {under}: {s}");
    }
}
