//! The "What it is" card that `sigil scry` and `sigil verify` show a person at a terminal.
//!
//! It holds the same keyless facts as [`crate::identify::rows`] (no new reads), laid out so
//! the kind of file is the first thing seen:
//!
//! ```text
//! ╭──────────────────────────────────────────────────────────────╮
//! │ SIGIL ARCHIVE · Seal                  UNLOCKED  ✓ HEALTHY    │
//! │ photo.jpg · 2.4 MiB                                          │
//! ├─ IDENTITY ───────────────────────────────────────────────────┤
//! │   Type         Sigil Archive, one file                       │
//! ...
//! ╰──────────────────────────────────────────────────────────────╯
//! ── Details ─────────────────────────────────────────────────────
//! ```
//!
//! Sections are always Identity, Protection, Integrity, then Features as a bullet list.
//! Every status carries a symbol and a word, so it reads without color; color is only for
//! meaning (green good, amber locked or needs repair, red not recoverable) and only when
//! asked for. Without a UTF-8 locale (or with `SIGIL_ASCII=1`) the frame is plain ASCII.
//! Stored names are shown escaped ([`crate::shown::name`]), so they cannot style the card.

use crate::identify::{About, Label, Lock, Signed, Tone, What};

/// Narrowest and widest card, in terminal columns.
pub const MIN_WIDTH: usize = 56;
/// Widest card: wider than this is harder to read, not easier.
pub const MAX_WIDTH: usize = 100;
/// Width of the key column inside a section.
const KEY_W: usize = 13;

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
    /// Kind, in capitals: `SIGIL ARCHIVE · Seal`, `TOME · folder archive`, `CODEX · vault`.
    pub title: String,
    /// Name and size (or why they are not shown).
    pub subtitle: Option<String>,
    /// Short badges on the title line: lock state, then status. `true` puts the tone's
    /// symbol before the word.
    pub badges: Vec<(String, Tone, bool)>,
    pub identity: Vec<Row>,
    pub protection: Vec<Row>,
    pub integrity: Vec<Row>,
    pub features: Vec<String>,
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

/// Colored by `tone` but without a symbol: the words already say yes or no.
fn colored(key: &'static str, value: impl Into<String>, tone: Tone) -> Row {
    Row {
        mark: false,
        ..toned(key, value, tone)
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

/// Repair data in a few words: style, how many pieces rebuild it, how much loss it takes.
fn repair_text(l: &Label) -> String {
    let style = crate::identify::style_name(l.mode);
    let spare = l.total.saturating_sub(l.need);
    if spare == 0 {
        return format!(
            "none ({style}: all {} pieces are needed, so any damage loses data)",
            l.total
        );
    }
    let pct = (u64::from(spare) * 100 + u64::from(l.total) / 2) / u64::from(l.total.max(1));
    format!(
        "{style}: any {} of {} pieces rebuild it; survives losing about {pct}%",
        l.need, l.total
    )
}

/// Plain-word features of a label (Keystone and Ember explained).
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
    if archive && l.encrypted && !l.private_label {
        out.push("older lock: name and size are readable without the key".into());
    }
    if l.private_label {
        out.push("private label: name, size and fingerprint stay inside the lock".into());
        if archive {
            out.push("padding: inside the lock too, so the exact size does not show".into());
        }
    }
    if l.from_spare {
        out.push("front label damaged: read from a spare copy (Keystone)".into());
    }
}

fn lock_rows(l: &Label, piece: bool, c: &mut Card) {
    let tone = match l.lock {
        Lock::None => Tone::Good,
        Lock::Unknown => Tone::Neutral,
        _ => Tone::Warn,
    };
    c.protection.push(colored("Locked", l.lock.line(), tone));
    if !piece {
        let open = if l.lock == Lock::None {
            "yes, opens without a key"
        } else {
            "no, the key is needed"
        };
        c.protection.push(colored("Without key", open, tone));
    }
    let badge = match l.lock {
        Lock::None => Some("UNLOCKED"),
        Lock::Unknown => None,
        _ => Some("LOCKED"),
    };
    if let Some(b) = badge {
        c.badges.push((b.into(), tone, false));
    }
}

/// Lay out the facts of `a` as a card (no drawing yet).
pub fn card(a: &About) -> Card {
    let mut c = Card {
        title: String::new(),
        subtitle: None,
        badges: Vec::new(),
        identity: Vec::new(),
        protection: Vec::new(),
        integrity: Vec::new(),
        features: Vec::new(),
    };
    let l = a
        .label
        .as_ref()
        .or_else(|| a.piece.as_ref().and_then(|p| p.label.as_ref()));
    let hidden = l.is_some_and(|l| l.private_label);
    let name_size = |name: Option<&str>, size: Option<u64>, hidden: bool| -> Option<String> {
        match (name.filter(|n| !n.is_empty()), size) {
            (Some(n), Some(s)) => Some(format!(
                "{} · {}",
                crate::shown::name(n),
                crate::pretty::human_bytes(s)
            )),
            (Some(n), None) => Some(crate::shown::name(n)),
            (None, Some(s)) => Some(crate::pretty::human_bytes(s)),
            (None, None) if hidden => Some("name and size hidden inside the lock".into()),
            (None, None) => None,
        }
    };
    let id_name_size = |c: &mut Card, name: Option<&str>, size: Option<u64>, hidden: bool| {
        match name.filter(|n| !n.is_empty()) {
            Some(n) => c.identity.push(row("Name", name_text(n))),
            None if hidden => c.identity.push(row("Name", "hidden inside the lock")),
            None => {}
        }
        match size {
            Some(s) => c.identity.push(row("Size", size_text(s))),
            None if hidden => c.identity.push(row("Size", "hidden inside the lock")),
            None => {}
        }
    };
    match a.what {
        What::Archive => {
            let style = l.map(|l| crate::identify::style_name(l.mode));
            c.title = match style {
                Some(s) => format!("SIGIL ARCHIVE · {s}"),
                None => "SIGIL ARCHIVE".into(),
            };
            match l {
                Some(l) => {
                    c.subtitle = name_size(l.name.as_deref(), l.size, hidden);
                    c.identity.push(row("Type", "Sigil Archive, one file"));
                    id_name_size(&mut c, l.name.as_deref(), l.size, hidden);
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
            c.title = "SIGIL ARCHIVE · large file".into();
            let parts = lf.map(|f| count(u64::from(f.parts), "part", "parts"));
            c.identity.push(row(
                "Type",
                match &parts {
                    Some(p) => format!("Sigil Archive, one large file in {p}"),
                    None => "Sigil Archive, one large file".into(),
                },
            ));
            if let Some(f) = lf {
                let hid = f.name.is_none();
                c.subtitle = name_size(f.name.as_deref(), f.size, hid);
                id_name_size(&mut c, f.name.as_deref(), f.size, hid);
            }
        }
        What::Tome => {
            c.title = "TOME · folder archive".into();
            c.identity
                .push(row("Type", "Tome, a whole folder in one file"));
            if let Some(n) = a.members {
                let files = count(n, "file", "files");
                c.subtitle = Some(files.clone());
                c.identity.push(row("Files", files));
            }
            let (layout, details) = crate::identify::tome_layout(a.tome_version);
            c.identity.push(row("Layout", layout));
            if let Some(d) = details {
                c.features.push(d.into());
            }
        }
        What::Constellation => {
            let codex = a.codex.as_ref();
            c.title = if codex.is_some() {
                "CODEX · constellation".into()
            } else {
                "CONSTELLATION".into()
            };
            c.identity
                .push(row("Type", "constellation, a named list of archived files"));
            if let Some(n) = codex.and_then(|c| c.name.as_deref()) {
                c.identity.push(row("Name", crate::shown::name(n)));
                c.subtitle = Some(crate::shown::name(n));
            }
            if let Some(n) = a.members {
                c.identity.push(row("Files", count(n, "file", "files")));
            }
        }
        What::Atlas => {
            c.title = "ATLAS BAG".into();
            c.identity.push(row(
                "Type",
                "atlas bag, a constellation packed into one file",
            ));
            if let Some(n) = a.members {
                let files = count(n, "file", "files");
                c.subtitle = Some(files.clone());
                c.identity.push(row("Files", files));
            }
        }
        What::CodexVault => {
            let x = a.codex.clone().unwrap_or_default();
            c.title = "CODEX · vault".into();
            let of = x.vault_of.unwrap_or("file or folder");
            c.identity.push(row(
                "Type",
                format!("Codex vault, the saved versions of one {of}"),
            ));
            if let Some(n) = &x.name {
                c.identity.push(row("Name", crate::shown::name(n)));
                c.subtitle = Some(crate::shown::name(n));
            }
            if let Some(n) = x.count {
                c.identity.push(row("Versions", n.to_string()));
            }
            match x.recipients {
                Some(0) => c.protection.push(toned(
                    "Locked",
                    "new versions are not sealed to keys by default; each version keeps its own lock",
                    Tone::Neutral,
                )),
                Some(n) => c.protection.push(toned(
                    "Locked",
                    format!("new versions are sealed to {} remembered identity key(s)", n),
                    Tone::Warn,
                )),
                None => {}
            }
            c.features.extend(x.features.iter().map(|s| s.to_string()));
        }
        What::CodexLog => {
            let x = a.codex.clone().unwrap_or_default();
            c.title = "CODEX · segment log".into();
            c.identity
                .push(row("Type", "Codex segment log, entries added over time"));
            if let Some(n) = &x.name {
                c.identity.push(row("Name", crate::shown::name(n)));
                c.subtitle = Some(crate::shown::name(n));
            }
            if let Some(n) = x.count {
                c.identity.push(row("Entries", n.to_string()));
            }
            c.integrity.push(match x.signer {
                Some(pk) => toned(
                    "Signed",
                    format!(
                        "writes must be signed by key {} (not checked here: run `sigil log verify`)",
                        crate::identify::short_key(&pk)
                    ),
                    Tone::Neutral,
                ),
                None => toned("Signed", "no (unsigned log)", Tone::Neutral),
            });
            c.features.extend(x.features.iter().map(|s| s.to_string()));
        }
        What::Piece => {
            c.title = "PIECE · part of a Sigil Archive".into();
            match &a.piece {
                Some(p) => {
                    let which = if p.number <= p.total {
                        format!("piece {} of {}", p.number, p.total)
                    } else {
                        format!("extra piece {} (Deluge)", p.number)
                    };
                    c.identity.push(row(
                        "Type",
                        format!("{which}, made by `sigil scatter`; not a whole archive"),
                    ));
                    if let Some(pl) = &p.label {
                        let h = pl.private_label;
                        c.subtitle = Some(match name_size(pl.name.as_deref(), pl.size, h) {
                            Some(ns) => format!("{which} · {ns}"),
                            None => which.clone(),
                        });
                        match pl.name.as_deref().filter(|n| !n.is_empty()) {
                            Some(n) => c.identity.push(row("Archive of", name_text(n))),
                            None if h => {
                                c.identity.push(row("Archive of", "hidden inside the lock"))
                            }
                            None => {}
                        }
                        if let Some(s) = pl.size {
                            c.identity.push(row("Size", size_text(s)));
                        }
                    } else {
                        c.subtitle = Some(which);
                    }
                    c.identity.push(row(
                        "Rebuild",
                        format!(
                            "any {} of the {} pieces, with `sigil gather`",
                            p.need, p.total
                        ),
                    ));
                    c.integrity.push(match p.intact {
                        Some(true) => toned("This piece", "its own checksum is good", Tone::Good),
                        Some(false) => toned("This piece", "damaged", Tone::Bad),
                        None => toned("This piece", "checksum not checked", Tone::Neutral),
                    });
                }
                None => c.identity.push(row(
                    "Type",
                    "one piece of a Sigil Archive (its header could not be read)",
                )),
            }
        }
        What::Mana => {
            c.title = "CHANNEL · mana packet".into();
            match &a.mana {
                Some(m) => {
                    c.identity.push(row(
                        "Type",
                        "one Channel mana packet, made by `sigil deluge --channel`; not a whole archive",
                    ));
                    c.identity
                        .push(row("Archive size", size_text(m.info.archive_len)));
                    c.subtitle = Some(format!(
                        "one packet of a {} archive",
                        crate::pretty::human_bytes(m.info.archive_len)
                    ));
                    c.identity.push(row(
                        "Rebuild",
                        format!(
                            "about {} (any ones; a few extra make it near-certain), with `sigil gather`",
                            count(m.info.source_symbols, "packet", "packets")
                        ),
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
            lock_rows(l, a.what == What::Piece, &mut c);
        }
        if !matches!(a.what, What::Constellation | What::Piece) {
            let line = repair_text(l);
            let line = match a.what {
                What::LargeFile => format!("each part: {line}"),
                What::Tome if a.large.is_some() => format!("each part: {line}"),
                What::Tome if a.tome_version == Some(1) => format!("each file: {line}"),
                _ => line,
            };
            c.integrity.insert(0, row("Repair data", line));
        }
        label_features(l, a.what == What::Archive, &mut c.features);
    } else if matches!(a.what, What::Archive | What::LargeFile | What::Tome) {
        c.protection
            .push(toned("Locked", "unknown (label unreadable)", Tone::Neutral));
    }
    match &a.signed {
        Signed::None => c.integrity.push(toned(
            "Signed",
            "no (no .sig file beside it)",
            Tone::Neutral,
        )),
        Signed::Valid(pk) => c.integrity.push(toned(
            "Signed",
            format!(
                "yes, the signature matches; key {} (check that it is a key you trust)",
                crate::identify::short_key(pk)
            ),
            Tone::Good,
        )),
        Signed::Invalid(why) => c.integrity.push(toned(
            "Signed",
            format!("signature does NOT match: {why}"),
            Tone::Bad,
        )),
        Signed::NotChecked => {}
    }
    if let Some(s) = &a.status {
        c.integrity.push(toned("Status", s.clone(), a.tone));
        let part = matches!(a.what, What::Piece | What::Mana);
        let word = match (a.tone, part) {
            (Tone::Good, false) => "HEALTHY",
            (Tone::Good, true) => "CHECKS OUT",
            (Tone::Warn, _) => "NEEDS REPAIR",
            (Tone::Bad, false) => "NOT RECOVERABLE",
            (Tone::Bad, true) => "DAMAGED",
            (Tone::Neutral, _) => "NOT CHECKED",
        };
        c.badges
            .push((word.into(), a.tone, a.tone != Tone::Neutral));
    }
    if c.features.is_empty() && matches!(a.what, What::Archive | What::LargeFile) {
        c.features.push("none beyond the basics".into());
    }
    c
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
            subtitle: c.subtitle.as_ref().map(f),
            badges: c.badges.clone(),
            identity: fr(&c.identity),
            protection: fr(&c.protection),
            integrity: fr(&c.integrity),
            features: c.features.iter().map(f).collect(),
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
                let code = if *tone == Tone::Neutral { DIM } else { code };
                o.push(&format!("1;{code}"), b);
            }
            used += pad + bw;
        }
        o.s.push_str(&" ".repeat(inner.saturating_sub(used)));
        o.s.push(' ');
        o.push(FRAME, g.v);
        o.s.push('\n');
    }
    if let Some(sub) = &c.subtitle {
        for line in wrap(sub, inner) {
            o.push(FRAME, g.v);
            o.s.push(' ');
            o.s.push_str(&line);
            o.s.push_str(&" ".repeat(inner.saturating_sub(cols(&line))));
            o.s.push(' ');
            o.push(FRAME, g.v);
            o.s.push('\n');
        }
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
    let label = " Details (technical) ";
    o.push(
        DIM,
        &format!(
            "{}{label}{}",
            rule(2),
            rule(w.saturating_sub(2 + cols(label)))
        ),
    );
    o.s
}

/// The card for `a`, drawn with `st`.
pub fn render(a: &About, st: &CardStyle) -> String {
    draw(&card(a), st)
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
            subtitle: Some("photo.jpg · 2.4 MiB".into()),
            badges: vec![
                ("UNLOCKED".into(), Tone::Good, false),
                ("HEALTHY".into(), Tone::Good, true),
            ],
            identity: vec![row("Type", "Sigil Archive, one file"), row("Name", "photo.jpg")],
            protection: vec![colored(
                "Locked",
                "no, anyone with the file can open it",
                Tone::Good,
            )],
            integrity: vec![
                row("Repair data", "Seal: any 8 of its 16 pieces rebuild it (8 spare, so it survives losing about 50%)"),
                toned("Status", "healthy", Tone::Good),
            ],
            features: vec![
                "compressed".into(),
                "Keystone: spare copies of the label, so a damaged front still reads".into(),
            ],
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
}
