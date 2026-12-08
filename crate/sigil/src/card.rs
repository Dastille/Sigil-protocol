//! The "What it is" card that `sigil scry` and `sigil verify` show a person at a terminal.
//!
//! It holds the same keyless facts as [`crate::identify::rows`] (no new reads), laid out so
//! the kind of file is the first thing seen:
//!
//! ```text
//! ╭──────────────────────────────────────────────────────────────╮
//! │ SIGIL · Seal                             NO LOCK  ✔ HEALTHY  │
//! ├─ IDENTITY ───────────────────────────────────────────────────┤
//! │   Type         one file                                      │
//! │   Name         photo.jpg                                     │
//! ├─ PROTECTION ─────────────────────────────────────────────────┤
//! │   Lock         none                                          │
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

use crate::identify::{About, Label, Lock, Signed, StarPeek, TomePeek, Tone, What};
use std::collections::BTreeMap;

/// Narrowest and widest card, in terminal columns.
pub const MIN_WIDTH: usize = 56;
/// Widest card: wider than this is harder to read, not easier.
pub const MAX_WIDTH: usize = 100;
/// Width of the key column inside a section.
const KEY_W: usize = 15;

/// How many colours the terminal can take, when colour is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColorDepth {
    /// 24-bit truecolor (`38;2;r;g;b`), when `COLORTERM` is `truecolor` or `24bit`.
    True,
    /// The 256-colour palette (`38;5;n`).
    Ansi256,
    /// Basic 8/16-colour ANSI (e.g. `32`).
    Basic,
}

/// How to draw the card.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CardStyle {
    /// Emit ANSI color codes.
    pub color: bool,
    /// Unicode frame and symbols; `false` gives pure ASCII.
    pub unicode: bool,
    /// Total width in columns (clamped to [`MIN_WIDTH`]..=[`MAX_WIDTH`]).
    pub width: usize,
    /// Colour depth used for the brand accent (kind title and hairline).
    pub depth: ColorDepth,
}

impl CardStyle {
    /// From the environment: color when `stderr_tty`, `NO_COLOR` is unset or empty and
    /// `TERM` is not `dumb` (or whenever `CLICOLOR_FORCE` is a non-`0` value); Unicode when
    /// the locale (`LC_ALL`, else `LC_CTYPE`, else `LANG`) is UTF-8 and `SIGIL_ASCII` is
    /// not set; `cols` is the terminal width when known.
    ///
    /// Brand accent depth: 24-bit when `COLORTERM` is `truecolor` or `24bit`, else
    /// 256-colour when `TERM` contains `256`, else basic green.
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
            depth: color_depth(var("COLORTERM").as_deref(), var("TERM").as_deref()),
        }
    }

    /// Bold brand emerald for the default-view kind title, or empty when colour is off.
    pub(crate) fn accent_code(&self) -> &'static str {
        if !self.color {
            return "";
        }
        match self.depth {
            ColorDepth::True => ACCENT_TRUE,
            ColorDepth::Ansi256 => ACCENT_256,
            ColorDepth::Basic => ACCENT_BASIC,
        }
    }

    /// Brand emerald for the default-view hairline (not bold, not faint).
    pub(crate) fn hair_code(&self) -> &'static str {
        if !self.color {
            return "";
        }
        match self.depth {
            ColorDepth::True => HAIR_TRUE,
            ColorDepth::Ansi256 => HAIR_256,
            ColorDepth::Basic => HAIR_BASIC,
        }
    }
}

/// Pick a colour depth from `COLORTERM` and `TERM`. Pure, so tests do not touch the process
/// environment.
fn color_depth(colorterm: Option<&str>, term: Option<&str>) -> ColorDepth {
    let ct = colorterm.unwrap_or("").trim().to_ascii_lowercase();
    if ct == "truecolor" || ct == "24bit" {
        return ColorDepth::True;
    }
    let term = term.unwrap_or("").to_ascii_lowercase();
    if term.contains("256") || ct.contains("256") {
        ColorDepth::Ansi256
    } else {
        ColorDepth::Basic
    }
}

/// One `key  value` line in a section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub key: &'static str,
    pub value: String,
    /// Colors the value when set.
    pub tone: Option<Tone>,
    /// Put the tone's symbol (✔ ⚠ ✗) before the value.
    pub mark: bool,
}

/// The card's content, before drawing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Card {
    /// Kind, in capitals: `SIGIL · Seal`, `SIGIL · Tome`, `SIGIL · Codex`.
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
    crate::shown::name(n)
}

fn count(n: u64, one: &str, many: &str) -> String {
    crate::pretty::count(n, one, many)
}

/// Repair data in plain words: how many pieces it can lose, and the style that sets it.
fn repair_text(l: &Label) -> String {
    let style = crate::identify::style_name(l.mode);
    let spare = l.total.saturating_sub(l.need);
    if spare == 0 {
        return format!("none ({style} style: all {} pieces are needed)", l.total);
    }
    let pct = (u64::from(spare) * 100 + u64::from(l.total) / 2) / u64::from(l.total.max(1));
    format!(
        "{style}: any {} of {} pieces ({spare} spare, about {pct}%)",
        l.need, l.total
    )
}

/// Plain-word features of a label. Facts already shown in another row (the lock, hidden
/// name and size, the label copies) are not repeated here.
fn label_features(l: &Label, archive: bool, out: &mut Vec<String>) {
    if l.compressed {
        out.push("compressed".into());
    }
    if l.covenant {
        out.push("covenant attached".into());
    }
    if l.private_label && archive {
        out.push("whether it is padded is inside the lock too".into());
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
        "; name and size still readable"
    } else {
        ""
    };
    let text = match l.lock {
        Lock::None => "none".to_string(),
        Lock::Passphrase => format!("Ward passphrase{tail}"),
        Lock::Recipients(n) => format!("identity key (encrypt-to, {}){tail}", keys(n)),
        Lock::PassOrRecipients(n) => format!("passphrase or identity key ({}){tail}", keys(n)),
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
        (None, None) if hidden => c.identity.push(row("Name, size", "hidden inside the lock")),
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
                Some(s) => format!("SIGIL · {s}"),
                None => "SIGIL".into(),
            };
            match l {
                Some(l) => {
                    c.identity.push(row("Type", "one file"));
                    id_name_size(&mut c, l.name.as_deref(), l.size, l.private_label);
                }
                None => {
                    c.identity
                        .push(row("Type", "SIGIL (its label could not be read)"));
                }
            }
        }
        What::LargeFile => {
            let lf = a.large.as_ref();
            let style = l.map(|l| crate::identify::style_name(l.mode));
            c.title = match style {
                Some(st) => format!("SIGIL · {st}"),
                None => "SIGIL".into(),
            };
            let parts = lf.map(|f| count(u64::from(f.parts), "part", "parts"));
            c.identity.push(row(
                "Type",
                match &parts {
                    Some(p) => format!("one large file in {p}"),
                    None => "one large file".into(),
                },
            ));
            if let Some(f) = lf {
                id_name_size(&mut c, f.name.as_deref(), f.size, f.name.is_none());
            }
        }
        What::Tome => {
            c.title = "SIGIL · Tome".into();
            c.identity
                .push(row("Type", "Tome, a whole folder in one file"));
            if let Some(n) = a.members {
                c.identity.push(row("Files", count(n, "file", "files")));
            }
            let (layout, details) = crate::identify::tome_layout(a.tome_version);
            c.identity.push(row("Layout", layout));
            if let Some(d) = details {
                c.features.push(d.into());
            }
        }
        What::Constellation => {
            let codex = a.codex.as_ref();
            c.title = "SIGIL · Constellation".into();
            c.identity
                .push(row("Type", "constellation, a named list of stored files"));
            if let Some(n) = codex.and_then(|c| c.name.as_deref()) {
                c.identity.push(row("Name", crate::shown::name(n)));
            }
            if let Some(n) = a.members {
                c.identity.push(row("Files", count(n, "file", "files")));
            }
        }
        What::Atlas => {
            c.title = "SIGIL · Atlas".into();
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
            c.title = "SIGIL · Codex".into();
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
                Some(0) => c
                    .protection
                    .push(row("Lock", "each version can have its own lock")),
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
            c.title = "SIGIL · Segment log".into();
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
                        "every write must be signed by key {}",
                        crate::identify::short_key(&pk)
                    ),
                ),
                None => row("Signed", "unsigned log (writes carry no signature)"),
            });
            c.features.extend(x.features.iter().map(|s| s.to_string()));
        }
        What::Piece => {
            c.title = "SIGIL · Piece".into();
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
                            Some(n) => c.identity.push(row("Of", name_text(n))),
                            None if pl.private_label => c
                                .identity
                                .push(row("Of", "name and size hidden inside the lock")),
                            None => {}
                        }
                        if let Some(s) = pl.size {
                            c.identity.push(row("Original size", size_text(s)));
                        }
                    }
                    let gather = format!("any {} of the {} rebuild it", p.need, p.total);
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
                    "one piece of a SIGIL (its header could not be read)",
                )),
            }
        }
        What::Mana => {
            c.title = "SIGIL · Mana".into();
            match &a.mana {
                Some(m) => {
                    c.identity.push(row("Type", "one Channel mana packet"));
                    c.identity.push(row("Size", size_text(m.info.archive_len)));
                    let about_n = count(m.info.source_symbols, "packet", "packets");
                    part_status = Some(format!("this packet is fine: about {about_n} rebuild it"));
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
            let line = match (a.what, a.cross_chunk, a.combined) {
                (What::LargeFile, Some(cc), _) => cross_chunk_text(cc),
                (What::LargeFile, None, Some(cf)) => combined_text(cf),
                _ => line,
            };
            let line = match a.what {
                What::LargeFile if a.cross_chunk.is_some() || a.combined.is_some() => line,
                What::LargeFile => format!("each part {line}"),
                What::Tome if a.large.is_some() => format!("each part {line}"),
                What::Tome if a.tome_version == Some(1) => format!("each file {line}"),
                _ => line,
            };
            c.integrity.insert(0, row("Repair data", line));
        }
        let copies = label_copies_text(l);
        let at = usize::from(c.integrity.first().is_some_and(|r| r.key == "Repair data"));
        c.integrity.insert(
            at,
            if l.from_spare {
                toned(
                    "Label",
                    format!("front copy damaged; read from a spare copy ({copies})"),
                    Tone::Warn,
                )
            } else {
                row("Label", copies)
            },
        );
        label_features(l, a.what == What::Archive, &mut c.features);
    } else if matches!(a.what, What::Archive | What::LargeFile | What::Tome) {
        c.protection.push(row("Lock", "unknown (label unreadable)"));
    }
    match &a.signed {
        Signed::None => c.integrity.push(row("Signed", "not signed")),
        Signed::Valid(pk) => c.integrity.push(row(
            "Signed",
            format!(
                "signature matches this file (key {})",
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
            _ => without_commands(s),
        };
        if !text.is_empty() {
            c.integrity.push(toned("Status", text, a.tone));
        }
        let word = match (a.tone, part, a.what) {
            _ if s.starts_with("label checks out") => "LABEL OK",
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
        c.features.push("none".into());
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
        (Tone::Good, true) => "✔",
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
/// Brand accent #33A26E: same hue as the Sigil background #07160F, lifted so it
/// stays visible on black. Used only for the bold kind title and the hairline —
/// never for body text (contrast on white is 3.21:1, short of WCAG AA for
/// normal text). 6.53:1 on #000, 5.32:1 on #1A1B26.
const ACCENT_TRUE: &str = "1;38;2;51;162;110";
const HAIR_TRUE: &str = "38;2;51;162;110";
/// xterm-256 cube cell 29 (#00875F, hue 158°): the stand-in that keeps 4.6:1 on black,
/// 3.8:1 on #1A1B26 and 4.5:1 on white. The nearest cell to #33A26E by distance (71,
/// #5FAF5F) drops to 2.7:1 on white, so it is not used.
const ACCENT_256: &str = "1;38;5;29";
const HAIR_256: &str = "38;5;29";
/// Basic green, last resort when the terminal has neither truecolor nor 256 colours.
const ACCENT_BASIC: &str = "1;32";
const HAIR_BASIC: &str = "32";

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

/// Drop a trailing ` (run: …)` command, or a status that is only a command.
fn without_commands(text: &str) -> String {
    let t = text.trim();
    if t.starts_with("run:") {
        String::new()
    } else if let Some(i) = t.find(" (run:") {
        t[..i].trim_end().to_string()
    } else {
        t.to_string()
    }
}

/// The file name as given, never a directory path.
fn shown_file(file: Option<&str>) -> Option<String> {
    file.and_then(|p| {
        std::path::Path::new(p)
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.is_empty())
            .map(crate::shown::name)
    })
}

/// One plain lead line for the details view: the file, its state, and the key counts.
/// Facts only: no commands, no directory path, no colour.
fn lead_line(a: &About, file: Option<&str>) -> String {
    let name = shown_file(file);
    let who = name.as_deref().unwrap_or(match a.what {
        What::Tome => "This Tome",
        What::Piece => "This piece",
        What::Mana => "This packet",
        What::Constellation => "This constellation",
        What::Atlas => "This atlas",
        What::CodexVault => "This Codex",
        What::CodexLog => "This log",
        What::Archive | What::LargeFile => "This file",
    });
    let pieces = a.label.as_ref().map(|l| {
        let live = a.live.unwrap_or(l.total);
        if l.need == l.total {
            format!("{live} of {} pieces intact (all are needed)", l.total)
        } else {
            format!(
                "{live} of {} pieces intact (any {} rebuild it)",
                l.total, l.need
            )
        }
    });
    let pieces_if_counted = |healthy_assumed: bool| -> Option<String> {
        let l = a.label.as_ref()?;
        if healthy_assumed || a.live.is_some() {
            pieces.clone()
        } else {
            if l.need == l.total {
                Some(format!("all {} pieces are needed", l.total))
            } else {
                Some(format!("any {} of {} pieces rebuild it", l.need, l.total))
            }
        }
    };
    match a.what {
        What::Piece => match &a.piece {
            Some(p) => {
                let nth = ordinal(p.number);
                let which = if p.number <= p.total {
                    format!("the {nth} of {} pieces", p.total)
                } else {
                    format!("an extra piece, number {}", p.number)
                };
                format!("{who} is {which}; any {} rebuild it.", p.need)
            }
            None => format!("{who} is a piece."),
        },
        What::Mana => format!("{who} is one Channel packet."),
        What::Tome => {
            let health = health_word(a);
            match a.members {
                Some(n) => format!("{who} is a Tome: {}, {health}.", count(n, "file", "files")),
                None => format!("{who} is a Tome, {health}."),
            }
        }
        // The part count is on the `file` row (as in the default view), not repeated here.
        What::LargeFile => match (a.tone, &a.note) {
            (Tone::Warn, Some(why)) => format!("{who} needs repair: {why}."),
            (Tone::Warn, None) => format!("{who} needs repair."),
            (Tone::Neutral, _) if health_word(a) == "label checks out" => {
                format!("{who}: the label checks out.")
            }
            _ => format!("{who} is {}.", health_word(a)),
        },
        What::Constellation | What::Atlas => {
            let kind = if a.what == What::Atlas {
                "an atlas"
            } else {
                "a constellation"
            };
            let health = health_word(a);
            match a.members {
                Some(n) => format!("{who} is {kind}: {}, {health}.", count(n, "file", "files")),
                None => format!("{who} is {kind}, {health}."),
            }
        }
        What::CodexVault => {
            let health = health_word(a);
            match a.codex.as_ref().and_then(|c| c.count) {
                Some(n) => format!(
                    "{who} is a Codex: {}, {health}.",
                    count(n, "version", "versions")
                ),
                None => format!("{who} is a Codex, {health}."),
            }
        }
        What::CodexLog => {
            let health = health_word(a);
            match a.codex.as_ref().and_then(|c| c.count) {
                Some(n) => format!(
                    "{who} is a segment log: {}, {health}.",
                    count(n, "entry", "entries")
                ),
                None => format!("{who} is a segment log, {health}."),
            }
        }
        What::Archive => match a.tone {
            Tone::Good => match pieces_if_counted(true) {
                Some(p) => format!("{who} is healthy: {p}."),
                None => format!("{who} is healthy."),
            },
            Tone::Warn => match pieces_if_counted(false) {
                Some(p) => format!("{who} needs repair: {p}."),
                None => format!("{who} needs repair."),
            },
            Tone::Bad => format!("{who} is not recoverable from this copy alone."),
            Tone::Neutral
                if a.status
                    .as_deref()
                    .is_some_and(|s| s.starts_with("label checks out")) =>
            {
                format!("{who}: the label checks out.")
            }
            Tone::Neutral => format!("{who} was not fully checked."),
        },
    }
}

fn health_word(a: &About) -> &'static str {
    match a.tone {
        Tone::Good => "healthy",
        Tone::Warn => "needs repair",
        Tone::Bad => "not recoverable from this copy alone",
        Tone::Neutral
            if a.status
                .as_deref()
                .is_some_and(|s| s.starts_with("label checks out")) =>
        {
            "label checks out"
        }
        Tone::Neutral => "not fully checked",
    }
}

/// The card for `a`, drawn with `st`; `file` is the file name as given (see [`card`]).
/// A plain lead line comes first; the technical report is printed after the card.
pub fn render(a: &About, st: &CardStyle, file: Option<&str>) -> String {
    let body = draw(&card(a, file), st);
    let lead = lead_line(a, file);
    if lead.is_empty() {
        body
    } else {
        format!("{lead}\n{body}")
    }
}

// ---------------------------------------------------------------------------------------
// The minimal view: what `sigil scry` shows by default at a terminal.
// ---------------------------------------------------------------------------------------

/// Symbols of the structure diagram; each has an ASCII stand-in.
#[allow(dead_code)]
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
    label: "◈",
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

/// Width of the left key / type gutter in the default view (`versions ` = 8 letters + space).
const LEFT: usize = 9;
/// One-column right margin at every default-view width (56–100).
const EDGE: usize = 1;

/// A drawn line: the plain text (for widths) and the styled text.
struct Ln {
    plain: String,
    styled: String,
    /// Columns this line needs when its right-hand part (a size or the health badge) is
    /// pushed to the card's right edge. `None` for lines that are not padded to the edge.
    need: Option<usize>,
}

impl Ln {
    fn new() -> Ln {
        Ln {
            plain: String::new(),
            styled: String::new(),
            need: None,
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
        root.size = merge_size(root.size, *size);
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
                cur.size = merge_size(cur.size, *size);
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

/// Width of the right-aligned size column on a tree line (`1023.9 KiB+`).
const SIZE_W: usize = 11;

/// Sizes in a Tome's list are bytes, with two markers above any real size: a file that
/// has a Ward of its own has no size without that key ([`SIZE_UNKNOWN`]), and a folder or
/// Tome that holds such a file adds up only the sizes it can see (`PARTIAL` bit set).
const PARTIAL: u64 = 1 << 63;
const SIZE_UNKNOWN: u64 = crate::identify::SIZE_UNKNOWN;

/// Add `add` to a running total, keeping track of sizes that could not be read.
fn merge_size(acc: u64, add: u64) -> u64 {
    let partial = acc & PARTIAL != 0 || add == SIZE_UNKNOWN || add & PARTIAL != 0;
    let known = if add == SIZE_UNKNOWN {
        0
    } else {
        add & !PARTIAL
    };
    (acc & !PARTIAL).saturating_add(known).min(!PARTIAL) | if partial { PARTIAL } else { 0 }
}

/// The size column's text: `Ward` for a file with its own Ward, `+` after a partial total.
fn tree_size_text(b: u64) -> String {
    if b == SIZE_UNKNOWN {
        "Ward".to_string()
    } else if b & PARTIAL != 0 {
        format!("{}+", crate::pretty::human_bytes(b & !PARTIAL))
    } else {
        crate::pretty::human_bytes(b)
    }
}

/// Fixed width of the leading type word (`folder`, `Tome`, `file`, `star`, `(empty)`).
const TYPE_W: usize = 8;

/// The path as the user typed it, escaped. No invented extension, no added slash.
fn archive_path(file: Option<&str>) -> String {
    let raw = file
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("tome.sg1");
    crate::shown::name(raw)
}

/// Keep the start of a name and its extension when a single name exceeds `w`.
/// Short names are never shortened.
fn file_ext(s: &str) -> &str {
    match s.rfind('.') {
        Some(i)
            if i > 0
                && i + 1 < s.len()
                && s[i + 1..].chars().all(|c| c.is_ascii_alphanumeric())
                && s[i + 1..].len() <= 8 =>
        {
            &s[i..]
        }
        _ => "",
    }
}

fn take_cols(s: &str, w: usize) -> String {
    let mut out = String::new();
    for ch in s.chars() {
        let next = format!("{out}{ch}");
        if cols(&next) > w {
            break;
        }
        out = next;
    }
    out
}

fn fit_name(s: &str, w: usize, ell: &str) -> String {
    if w == 0 {
        return String::new();
    }
    if cols(s) <= w {
        return s.to_string();
    }
    let ext = file_ext(s);
    let budget = w.saturating_sub(cols(ell) + cols(ext));
    if budget == 0 {
        return fit(s, w, ell);
    }
    format!("{}{ell}{ext}", take_cols(s, budget))
}

/// A breadcrumb or relative path: drop leading parts before shortening a name.
fn fit_path(s: &str, w: usize, ell: &str, sep: &str) -> String {
    if cols(s) <= w {
        return s.to_string();
    }
    let parts: Vec<&str> = if s.contains(sep) {
        s.split(sep).collect()
    } else if s.contains('/') {
        s.split('/').collect()
    } else {
        return fit_name(s, w, ell);
    };
    if parts.len() <= 1 {
        return fit_name(s, w, ell);
    }
    let join = if s.contains(sep) { sep } else { "/" };
    for start in 1..parts.len() {
        let cand = format!("{ell}{join}{}", parts[start..].join(join));
        if cols(&cand) <= w {
            return cand;
        }
    }
    fit_name(parts[parts.len() - 1], w, ell)
}

/// One tree line: a fixed-width dim type word in the left gutter, the tree
/// branch and name in the body, size right-aligned to `w` (already edged).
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
    if !kind.is_empty() {
        ln.add(st, DIM, &format!("{kind:<kw$}", kw = TYPE_W));
        ln.add(st, "", " ");
    } else {
        ln.pad_to(LEFT);
    }
    if !branch.is_empty() {
        ln.add(st, FRAME, branch);
        ln.add(st, "", " ");
    }
    let reserve = if size.is_some() { SIZE_W + 1 } else { 0 };
    let note_w = if note.is_empty() { 0 } else { 1 + cols(note) };
    let extra_w = cols(extra);
    let room = w.saturating_sub(cols(&ln.plain) + extra_w + note_w + reserve);
    let shown = if name.contains('/') {
        fit_path(name, room, y.ell, "/")
    } else {
        fit_name(name, room, y.ell)
    };
    ln.add(st, "", &shown);
    if !extra.is_empty() {
        ln.add(st, DIM, extra);
    }
    if !note.is_empty() {
        // A note with no name (e.g. "(hidden)") starts at the value column;
        // a note after a name is separated by one space.
        let gap = if cols(&ln.plain) <= LEFT {
            ln.pad_to(LEFT);
            0
        } else {
            1
        };
        if cols(&ln.plain) + gap + cols(note) + reserve <= w {
            if gap == 1 {
                ln.add(st, DIM, &format!(" {note}"));
            } else {
                ln.add(st, DIM, note);
            }
        }
    }
    if let Some(b) = size {
        // Two columns between the name and the size is the least that reads as a gap.
        ln.need = Some(cols(&ln.plain) + 2 + SIZE_W);
        ln.pad_to(w.saturating_sub(SIZE_W));
        ln.add(st, DIM, &format!("{:>w$}", tree_size_text(b), w = SIZE_W));
    }
    out.push(ln);
}

/// Draw a Tome as a tree whose root is the archive's real path, with a type
/// word in the left gutter and the tree in the name column.
#[allow(clippy::too_many_arguments)]
fn draw_tome_contents(
    out: &mut Vec<Ln>,
    st: &CardStyle,
    y: &Sym,
    w: usize,
    root_name: &str,
    files: &[(String, u64)],
    empty: &[String],
    members: Option<u64>,
    hidden: bool,
    max_depth: usize,
    max_per: usize,
) {
    // A count of 0 is only shown when we actually know it (an empty folder).
    // `None` means the folder header is lost or the count was not read: name only.
    let n = match members {
        Some(n) => Some(n),
        None if !files.is_empty() => Some(files.len() as u64),
        None => None,
    };
    let extra = n
        .map(|n| format!(" {} {}", y.dot, count(n, "file", "files")))
        .unwrap_or_default();
    let bytes = if files.is_empty() {
        None
    } else {
        Some(files.iter().fold(0, |a, (_, b)| merge_size(a, *b)))
    };
    if hidden {
        tree_line(
            out, st, y, w, "", "Tome", root_name, &extra, None, "(hidden)",
        );
        return;
    }
    tree_line(out, st, y, w, "", "Tome", root_name, &extra, bytes, "");
    let root = build_folder_tree(files, empty);
    if root.kids.is_empty() && empty.is_empty() {
        return;
    }
    draw_tree_kids(out, st, y, w, &root, "", 1, max_depth, max_per);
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
    let bytes: u64 = peek.files.iter().fold(0, |a, (_, b)| merge_size(a, *b));
    let name = trail.last().cloned().unwrap_or_default();
    if peek.hidden {
        tree_line(
            out,
            st,
            y,
            w,
            branch,
            "Tome",
            &name,
            &format!(" {} {}", y.dot, count(n, "file", "files")),
            None,
            "(hidden)",
        );
        return;
    }
    if peek.files.is_empty() && peek.empty.is_empty() {
        tree_line(out, st, y, w, branch, "Tome", &name, "", None, "");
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
    draw_tree_kids(out, st, y, w, &root, child_prefix, 1, PEEK_DEPTH, PEEK_PER);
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
            &format!("{} {} more", y.ell, count(n as u64, "item", "items")),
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
        let empty_dir = kid.is_dir && kid.empty && kid.kids.is_empty();
        let kind = if kid.is_dir { "folder" } else { "file" };
        let name = crate::shown::name(&kid.name);
        let extra = if kid.is_dir {
            folder_extra(y, kid.files, empty_dir)
        } else {
            String::new()
        };
        let size = if empty_dir { None } else { Some(kid.size) };
        let note = if empty_dir { "(empty)" } else { "" };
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
            note,
        );
        if kid.is_dir && !kid.kids.is_empty() {
            let bar = y.v_pad();
            let next = format!("{prefix}{}", if last { "   " } else { &bar });
            draw_tree_kids(out, st, y, w, kid, &next, depth + 1, max_depth, max_per);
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

/// How a row of pieces is drawn: one cell per piece, a space between cells when the row
/// fits that way (the approved look); packed cells when only that fits; and, past that,
/// a count per kind of cell (`■×200 needed □×55 spare`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Cells {
    Spaced,
    Tight,
    Counts,
}

/// Longest spaced row: 32 pieces take 63 columns. More pieces than that pack tight, and
/// more than a line holds become counts, so the row stays one line at 56 to 100 columns.
const SPACED_MAX: usize = 32;

fn cells_mode(total: u32, room: usize) -> Cells {
    let t = total as usize;
    if t <= SPACED_MAX && t * 2 - 1 <= room {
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
            let word = match k {
                'd' => " needed",
                's' => " spare",
                _ => "",
            };
            ln.add(st, code, &format!("{g}×{n}"));
            if !word.is_empty() && !is_row_of_health(kinds) {
                ln.add(st, DIM, word);
            }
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

/// A health row (`intact`) mixes data and damaged cells; its counts need no words.
fn is_row_of_health(kinds: &[(char, &str)]) -> bool {
    kinds.iter().any(|(k, _)| *k == 'x')
}

fn health_code(t: Tone) -> &'static str {
    match t {
        Tone::Good => "32",
        Tone::Warn => "38;5;214",
        Tone::Bad => "1;31",
        Tone::Neutral => "0",
    }
}

/// Plain words for how many copies of the label an archive carries: the front copy plus
/// the Keystone copies, and one inside each piece (Ember).
fn label_copies_text(l: &Label) -> String {
    let copies = if l.keystone {
        1 + crate::header::KEYSTONE_COPIES
    } else {
        1
    };
    let mut t = count(copies as u64, "copy", "copies");
    if l.ember {
        t.push_str(" + 1 in each piece");
    }
    t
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
    count_in_status: bool,
    width: usize,
    used: &mut Vec<&'static str>,
) {
    let caption_text = fold(caption_text, st.unicode);
    let total = l.total.max(1);
    let need = l.need.min(total);
    // The label row appears only when something is off. Every archive Sigil writes carries
    // the label four times (front plus Keystone copies) and once in each piece (Ember), so
    // that default says nothing about this file. Shown: a damaged front label, or an older
    // archive written without those copies.
    if l.from_spare || !l.keystone || !l.ember {
        let mut ln = Ln::new();
        ln.add(st, DIM, &format!("{:<w$} ", "label", w = TYPE_W));
        if l.from_spare {
            let code = if tone == Tone::Bad {
                health_code(Tone::Bad)
            } else {
                health_code(Tone::Warn)
            };
            ln.add(st, code, "front copy damaged; read from a spare copy");
            used.push("bad");
        } else {
            ln.add(st, "", &label_copies_text(l));
        }
        out.push(ln);
        used.push("label");
    }
    let room = width.saturating_sub(LEFT + 2);
    let mode = cells_mode(total, room);
    let kinds: Vec<(char, &str)> = (0..total)
        .map(|i| if i < need { ('d', "") } else { ('s', DIM) })
        .collect();
    used.push("data");
    if need < total {
        used.push("spare");
    }
    let mut row = Ln::new();
    row.add(st, DIM, &format!("{:<w$} ", left, w = TYPE_W));
    draw_cells(&mut row, st, y, &kinds, mode);
    if !caption_text.is_empty() && mode != Cells::Counts {
        let fact = format!("  {caption_text}");
        if cols(&row.plain) + cols(&fact) <= width {
            row.add(st, DIM, &fact);
            out.push(row);
        } else {
            out.push(row);
            let mut cap = Ln::new();
            cap.pad_to(LEFT);
            cap.add(st, DIM, &caption_text);
            out.push(cap);
        }
    } else {
        out.push(row);
    }
    let off = LEFT;
    if let Some((n, what)) = this {
        if n >= 1 && n <= total && mode != Cells::Counts {
            let mut ln = Ln::new();
            let col = off + cell_col(n as usize - 1, mode);
            ln.pad_to(col);
            ln.add(st, "1", y.caret);
            if col + 2 + cols(&what) <= width {
                ln.add(st, DIM, &format!(" {what}"));
                out.push(ln);
            } else {
                out.push(ln);
                let mut l = Ln::new();
                l.pad_to(LEFT);
                l.add(st, DIM, &what);
                out.push(l);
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
        ln.add(st, DIM, &format!("{:<w$} ", "intact", w = TYPE_W));
        draw_cells(&mut ln, st, y, &kinds, mode);
        out.push(ln);
        // The count is said once: here, unless the status line below already says it.
        if !count_in_status {
            let mut fact = Ln::new();
            fact.pad_to(LEFT);
            fact.add(st, DIM, &format!("{live} intact, {bad} damaged or missing"));
            out.push(fact);
        }
        used.push("bad");
    }
}

/// The minimal default view of `a` for a person at a terminal: kind and health,
/// facts about this file, a structure diagram, and a hint to `--details`.
/// Behaviour lives in the wiki and behind `--details`. `file` is the path as given.
pub fn minimal(a: &About, st: &CardStyle, file: Option<&str>) -> String {
    spine(a, st, file, false, None)
}

/// `--details` as Spine: the #54 plain lead, then the same typographic view as
/// default `scry` (emerald title and hairline, same label column, same pieces
/// depiction). Health and lock are each said once (in the lead and the `lock`
/// row). Extra fact rows that belong behind `--details` (a healthy label's
/// copy count) are included. `report` is the technical check, shown as a short
/// readable section, not a dump of every part.
pub fn details(a: &About, st: &CardStyle, file: Option<&str>, report: Option<&str>) -> String {
    let lead = painted_lead(a, st, details_lead(a, file));
    let body = spine(a, st, file, true, report);
    format!("{lead}\n\n{body}")
}

fn spine(
    a: &About,
    st: &CardStyle,
    file: Option<&str>,
    details: bool,
    report: Option<&str>,
) -> String {
    let max = st.width.clamp(MIN_WIDTH, MAX_WIDTH).saturating_sub(EDGE);
    // First pass at the widest allowed card to learn how wide the content really is; the
    // card is then drawn that wide, so a short name is not stranded far from its size.
    let (_, needed) = minimal_at(a, st, file, max, details, report);
    let lead_w = if details {
        cols(&details_lead(a, file))
    } else {
        0
    };
    let w = needed.max(lead_w).clamp(MIN_CARD.min(max), max);
    minimal_at(a, st, file, w, details, report).0
}

/// Colour only a problem in the lead (`needs repair` amber, `not recoverable` red).
/// `healthy` stays in the default foreground.
/// The `--details` lead. A single seal's piece counts are on the `pieces` (and
/// `intact`) rows below, so the lead only says how it is, as for a large-file pack.
fn details_lead(a: &About, file: Option<&str>) -> String {
    if a.what == What::Archive && a.label.is_some() && matches!(a.tone, Tone::Good | Tone::Warn) {
        let who = shown_file(file);
        let who = who.as_deref().unwrap_or("This file");
        return format!(
            "{who} {}.",
            if a.tone == Tone::Good {
                "is healthy"
            } else {
                "needs repair"
            }
        );
    }
    lead_line(a, file)
}

fn painted_lead(a: &About, st: &CardStyle, plain: String) -> String {
    if !st.color {
        return plain;
    }
    let (needle, tone) = match a.tone {
        Tone::Warn => ("needs repair", Tone::Warn),
        Tone::Bad => ("not recoverable from this copy alone", Tone::Bad),
        _ => return plain,
    };
    let Some(i) = plain.find(needle) else {
        return plain;
    };
    let mut o = String::new();
    o.push_str(&plain[..i]);
    o.push_str("\x1b[");
    o.push_str(health_code(tone));
    o.push('m');
    o.push_str(needle);
    o.push_str("\x1b[0m");
    o.push_str(&plain[i + needle.len()..]);
    o
}

/// A short, readable form of the technical report for a person at a terminal.
/// Full facet listings stay in `--json` and in the report written when stdout is
/// not a terminal.
fn technical_human(report: &str, a: &About) -> String {
    let text = report.trim();
    if text.lines().next().is_some_and(|l| l.starts_with("work  ")) {
        return work_report_human(text, a);
    }
    if let Some(line) = text.lines().next() {
        if let Some(human) = classic_report_human(line, a.label.is_some()) {
            return human;
        }
    }
    // Anything else: the first few lines, then a count of what was left out.
    const KEEP: usize = 8;
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() <= KEEP {
        return text.to_string();
    }
    let mut out = lines[..KEEP].join("\n");
    out.push_str(&format!("\n… {} more lines", lines.len() - KEEP));
    out
}

fn work_report_human(text: &str, a: &About) -> String {
    work_report_rows(text, a)
        .into_iter()
        .map(|(k, v)| format!("{k:<TYPE_W$} {v}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Facts from a large-file pack's technical report that the rows above do not
/// already show. The part count, name and original size are on the `file` row, so
/// they are not repeated; the per-part list stays in `--json` and in the report
/// written when stdout is not a terminal.
fn work_report_rows(text: &str, a: &About) -> Vec<(&'static str, String)> {
    let head = text.lines().next().unwrap_or(text);
    let mut orig = None;
    let mut chunk = None;
    let mut stars = None;
    let mut start = None;
    for tok in head.split_whitespace() {
        if let Some(v) = tok.strip_prefix("orig=") {
            orig = v.parse::<u64>().ok();
        } else if let Some(v) = tok.strip_prefix("chunk=") {
            chunk = v.parse::<u64>().ok();
        } else if let Some(v) = tok.strip_prefix("stars=") {
            stars = v.parse::<u64>().ok();
        } else if let Some(v) = tok.strip_prefix("overture=") {
            start = v.split('/').next().and_then(|n| n.parse::<u64>().ok());
        }
    }
    let parts = a.large.as_ref().map(|f| u64::from(f.parts)).or(stars);
    let size_shown = a.large.as_ref().is_some_and(|f| f.size.is_some());
    let mut rows = Vec::new();
    if !size_shown {
        if let Some(n) = orig {
            rows.push(("size", crate::pretty::human_bytes(n)));
        }
    }
    if let Some(c) = chunk {
        // The largest a part can be (fixed parts are this size, the last one smaller).
        rows.push((
            "parts",
            format!("up to {} each", crate::pretty::human_bytes(c)),
        ));
    }
    // The first parts that can be opened before the rest of the file is copied. When
    // that is every part, it is not a separate fact.
    if let (Some(o), Some(p)) = (start, parts) {
        if o > 0 && o < p {
            // Exact from the per-part list when it is there (parts can differ in size);
            // otherwise at most that many full-size parts, and never more than the file.
            let listed = start_up_bytes(text);
            let size = match (listed, chunk) {
                (Some(b), _) => Some(crate::pretty::human_bytes(b)),
                (None, Some(c)) => {
                    let most = o.saturating_mul(c);
                    let most = orig.map_or(most, |n| most.min(n));
                    Some(format!("~{}", crate::pretty::human_bytes(most)))
                }
                (None, None) => None,
            };
            let first = count(o, "part", "parts");
            rows.push((
                "start-up",
                match size {
                    Some(z) => format!("first {first} ({z})"),
                    None => format!("first {first}"),
                },
            ));
        }
    }
    rows
}

/// Original bytes in the parts the report lists as the start-up section
/// (`facet N  overture  off=…  LEN bytes  …`), or `None` when it lists none.
fn start_up_bytes(text: &str) -> Option<u64> {
    let mut total = 0u64;
    let mut any = false;
    for line in text.lines() {
        let mut t = line.split_whitespace();
        if t.next() != Some("facet") || t.nth(1) != Some("overture") {
            continue;
        }
        let toks: Vec<&str> = t.collect();
        let len = toks
            .windows(2)
            .find(|w| w[1] == "bytes")
            .and_then(|w| w[0].parse::<u64>().ok())?;
        total = total.saturating_add(len);
        any = true;
    }
    any.then_some(total)
}

/// `counted`: the piece counts are already on the `pieces` / `intact` rows, so they
/// are not repeated here.
fn classic_report_human(line: &str, counted: bool) -> Option<String> {
    let line = line
        .strip_prefix("NOT recoverable  ")
        .or_else(|| line.strip_prefix("damaged  "))
        .unwrap_or(line);
    let line = line.strip_prefix("ok  ")?;
    let mut live = None;
    let mut need = None;
    let mut merkle = None;
    let mut keystone = None;
    let mut ver = None;
    for part in line.split_whitespace() {
        if let Some(v) = part.strip_prefix("v") {
            if v.chars().all(|c| c.is_ascii_digit()) {
                ver = Some(v);
            }
        } else if let Some(v) = part.strip_prefix("live=") {
            live = Some(v);
        } else if let Some(v) = part.strip_prefix("need=") {
            need = Some(v);
        } else if let Some(v) = part.strip_prefix("piece_list=") {
            merkle = Some(v);
        } else if let Some(v) = part.strip_prefix("merkle=") {
            merkle = Some(v);
        } else if let Some(v) = part.strip_prefix("headers=") {
            keystone = Some(v);
        } else if let Some(v) = part.strip_prefix("keystone=") {
            keystone = Some(v);
        }
    }
    let mut bits = Vec::new();
    if let Some(v) = ver {
        bits.push(format!("version {v}"));
    }
    if !counted {
        if let Some(l) = live {
            bits.push(format!("{l} pieces intact"));
        }
        if let Some(n) = need {
            bits.push(format!("any {n} rebuild it"));
        }
    }
    if let Some(m) = merkle {
        // closed / ok: every piece is present and the piece list matches the label.
        // open: some pieces are missing, or the list does not match.
        bits.push(match m {
            "closed" | "ok" | "complete" => "piece list complete".into(),
            "open" | "incomplete" => "piece list incomplete".into(),
            other => format!("piece list {other}"),
        });
    }
    if let Some(k) = keystone {
        bits.push(format!("label {k}"));
    }
    if bits.is_empty() {
        return None;
    }
    Some(bits.join(" · "))
}

/// The narrowest a default-view card is drawn, whatever it holds.
const MIN_CARD: usize = 44;

fn minimal_at(
    a: &About,
    st: &CardStyle,
    file: Option<&str>,
    w: usize,
    details: bool,
    report: Option<&str>,
) -> (String, usize) {
    let full = card(
        a,
        file.and_then(|f| std::path::Path::new(f).file_name()?.to_str()),
    );
    let y = if st.unicode { &SYM_UNI } else { &SYM_ASCII };
    let mut out: Vec<Ln> = Vec::new();
    let mut used: Vec<&'static str> = Vec::new();
    let (kind, style) = kind_and_style(&fold(&full.title, st.unicode));
    let ident = sky_ident(a, file).map(|s| fold(&s, st.unicode));

    // Header: kind in brand emerald, optional dim style, optional identity
    // (constellation / atlas name, once), then the health badge. Colour the
    // badge only when there is a problem; healthy is ✔ in the default foreground
    // so the brand green cannot be read as a health colour.
    // Default view: health badge only (lock is the `lock` row). Details view:
    // the lead already says whether it is healthy, so the badge is omitted.
    let badge = if details {
        None
    } else {
        full.badges
            .iter()
            .rev()
            .find(|(b, _, _)| b != "LOCKED" && b != "NO LOCK")
    };
    let badge_text = badge.map(|(b, t, _)| {
        let word = badge_word(b);
        if st.unicode && (*t == Tone::Good || *b == "LABEL OK") {
            format!("✔ {word}")
        } else {
            word
        }
    });
    let badge_w = badge_text.as_ref().map(|t| cols(t)).unwrap_or(0);
    let mut head = Ln::new();
    head.add(st, st.accent_code(), &kind);
    if let Some(style) = style {
        let sep = if st.unicode { " · " } else { " - " };
        head.add(st, DIM, sep);
        head.add(st, DIM, &style);
    }
    if let Some(ident) = ident {
        head.add(st, "", "  ");
        let room = w.saturating_sub(cols(&head.plain) + 1 + badge_w);
        let shown = if ident.contains('/') {
            fit_path(&ident, room, y.ell, "/")
        } else {
            fit_name(&ident, room, y.ell)
        };
        head.add(st, "", &shown);
    }
    if let Some(((_, t, _), text)) = badge.zip(badge_text.as_ref()) {
        head.need = Some(cols(&head.plain) + 2 + cols(text));
        head.pad_to(w.saturating_sub(cols(text)));
        let code = if *t == Tone::Good || *t == Tone::Neutral {
            String::new()
        } else {
            format!("1;{}", health_code(*t))
        };
        head.add(st, &code, text);
    }
    out.push(head);
    let mut rule = Ln::new();
    rule.add(st, st.hair_code(), &y.h.repeat(w));
    rule.need = Some(0);
    out.push(rule);

    let l = a
        .label
        .as_ref()
        .or_else(|| a.piece.as_ref().and_then(|p| p.label.as_ref()));

    // Lock is a fact when the format has a lock field. Atlas has none of its own.
    if a.what != What::Atlas {
        if let Some(l) = l {
            add_key(&mut out, st, "lock", &lock_fact(l));
            // Default view: a healthy label is silent. `--details` names the copies.
            if details && !l.from_spare && l.keystone {
                add_key(&mut out, st, "label", &label_copies_text(l));
            }
        }
    }
    if l.is_some_and(|l| l.covenant)
        && matches!(a.what, What::Archive | What::LargeFile | What::Tome)
    {
        add_key(&mut out, st, "covenant", "attached");
    }
    if let Signed::Valid(_) | Signed::Invalid(_) = a.signed {
        if full.integrity.iter().any(|r| r.key == "Signed") {
            // The fact and the key; whether to trust the key is for the reader.
            let (code, text) = match &a.signed {
                Signed::Valid(pk) => (
                    "",
                    format!("matches {} key {}", y.dot, crate::identify::short_key(pk)),
                ),
                _ => (health_code(Tone::Bad), "does not match".to_string()),
            };
            let mut ln = Ln::new();
            ln.add(st, DIM, &format!("{:<kw$} ", "signed", kw = TYPE_W));
            ln.add(st, code, &fold(&text, st.unicode));
            out.push(ln);
        }
    }

    // One structure / identity line for kinds whose body is not itself a tree.
    let shown_name = |n: &str| crate::shown::name(n);
    match a.what {
        What::Archive => {
            out.push(Ln::new());
            if let Some(l) = l {
                match (&l.name, l.size) {
                    (Some(n), Some(s)) if !n.is_empty() => tree_line(
                        &mut out,
                        st,
                        y,
                        w,
                        "",
                        "file",
                        &shown_name(n),
                        "",
                        Some(s),
                        "",
                    ),
                    _ if l.private_label => {
                        tree_line(&mut out, st, y, w, "", "file", "", "", None, "(hidden)");
                    }
                    _ => {}
                }
            }
        }
        What::LargeFile => {
            out.push(Ln::new());
            if let Some(f) = &a.large {
                let extra = format!(" {} {}", y.dot, count(u64::from(f.parts), "part", "parts"));
                match (&f.name, f.size) {
                    (Some(n), Some(s)) => tree_line(
                        &mut out,
                        st,
                        y,
                        w,
                        "",
                        "file",
                        &shown_name(n),
                        &extra,
                        Some(s),
                        "",
                    ),
                    _ => tree_line(&mut out, st, y, w, "", "file", "(hidden)", &extra, None, ""),
                }
            }
        }
        What::Piece => {
            out.push(Ln::new());
            if let Some(p) = &a.piece {
                if let Some(pl) = &p.label {
                    match (&pl.name, pl.size) {
                        (Some(n), Some(s)) if !n.is_empty() => tree_line(
                            &mut out,
                            st,
                            y,
                            w,
                            "",
                            "file",
                            &shown_name(n),
                            "",
                            Some(s),
                            "",
                        ),
                        _ => {}
                    }
                }
            }
        }
        What::Mana => {
            if let Some(m) = &a.mana {
                add_key(
                    &mut out,
                    st,
                    "of",
                    &format!("{} SIGIL", crate::pretty::human_bytes(m.info.archive_len)),
                );
            }
        }
        What::CodexVault | What::CodexLog => {
            let x = a.codex.as_ref();
            if let Some(n) = x.and_then(|c| c.name.as_deref()) {
                let of = x
                    .and_then(|c| c.vault_of)
                    .filter(|_| a.what == What::CodexVault)
                    .map(|k| format!(" {} {k}", y.dot))
                    .unwrap_or_default();
                add_key(
                    &mut out,
                    st,
                    "name",
                    &format!("{}{of}", crate::shown::name(n)),
                );
            }
            // Opt-in features of this vault or log. Defaults (no lock, unsigned, plain
            // entries) are not facts about it, so they get no row.
            match (a.what, x) {
                (What::CodexVault, Some(c)) if c.recipients.unwrap_or(0) > 0 => add_key(
                    &mut out,
                    st,
                    "lock",
                    &format!(
                        "new versions locked to {}",
                        count(c.recipients.unwrap_or(0), "identity key", "identity keys")
                    ),
                ),
                (What::CodexLog, Some(c)) => {
                    if let Some(pk) = c.signer {
                        add_key(
                            &mut out,
                            st,
                            "signed",
                            &format!(
                                "every entry {} key {}",
                                y.dot,
                                crate::identify::short_key(&pk)
                            ),
                        );
                    }
                    let opts: Vec<&str> = c.features.iter().map(|f| log_option(f)).collect();
                    if !opts.is_empty() {
                        add_key(&mut out, st, "options", &opts.join(&format!(" {} ", y.dot)));
                    }
                }
                _ => {}
            }
        }
        What::Tome | What::Constellation => {
            out.push(Ln::new());
        }
        // An atlas has no lock row of its own, so nothing sits above its tree.
        What::Atlas => {}
    }

    // Structure.
    let tone = a.tone;
    // `⚠ opens now; N pieces damaged or missing`: the one place the damaged count is said
    // when the file still opens as it is (the `intact` row then shows it as cells only).
    let missing = a.label.as_ref().and_then(|l| {
        a.live
            .map(|v| l.total.max(1).saturating_sub(v))
            .filter(|&n| n > 0)
    });
    let opens_now = tone == Tone::Warn
        && missing.is_some()
        && full
            .integrity
            .iter()
            .any(|r| r.key == "Status" && r.value.starts_with("opens as it is"));
    match a.what {
        What::Archive => {
            if let Some(l) = l {
                let cap = repair_caption(l, "");
                pieces_block(
                    &mut out, st, y, l, "pieces", &cap, a.live, tone, None, opens_now, w, &mut used,
                );
            }
        }
        What::Tome => {
            let hidden = matches!(a.tome_version, Some(2) | Some(5)) && a.tome_files.is_empty();
            draw_tome_contents(
                &mut out,
                st,
                y,
                w,
                &archive_path(file),
                &a.tome_files,
                &a.tome_empty,
                a.members,
                hidden,
                TREE_DEPTH,
                TREE_PER,
            );
            if let Some(l) = l {
                // The tree is the folder; the pieces are this archive. Keep them apart.
                out.push(Ln::new());
                let cap = repair_caption(l, "");
                pieces_block(
                    &mut out, st, y, l, "pieces", &cap, a.live, tone, None, opens_now, w, &mut used,
                );
            }
        }
        What::LargeFile => {
            // The file line already says how many parts there are. A [1] [2] … [N]
            // row adds nothing on a large file; a compact line is added only when
            // the status names damaged parts.
            if let Some(s) = a.status.as_deref() {
                if let Some(parts) = damaged_parts_line(s) {
                    add_key(&mut out, st, "parts", &parts);
                }
            }
            match (a.cross_chunk, l) {
                (Some(cc), _) => add_key(&mut out, st, "repair", &cross_chunk_caption(cc)),
                (None, _) if a.combined.is_some() => {
                    if let Some(cf) = a.combined {
                        add_key(&mut out, st, "repair", &combined_caption(cf));
                    }
                }
                (None, Some(l)) => {
                    let cap = repair_caption(l, "");
                    pieces_block(
                        &mut out, st, y, l, "pieces", &cap, None, tone, None, false, w, &mut used,
                    );
                }
                (None, None) => {}
            }
        }
        What::Piece => {
            if let (Some(p), Some(l)) = (&a.piece, l) {
                let cap = repair_caption(l, "");
                let what = format!("this piece ({})", ordinal(p.number));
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
                    false,
                    w,
                    &mut used,
                );
            }
        }
        What::Mana => {
            if let Some(m) = &a.mana {
                let k = m.info.source_symbols.max(1);
                let need = count(k, "packet", "packets");
                let mut ln = Ln::new();
                ln.add(st, DIM, &format!("{:<kw$} ", "need", kw = TYPE_W));
                // One glyph per packet needed, this one marked, when they fit on the line
                // beside the count; the count alone otherwise.
                let room = w.saturating_sub(LEFT + 2 + cols(&need));
                if (k as usize) * 2 <= room + 1 && k <= SPACED_MAX as u64 {
                    ln.add(st, "1", y.pkt_this);
                    for _ in 1..k {
                        ln.add(st, "", " ").add(st, DIM, y.pkt);
                    }
                    ln.add(st, DIM, &format!("  {need}"));
                } else {
                    ln.add(st, "", &need);
                }
                out.push(ln);
                if let Some(n) = a.mana_beside {
                    add_key(&mut out, st, "have", &count(n, ".mana file", ".mana files"));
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
            // Only a counted value is a fact. `None` means the chart or HEAD
            // was not read; do not print "none yet" as if the count were 0.
            if let Some(n) = x.count {
                let mut ln = Ln::new();
                ln.add(st, DIM, &format!("{:<kw$} ", key, kw = TYPE_W));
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
                    out.push(ln);
                }
            }
        }
        What::Constellation | What::Atlas => {
            match &a.sky {
                Some(sky) => {
                    // Name and star count live on the title line, once.
                    const SHOW: usize = 6;
                    let shown = sky.stars.iter().take(SHOW).collect::<Vec<_>>();
                    for (i, (kind, name, size)) in shown.iter().enumerate() {
                        let last = i + 1 == shown.len() && sky.stars.len() <= SHOW;
                        let branch = if last { y.last } else { y.tee };
                        let star_name = crate::shown::name(name);
                        if let Some(StarPeek::Tome(p)) = sky.peeks.get(i) {
                            let bar = y.v_pad();
                            let child = if last { "   ".to_string() } else { bar };
                            let trail = vec![star_name];
                            draw_tome_star(&mut out, st, y, w, branch, &trail, p, &child);
                            continue;
                        }
                        let missing = kind == "MISSING";
                        let capped = matches!(sky.peeks.get(i), Some(StarPeek::Capped));
                        let bytes = size
                            .strip_suffix(" bytes")
                            .and_then(|b| b.parse::<u64>().ok());
                        let typ = match kind.as_str() {
                            "star" | "packed" | "atlas" => "file",
                            "MISSING" => "file",
                            _ => "file",
                        };
                        let note = if missing {
                            "(missing)"
                        } else if capped {
                            "(list not opened)"
                        } else {
                            ""
                        };
                        tree_line(
                            &mut out,
                            st,
                            y,
                            w,
                            branch,
                            typ,
                            &star_name,
                            "",
                            if missing { None } else { bytes },
                            note,
                        );
                        if missing {
                            used.push("bad");
                        }
                    }
                    if sky.stars.len() > SHOW {
                        let mut ln = Ln::new();
                        ln.pad_to(LEFT);
                        ln.add(st, FRAME, y.last);
                        let more = sky.stars.len() - SHOW;
                        let capped = sky
                            .peeks
                            .iter()
                            .filter(|p| matches!(p, StarPeek::Capped))
                            .count();
                        let tail = if capped == 0 {
                            format!(" {} {} more", y.ell, more)
                        } else {
                            format!(
                                " {} {} more · {} not opened",
                                y.ell,
                                more,
                                count(capped as u64, "list", "lists")
                            )
                        };
                        ln.add(st, DIM, &tail);
                        out.push(ln);
                    }
                }
                None => {
                    let mut ln = Ln::new();
                    ln.add(st, DIM, &format!("{:<kw$} ", "stars", kw = TYPE_W));
                    match a.members {
                        Some(n) => ln.add(st, "", &count(n, "star", "stars")),
                        None => ln.add(st, DIM, "(hidden)"),
                    };
                    out.push(ln);
                }
            }
            if let (What::Constellation, Some(l)) = (a.what, l) {
                out.push(Ln::new());
                pieces_block(
                    &mut out,
                    st,
                    y,
                    l,
                    "pieces",
                    &repair_caption(l, ""),
                    a.live,
                    tone,
                    None,
                    opens_now,
                    w,
                    &mut used,
                );
            }
        }
    }

    // Vault / segment log: a `run: sigil detect …` status becomes a dim check
    // row inside the view, never an extra line after the card.
    let check = a
        .status
        .as_deref()
        .and_then(|s| check_command(s, file))
        .map(|c| fold(&c, st.unicode));
    if let Some(cmd) = check.as_ref() {
        let mut ln = Ln::new();
        ln.add(st, DIM, &format!("{:<kw$} ", "check", kw = TYPE_W));
        ln.add(st, DIM, cmd);
        out.push(ln);
    }

    // A status line only when this file is not healthy (the badge already says ok),
    // and only when it was not already drawn as a check row. The details view's
    // lead already carries that fact.
    if check.is_none() && !details {
        if let Some(s) = full.integrity.iter().find(|r| r.key == "Status") {
            if let Some(fact) = status_fact(tone, &s.value, missing).filter(|_| tone != Tone::Good)
            {
                out.push(Ln::new());
                let text = fold(&fact, st.unicode);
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
    }
    let _ = used;

    if details {
        // A large-file pack's facts are drawn as rows (dim key, as above); when the
        // rows above already say everything, there is no Details section.
        let pack_rows = report
            .filter(|r| r.trim_start().starts_with("work  "))
            .map(|r| work_report_rows(r.trim(), a));
        let report =
            report.filter(|s| !s.is_empty() && pack_rows.as_ref().is_none_or(|r| !r.is_empty()));
        if let Some(report) = report {
            out.push(Ln::new());
            let mut rule = Ln::new();
            // Dim rule + word, not a gold or emerald heading: colour is not for section names.
            let label = " Details ".to_string();
            let left = 2;
            let right = w.saturating_sub(left + cols(&label));
            rule.add(
                st,
                DIM,
                &format!("{}{label}{}", y.h.repeat(left), y.h.repeat(right)),
            );
            out.push(rule);
            if let Some(rows) = &pack_rows {
                for (k, v) in rows {
                    let mut ln = Ln::new();
                    ln.add(st, DIM, &format!("{k:<TYPE_W$} "));
                    ln.add(st, "", v);
                    out.push(ln);
                }
            } else {
                for line in technical_human(report, a).lines() {
                    for part in wrap(line, w) {
                        let mut ln = Ln::new();
                        ln.add(st, "", &part);
                        out.push(ln);
                    }
                }
            }
        }
    } else {
        out.push(Ln::new());
        // Never repeat the path: the user just typed it, and a long path wraps the line.
        let hint = "More: sigil scry --details <file>".to_string();
        for part in wrap(&hint, w) {
            let mut ln = Ln::new();
            ln.add(st, DIM, &part);
            out.push(ln);
        }
    }
    let needed = out
        .iter()
        .map(|l| l.need.unwrap_or_else(|| cols(l.plain.trim_end())))
        .max()
        .unwrap_or(0);
    let text = out
        .into_iter()
        .map(|l| l.styled.trim_end().to_string())
        .collect::<Vec<_>>()
        .join("\n");
    (text, needed)
}

/// A segment-log option as a short phrase for the default view.
fn log_option(feature: &str) -> &str {
    if feature.starts_with("file names") {
        "private index"
    } else if feature.starts_with("new entries padded") {
        "padded entries"
    } else if feature.starts_with("each entry has") {
        "key per entry"
    } else if feature.starts_with("continues") {
        "continues an earlier log"
    } else {
        feature
    }
}

/// The default view's status line: a short fact the badge and the rows above do not
/// already give, with no command to run and no advice (`NOT recoverable from this copy
/// alone` keeps its qualifier: another copy may still be good). Commands live behind
/// `--details`.
fn status_fact(tone: Tone, text: &str, missing: Option<u32>) -> Option<String> {
    let t = text
        .find(" (run: ")
        .map_or(text, |i| &text[..i])
        .trim()
        .to_string();
    match tone {
        Tone::Good => None,
        // The fact about this file: it opens now, before any repair, and what is damaged.
        Tone::Warn if t.starts_with("opens as it is") => Some(match missing {
            Some(n) => format!(
                "opens now; {} damaged or missing",
                count(u64::from(n), "piece", "pieces")
            ),
            None => "opens now".into(),
        }),
        Tone::Neutral if t.starts_with("this piece could not be checked") => None,
        Tone::Neutral if t.starts_with("label checks out") => None,
        _ => Some(t),
    }
}

/// Default view: the cross-chunk repair of a large file, in the pieces caption's words.
fn cross_chunk_caption(cc: crate::identify::CrossChunk) -> String {
    format!(
        "cross-chunk · {} needed · {} spare per group of slices",
        cc.data, cc.parity
    )
}

/// Details view: the cross-chunk repair of a large file.
fn cross_chunk_text(cc: crate::identify::CrossChunk) -> String {
    format!(
        "cross-chunk ({}): {} repair slices for every {} data slices, spread across all parts",
        crate::identify::style_name(cc.mode),
        cc.parity,
        cc.data
    )
}

/// Default view: the combined repair of a large file.
fn combined_caption(cf: crate::combined::CombinedFacts) -> String {
    format!(
        "combined · fixes {} bytes per block · {} spare per {} blocks",
        cf.inner_t, cf.parity, cf.data
    )
}

/// Details view: the combined repair of a large file.
fn combined_text(cf: crate::combined::CombinedFacts) -> String {
    format!(
        "combined: every 512-byte block fixes up to {} wrong bytes per half; {} repair blocks for every {} data blocks ({} groups), spread across the file",
        cf.inner_t, cf.parity, cf.data, cf.words
    )
}

fn repair_caption(l: &Label, _what: &str) -> String {
    let spare = l.total.saturating_sub(l.need);
    if spare == 0 {
        format!("{} needed", l.need)
    } else {
        format!("{} needed · {} spare", l.need, spare)
    }
}

/// Title-case the kind word for the default view (`TOME` → `Tome`).
fn kind_title(title: &str) -> String {
    let t = title
        .split(" · ")
        .next()
        .unwrap_or(title)
        .trim()
        .trim_start_matches("SIGIL ")
        .trim();
    match t {
        "MANA PACKET" | "Mana Packet" | "Mana" => "Mana".into(),
        "SEGMENT LOG" | "Segment log" => "Segment log".into(),
        "ARCHIVE" | "Archive" => "Archive".into(),
        other => {
            let mut cs = other.chars();
            match cs.next() {
                Some(c) => format!("{}{}", c.to_uppercase(), cs.as_str().to_lowercase()),
                None => other.to_string(),
            }
        }
    }
}

/// Kind word (`SIGIL`) and the type in use (`Seal`, `Tome`, `Codex`, …).
fn kind_and_style(title: &str) -> (String, Option<String>) {
    let t = title.trim();
    let parts = t.split_once(" · ").or_else(|| t.split_once(" - "));
    if let Some((head, rest)) = parts {
        let head = head.trim();
        let rest = rest.trim();
        let head = head.trim_start_matches("SIGIL ").trim();
        if head.is_empty() || head == "ARCHIVE" || kind_title(head) == "Archive" {
            return ("SIGIL".into(), Some(rest.to_string()));
        }
        if kind_title(head) == "Sigil" || head.eq_ignore_ascii_case("SIGIL") {
            return ("SIGIL".into(), Some(rest.to_string()));
        }
        return ("SIGIL".into(), Some(rest.to_string()));
    }
    let kind = kind_title(t.trim_start_matches("SIGIL ").trim());
    if kind == "Archive" || kind.is_empty() {
        ("SIGIL".into(), None)
    } else {
        ("SIGIL".into(), Some(kind))
    }
}

/// A `run: sigil …` status becomes a dim `check` row; the path is the name as given.
fn check_command(run: &str, file: Option<&str>) -> Option<String> {
    let cmd = run.strip_prefix("run: ")?;
    match file {
        Some(f) if !f.is_empty() => {
            let name = crate::shown::name(f);
            match cmd.rsplit_once(' ') {
                Some((head, _)) => Some(format!("{head} {name}")),
                None => Some(cmd.to_string()),
            }
        }
        _ => Some(cmd.to_string()),
    }
}

/// Constellation / Atlas identity for the title line (`mixed.sigil · 3 stars`).
fn sky_ident(a: &About, file: Option<&str>) -> Option<String> {
    let sky = a.sky.as_ref()?;
    if !matches!(a.what, What::Constellation | What::Atlas) {
        return None;
    }
    let root = archive_path(file);
    let stars = if sky.unique < sky.total {
        format!(
            "{} · {} unique",
            count(sky.total, "star", "stars"),
            sky.unique
        )
    } else {
        count(sky.total, "star", "stars")
    };
    let mut ident = if root.is_empty() {
        stars.clone()
    } else {
        format!("{root} · {stars}")
    };
    if a.what == What::Atlas && !sky.title.is_empty() {
        let bag = crate::shown::name(&sky.title);
        let already =
            root == bag || root.starts_with(&format!("{bag}.")) || file_names_bag(&root, &bag);
        if !already && !bag.is_empty() {
            ident = if root.is_empty() {
                format!("{bag} · {stars}")
            } else {
                format!("{root} · {bag} · {stars}")
            };
        }
    }
    Some(ident)
}

/// True when `root` already names `bag` (file stem match, ignoring a known suffix).
fn file_names_bag(root: &str, bag: &str) -> bool {
    let stem = std::path::Path::new(root)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(root);
    stem == bag
}

fn badge_word(b: &str) -> String {
    match b {
        "HEALTHY" => "healthy".into(),
        "LABEL OK" => "label checks out".into(),
        "PACKET OK" | "PIECE OK" => "ok".into(),
        "NEEDS REPAIR" => "needs repair".into(),
        "NOT RECOVERABLE" => "not recoverable".into(),
        "DAMAGED" => "damaged".into(),
        "NOT CHECKED" => "not checked".into(),
        other => other.to_lowercase(),
    }
}

fn lock_fact(l: &Label) -> String {
    match l.lock {
        Lock::None => "none".into(),
        Lock::Passphrase => "Ward".into(),
        Lock::Recipients(n) => format!("identity key ({})", keys(n)),
        Lock::PassOrRecipients(n) => format!("Ward or identity key ({})", keys(n)),
        Lock::Locked => "locked".into(),
        Lock::Unknown => "unknown".into(),
    }
}

/// A compact parts line from a status that names a damaged part, e.g.
/// `part 3 header could not be read` → `3 unreadable`.
fn damaged_parts_line(status: &str) -> Option<String> {
    let t = status.trim();
    // `part 12 header could not be read` / `part 3 does not match the archive's index…`
    let rest = t.strip_prefix("part ")?;
    let (n, why) = rest.split_once(' ')?;
    let _ = n.parse::<u32>().ok()?;
    if why.starts_with("header") {
        Some(format!("{n} unreadable"))
    } else if why.starts_with("does not match") {
        Some(format!("{n} does not match the index"))
    } else if why.contains("damaged") || why.contains("missing") {
        Some(format!("{n} damaged"))
    } else {
        None
    }
}

fn add_key(out: &mut Vec<Ln>, st: &CardStyle, key: &str, val: &str) {
    let mut ln = Ln::new();
    ln.add(st, DIM, &format!("{key:<kw$} ", kw = TYPE_W));
    ln.add(st, "", val);
    out.push(ln);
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
            title: "SIGIL · Seal".into(),
            badges: vec![
                ("NO LOCK".into(), Tone::Neutral, false),
                ("HEALTHY".into(), Tone::Good, true),
            ],
            identity: vec![row("Type", "one file"), row("Name", "photo.jpg")],
            protection: vec![row("Lock", "none")],
            integrity: vec![
                row(
                    "Repair data",
                    "Seal: any 8 of 16 pieces (8 spare, about 50%)",
                ),
                toned("Status", "healthy", Tone::Good),
            ],
            features: vec![
                "compressed".into(),
                "Keystone: spare copies of the label".into(),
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
                        depth: ColorDepth::True,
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
                depth: ColorDepth::True,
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
                depth: ColorDepth::True,
            },
        );
        assert!(u.contains("\x1b[1;32m✔ HEALTHY\x1b[0m"), "{u}");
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
                depth: ColorDepth::True,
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
            note: None,
            tome_files: Vec::new(),
            tome_empty: Vec::new(),
            sky: None,
            mana_beside: None,
            cross_chunk: None,
            combined: None,
        }
    }

    fn plain(width: usize, unicode: bool) -> CardStyle {
        CardStyle {
            color: false,
            unicode,
            width,
            depth: ColorDepth::True,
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
            let spare = total - need;
            if spare == 0 {
                assert!(row.contains(&format!("{need} needed")), "{s}");
                assert!(!row.contains("spare"), "{s}");
            } else {
                assert!(
                    row.contains(&format!("{need} needed · {spare} spare"))
                        || s.contains(&format!("{need} needed · {spare} spare")),
                    "{s}"
                );
            }
            // Squares carry a space between them (the approved look).
            assert!(row.contains("■ ■ ■") || need < 3, "{s}");
            assert!(
                !s.lines().any(|l| l.starts_with("label")),
                "a healthy label is a default, not a fact: {s}"
            );
            assert!(!s.contains('◈') && !s.contains('•'), "{s}");
            assert!(!s.contains("Signed") && !s.contains("IDENTITY"), "{s}");
        }
        // Too many pieces for a line: counts, still true.
        let a = about(What::Archive, Some(label(200, 255, Lock::None)));
        let s = minimal(&a, &plain(56, true), None);
        assert!(
            line_of(&s, "pieces").contains("■×200 needed □×55 spare"),
            "{s}"
        );
    }

    #[test]
    fn minimal_pieces_space_then_pack_then_count_and_never_overflow() {
        // 16 pieces: spaced, the fact on the same line at 80 columns.
        let a = about(What::Archive, Some(label(12, 16, Lock::None)));
        let s = minimal(&a, &plain(80, true), None);
        let row = line_of(&s, "pieces");
        assert!(row.contains("■ ■ ■ ■ ■ ■ ■ ■ ■ ■ ■ ■ □ □ □ □"), "{s}");
        assert!(row.ends_with("12 needed · 4 spare"), "{s}");
        // At 56 columns the fact moves under the squares, aligned to the value column.
        let s = minimal(&a, &plain(56, true), None);
        let lines: Vec<&str> = s.lines().collect();
        let i = lines
            .iter()
            .position(|l| l.starts_with("pieces"))
            .expect(&s);
        assert_eq!(
            lines[i + 1],
            format!("{}12 needed · 4 spare", " ".repeat(LEFT)),
            "{s}"
        );
        // Spaced up to the cap, packed beyond it, counts when a line cannot hold them.
        for (total, glyphs_spaced) in [(32u32, true), (33, false), (60, false)] {
            let a = about(What::Archive, Some(label(total - 4, total, Lock::None)));
            let s = minimal(&a, &plain(100, true), None);
            let row = line_of(&s, "pieces");
            assert_eq!(row.contains("■ ■"), glyphs_spaced, "{total}: {s}");
            assert_eq!(row.matches('■').count() as u32, total - 4, "{total}: {s}");
            assert!(s.lines().all(|l| cols(l) <= 100 - EDGE), "{total}: {s}");
        }
        let a = about(What::Archive, Some(label(200, 255, Lock::None)));
        for width in [56, 80, 100] {
            let s = minimal(&a, &plain(width, true), None);
            assert!(
                line_of(&s, "pieces").contains("■×200 needed □×55 spare"),
                "{s}"
            );
            assert!(s.lines().all(|l| cols(l) <= width - EDGE), "{width}: {s}");
        }
        // ASCII keeps the same spacing.
        let a = about(What::Archive, Some(label(12, 16, Lock::None)));
        let s = minimal(&a, &plain(80, false), None);
        assert!(
            line_of(&s, "pieces").contains("# # # # # # # # # # # # o o o o"),
            "{s}"
        );
    }

    #[test]
    fn minimal_label_row_appears_only_when_the_label_has_a_problem() {
        let ok = about(What::Archive, Some(label(12, 16, Lock::None)));
        let s = minimal(&ok, &plain(80, true), None);
        assert!(!s.lines().any(|l| l.starts_with("label")), "{s}");
        // Front label unreadable: read from a spare copy.
        let mut l = label(12, 16, Lock::None);
        l.from_spare = true;
        let bad = about(What::Archive, Some(l));
        let s = minimal(&bad, &plain(80, true), None);
        assert!(
            line_of(&s, "label").contains("front copy damaged; read from a spare copy"),
            "{s}"
        );
        // An archive written without the spare copies.
        let mut l = label(12, 16, Lock::None);
        l.keystone = false;
        l.ember = false;
        let thin = about(What::Archive, Some(l));
        let s = minimal(&thin, &plain(80, true), None);
        assert!(line_of(&s, "label").ends_with("1 copy"), "{s}");
        // Plain words behind --details, no symbols to decode.
        let d = strip(&render(&ok, &plain(100, true), Some("a.sg1")));
        assert!(
            d.lines()
                .any(|l| l.contains("Label ") && l.contains("4 copies + 1 in each piece")),
            "{d}"
        );
        assert!(!d.contains('◈'), "{d}");
    }

    #[test]
    fn minimal_status_is_a_fact_without_commands_or_advice() {
        assert_eq!(status_fact(Tone::Good, "all fine", None), None);
        assert_eq!(
            status_fact(
                Tone::Bad,
                "NOT recoverable from this copy alone (run: sigil mend)",
                None
            ),
            Some("NOT recoverable from this copy alone".to_string())
        );
        assert_eq!(
            status_fact(
                Tone::Warn,
                "opens as it is, but needs repair (run: sigil mend a.sg1)",
                Some(3)
            ),
            Some("opens now; 3 pieces damaged or missing".to_string())
        );
        assert_eq!(
            status_fact(
                Tone::Warn,
                "opens as it is, but needs repair (run: sigil mend a.sg1)",
                Some(1)
            ),
            Some("opens now; 1 piece damaged or missing".to_string())
        );
        assert_eq!(
            status_fact(Tone::Warn, "opens as it is, but needs repair", None),
            Some("opens now".to_string())
        );
        assert_eq!(
            status_fact(Tone::Neutral, "this piece could not be checked alone", None),
            None
        );
    }

    #[test]
    fn minimal_tome_shows_a_files_own_ward_not_a_false_size() {
        let mut t = about(What::Tome, Some(label(12, 16, Lock::None)));
        t.members = Some(3);
        t.tome_version = Some(4);
        t.tome_files = vec![
            ("cover.jpg".into(), crate::identify::SIZE_UNKNOWN),
            ("notes.txt".into(), 1024),
            ("photos/01.jpg".into(), 2048),
        ];
        let s = minimal(&t, &plain(80, true), Some("t.sg1"));
        let cover = line_of(&s, "file     ├─ cover.jpg");
        assert!(cover.ends_with("Ward") && !cover.contains(" 0 B"), "{s}");
        // The Tome's total only counts what can be read, and says so.
        let root = line_of(&s, "Tome     t.sg1");
        assert!(root.ends_with("3.0 KiB+"), "{s}");
        assert!(!line_of(&s, "file     ├─ notes.txt").contains('+'), "{s}");
        let c = merge_size(merge_size(0, 5), SIZE_UNKNOWN);
        assert_eq!(c, 5 | PARTIAL);
        assert_eq!(merge_size(c, 7), 12 | PARTIAL);
    }

    #[test]
    fn minimal_codex_and_covenant_opt_ins_are_facts_and_defaults_are_silent() {
        let facts =
            |recipients, of, features: Vec<&'static str>, signer| crate::identify::CodexFacts {
                name: Some("book".into()),
                count: Some(2),
                vault_of: of,
                recipients,
                signer,
                features,
            };
        // A plain vault: its kind is on the name row; no lock, no options.
        let mut v = about(What::CodexVault, None);
        v.codex = Some(facts(Some(0), Some("folder"), vec![], None));
        let s = minimal(&v, &plain(80, true), Some("album.sigil"));
        assert!(line_of(&s, "name").ends_with("book · folder"), "{s}");
        assert!(
            !s.lines()
                .any(|l| l.starts_with("lock") || l.starts_with("options")),
            "{s}"
        );
        // Remembered keys are an opt-in feature of this vault.
        v.codex = Some(facts(Some(2), Some("file"), vec![], None));
        let s = minimal(&v, &plain(80, true), Some("a.sigil"));
        assert!(
            line_of(&s, "lock").ends_with("new versions locked to 2 identity keys"),
            "{s}"
        );
        // A signed log with options; an unsigned plain log shows neither row.
        let mut g = about(What::CodexLog, None);
        g.codex = Some(facts(
            None,
            None,
            vec![
                "file names, sizes and hashes sealed (private index)",
                "new entries padded to hide exact sizes",
                "each entry has its own key",
            ],
            Some([7u8; 32]),
        ));
        let s = minimal(&g, &plain(80, true), Some("b.sigil"));
        assert!(
            line_of(&s, "signed").contains("every entry · key 07070707"),
            "{s}"
        );
        assert!(
            line_of(&s, "options").ends_with("private index · padded entries · key per entry"),
            "{s}"
        );
        g.codex = Some(facts(None, None, vec![], None));
        let s = minimal(&g, &plain(80, true), Some("b.sigil"));
        assert!(
            !s.lines()
                .any(|l| l.starts_with("signed") || l.starts_with("options")),
            "{s}"
        );
        // A covenant is shown only when attached.
        let mut l = label(12, 16, Lock::None);
        l.covenant = true;
        let c = about(What::Archive, Some(l));
        let s = minimal(&c, &plain(80, true), None);
        assert!(line_of(&s, "covenant").ends_with("attached"), "{s}");
        let plain_a = about(What::Archive, Some(label(12, 16, Lock::None)));
        assert!(!minimal(&plain_a, &plain(80, true), None).contains("covenant"));
    }

    #[test]
    fn minimal_codex_omits_a_count_when_unknown() {
        let mut v = about(What::CodexVault, None);
        v.codex = Some(crate::identify::CodexFacts {
            name: Some("notes".into()),
            count: None,
            vault_of: Some("file"),
            recipients: Some(0),
            ..Default::default()
        });
        let s = minimal(&v, &plain(80, true), Some("notes.sigil"));
        assert!(s.contains("SIGIL · Codex"), "{s}");
        assert!(!s.contains("none yet"), "{s}");
        assert!(
            !s.lines()
                .any(|l| l.starts_with("versions") || l.starts_with("check")),
            "{s}"
        );
        v.codex.as_mut().unwrap().count = Some(0);
        let s = minimal(&v, &plain(80, true), Some("notes.sigil"));
        assert!(line_of(&s, "versions").ends_with("none yet"), "{s}");
    }

    #[test]
    fn minimal_card_is_as_wide_as_its_content() {
        let a = about(What::Archive, Some(label(12, 16, Lock::None)));
        let w56 = minimal(&a, &plain(56, true), Some("a.sg1"));
        let w100 = minimal(&a, &plain(100, true), Some("a.sg1"));
        let width = |s: &str| s.lines().map(cols).max().unwrap_or(0);
        assert!(width(&w56) <= 56 - EDGE, "{w56}");
        assert!(
            width(&w100) < 100 - EDGE,
            "no stranded gap at 100 columns:\n{w100}"
        );
        // The rule, the badge and the size column share the card's right edge.
        let rule = w100
            .lines()
            .find(|l| l.starts_with('─'))
            .map(cols)
            .unwrap_or(0);
        assert_eq!(cols(w100.lines().next().unwrap_or("")), rule, "{w100}");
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
                && s.contains("7 files")
                && s.contains("(hidden)")
                && s.contains("Ward")
                && !s.contains("├─"),
            "{s}"
        );

        let mut lf = about(What::LargeFile, Some(label(12, 16, Lock::None)));
        lf.large = Some(crate::identify::LargeFacts {
            parts: 5,
            name: Some("v.mp4".into()),
            size: Some(10),
        });
        let s = minimal(&lf, &plain(80, true), None);
        assert!(
            s.contains("5 parts") && !s.contains("[1]") && !s.contains("[5]"),
            "{s}"
        );
        assert!(s.contains("12 needed · 4 spare"), "{s}");
        assert!(!s.contains("rebuild"), "{s}");

        let mut v = about(What::CodexVault, None);
        v.codex = Some(crate::identify::CodexFacts {
            count: Some(3),
            ..Default::default()
        });
        v.tone = Tone::Neutral;
        let s = minimal(&v, &plain(80, true), None);
        assert!(s.contains("v1 ── v2 ── v3"), "{s}");
        assert!(!s.contains("(latest)"), "{s}");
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
                depth: ColorDepth::True,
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
            strip(&s).contains("⚠ opens now; 2 pieces damaged or missing")
                && !strip(&s).contains("run:"),
            "{s}"
        );
        // The damaged count is said once: the `intact` row is cells only then.
        assert_eq!(strip(&s).matches("damaged or missing").count(), 1, "{s}");
        assert!(!strip(&s).contains("opens as it is"), "{s}");
        // The lock line is never colored.
        let lock = s.lines().find(|l| l.contains("lock")).unwrap_or("");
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
        assert!(s.starts_with("SIGIL · Tome"), "{s}");
        assert!(!s.contains("folder archive"), "{s}");
        assert!(
            s.contains("Tome") && s.contains("holiday.sg1") && s.contains("4 files"),
            "{s}"
        );
        assert!(
            !s.contains("contents")
                && !s.contains("the packed folder's name is not stored")
                && !s.contains("restores as"),
            "{s}"
        );
        assert!(
            s.contains("folder")
                && s.contains("one")
                && s.contains("2 files")
                && s.contains("two")
                && s.contains("three")
                && s.contains("nested")
                && !s.contains("holiday.sg1 › one")
                && !s.contains("holiday.sg1 › three"),
            "{s}"
        );
        assert!(
            s.contains("(empty)") && s.contains("scratch") && s.contains("folder"),
            "{s}"
        );
        assert!(s.contains("a.jpg") && s.contains("d.jpg"), "{s}");
        assert!(!s.contains("holiday/") && !s.contains("one/"), "{s}");
        let ascii = minimal(&t, &plain(80, false), Some("holiday.sg1"));
        assert!(ascii.is_ascii(), "{ascii}");
        assert!(ascii.contains("one") && ascii.contains("nested"), "{ascii}");
        assert!(!ascii.contains("holiday.sg1 > one"), "{ascii}");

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
            s.contains("wide.sg1") && s.contains("wide") && s.contains("d0"),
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
            peeks: vec![StarPeek::Tome(crate::identify::TomePeek {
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
        assert!(s.starts_with("SIGIL · Constellation"), "{s}");
        assert!(
            s.contains("trips.sigil") && s.contains("summer.sg1") && !s.contains("trips.sigil ›"),
            "{s}"
        );
        assert!(s.contains("Tome") && s.contains("beach.jpg"), "{s}");
        assert!(s.contains("more") && s.contains("folder"), "{s}");
        assert!(!s.contains("summer/") && !s.contains("Tome ·"), "{s}");
        let ascii = minimal(&sky, &plain(80, false), Some("trips.sigil"));
        assert!(ascii.is_ascii(), "{ascii}");
        assert!(
            ascii.contains("summer.sg1") && ascii.contains("trips.sigil"),
            "{ascii}"
        );
        // PEEK_PER is 3, so not every file under more/ is listed.
        let under = ["x.jpg", "y.jpg", "z.jpg"]
            .iter()
            .filter(|n| s.contains(*n))
            .count();
        assert!(under <= PEEK_PER, "under {under}: {s}");
    }

    #[test]
    fn lost_folder_header_does_not_claim_zero_files() {
        // The header is gone, so the count and size are unknown. The row must
        // show the file name only — never "0 files" or "0 B".
        let mut t = about(What::Tome, None);
        t.members = None;
        t.tome_version = None;
        t.tome_files.clear();
        t.tone = Tone::Warn;
        t.status = Some(
            "the folder header is lost; the folder can still be restored with sigil unseal".into(),
        );
        for details in [false, true] {
            let s = if details {
                crate::card::details(&t, &plain(80, true), Some("warded-start4k.sg1"), None)
            } else {
                minimal(&t, &plain(80, true), Some("warded-start4k.sg1"))
            };
            assert!(s.contains("warded-start4k.sg1"), "details={details}: {s}");
            assert!(
                s.contains("SIGIL · Tome") || s.contains("Tome"),
                "details={details}: {s}"
            );
            assert!(
                !s.contains("0 files") && !s.contains("0 B"),
                "details={details}: claimed zero when the count is unknown: {s}"
            );
        }
    }

    fn colored(width: usize, depth: ColorDepth) -> CardStyle {
        CardStyle {
            color: true,
            unicode: true,
            width,
            depth,
        }
    }

    fn first_nonspace(line: &str) -> Option<usize> {
        line.chars().position(|c| !c.is_whitespace())
    }

    fn looks_like_size(line: &str) -> bool {
        let t = line.trim_end();
        t.ends_with(" B")
            || t.ends_with(" KiB")
            || t.ends_with(" MiB")
            || t.ends_with(" GiB")
            || t.ends_with(" TiB")
    }

    /// Value columns share a start; size columns share a right edge.
    fn assert_columns(s: &str, width: usize) {
        // The card is as wide as its content, never wider than the terminal allows.
        let max = width.clamp(MIN_WIDTH, MAX_WIDTH).saturating_sub(EDGE);
        let w = s
            .lines()
            .find(|l| l.starts_with('─') || l.starts_with('-'))
            .map_or(max, cols);
        assert!(
            w <= max && w >= MIN_CARD.min(max),
            "card width {w} vs {max}\n{s}"
        );
        let tree_pfx = ["├", "└", "│", "|-", "`-", "| "];
        let mut size_edges = Vec::new();
        for (i, line) in s.lines().enumerate() {
            if line.is_empty() {
                continue;
            }
            if line.chars().all(|c| c == '─' || c == '-') {
                continue;
            }
            if i == 0 || line.starts_with("More:") {
                continue;
            }
            let chars: Vec<char> = line.chars().collect();
            // Status / caret lines have an empty gutter.
            let gutter_key =
                chars.len() >= TYPE_W && chars[..TYPE_W].iter().any(|c| !c.is_whitespace());
            if !gutter_key {
                continue;
            }
            assert_eq!(
                chars.get(TYPE_W).copied(),
                Some(' '),
                "no space after type gutter: {line:?}\n{s}"
            );
            let body: String = chars.get(LEFT..).unwrap_or(&[]).iter().collect();
            let is_tree = tree_pfx.iter().any(|p| body.trim_start().starts_with(p));
            if !is_tree {
                assert_eq!(
                    first_nonspace(&body),
                    Some(0),
                    "value does not start at column {LEFT}: {line:?}\n{s}"
                );
            }
            if looks_like_size(line) {
                size_edges.push((cols(line), line));
            }
        }
        for (edge, line) in &size_edges {
            assert_eq!(*edge, w, "size right edge {edge} != {w}: {line:?}\n{s}");
        }
    }

    #[test]
    fn minimal_value_and_size_columns_align() {
        let ward = about(What::Archive, Some(label(12, 16, Lock::Passphrase)));
        let open = about(What::Archive, Some(label(12, 16, Lock::None)));
        let mut tome = about(What::Tome, Some(label(12, 16, Lock::None)));
        tome.members = Some(3);
        tome.tome_version = Some(4);
        tome.tome_files = vec![("a.jpg".into(), 10), ("dir/b.jpg".into(), 20)];
        let mut sky = about(What::Constellation, Some(label(8, 16, Lock::None)));
        sky.sky = Some(crate::identify::SkyFacts {
            title: "trips".into(),
            stars: vec![
                ("star".into(), "summer.sg1".into(), "1000 bytes".into()),
                ("star".into(), "readme.txt".into(), "20 bytes".into()),
            ],
            peeks: vec![StarPeek::None, StarPeek::None],
            total: 2,
            unique: 2,
        });
        let mut vault = about(What::CodexVault, None);
        vault.codex = Some(crate::identify::CodexFacts {
            count: Some(3),
            name: Some("live.jpg".into()),
            ..Default::default()
        });
        vault.tone = Tone::Neutral;
        vault.status = Some("run: sigil detect /tmp/live.jpg.sigil".into());
        for (a, file) in [
            (ward, Some("ward.sg1")),
            (open, Some("photo.sg1")),
            (tome, Some("album.sg1")),
            (sky, Some("trips.sigil")),
            (vault, Some("live.jpg.sigil")),
        ] {
            for width in [56, 80, 100] {
                for unicode in [true, false] {
                    let s = minimal(&a, &plain(width, unicode), file);
                    assert_columns(&s, width);
                }
            }
        }
        // The hidden name of a Ward lock starts in the same column as other values.
        let s = minimal(
            &about(What::Archive, Some(label(12, 16, Lock::Passphrase))),
            &plain(80, true),
            Some("w.sg1"),
        );
        let hidden = s.lines().find(|l| l.contains("(hidden)")).expect(&s);
        let lock = s
            .lines()
            .find(|l| l.trim_start().starts_with("lock"))
            .expect(&s);
        assert_eq!(
            first_nonspace(&hidden[LEFT.min(hidden.len())..]),
            Some(0),
            "{hidden:?}"
        );
        assert_eq!(
            first_nonspace(&lock[LEFT.min(lock.len())..]),
            first_nonspace(&hidden[LEFT.min(hidden.len())..]),
            "lock={lock:?} hidden={hidden:?}"
        );
    }

    #[test]
    fn minimal_title_is_kind_with_a_dim_style_and_healthy_is_uncolored() {
        let a = about(What::Archive, Some(label(8, 16, Lock::None)));
        let s = strip(&minimal(&a, &colored(80, ColorDepth::True), Some("s.sg1")));
        let head = s.lines().next().unwrap_or("");
        assert!(
            head.starts_with("SIGIL · Seal") || head.starts_with("SIGIL · Reflection"),
            "{s}"
        );
        assert!(head.contains("✔ healthy"), "{s}");
        let raw = minimal(&a, &colored(80, ColorDepth::True), Some("s.sg1"));
        assert!(
            raw.contains("\x1b[1;38;2;51;162;110mSIGIL\x1b[0m"),
            "truecolor brand title: {raw:?}"
        );
        assert!(
            raw.contains("\x1b[38;2;51;162;110m"),
            "truecolor hairline: {raw:?}"
        );
        // Healthy is the default foreground — no colour code wraps the badge.
        let head_raw = raw.lines().next().unwrap_or("");
        assert!(
            !head_raw.contains("32m") && !head_raw.contains("healthy\x1b"),
            "healthy must not be coloured: {head_raw:?}"
        );
        let c256 = minimal(&a, &colored(80, ColorDepth::Ansi256), Some("s.sg1"));
        assert!(c256.contains("\x1b[1;38;5;29mSIGIL\x1b[0m"), "{c256:?}");
        let basic = minimal(&a, &colored(80, ColorDepth::Basic), Some("s.sg1"));
        assert!(basic.contains("\x1b[1;32mSIGIL\x1b[0m"), "{basic:?}");
        let plain_s = minimal(&a, &plain(80, true), Some("s.sg1"));
        assert!(
            !plain_s.contains('\x1b') && plain_s.contains("✔ healthy"),
            "{plain_s}"
        );
    }

    #[test]
    fn color_depth_follows_colorterm_and_term() {
        assert_eq!(
            color_depth(Some("truecolor"), Some("xterm")),
            ColorDepth::True
        );
        assert_eq!(color_depth(Some("24bit"), Some("xterm")), ColorDepth::True);
        assert_eq!(
            color_depth(Some("TrueColor"), Some("xterm-256color")),
            ColorDepth::True
        );
        assert_eq!(
            color_depth(None, Some("xterm-256color")),
            ColorDepth::Ansi256
        );
        assert_eq!(color_depth(None, Some("xterm")), ColorDepth::Basic);
        assert_eq!(color_depth(Some(""), Some("screen")), ColorDepth::Basic);
    }

    #[test]
    fn minimal_constellation_names_the_file_once_and_vault_has_a_check_row() {
        let mut sky = about(What::Constellation, Some(label(8, 16, Lock::None)));
        sky.sky = Some(crate::identify::SkyFacts {
            title: "trips".into(),
            stars: vec![
                ("star".into(), "summer.sg1".into(), "1000 bytes".into()),
                ("star".into(), "winter.sg1".into(), "2000 bytes".into()),
            ],
            peeks: vec![StarPeek::None, StarPeek::None],
            total: 2,
            unique: 2,
        });
        let s = minimal(&sky, &plain(80, true), Some("trips.sigil"));
        let head = s.lines().next().unwrap_or("");
        assert!(
            head.starts_with("SIGIL · Constellation  trips.sigil · 2 stars"),
            "{s}"
        );
        assert!(!s.contains("bag of"), "{s}");
        assert_eq!(
            s.matches("trips.sigil").count(),
            1, // title only; More: does not repeat the path
            "{s}"
        );
        let mut v = about(What::CodexVault, None);
        v.codex = Some(crate::identify::CodexFacts {
            count: Some(3),
            name: Some("live.jpg".into()),
            ..Default::default()
        });
        v.tone = Tone::Neutral;
        v.status = Some("run: sigil detect /abs/live.jpg.sigil".into());
        let s = minimal(&v, &plain(80, true), Some("live.jpg.sigil"));
        assert!(
            line_of(&s, "check").contains("sigil detect live.jpg.sigil"),
            "{s}"
        );
        assert!(!s.contains("run:"), "{s}");
        assert!(s.contains("v1 ── v2 ── v3"), "{s}");
    }

    #[test]
    fn minimal_problems_keep_health_colour() {
        let mut d = about(What::Archive, Some(label(12, 16, Lock::None)));
        d.live = Some(14);
        d.tone = Tone::Warn;
        d.status = Some("opens as it is, but needs repair (run: sigil mend a.sg1)".into());
        let s = minimal(&d, &colored(100, ColorDepth::True), Some("a.sg1"));
        let head = s.lines().next().unwrap_or("");
        assert!(
            head.contains("\x1b[1;38;5;214mneeds repair\x1b[0m"),
            "{head:?}"
        );
        assert!(s.contains("\x1b[1;38;2;51;162;110mSIGIL\x1b[0m"), "{s:?}");
    }

    #[test]
    fn minimal_capped_star_is_marked_and_its_tree_is_not_drawn() {
        let peek = crate::identify::TomePeek {
            files: vec![("notes.txt".into(), 20)],
            empty: vec![],
            members: 1,
            hidden: false,
        };
        let mut a = about(What::Constellation, Some(label(8, 16, Lock::None)));
        a.sky = Some(crate::identify::SkyFacts {
            title: "mixed".into(),
            stars: vec![
                ("star".into(), "summer.sg1".into(), "1000 bytes".into()),
                ("star".into(), "winter.sg1".into(), "2000 bytes".into()),
                ("star".into(), "readme.txt".into(), "12 bytes".into()),
            ],
            peeks: vec![StarPeek::Tome(peek), StarPeek::Capped, StarPeek::None],
            total: 3,
            unique: 3,
        });
        let s = strip(&minimal(&a, &plain(80, true), Some("mixed.sigil")));
        assert!(s.contains("summer.sg1") && s.contains("notes.txt"), "{s}");
        assert!(
            s.contains("winter.sg1") && s.contains("(list not opened)"),
            "{s}"
        );
        // The unopened star is not guessed at: no inner tree, and a plain file stays unmarked.
        let winter = s.lines().find(|l| l.contains("winter.sg1")).unwrap_or("");
        assert!(
            winter.contains("(list not opened)") && !winter.contains("notes.txt"),
            "{winter}\n{s}"
        );
        let readme = s.lines().find(|l| l.contains("readme.txt")).unwrap_or("");
        assert!(!readme.contains("list not opened"), "{readme}\n{s}");
        assert_eq!(s.matches("list not opened").count(), 1, "{s}");

        // When the cap falls past the six stars the card lists, the leftover line says so.
        let mut many = a.clone();
        let sky = many.sky.as_mut().unwrap();
        sky.stars = (1..=8)
            .map(|i| ("star".into(), format!("s{i}.sg1"), "100 bytes".into()))
            .collect();
        sky.peeks = vec![StarPeek::None; 7];
        sky.peeks.push(StarPeek::Capped);
        sky.total = 8;
        sky.unique = 8;
        let s = strip(&minimal(&many, &plain(80, true), Some("mixed.sigil")));
        assert!(s.contains("… 2 more · 1 list not opened"), "{s}");
        assert!(!s.contains("s8.sg1"), "{s}");
    }

    #[test]
    fn details_lead_is_a_plain_fact_and_never_a_directory_path() {
        let a = about(What::Archive, Some(label(8, 16, Lock::None)));
        let s = strip(&render(
            &a,
            &plain(80, true),
            Some("/tmp/media/Photos/s.sg1"),
        ));
        let lead = s.lines().next().unwrap();
        assert_eq!(
            lead,
            "s.sg1 is healthy: 16 of 16 pieces intact (any 8 rebuild it)."
        );
        assert!(
            !lead.contains("media") && !lead.contains("Photos") && !lead.contains("/tmp"),
            "{lead}"
        );
        assert!(!s.contains('\x1b'), "{s}");

        let mut d = a.clone();
        d.live = Some(14);
        d.tone = Tone::Warn;
        d.status = Some("opens as it is, but needs repair (run: sigil mend a.sg1)".into());
        let s = strip(&render(&d, &plain(80, true), Some("a.sg1")));
        assert_eq!(
            s.lines().next(),
            Some("a.sg1 needs repair: 14 of 16 pieces intact (any 8 rebuild it).")
        );
        assert!(!s.contains("run:"), "{s}");
        assert!(
            s.lines().any(|l| l.contains("Status")
                && l.contains("opens as it is, but needs repair")
                && !l.contains("run:")),
            "{s}"
        );

        let mut bad = a.clone();
        bad.tone = Tone::Bad;
        bad.status = Some("NOT recoverable from this copy alone".into());
        let s = strip(&render(&bad, &plain(80, true), Some("cut.sg1")));
        assert_eq!(
            s.lines().next(),
            Some("cut.sg1 is not recoverable from this copy alone.")
        );
    }

    #[test]
    fn a_large_file_lead_reads_as_a_sentence_and_names_a_cut() {
        let mut a = about(What::LargeFile, Some(label(12, 16, Lock::None)));
        a.tone = Tone::Warn;
        a.status = Some("opens as it is, but needs repair".into());
        assert_eq!(lead_line(&a, Some("film.sg1")), "film.sg1 needs repair.");
        a.note = Some("the end of the file is cut off (part 8 of 8 is short)".into());
        assert_eq!(
            lead_line(&a, Some("film.sg1")),
            "film.sg1 needs repair: the end of the file is cut off (part 8 of 8 is short)."
        );
        a.note = None;
        a.tone = Tone::Neutral;
        a.status = Some("label checks out".into());
        assert_eq!(
            lead_line(&a, Some("film.sg1")),
            "film.sg1: the label checks out."
        );
    }

    #[test]
    fn details_card_states_facts_only_and_the_title_never_says_archive() {
        for what in [
            What::Archive,
            What::LargeFile,
            What::Tome,
            What::Constellation,
            What::Atlas,
            What::CodexVault,
            What::CodexLog,
            What::Piece,
            What::Mana,
        ] {
            let c = card(&about(what, Some(label(12, 16, Lock::None))), Some("a.sg1"));
            assert!(
                c.title.starts_with("SIGIL") && !c.title.to_ascii_lowercase().contains("archive"),
                "{}",
                c.title
            );
        }
        let a = about(What::Archive, Some(label(12, 16, Lock::None)));
        let s = strip(&render(&a, &plain(80, true), Some("a.sg1")));
        for gone in [
            "anyone with the file",
            "the label keeps only the first 16 bytes",
            "sigil gather",
            "sigil mend",
            "What you can try",
            "Archive",
        ] {
            assert!(!s.contains(gone), "{gone} in {s}");
        }
        assert!(
            s.lines()
                .any(|l| l.contains("Lock") && l.contains("none") && !l.contains("anyone")),
            "{s}"
        );
        let long = "abcdefghijklmnopqrstuvwxyz";
        let mut named = label(12, 16, Lock::None);
        named.name = Some(long.into());
        let c = card(&about(What::Archive, Some(named)), None);
        let name = c
            .identity
            .iter()
            .find(|r| r.key == "Name")
            .map(|r| r.value.as_str())
            .unwrap_or("");
        assert!(name.starts_with("abcdefghijklmnop"), "{name}");
        assert!(!name.contains("16 bytes"), "{name}");
    }

    #[test]
    fn details_says_health_and_lock_once_in_the_spine_and_keeps_the_lead() {
        let a = about(What::Archive, Some(label(8, 16, Lock::None)));
        let s = details(
            &a,
            &plain(80, true),
            Some("/tmp/media/Photos/s.sg1"),
            Some("ok  v2 live=16 need=8 merkle=ok keystone=ok"),
        );
        let lines: Vec<&str> = s.lines().collect();
        // The piece counts are on the `pieces` row, so the lead only says how it is.
        assert_eq!(lines[0], "s.sg1 is healthy.");
        assert!(lines[1].is_empty(), "{s}");
        assert!(lines[2].starts_with("SIGIL · Reflection"), "{s}");
        assert!(
            !s.contains("IDENTITY") && !s.contains("NO LOCK") && !s.contains("HEALTHY"),
            "{s}"
        );
        assert!(!s.contains("More: sigil scry --details"), "{s}");
        assert_eq!(s.matches("healthy").count(), 1, "{s}");
        assert_eq!(
            s.lines()
                .filter(|l| l.trim_start().starts_with("lock"))
                .count(),
            1,
            "{s}"
        );
        assert!(row_has_unit(&s, "lock", "none"), "{s}");
        assert!(
            s.lines()
                .any(|l| l.contains("label") && l.contains("4 copies + 1 in each piece")),
            "{s}"
        );
        assert!(s.contains("■ ■ ■ ■ ■ ■ ■ ■ □ □ □ □ □ □ □ □"), "{s}");
        assert!(
            s.contains("version 2 · piece list complete · label ok"),
            "{s}"
        );
        // Each piece fact once: on the `pieces` row only.
        assert!(
            !s.contains("rebuild it") && !s.contains("pieces intact"),
            "{s}"
        );
        assert_eq!(s.matches("needed").count(), 1, "{s}");

        let mut d = a.clone();
        d.live = Some(14);
        d.tone = Tone::Warn;
        d.status = Some("opens as it is, but needs repair (run: sigil mend a.sg1)".into());
        let s = details(
            &d,
            &plain(80, true),
            Some("a.sg1"),
            Some("ok  v2 live=14 need=8 merkle=open keystone=ok"),
        );
        assert_eq!(s.lines().next(), Some("a.sg1 needs repair."), "{s}");
        assert!(row_has_unit(&s, "intact", "✗ ✗"), "{s}");
        assert!(
            !s.contains("rebuild it") && !s.contains("pieces intact"),
            "{s}"
        );
        assert!(
            s.contains("version 2 · piece list incomplete · label ok"),
            "{s}"
        );
    }

    fn row_has_unit(s: &str, key: &str, value: &str) -> bool {
        s.lines().any(|l| {
            let t = l.trim_start();
            t.starts_with(key) && t.contains(value)
        })
    }

    #[test]
    fn details_colours_only_a_problem_in_the_lead_and_uses_emerald_on_the_title() {
        let mut a = about(What::Archive, Some(label(8, 16, Lock::None)));
        a.tone = Tone::Bad;
        a.status = Some("NOT recoverable from this copy alone".into());
        a.live = Some(3);
        let st = CardStyle {
            color: true,
            unicode: true,
            width: 80,
            depth: ColorDepth::True,
        };
        let s = details(&a, &st, Some("/tmp/media/Photos/s.sg1"), None);
        let lead = s.lines().next().unwrap_or("");
        assert!(
            lead.contains("s.sg1 is not recoverable from this copy alone.")
                || lead.contains("not recoverable from this copy alone"),
            "{lead}"
        );
        assert!(
            lead.contains("\x1b[1;31mnot recoverable from this copy alone\x1b[0m"),
            "{lead:?}"
        );
        assert!(s.contains("\x1b[1;38;2;51;162;110m"), "{s:?}");
        assert!(!s.contains("\x1b[1;32m"), "no green healthy: {s:?}");
        assert!(!s.contains("\x1b[38;5;179m"), "no gold headings: {s:?}");
        assert!(!s.contains("HEALTHY") && !s.contains("NO LOCK"), "{s}");
    }

    #[test]
    fn technical_human_shortens_a_work_pack_facet_dump() {
        let mut a = about(What::LargeFile, None);
        a.large = Some(crate::identify::LargeFacts {
            parts: 12,
            name: Some("pack".into()),
            size: Some(1000),
        });
        let report = "work  name=pack orig=1000 chunk=1048576 stars=12 overture=2/12 (first ~2 MiB to start)\nfacet     0  overture  off=0  10 bytes  ok\nfacet     1  overture  off=10  10 bytes  ok\nfacet     2  follow  off=20  10 bytes  ok";
        let s = technical_human(report, &a);
        // Count, name and size are on the `file` row; only the other facts are here.
        assert!(!s.contains("12 parts") && !s.contains("original"), "{s}");
        assert!(s.contains("up to 1.0 MiB each"), "{s}");
        // Exact from the part list (parts can differ in size).
        assert!(s.contains("first 2 parts (20 B)"), "{s}");
        // Without a part list: at most that many full parts, never more than the file.
        let bare = "work  name=pack orig=104857600 chunk=1048576 stars=100 overture=2/100 (first ~2 MiB to start)";
        let s = technical_human(bare, &a);
        assert!(s.contains("first 2 parts (~2.0 MiB)"), "{s}");
        let small = "work  name=pack orig=1000 chunk=1048576 stars=12 overture=2/12 (first ~2 MiB to start)";
        let s = technical_human(small, &a);
        assert!(s.contains("first 2 parts (~1000 B)"), "{s}");
        for gone in ["overture", "follow", "facet", "chunk", "--json"] {
            assert!(!s.contains(gone), "{gone} in {s}");
        }

        // A start-up section that is the whole file is not a separate fact.
        let all =
            "work  name=pack orig=1000 chunk=65536 stars=12 overture=12/12 (first ~0 MiB to start)";
        let s = technical_human(all, &a);
        assert!(!s.contains("start-up") && !s.contains("first"), "{s}");

        // Hidden size (locked pack): the size is not on the `file` row, and not here either.
        a.large = Some(crate::identify::LargeFacts {
            parts: 12,
            name: None,
            size: None,
        });
        let locked = "work  name=(locked) orig=(locked) chunk=65536 stars=12 overture=2/12 (first ~0 MiB to start)";
        let s = technical_human(locked, &a);
        assert!(!s.contains("locked") && !s.contains("size "), "{s}");
        assert!(s.contains("up to 64.0 KiB each"), "{s}");
    }

    #[test]
    fn pack_details_say_the_part_count_once_in_plain_words() {
        let mut a = about(What::LargeFile, Some(label(12, 16, Lock::None)));
        a.large = Some(crate::identify::LargeFacts {
            parts: 64,
            name: Some("pack.bin".into()),
            size: Some(4 * 1024 * 1024),
        });
        let mut report = String::from(
            "work  name=pack.bin orig=4194304 chunk=65536 stars=64 overture=64/64 (first ~4 MiB to start)",
        );
        for i in 0..64u64 {
            report.push_str(&format!(
                "\nfacet {i:>5}  overture  off={}  65536 bytes  00",
                i * 65536
            ));
        }
        let s = strip(&details(
            &a,
            &plain(100, true),
            Some("pack.sg1"),
            Some(&report),
        ));
        assert_eq!(s.lines().next(), Some("pack.sg1 is healthy."), "{s}");
        assert_eq!(s.matches("64 parts").count(), 1, "{s}");
        assert!(row_has_unit(&s, "file", "pack.bin · 64 parts"), "{s}");
        assert!(row_has_unit(&s, "parts", "up to 64.0 KiB each"), "{s}");
        for gone in [
            "overture", "follow", "facet", "chunk", "--json", "checked", "original",
        ] {
            assert!(!s.contains(gone), "{gone} in {s}");
        }
        // The size is said once (on the `file` row).
        assert_eq!(s.matches("4.0 MiB").count(), 1, "{s}");
    }
}
