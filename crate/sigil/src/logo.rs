//! The Sigil mark for `sigil --help` and `sigil --version` on a terminal.
//!
//! One small round mark (11 lines by 22 columns, Unicode, with a 7-bit ASCII twin). It is
//! never part of the `scry` view. There is no tiny mark: where only a word fits, the plain
//! wordmark `SIGIL` stands in (bold; emerald only when colour is allowed). The mark is
//! drawn in the brand emerald when colour is allowed and plain otherwise, so `NO_COLOR`,
//! `TERM=dumb` and pipes see no escape codes (pipes see no logo at all; see `main`).

use crate::card::{cols, CardStyle};

/// Unicode mark: ASCII plus box-drawing characters, one column each.
pub const SMALL_UNICODE: &str = include_str!("../assets/logo/sigil_small_unicode.txt");
/// 7-bit ASCII twin of the mark, for a terminal that cannot show box-drawing.
pub const SMALL_ASCII: &str = include_str!("../assets/logo/sigil_small_ascii.txt");
/// Whether an ASCII-only terminal gets the ASCII mark (`true`) or just the wordmark.
pub const ASCII_USES_MARK: bool = true;
/// Columns the mark takes.
pub const MARK_COLS: usize = 22;
/// Narrowest terminal that shows the mark; below this only the wordmark is shown.
pub const MIN_FOR_MARK: usize = 30;
/// Columns between the mark and any text beside it.
const GAP: usize = 3;
/// The wordmark.
pub const WORDMARK: &str = "SIGIL";

fn paint(st: &CardStyle, code: &str, text: &str) -> String {
    if st.color && !code.is_empty() && !text.is_empty() {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

/// `SIGIL`, bold, in the brand emerald when colour is allowed.
pub fn wordmark(st: &CardStyle) -> String {
    paint(st, st.accent_code(), WORDMARK)
}

fn mark_lines(st: &CardStyle) -> Vec<&'static str> {
    let src = if st.unicode {
        SMALL_UNICODE
    } else {
        SMALL_ASCII
    };
    src.lines().collect()
}

/// The banner: the mark with `side` text beside its middle rows (the first side line in
/// bold), or the wordmark with the text under it when the terminal is too narrow for the
/// mark or the text does not fit beside it. No trailing newline.
pub fn banner(st: &CardStyle, side: &[String]) -> String {
    let use_mark = st.width >= MIN_FOR_MARK && (st.unicode || ASCII_USES_MARK);
    let widest = side.iter().map(|s| cols(s)).max().unwrap_or(0);
    let beside = use_mark && st.width >= MARK_COLS + GAP + widest;
    let mut out: Vec<String> = Vec::new();
    if !use_mark {
        out.push(wordmark(st));
        for (i, s) in side.iter().enumerate() {
            out.push(paint(st, if i == 0 { "1" } else { "" }, s));
        }
        return out.join("\n");
    }
    let lines = mark_lines(st);
    let top = (lines.len().saturating_sub(side.len())) / 2;
    for (i, line) in lines.iter().enumerate() {
        let mut row = paint(st, st.hair_code(), line);
        if beside && i >= top && i - top < side.len() {
            let k = i - top;
            row.push_str(&" ".repeat(MARK_COLS + GAP - cols(line)));
            row.push_str(&paint(st, if k == 0 { "1" } else { "" }, &side[k]));
        }
        out.push(row.trim_end().to_string());
    }
    if !beside {
        for (i, s) in side.iter().enumerate() {
            out.push(paint(st, if i == 0 { "1" } else { "" }, s));
        }
    }
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::card::ColorDepth;
    use sha2::{Digest, Sha256};

    fn style(color: bool, unicode: bool, width: usize) -> CardStyle {
        CardStyle {
            color,
            unicode,
            width,
            depth: ColorDepth::True,
        }
    }

    fn hex(s: &str) -> String {
        Sha256::digest(s.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    #[test]
    fn the_embedded_marks_are_the_approved_v02_files() {
        assert_eq!(
            hex(SMALL_UNICODE),
            "e425c32c3b6d8a75a656458178309768dee174bcca7e8b14f3817b72b72173ec"
        );
        assert_eq!(
            hex(SMALL_ASCII),
            "6fa0e381b13e328671fc06ab128add600fa563b109fc0685c4cfd2b695a4c253"
        );
        for (src, ascii) in [(SMALL_UNICODE, false), (SMALL_ASCII, true)] {
            assert_eq!(src.lines().count(), 11);
            assert!(src
                .lines()
                .all(|l| cols(l) <= MARK_COLS && !l.contains('\x1b')));
            if ascii {
                assert!(src.is_ascii());
            }
        }
    }

    #[test]
    fn colour_is_emerald_only_when_allowed_and_plain_otherwise() {
        let b = banner(&style(true, true, 80), &[]);
        assert!(b.contains("\x1b[38;2;51;162;110m"), "{b:?}");
        let plain = banner(&style(false, true, 80), &["sigil 1".into()]);
        assert!(!plain.contains('\x1b'), "{plain:?}");
        assert!(wordmark(&style(true, true, 80)).contains("\x1b[1;38;2;51;162;110mSIGIL"));
        assert_eq!(wordmark(&style(false, true, 80)), "SIGIL");
    }

    #[test]
    fn narrow_terminals_get_the_wordmark_and_every_line_fits() {
        let side = vec!["sigil 0.9.0".to_string(), "commit abcdef0".to_string()];
        for unicode in [true, false] {
            for width in [20, 29, 30, 40, 56, 80, 100] {
                let b = banner(&style(false, unicode, width), &side);
                for l in b.lines() {
                    assert!(cols(l) <= width.max(MARK_COLS), "{width}: {l:?}");
                }
                if width < MIN_FOR_MARK {
                    assert!(b.starts_with("SIGIL\n"), "{b}");
                    assert_eq!(b.lines().count(), 3);
                } else {
                    assert!(b.lines().filter(|l| !l.is_empty()).count() >= 11);
                }
                assert!(unicode || b.is_ascii(), "{b}");
            }
        }
        // Beside the mark when it fits (80), under it when it does not (30).
        let wide = banner(&style(false, true, 80), &side);
        assert!(
            wide.lines()
                .any(|l| l.contains("│") && l.contains("sigil 0.9.0")),
            "{wide}"
        );
        let tight = banner(&style(false, true, 30), &side);
        assert!(tight.lines().last() == Some("commit abcdef0"), "{tight}");
    }
}
