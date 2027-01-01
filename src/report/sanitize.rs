//! Escaping and truncation of strings for display.
//!
//! An attacker can control crate names, paths, and code fragments, so they are escaped to prevent
//! them from spoofing what the terminal shows.

use std::borrow::Cow;

use crate::config;

/// Escapes control characters and the like in the form `\u{1b}`. Borrows if there is nothing to
/// escape.
pub fn escape(s: &str) -> Cow<'_, str> {
    escape_where(s, needs_escape)
}

/// Applies `escape()` but keeps newlines (`\n`) (for multi-line strings).
pub fn escape_multiline(s: &str) -> Cow<'_, str> {
    escape_where(s, |c| c != '\n' && needs_escape(c))
}

/// Truncates to `max_chars` characters, and adds `…` to the end if truncated.
pub fn truncate(s: &str, max_chars: usize) -> Cow<'_, str> {
    match s.char_indices().nth(max_chars) {
        Some((end, _)) => Cow::Owned(format!("{}…", &s[..end])),
        None => Cow::Borrowed(s),
    }
}

/// Whether the character needs to be escaped.
fn needs_escape(c: char) -> bool {
    c.is_control() || config::ESCAPED_CHARS.iter().any(|range| range.contains(&c))
}

/// Escapes only characters for which `target` returns true (the common part of the two `escape()`
/// functions above).
fn escape_where(s: &str, target: impl Fn(char) -> bool) -> Cow<'_, str> {
    let mut escaped = String::new();
    let mut copied_until = 0;

    for (index, c) in s.char_indices() {
        if target(c) {
            escaped.push_str(&s[copied_until..index]);
            escaped.extend(c.escape_unicode());
            copied_until = index + c.len_utf8();
        }
    }

    if copied_until == 0 {
        Cow::Borrowed(s)
    } else {
        escaped.push_str(&s[copied_until..]);
        Cow::Owned(escaped)
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use crate::report::sanitize::{escape, escape_multiline, truncate};

    /// Tests for `escape()`.
    #[test]
    fn test_escape() {
        let cases = [
            ("ureq::get", "ureq::get"), // an ordinary string does not change
            ("日本語🦀", "日本語🦀"),
            ("", ""),
            ("\x1b[31mred", r"\u{1b}[31mred"), // ESC
            ("a\rb", r"a\u{d}b"),              // CR
            ("a\nb\tc", r"a\u{a}b\u{9}c"),     // does not use the short form (\n)
            // Both ends of three ranges (escaped), and characters just outside them (not escaped)
            ("\u{200A}", "\u{200A}"),
            ("\u{200b}", r"\u{200b}"),
            ("\u{200f}", r"\u{200f}"),
            ("\u{2010}", "\u{2010}"),
            ("\u{2027}", "\u{2027}"),
            ("\u{2028}", r"\u{2028}"),
            ("\u{202e}", r"\u{202e}"),
            ("\u{202F}", "\u{202F}"),
            ("\u{2060}", r"\u{2060}"),
            ("\u{206f}", r"\u{206f}"),
            ("\u{2070}", "\u{2070}"),
            // The remaining ranges
            ("\u{61c}", r"\u{61c}"),
            ("\u{feff}", r"\u{feff}"),
            ("\u{e0041}", r"\u{e0041}"),
        ];

        for (input, want) in cases {
            assert_eq!(escape(input), want, "{input:?}");
        }
    }

    /// Tests for `truncate()`.
    #[test]
    fn test_truncate() {
        let cases = [
            ("abc", 3, "abc"), // no `…` if it fits exactly
            ("abcd", 3, "abc…"),
            ("日本語", 2, "日本…"),
            ("🦀🦀", 1, "🦀…"),
            ("", 0, ""),
        ];

        for (input, max_chars, want) in cases {
            let truncated = truncate(input, max_chars);
            assert_eq!(truncated, want, "{input:?}");
        }
    }

    /// Tests for `escape_multiline()`.
    #[test]
    fn test_escape_multiline() {
        let (input, want) = ("error: a\n b\x1b[2J", "error: a\n b\\u{1b}[2J");
        assert_eq!(escape_multiline(input), want)
    }

    /// Checks that a borrow is returned without copying if no change is needed.
    #[test]
    fn test_borrows_when_unchanged() {
        assert!(matches!(escape("abc"), Cow::Borrowed(_)));
        assert!(matches!(escape_multiline("a\nb"), Cow::Borrowed(_)));
        assert!(matches!(truncate("abc", 3), Cow::Borrowed(_)));
    }

    /// Checks that `\u{1b}` is not cut in the middle when truncating before escaping.
    #[test]
    fn test_truncate_then_escape() {
        let binding = truncate("ab\x1b\x1b", 3);
        let (input, want) = (escape(&binding), "ab\\u{1b}…");
        assert_eq!(input, want)
    }
}
