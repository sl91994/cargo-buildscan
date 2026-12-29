use std::borrow::Cow;

use crate::config;

/// 制御文字などを `\u{1b}` の形にエスケープする．該当がなければ借用を返す
pub fn escape(s: &str) -> Cow<'_, str> {
    escape_where(s, needs_escape)
}

/// 改行 (`\n`) だけを残して `escape()` する (複数行の文字列用)
pub fn escape_multiline(s: &str) -> Cow<'_, str> {
    escape_where(s, |c| c != '\n' && needs_escape(c))
}

/// 文字数で `max_chars` に切り詰め，切り詰めたら末尾に `…` を付ける
pub fn truncate(s: &str, max_chars: usize) -> Cow<'_, str> {
    match s.char_indices().nth(max_chars) {
        Some((end, _)) => Cow::Owned(format!("{}…", &s[..end])),
        None => Cow::Borrowed(s),
    }
}

/// エスケープが必要な文字か
fn needs_escape(c: char) -> bool {
    c.is_control() || config::ESCAPED_CHARS.iter().any(|range| range.contains(&c))
}

/// `target` が true を返す文字だけをエスケープする (上の 2 つの `escape()` の共通部分)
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

    /// `escape()` に関するテスト
    #[test]
    fn test_escape() {
        let cases = [
            ("ureq::get", "ureq::get"), // 普通の文字列は変化しない
            ("日本語🦀", "日本語🦀"),
            ("", ""),
            ("\x1b[31mred", r"\u{1b}[31mred"), // ESC
            ("a\rb", r"a\u{d}b"),              // CR
            ("a\nb\tc", r"a\u{a}b\u{9}c"),     // 短い形 (\n) を使わない
            ("\u{200A}", "\u{200A}"),
            ("\u{200b}", r"\u{200b}"),
            ("\u{200f}", r"\u{200f}"),
            ("\u{2010}", "\u{2010}"), // 範囲の両端
            ("\u{2027}", "\u{2027}"),
            ("\u{2028}", r"\u{2028}"),
            ("\u{202e}", r"\u{202e}"),
            ("\u{202F}", "\u{202F}"), // 範囲の両端
            ("\u{2060}", r"\u{2060}"),
            ("\u{206f}", r"\u{206f}"),
            ("\u{2070}", "\u{2070}"), // 範囲の両端
            ("\u{61c}", r"\u{61c}"),
            ("\u{feff}", r"\u{feff}"),
            ("\u{e0041}", r"\u{e0041}"), // 残りの範囲
        ];

        for (input, want) in cases {
            assert_eq!(escape(input), want, "{input:?}");
        }
    }

    /// `truncate()` に関するテスト
    #[test]
    fn test_truncate() {
        let cases = [
            ("abc", 3, "abc"), // ちょうどなら `…` 無し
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

    /// `escape_multiline()` に関するテスト
    #[test]
    fn test_escape_multiline() {
        let (input, want) = ("error: a\n b\x1b[2J", "error: a\n b\\u{1b}[2J");
        assert_eq!(escape_multiline(input), want)
    }

    /// 変更が不要なら，コピーせずに借用を返すこと
    #[test]
    fn test_borrows_when_unchanged() {
        assert!(matches!(escape("abc"), Cow::Borrowed(_)));
        assert!(matches!(escape_multiline("a\nb"), Cow::Borrowed(_)));
        assert!(matches!(truncate("abc", 3), Cow::Borrowed(_)));
    }

    /// 切り詰めてからエスケープすれば，`\u{1b}` の途中で切れないこと
    #[test]
    fn test_truncate_then_escape() {
        let binding = truncate("ab\x1b\x1b", 3);
        let (input, want) = (escape(&binding), "ab\\u{1b}…");
        assert_eq!(input, want)
    }
}
