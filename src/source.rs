//! A file that has been read, and conversion from `Span` to a line and column.

use proc_macro2::LineColumn;

/// A single file that has been read.
#[derive(Debug)]
pub struct Source {
    /// Path used for output. Relative to the package root, unless the file is outside it
    /// (`BuildScript::display_path`).
    pub path: String,
    /// Contents of the file, without the leading BOM.
    pub text: String,
    /// Byte position of the start of each line (built from `text`).
    line_starts: Vec<usize>,
}

/// Location of a `finding` (both values are one-based).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Location {
    pub line: usize,
    /// Column, counted in characters.
    pub column: usize,
}

impl Source {
    /// Removes the leading BOM and builds the line table.
    pub fn new(path: String, mut text: String) -> Self {
        // Remove just one leading BOM, as rustc and syn do
        if text.starts_with('\u{feff}') {
            text.drain(..'\u{feff}'.len_utf8());
        }

        // Collect the leading 0 and the position after each \n
        let mut line_starts = vec![0];
        line_starts.extend(text.match_indices('\n').map(|(index, _)| index + 1));

        Self { path, text, line_starts }
    }

    /// Returns the location of a `finding` from `span`.
    /// - `span` must come from parsing `self.text`.
    pub fn location(&self, span: proc_macro2::Span) -> Location {
        let LineColumn { line, column } = span.start();

        // line is one-based, but column is a zero-based character count, so make it one-based
        Location { line, column: column + 1 }
    }

    /// Returns the text of the line with the given one-based line number.
    pub fn line_text(&self, line: usize) -> Option<&str> {
        let start = *self.line_starts.get(line.checked_sub(1)?)?;
        let end = self.line_starts.get(line).copied().unwrap_or(self.text.len());

        self.text[start..end].lines().next() // return it without \n
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use proc_macro2::{Span, TokenStream, TokenTree};
    use std::str::FromStr;

    fn source(text: &str) -> Source {
        Source::new("build.rs".to_owned(), text.to_owned())
    }

    /// Tokenizes `source.text` and returns the `span` of the first identifier named `name`
    /// (groups are searched too).
    pub(crate) fn span_of(source: &Source, name: &str) -> Span {
        fn find(stream: TokenStream, name: &str) -> Option<Span> {
            stream.into_iter().find_map(|tree| match tree {
                TokenTree::Ident(ident) if ident == name => Some(ident.span()),
                TokenTree::Group(group) => find(group.stream(), name),
                _ => None,
            })
        }
        let stream = TokenStream::from_str(&source.text).unwrap();
        find(stream, name).unwrap_or_else(|| panic!("`{name}` not found"))
    }

    #[test]
    fn location_and_snippet_on_later_lines() {
        let src = source("fn main() {\n    let first = 1;\n    second(first);\n}\n");

        assert_eq!(src.location(span_of(&src, "first")), Location { line: 2, column: 9 });
        assert_eq!(src.location(span_of(&src, "second")), Location { line: 3, column: 5 });
        assert_eq!(src.line_text(3), Some("    second(first);"));
    }

    #[test]
    fn column_counts_chars_not_bytes() {
        // The Japanese text is 3 characters (9 bytes). Counted in bytes, `Command` would be at
        // column 22
        let src = source("let s = \"日本語\"; Command::new();");

        assert_eq!(src.location(span_of(&src, "Command")), Location { line: 1, column: 16 });
        assert_eq!(src.line_text(1), Some("let s = \"日本語\"; Command::new();"));
    }

    #[test]
    fn multibyte_on_earlier_and_same_line() {
        // Multibyte characters on an earlier line do not affect the column, and those on the same
        // line are counted as characters
        let src = source("// 日本語のコメント\nlet s = \"🦀é\"; target();\n");

        assert_eq!(src.location(span_of(&src, "target")), Location { line: 2, column: 15 });
        assert_eq!(src.line_text(2), Some("let s = \"🦀é\"; target();"));
    }

    #[test]
    fn strips_bom_and_crlf() {
        let src = source("\u{feff}fn a() {}\r\nfn b() {}");

        assert!(!src.text.starts_with('\u{feff}'));
        // The BOM is not counted in the column
        assert_eq!(src.location(span_of(&src, "a")), Location { line: 1, column: 4 });
        assert_eq!(src.location(span_of(&src, "b")), Location { line: 2, column: 4 });
        // The snippet does not contain the BOM or \r
        assert_eq!(src.line_text(1), Some("fn a() {}"));
        assert_eq!(src.line_text(2), Some("fn b() {}"));
    }

    #[test]
    fn strips_only_one_bom() {
        let src = source("\u{feff}\u{feff}fn a() {}");
        assert_eq!(src.text, "\u{feff}fn a() {}");
    }

    /// Checks that the lines from the line table match those of `str::lines()` (including `None`
    /// when out of range).
    #[test]
    fn line_text_matches_str_lines() {
        let cases = [
            "",
            "\n",
            "a\nbc\nd",       // no newline at the end
            "a\nbc\nd\n",     // newline at the end
            "a\n\n\nb",       // consecutive empty lines
            "a\r\n\r\nb\r\n", // CRLF
            "a\r",            // a `\r` without a newline is part of the line
            "日本\n\n🦀\n",   // multibyte characters within lines and at line boundaries
        ];

        for text in cases {
            let src = source(text);
            for line in 1..=5 {
                assert_eq!(
                    src.line_text(line),
                    text.lines().nth(line - 1),
                    "{text:?}, Line: {line}"
                );
            }
        }
    }

    #[test]
    fn line_text_out_of_range_is_none() {
        let src = source("fn a() {}\n");

        assert_eq!(src.line_text(0), None);
        assert_eq!(src.line_text(2), None);
    }
}
