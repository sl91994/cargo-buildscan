//! The `fs-write` rule. The watched names and the dangerous literals are in `config::fs_write`.

use proc_macro2::TokenTree;
use syn::visit::Visit;

use crate::{
    config::fs_write::{
        DANGEROUS_PREFIXES, DANGEROUS_SUBSTRINGS, OUTSIDE_DIR_FNS, WRITE_FNS, WriteFn,
    },
    judge::{Check, Context, PathPos, PathRef, Rule},
};

/// `fs-write`: rule that reports writing, removing, or renaming that appears to be outside
/// `OUT_DIR`, and use of `env::temp_dir` / `env::home_dir`.
pub struct FsWrite;
impl Check for FsWrite {
    /// Reports `OUTSIDE_DIR_FNS` at every position, and `WRITE_FNS` only at `PathPos::Value`.
    fn path(&self, cx: &mut Context, path: &PathRef, pos: PathPos) {
        if path.ends_with_any(OUTSIDE_DIR_FNS) {
            let message = match pos {
                PathPos::Use => format!("use {}", path.display),
                _ => path.display.clone(),
            };
            cx.report(Rule::FsWrite, path.span, message);
        }

        if pos == PathPos::Value && write_fn(path).is_some() {
            let message = format!("{} (used as a value)", path.display);
            cx.report(Rule::FsWrite, path.span, message);
        }
    }

    /// WRITE_FNS: checks the arguments at the positions in targets with `find_dangerous_literal()`.
    fn call(&self, cx: &mut Context, callee: &PathRef, call: &syn::ExprCall) {
        let Some(write_fn) = write_fn(callee) else { return };
        // Check the arguments at the positions in targets in order, and use the first dangerous
        // literal
        let literal = write_fn
            .targets
            .iter()
            .filter_map(|&index| call.args.get(index))
            .find_map(find_dangerous_literal);

        if let Some(literal) = literal {
            let message = format!("{} ({literal:?} is outside OUT_DIR)", callee.display);
            cx.report(Rule::FsWrite, callee.span, message);
        }
    }
}

/// Whether a string is dangerous as a write destination (`"/tmp/x"` -> `true`, `"a/b.rs"` ->
/// `false`).
fn is_dangerous(value: &str) -> bool {
    let matched_prefix = DANGEROUS_PREFIXES.iter().any(|prefix| value.starts_with(prefix));
    let matched_substring = DANGEROUS_SUBSTRINGS.iter().any(|substring| value.contains(substring));
    let is_drive = matches!(value.as_bytes(), [drive, b':', ..] if drive.is_ascii_alphabetic()); // starts with a drive letter

    matched_prefix || matched_substring || is_drive
}

/// Returns the first dangerous string literal in an expression.
/// - Example: `out.join("../x")` -> `Some("../x")`, `out.join("x")` -> `None`
fn find_dangerous_literal(expr: &syn::Expr) -> Option<String> {
    let mut collector = LitCollector { found: None };
    collector.visit_expr(expr);
    collector.found
}

/// Returns the definition if the path is a write function (`fs::copy` -> `targets: &[1]`).
fn write_fn(path: &PathRef) -> Option<&'static WriteFn> {
    WRITE_FNS.iter().find(|write_fn| path.ends_with(write_fn.path))
}

/// Visitor that looks for the first dangerous string literal in an expression.
struct LitCollector {
    found: Option<String>,
}

impl LitCollector {
    /// Records the literal if it is dangerous. Does nothing if one has already been found.
    fn check(&mut self, lit: &syn::LitStr) {
        let is_dangerous = is_dangerous(&lit.value());
        if is_dangerous && self.found.is_none() {
            self.found = Some(lit.value());
        }
    }

    /// Collects string literals from the token stream of a macro (recurses into brackets too).
    fn scan_tokens(&mut self, tokens: proc_macro2::TokenStream) {
        for token in tokens.into_iter() {
            match token {
                TokenTree::Group(group) => {
                    self.scan_tokens(group.stream());
                }
                TokenTree::Literal(literal) => {
                    if let syn::Lit::Str(lit) = syn::Lit::new(literal) {
                        self.check(&lit);
                    }
                }
                _ => {} // Ident and Punct do not hold strings
            }
        }
    }
}

impl<'ast> Visit<'ast> for LitCollector {
    /// String literals in ordinary expressions.
    fn visit_lit_str(&mut self, lit: &'ast syn::LitStr) {
        self.check(lit);
    }

    /// Macros. Their contents do not become a syntax tree, so the token stream is checked.
    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        self.scan_tokens(mac.tokens.clone());
    }
}

#[cfg(test)]
mod tests {
    use crate::{judge::run, names::Aliases, source::Source};

    use super::*;

    /// Judges `src` with `FsWrite` only, and returns `[(column, message)]`.
    fn fs_write_findings(src: &str) -> Vec<(usize, String)> {
        let mut result: Vec<(usize, String)> = Vec::new();
        let file = syn::parse_file(src).unwrap();
        let aliases = Aliases::build(&file);
        let source = Source::new("build.rs".to_string(), src.to_string());
        let checks: &[&dyn Check] = &[&FsWrite];

        let findings = run(&file, &source, &aliases, checks);

        for finding in findings {
            assert_eq!(finding.rule, Rule::FsWrite, "{src}");
            let column = finding.site.unwrap().location.column;
            let message = finding.message;
            result.push((column, message));
        }

        result
    }

    /// Tests for `is_dangerous()`.
    #[test]
    fn test_is_dangerous() {
        let cases: &[(&str, bool)] = &[
            // Dangerous
            ("/tmp/x", true),
            (r"\\server\share", true),
            ("~/.ssh/x", true),
            (r"C:\x", true), // drive letter
            ("c:x", true),   // lowercase, no separator
            ("../x", true),
            ("a/../b", true), // `..` in the middle
            // Safe
            ("", false),
            ("x", false),
            ("a/b.rs", false),
            ("./x", false),
            ("{}/{}", false), // does not start with `/`
            ("x~", false),    // does not start with `~`
            ("ab:c", false),  // a drive letter is 1 character
            ("1:x", false),   // not a letter
        ];

        for (path, want) in cases {
            let is_dangerous = is_dangerous(path);
            assert_eq!(is_dangerous, *want, "{path}");
        }
    }

    /// Tests for `find_dangerous_literal()`.
    #[test]
    fn test_find_dangerous_literal() {
        let cases: &[(&str, Option<&str>)] = &[
            // Found
            (r#""/tmp/x""#, Some("/tmp/x")),
            (r##"r"C:\x""##, Some(r"C:\x")), // raw string
            (r#"Path::new("/tmp").join("x")"#, Some("/tmp")), // receiver
            (r#"out.join("../x")"#, Some("../x")), // argument of a method
            (r#"p.unwrap_or_else(|| "/tmp/x".into())"#, Some("/tmp/x")), // closure
            (r#"format!("/tmp/{}", n)"#, Some("/tmp/{}")), // macro
            (r#"format!("{}", f("/tmp/x"))"#, Some("/tmp/x")), // brackets inside a macro
            (r#"f("/a", "/b")"#, Some("/a")), // returns the first one
            (r#"f("/a", "b")"#, Some("/a")), // not overwritten by a later safe value
            // Not found
            ("p", None), // variable
            (r#"out.join("x")"#, None),
            (r#"format!("{}/{}", a, b)"#, None),
            (r#"f(b"/tmp/x")"#, None), // not a string literal
        ];

        for (src, want) in cases {
            let expr = syn::parse_str::<syn::Expr>(src).unwrap();
            assert_eq!(find_dangerous_literal(&expr).as_deref(), *want, "{src}");
        }
    }

    /// Paths and file writes that are reported and not reported.
    #[test]
    fn reports_fs_write() {
        let cases: &[(&str, &[(usize, &str)])] = &[
            // Reported: temp_dir / home_dir
            ("fn m() { env::temp_dir(); }", &[(10, "env::temp_dir")]),
            ("fn m() { std::env::home_dir(); }", &[(10, "std::env::home_dir")]),
            ("fn m() { x.unwrap_or_else(env::temp_dir); }", &[(27, "env::temp_dir")]), // value
            (
                "use std::env::temp_dir as t; fn m() { t(); }",
                &[(15, "use std::env::temp_dir"), (39, "t")],
            ),
            (
                r#"fn m() { fs::write(env::temp_dir().join("x"), b); }"#, // the write itself is not reported
                &[(20, "env::temp_dir")],
            ),
            // Reported: write destinations
            (
                r#"fn m() { fs::write("/tmp/x", b); }"#,
                &[(10, r#"fs::write ("/tmp/x" is outside OUT_DIR)"#)],
            ),
            (
                r#"fn m() { File::create(format!("/tmp/{}", n)); }"#,
                &[(10, r#"File::create ("/tmp/{}" is outside OUT_DIR)"#)],
            ),
            (
                r#"fn m() { File::create_new("/x"); }"#,
                &[(10, r#"File::create_new ("/x" is outside OUT_DIR)"#)],
            ),
            (
                r#"fn m() { fs::copy(src, "../../x"); }"#, // second argument
                &[(10, r#"fs::copy ("../../x" is outside OUT_DIR)"#)],
            ),
            (
                r#"fn m() { fs::rename("/x", b); }"#, // first argument
                &[(10, r#"fs::rename ("/x" is outside OUT_DIR)"#)],
            ),
            (
                r#"fn m() { fs::rename(a, "/x"); }"#, // second argument
                &[(10, r#"fs::rename ("/x" is outside OUT_DIR)"#)],
            ),
            (
                r#"fn m() { fs::rename("/a", "/b"); }"#, // 1 finding even with both
                &[(10, r#"fs::rename ("/a" is outside OUT_DIR)"#)],
            ),
            (
                r#"fn m() { fs::create_dir("/x"); fs::create_dir_all("/x"); }"#,
                &[
                    (10, r#"fs::create_dir ("/x" is outside OUT_DIR)"#),
                    (32, r#"fs::create_dir_all ("/x" is outside OUT_DIR)"#),
                ],
            ),
            (
                r#"fn m() { fs::remove_file("/x"); fs::remove_dir("/x"); fs::remove_dir_all("/x"); }"#,
                &[
                    (10, r#"fs::remove_file ("/x" is outside OUT_DIR)"#),
                    (33, r#"fs::remove_dir ("/x" is outside OUT_DIR)"#),
                    (55, r#"fs::remove_dir_all ("/x" is outside OUT_DIR)"#),
                ],
            ),
            (
                r#"use std::fs::write as w; fn m() { w("/x", b); }"#, // alias; the use is not reported
                &[(35, r#"w ("/x" is outside OUT_DIR)"#)],
            ),
            (
                r#"use fs_err as fs; fn m() { fs::write("/x", b); }"#, // only the original notation matches
                &[(28, r#"fs::write ("/x" is outside OUT_DIR)"#)],
            ),
            // Reported: appears as a value
            ("fn m() { let w = fs::write; }", &[(18, "fs::write (used as a value)")]),
            // False positive: a literal that starts with `/` is reported even when concatenated to
            // OUT_DIR
            (
                r#"fn m() { fs::write(out + "/x.rs", b); }"#,
                &[(10, r#"fs::write ("/x.rs" is outside OUT_DIR)"#)],
            ),
            // Not reported
            (r#"fn m() { fs::write(out.join("x"), b); }"#, &[]),
            ("fn m() { fs::write(p, b); }", &[]), // variable
            (r#"fn m() { fs::write(p, "/content"); }"#, &[]), // the contents are not checked
            (r#"fn m() { fs::copy("/src", out.join("x")); }"#, &[]), // the source is not checked
            (r#"fn m() { fs::read("/etc/hosts"); }"#, &[]), // reading
            ("fn m() { fs::copy(a); }", &[]),     // too few arguments
            ("use std::fs::{self, write}; use std::fs::File; fn f(x: File) {}", &[]), // use and type
            ("fn m() { env::current_dir(); my::temp_dir(); }", &[]), // different functions
            (r#"fn m() { io::copy(a, "/x"); }"#, &[]), // a different function with the same last name
            // Known limitation: relative paths are not reported even outside OUT_DIR (in the
            // package source)
            (r#"fn m() { fs::write("src/generated.rs", b); }"#, &[]),
        ];

        for (src, want) in cases {
            // Compare the result of fs_write_findings(src) with want in the form [(column,
            // message)]
            let findings = fs_write_findings(src);
            let got: Vec<(usize, &str)> =
                findings.iter().map(|(column, message)| (*column, message.as_str())).collect();
            assert_eq!(got, *want, "{src}");
        }
    }
}
