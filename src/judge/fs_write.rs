use proc_macro2::TokenTree;
use syn::visit::Visit;

use crate::{
    config::fs_write::{
        DANGEROUS_PREFIXES, DANGEROUS_SUBSTRINGS, OUTSIDE_DIR_FNS, WRITE_FNS, WriteFn,
    },
    judge::{Check, Context, PathPos, PathRef, Rule},
};

/// `fs-write`: ファイル書き込みを報告するルール
pub struct FsWrite;
impl Check for FsWrite {
    /// OUTSIDE_DIR_FNS: Callee / Value / Use で報告．WRITE_FNS: Value で報告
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

    /// WRITE_FNS: targets の位置の引数を `find_dangerous_literal()` で検査する
    fn call(&self, cx: &mut Context, callee: &PathRef, call: &syn::ExprCall) {
        let Some(write_fn) = write_fn(callee) else { return };
        // targets の位置の引数を順に調べ，最初に見つかった危険なリテラルを使う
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

/// 書き込み先として危険な文字列か (`"/tmp/x"` -> `true`，`"a/b.rs"` -> `false`)
fn is_dangerous(value: &str) -> bool {
    let matched_prefix = DANGEROUS_PREFIXES.iter().any(|prefix| value.starts_with(prefix));
    let matched_substring = DANGEROUS_SUBSTRINGS.iter().any(|substring| value.contains(substring));
    let is_drive = matches!(value.as_bytes(), [drive, b':', ..] if drive.is_ascii_alphabetic()); // ドライブ文字で始まるか

    matched_prefix || matched_substring || is_drive
}

/// 式に含まれる危険な文字列リテラルのうち，最初の1つを返す
/// - 例: `out.join("../x")` -> `Some("../x")`，`out.join("x")` -> `None`
fn find_dangerous_literal(expr: &syn::Expr) -> Option<String> {
    let mut collector = LitCollector { found: None };
    collector.visit_expr(expr);
    collector.found
}

/// パスが書き込み系の関数なら，その定義を返す (`fs::copy` -> `targets: &[1]`)
fn write_fn(path: &PathRef) -> Option<&'static WriteFn> {
    WRITE_FNS.iter().find(|write_fn| path.ends_with(write_fn.path))
}

/// 式の中から，最初の危険な文字列リテラルを探す visitor
struct LitCollector {
    found: Option<String>,
}

impl LitCollector {
    /// 危険なリテラルなら記録する．すでに見つかっていれば何もしない
    fn check(&mut self, lit: &syn::LitStr) {
        let is_dangerous = is_dangerous(&lit.value());
        if is_dangerous && self.found.is_none() {
            self.found = Some(lit.value());
        }
    }

    /// マクロのトークン列から文字列リテラルを拾う (括弧の中も再帰する)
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
                _ => {} // Ident と Punct は文字列を持たない
            }
        }
    }
}

impl<'ast> Visit<'ast> for LitCollector {
    /// 通常の式の中の文字列リテラル
    fn visit_lit_str(&mut self, lit: &'ast syn::LitStr) {
        self.check(lit);
    }

    /// マクロ．中身は構文木にならないため，トークン列を調べる
    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        self.scan_tokens(mac.tokens.clone());
    }
}

#[cfg(test)]
mod tests {
    use crate::{judge::run, names::Aliases, source::Source};

    use super::*;

    /// `src` を `FsWrite` だけで判定し，`[(列, message)]` を返す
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

    /// `is_dangerous()` に関するテスト
    #[test]
    fn test_is_dangerous() {
        let cases: &[(&str, bool)] = &[
            // 危険
            ("/tmp/x", true),
            (r"\\server\share", true),
            ("~/.ssh/x", true),
            (r"C:\x", true), // ドライブ文字
            ("c:x", true),   // 小文字，区切りなし
            ("../x", true),
            ("a/../b", true), // 途中の `..`
            // 安全
            ("", false),
            ("x", false),
            ("a/b.rs", false),
            ("./x", false),
            ("{}/{}", false), // `/` で始まらない
            ("x~", false),    // `~` で始まらない
            ("ab:c", false),  // ドライブ文字は1文字
            ("1:x", false),   // 英字ではない
        ];

        for (path, want) in cases {
            let is_dangerous = is_dangerous(path);
            assert_eq!(is_dangerous, *want, "{path}");
        }
    }

    /// `find_dangerous_literal()` に関するテスト
    #[test]
    fn test_find_dangerous_literal() {
        let cases: &[(&str, Option<&str>)] = &[
            // 該当
            (r#""/tmp/x""#, Some("/tmp/x")),
            (r##"r"C:\x""##, Some(r"C:\x")), // raw 文字列
            (r#"Path::new("/tmp").join("x")"#, Some("/tmp")), // レシーバ
            (r#"out.join("../x")"#, Some("../x")), // メソッドの引数
            (r#"p.unwrap_or_else(|| "/tmp/x".into())"#, Some("/tmp/x")), // クロージャ
            (r#"format!("/tmp/{}", n)"#, Some("/tmp/{}")), // マクロ
            (r#"format!("{}", f("/tmp/x"))"#, Some("/tmp/x")), // マクロの中の括弧
            (r#"f("/a", "/b")"#, Some("/a")), // 最初の1つを返す
            (r#"f("/a", "b")"#, Some("/a")), // 後の安全な値で上書きしない
            // 非該当
            ("p", None), // 変数
            (r#"out.join("x")"#, None),
            (r#"format!("{}/{}", a, b)"#, None),
            (r#"f(b"/tmp/x")"#, None), // 文字列リテラルではない
        ];

        for (src, want) in cases {
            let expr = syn::parse_str::<syn::Expr>(src).unwrap();
            assert_eq!(find_dangerous_literal(&expr).as_deref(), *want, "{src}");
        }
    }

    /// パスとファイル書き込みの該当・非該当
    #[test]
    fn reports_fs_write() {
        let cases: &[(&str, &[(usize, &str)])] = &[
            // 該当: temp_dir / home_dir
            ("fn m() { env::temp_dir(); }", &[(10, "env::temp_dir")]),
            ("fn m() { std::env::home_dir(); }", &[(10, "std::env::home_dir")]),
            ("fn m() { x.unwrap_or_else(env::temp_dir); }", &[(27, "env::temp_dir")]), // 値
            (
                "use std::env::temp_dir as t; fn m() { t(); }",
                &[(15, "use std::env::temp_dir"), (39, "t")],
            ),
            (
                r#"fn m() { fs::write(env::temp_dir().join("x"), b); }"#, // write 側は報告しない
                &[(20, "env::temp_dir")],
            ),
            // 該当: 書き込み先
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
                r#"fn m() { fs::copy(src, "../../x"); }"#, // 第2引数
                &[(10, r#"fs::copy ("../../x" is outside OUT_DIR)"#)],
            ),
            (
                r#"fn m() { fs::rename("/x", b); }"#, // 第1引数
                &[(10, r#"fs::rename ("/x" is outside OUT_DIR)"#)],
            ),
            (
                r#"fn m() { fs::rename(a, "/x"); }"#, // 第2引数
                &[(10, r#"fs::rename ("/x" is outside OUT_DIR)"#)],
            ),
            (
                r#"fn m() { fs::rename("/a", "/b"); }"#, // 両方でも1件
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
                r#"use std::fs::write as w; fn m() { w("/x", b); }"#, // 別名．use は報告しない
                &[(35, r#"w ("/x" is outside OUT_DIR)"#)],
            ),
            (
                r#"use fs_err as fs; fn m() { fs::write("/x", b); }"#, // 元の表記だけが一致する
                &[(28, r#"fs::write ("/x" is outside OUT_DIR)"#)],
            ),
            // 該当: 値としての出現
            ("fn m() { let w = fs::write; }", &[(18, "fs::write (used as a value)")]),
            // 過検出: OUT_DIR との連結でも，`/` で始まるリテラルは報告する
            (
                r#"fn m() { fs::write(out + "/x.rs", b); }"#,
                &[(10, r#"fs::write ("/x.rs" is outside OUT_DIR)"#)],
            ),
            // 非該当
            (r#"fn m() { fs::write(out.join("x"), b); }"#, &[]),
            ("fn m() { fs::write(p, b); }", &[]), // 変数
            (r#"fn m() { fs::write(p, "/content"); }"#, &[]), // 内容は見ない
            (r#"fn m() { fs::copy("/src", out.join("x")); }"#, &[]), // コピー元は見ない
            (r#"fn m() { fs::read("/etc/hosts"); }"#, &[]), // 読み取り
            ("fn m() { fs::copy(a); }", &[]),     // 引数が足りない
            ("use std::fs::{self, write}; use std::fs::File; fn f(x: File) {}", &[]), // use と型
            ("fn m() { env::current_dir(); my::temp_dir(); }", &[]), // 別の関数
            (r#"fn m() { io::copy(a, "/x"); }"#, &[]), // 名前の末尾だけが同じ別の関数
            // 既知の限界: 相対パスは OUT_DIR の外 (パッケージのソース内) でも報告しない
            (r#"fn m() { fs::write("src/generated.rs", b); }"#, &[]),
        ];

        for (src, want) in cases {
            // fs_write_findings(src) の結果を [(列, message)] の形で want と比較する
            let findings = fs_write_findings(src);
            let got: Vec<(usize, &str)> =
                findings.iter().map(|(column, message)| (*column, message.as_str())).collect();
            assert_eq!(got, *want, "{src}");
        }
    }
}
