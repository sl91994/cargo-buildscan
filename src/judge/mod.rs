use proc_macro2::Span;

use crate::{
    config::{ModulePath, PathSuffix},
    names::{Aliases, SEPARATOR, Segments, UseEntry, UseKind, ends_with, segments, starts_with},
    source::{Location, Source},
};

/// finding の分類，出力用に "set-executable" 等の文字列へ変換する
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Rule {
    /// `std::net`，`std::os::unix::net` の使用．
    /// 既知のHTTPクレート (`reqwest`, `ureq`, `curl`, `hyper`, `attohttpc`, `minreq` 等) の使用と build-dependency
    Net,
    /// 名前が `set_mode`, `from_mode`, `set_permissions` の関数・メソッド・パス
    SetExecutable,
    /// 構文エラー，外部ファイルの `mod`，`include!` 類，監視対象モジュールからのグロブインポート，サイズ超過
    Unanalyzable,
    /// program が rustc と判定できない `Command::new`，呼び出し以外の形での出現
    Spawn,
    /// `env::temp_dir` / `env::home_dir` の使用，危険なリテラルを書き込み先に含む書き込み・削除
    FsWrite,
}

impl Rule {
    /// 出力に使うID (`"set-executable"` 等)
    pub fn id(self) -> &'static str {
        match self {
            Rule::Net => "net",
            Rule::SetExecutable => "set-executable",
            Rule::Unanalyzable => "unanalyzable",
            Rule::Spawn => "spawn",
            Rule::FsWrite => "fs-write",
        }
    }

    /// ルール違反の重大度
    pub fn severity(self) -> Severity {
        match self {
            Rule::Net => Severity::High,
            Rule::SetExecutable => Severity::High,
            Rule::Unanalyzable => Severity::High,
            Rule::Spawn => Severity::Medium,
            Rule::FsWrite => Severity::Medium,
        }
    }
}

/// 表示順にのみ使用する．`Rule` から一意に定まる (High < Medium < Low)
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    High,
    Medium,
    Low,
}

/// finding の位置と，その行のスニペット (ソースコード)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    pub location: Location,
    /// 検出した位置のソースコード
    pub snippet: String,
}

/// 単一の検出結果を表す構造体
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub rule: Rule,
    /// パッケージルートからの相対パス (区切り文字は `/`)
    pub file: String,
    /// 位置を持たない `finding` (ルートファイルのサイズ超過等) では `None`
    pub site: Option<Site>,
    /// 検出した操作と理由 (`ureq::get`，`std::fs::write (destination not under OUT_DIR)` 等)
    pub message: String,
}

impl Finding {
    /// `span` の位置にある `finding` を作る．`span` は `source` を解析したものに限る
    pub fn at(rule: Rule, source: &Source, span: Span, message: String) -> Self {
        let location = source.location(span);
        // 取得できない場合は panic を避けて，空文字列にフォールバック
        let snippet = source.line_text(location.line).unwrap_or_default().trim().to_owned();
        let site: Site = Site { location, snippet };

        Self { rule, file: source.path.to_string(), site: Some(site), message }
    }

    /// 位置を持たない `finding` を作る．(ルートファイルのサイズ超過等)
    pub fn without_location(rule: Rule, file: String, message: String) -> Self {
        Self { rule, file, site: None, message }
    }
}

/// パスの出現位置
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathPos {
    /// 関数呼び出しの関数側 (`Command::new(..)`)
    Callee,
    /// 値としての出現 (`let f = Command::new;`，`.map(PathBuf::from)`)
    Value,
    /// use 文
    Use,
    /// 型，パターン，構造体式など
    Other,
}

/// 置き換え後の候補を持つパス
#[derive(Debug)]
pub struct PathRef {
    /// 元の表記 (`env::temp_dir`)．`message` に使う
    pub display: String,
    /// `Aliases::expand` の結果
    /// `use` の別名を展開して得た，そのパスが指しうる絶対パス
    pub candidates: Vec<Segments>,
    /// セグメントの `span`
    /// - `path_ref()` (C::new): 先頭のセグメント
    /// - `path_ref()` (<C>::new): `<`
    /// - `use_ref()`: 末尾のセグメント (グロブなら `*`)
    pub span: Span,
}

impl PathRef {
    /// 関数・型: いずれかの候補の末尾が `suffix` に一致
    /// - 使用例: `spawn` / `fs_write`
    pub fn ends_with(&self, suffix: PathSuffix) -> bool {
        self.candidates.iter().any(|candidate| ends_with(candidate, suffix))
    }

    /// モジュール: いずれかの候補の先頭が `module` に一致
    /// - 使用例: `net`
    pub fn starts_with(&self, module: ModulePath) -> bool {
        self.candidates.iter().any(|candidate| starts_with(candidate, module))
    }

    /// いずれかの候補の最後のセグメントが `names` のどれか
    /// - 使用例: `set-executable`
    pub fn last_is(&self, names: &[&str]) -> bool {
        self.candidates
            .iter()
            .any(|candidate| candidate.last().is_some_and(|name| names.contains(&name.as_str())))
    }
}

/// 各ルールに渡す文脈
/// - 構文木のパスを `PathRef` に変換し，`finding` を収集する
pub struct Context<'a> {
    pub source: &'a Source,
    pub aliases: &'a Aliases,
    findings: Vec<Finding>, // 追加は report 経由のみ
}

impl Context<'_> {
    /// <型>::関数も含むパスを `PathRef` に変換する
    pub fn path_ref(&self, qself: Option<&syn::QSelf>, path: &syn::Path) -> PathRef {
        let segs = segments(path); // セグメント列にする
        // 通常のパス: qself が None のとき
        let Some(q) = qself else {
            let display = segs.join(SEPARATOR); // "::" で連結
            let candidates = self.aliases.expand(&segs); // 元のパスに加えて，先頭のセグメントを aliases で置き換えたもの
            let span = path.segments[0].ident.span(); // 先頭のセグメント

            return PathRef { display, candidates, span };
        };

        // <型>::関数: qself が Some のとき
        let rest = &segs[q.position..]; // トレイト名を除いた残り
        let mut candidates: Vec<Segments> = Vec::new();
        let ty_segs = type_path(&q.ty).map(segments);
        match &ty_segs {
            // 型がパス
            Some(ty) => {
                // <C>::new -> C::new として扱う
                let full = [ty.as_slice(), rest].concat();
                candidates.extend(self.aliases.expand(&full));
            }
            // 型がパスでない
            None => {
                // [u8] 等は名前が無く，別名を引けない
                candidates.push(rest.to_vec());
            }
        }

        // segs 全体 (Trait::f) も expand して追加
        if q.position > 0 {
            // Tr::new としても照合する
            candidates.extend(self.aliases.expand(&segs));
        }

        let ty_name = ty_segs.map(|ty| ty.join(SEPARATOR)).unwrap_or_else(|| "_".to_owned());
        let rest_name = rest.join(SEPARATOR);
        let display = if q.position > 0 {
            let trait_name = segs[..q.position].join(SEPARATOR);
            format!("<{} as {}>::{}", ty_name, trait_name, rest_name)
        } else {
            format!("<{}>::{}", ty_name, rest_name)
        };
        let span = q.lt_token.span; // < の位置

        PathRef { display, candidates, span }
    }

    /// `use` 文の1項目を `PathRef` に変換する
    pub fn use_ref(&self, entry: &UseEntry) -> PathRef {
        let display = match &entry.kind {
            UseKind::Glob => format!("{}::*", entry.path.join(SEPARATOR)), // Glob の場合は末尾に "::*" を付加する
            _ => entry.path.join(SEPARATOR),
        };
        let candidates = self.aliases.expand(&entry.path);
        let span = entry.span;

        PathRef { display, candidates, span }
    }

    /// ルールが発見した問題を `finding` として記録する
    pub fn report(&mut self, rule: Rule, span: Span, message: String) {
        let finding = Finding::at(rule, self.source, span, message);
        self.findings.push(finding);
    }
}

/// 括弧を外し，型がパスならそれを返す
/// - 例: `(Command)`  -> `Command`
fn type_path(mut ty: &syn::Type) -> Option<&syn::Path> {
    // 括弧がなくなるまで内側へ進む
    loop {
        match ty {
            syn::Type::Paren(t) => ty = &t.elem, // 括弧の内側に降りる
            syn::Type::Group(t) => ty = &t.elem, // 同上
            syn::Type::Path(t) => return Some(&t.path),
            _ => return None,
        }
    }
}

/// 各ルールが実装するフック．既定の実装は何もしない
#[allow(unused_variables)]
pub trait Check {
    /// パスの全ての出現 (呼び出しの関数側も含む)
    fn path(&self, cx: &mut Context, path: &PathRef, pos: PathPos) {}
    /// 関数側がパスの関数呼び出し
    fn call(&self, cx: &mut Context, callee: &PathRef, call: &syn::ExprCall) {}
    fn method_call(&self, cx: &mut Context, call: &syn::ExprMethodCall) {}
    fn extern_crate(&self, cx: &mut Context, item: &syn::ItemExternCrate) {}
    fn macro_call(&self, cx: &mut Context, mac: &syn::Macro) {}
}

/// ルールの一覧
const CHECKS: &[&dyn Check] = &[];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{names::flatten_use, source::tests::span_of};

    /// `Command::new` を報告するだけのルール
    struct Dummy;

    impl Check for Dummy {
        fn path(&self, cx: &mut Context, path: &PathRef, _pos: PathPos) {
            let suffix: &[&str] = &["Command", "new"];
            if path.ends_with(suffix) {
                cx.report(Rule::Spawn, path.span, path.display.clone());
            }
        }
    }

    /// 候補の一覧から `PathRef` を組み立てる
    /// 例: `["a::b"]` -> candidates が `[["a", "b"]]`
    fn path_ref_of(candidates: &[&str]) -> PathRef {
        let candidates =
            candidates.iter().map(|s| s.split("::").map(|seg| seg.to_string()).collect()).collect();
        PathRef { display: "dummy_display".to_string(), candidates, span: Span::call_site() }
    }

    /// `uses` から別名表を作り，`expr` を `path_ref()` に通して，(`display`, `candidates`) を返す
    fn path_ref_from(uses: &str, expr: &str) -> (String, Vec<String>) {
        let file = syn::parse_file(uses).unwrap();
        let aliases = Aliases::build(&file);
        let source = Source::new("build.rs".to_string(), String::new());
        let cx = Context { source: &source, aliases: &aliases, findings: Vec::new() };

        let expr_path = syn::parse_str::<syn::ExprPath>(expr).unwrap();
        let path = cx.path_ref(expr_path.qself.as_ref(), &expr_path.path);
        let candidates =
            path.candidates.iter().map(|candidate| candidate.join(SEPARATOR)).collect();

        (path.display, candidates)
    }

    /// `src` の `use` を全て `use_ref()` に通し，[(`display`, `candidates`, 列)] を順に返す
    fn use_refs_from(src: &str) -> Vec<(String, Vec<String>, usize)> {
        let mut result: Vec<(String, Vec<String>, usize)> = Vec::new();
        let file = syn::parse_file(src).unwrap();
        let aliases = Aliases::build(&file);
        let source = Source::new("build.rs".to_string(), src.to_string());
        let cx = Context { source: &source, aliases: &aliases, findings: Vec::new() };

        for item in &file.items {
            if let syn::Item::Use(item) = item {
                let flatten = flatten_use(item);
                for use_entry in flatten {
                    let path = cx.use_ref(&use_entry);
                    let candidates =
                        path.candidates.iter().map(|candidate| candidate.join(SEPARATOR)).collect();

                    result.push((path.display, candidates, source.location(path.span).column));
                }
            }
        }

        result
    }

    #[test]
    fn rule_ids_and_severities_match_readme() {
        let table = [
            (Rule::Net, "net", Severity::High),
            (Rule::SetExecutable, "set-executable", Severity::High),
            (Rule::Unanalyzable, "unanalyzable", Severity::High),
            (Rule::Spawn, "spawn", Severity::Medium),
            (Rule::FsWrite, "fs-write", Severity::Medium),
        ];

        for (rule, id, severity) in table {
            assert_eq!(rule.id(), id);
            assert_eq!(rule.severity(), severity, "{id}");
        }
    }

    #[test]
    fn severities_sort_high_first() {
        let mut severities = [Severity::Low, Severity::High, Severity::Medium];
        severities.sort();
        assert_eq!(severities, [Severity::High, Severity::Medium, Severity::Low]);
    }

    #[test]
    fn at_records_location_and_trimmed_snippet() {
        let source = Source::new(
            "src/build/mod.rs".to_owned(),
            "fn main() {\n    let url = \"日本語\"; ureq::get(url);\n}\n".to_owned(),
        );
        let span = span_of(&source, "ureq");

        let finding = Finding::at(Rule::Net, &source, span, "ureq::get".to_owned());

        assert_eq!(
            finding,
            Finding {
                rule: Rule::Net,
                file: "src/build/mod.rs".to_owned(),
                site: Some(Site {
                    location: Location { line: 2, column: 22 },
                    snippet: "let url = \"日本語\"; ureq::get(url);".to_owned(),
                }),
                message: "ureq::get".to_owned(),
            }
        );
    }

    #[test]
    fn without_location_has_no_site() {
        let finding = Finding::without_location(
            Rule::Unanalyzable,
            "build.rs".to_owned(),
            "file exceeds size limit".to_owned(),
        );

        assert_eq!(finding.file, "build.rs");
        assert_eq!(finding.site, None);
    }

    /// `PathRef` の各メソッドに対するテスト
    /// [(candidates, 引数, 期待値)]
    mod path_ref_methods {
        use super::*;
        /// `PathRef::ends_with()` に対するテスト
        #[test]
        fn test_ends_with() {
            let cases = [
                (vec!["C::new", "std::process::Command::new"], &["Command", "new"][..], true),
                (vec!["C::new", "std::fs::write"], &["Command", "new"][..], false),
                (vec![], &["Command", "new"][..], false),
                (vec![], &[][..], false),
            ];

            for (candidates, suffix, want) in cases {
                assert_eq!(path_ref_of(&candidates).ends_with(suffix), want, "{candidates:?}");
            }
        }

        /// `PathRef::starts_with()` に対するテスト
        #[test]
        fn test_starts_with() {
            let cases = [
                (vec!["TcpStream", "std::net::TcpStream"], &["std", "net"][..], true),
                (vec!["my::std::net"], &["std", "net"][..], false),
                (vec![], &[][..], false),
            ];

            for (candidates, prefix, want) in cases {
                assert_eq!(path_ref_of(&candidates).starts_with(prefix), want, "{candidates:?}");
            }
        }

        /// `PathRef::last_is()` に対するテスト
        #[test]
        fn test_last_is() {
            let cases = [
                (vec!["fs::set_permissions"], &["set_mode", "set_permissions"][..], true),
                (vec!["set_mode::x"], &["set_mode"][..], false),
                (vec!["sp", "std::fs::set_permissions"], &["set_permissions"][..], true),
                (vec![], &[][..], false),
            ];

            for (candidates, names, want) in cases {
                assert_eq!(path_ref_of(&candidates).last_is(names), want, "{candidates:?}");
            }
        }
    }

    /// `Context` の各メソッドに対するテスト
    mod context_methods {
        use super::*;

        /// `Context::path_ref()` に対するテスト
        #[test]
        fn path_ref_expands_aliases() {
            // [((uses, expr), (期待値(display, candidates)))]
            let cases = &[
                (
                    ("use std::process::Command as C;", "C::new"),
                    ("C::new", &["C::new", "std::process::Command::new"][..]),
                ),
                (
                    ("use std::env;", "env::temp_dir"),
                    ("env::temp_dir", &["env::temp_dir", "std::env::temp_dir"][..]),
                ),
                (("", "::std::fs::write"), ("std::fs::write", &["std::fs::write"][..])),
                (("", "Vec::<u8>::new"), ("Vec::new", &["Vec::new"][..])),
                (
                    ("use std::process::Command as C;", "<C>::new"),
                    ("<C>::new", &["C::new", "std::process::Command::new"][..]),
                ),
                (
                    ("use std::process::Command as C;", "<(C)>::new"),
                    ("<C>::new", &["C::new", "std::process::Command::new"][..]),
                ),
                (
                    ("use std::process::Command as C;", "<C as Tr>::new"),
                    ("<C as Tr>::new", &["C::new", "std::process::Command::new", "Tr::new"][..]),
                ),
                (("", "<T as a::b::Tr>::f"), ("<T as a::b::Tr>::f", &["T::f", "a::b::Tr::f"][..])),
                (("use std::fs::write;", "<[u8]>::write"), ("<_>::write", &["write"][..])),
                (("", "<dyn PermissionsExt>::from_mode"), ("<_>::from_mode", &["from_mode"][..])),
            ];

            for ((uses, expr), (want_display, want_candidates)) in cases {
                let (display, candidates) = path_ref_from(uses, expr);
                assert_eq!(display, *want_display, "{uses} | {expr}");
                assert_eq!(candidates, *want_candidates, "{uses} | {expr}");
            }
        }

        /// `Context::use_ref()` に対するテスト
        #[test]
        fn use_ref_expands_aliases() {
            type Want<'a> = (&'a str, &'a [&'a str], usize);

            // [(uses, 期待値の一覧)]
            let cases: &[(&str, &[Want])] = &[
                (
                    "use std::net::TcpStream;",
                    &[("std::net::TcpStream", &["std::net::TcpStream"], 15)],
                ),
                ("use std::net::*;", &[("std::net::*", &["std::net"], 15)]),
                (
                    "use std::process as p; use p::Command;",
                    &[
                        ("std::process", &["std::process"], 10),
                        ("p::Command", &["p::Command", "std::process::Command"], 31),
                    ],
                ),
            ];

            for (uses, want) in cases {
                let got = use_refs_from(uses);
                assert_eq!(got.len(), want.len(), "{uses}");
                for (got, want) in got.iter().zip(want.iter()) {
                    assert_eq!(got.0, *want.0, "{uses}");
                    assert_eq!(got.1, *want.1, "{uses}");
                    assert_eq!(got.2, want.2, "{uses}");
                }
            }
        }

        /// `Context::report()` に対するテスト
        #[test]
        fn test_report() {
            let source = Source::new(
                "build.rs".to_string(),
                "fn main() {\n ureq::get(url);\n}\n".to_string(),
            );
            let aliases = Aliases::default();
            let mut cx = Context { source: &source, aliases: &aliases, findings: Vec::new() };
            let span = span_of(&source, "ureq");
            cx.report(Rule::Net, span, "ureq::get".to_string());

            let want_finding = Finding::at(Rule::Net, &source, span, "ureq::get".to_string());

            assert_eq!(cx.findings, vec![want_finding], "report");
        }
    }

    /// `&dyn Check` 経由で正常に呼べること
    #[test]
    fn test_check_call() {
        let checks: &[&dyn Check] = &[&Dummy];
        let source = Source::new("build.rs".to_string(), String::new());
        let aliases = Aliases::default();
        let mut cx = Context { source: &source, aliases: &aliases, findings: Vec::new() };

        // finding が1件増える
        checks[0].path(&mut cx, &path_ref_of(&["Command::new"]), PathPos::Callee);
        assert_eq!(cx.findings.len(), 1, "Command::new は報告する");

        // finding が増えない
        checks[0].path(&mut cx, &path_ref_of(&["fs::write"]), PathPos::Callee);
        assert_eq!(cx.findings.len(), 1, "fs::write は報告しない");

        // finding が増えない (既定の空実装が呼ばれる)
        let item = syn::parse_str::<syn::ItemExternCrate>("extern crate ureq;").unwrap();
        checks[0].extern_crate(&mut cx, &item);
        assert_eq!(cx.findings.len(), 1, "既定の空実装が呼ばれる");
    }
}
