pub mod fs_write;
pub mod net;
pub mod set_executable;
pub mod spawn;

use proc_macro2::Span;
use syn::visit::Visit;

use crate::{
    config::{self, ModulePath, PathSuffix},
    names::{
        Aliases, SEPARATOR, Segments, UseEntry, UseKind, ends_with, flatten_use, segments,
        starts_with,
    },
    report::sanitize::truncate,
    source::{Location, Source},
};

/// ルールの一覧
const CHECKS: &[&dyn Check] =
    &[&net::Net, &set_executable::SetExecutable, &spawn::Spawn, &fs_write::FsWrite];

/// `finding` の分類，出力用に "set-executable" 等の文字列へ変換する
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

impl Severity {
    /// 出力に使う表記 (`"HIGH"` 等)
    pub fn label(self) -> &'static str {
        match self {
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
        }
    }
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
        let snippet = source.line_text(location.line).unwrap_or_default().trim();
        let truncated = truncate(snippet, config::MAX_SNIPPET_CHARS).into_owned();
        let site: Site = Site { location, snippet: truncated };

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

    /// 関数・型: いずれかの候補の末尾が `suffixes` のどれかに一致
    pub fn ends_with_any(&self, suffixes: &[PathSuffix]) -> bool {
        suffixes.iter().any(|suffix| self.ends_with(suffix))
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

/// 構文木を巡回し発見したものを `PathRef` に変換して，各ルールのフックに通知する
struct Visitor<'a> {
    /// `PathRef` への変換と，`finding` の収集
    cx: Context<'a>,
    /// 通知先のルール
    checks: &'a [&'a dyn Check],
}

impl Visitor<'_> {
    /// 全てのルールの `path()` フックを呼ぶ
    fn emit_path(&mut self, path: &PathRef, pos: PathPos) {
        for check in self.checks {
            check.path(&mut self.cx, path, pos);
        }
    }

    /// 報告済みパスの内側 (`qself` の型とジェネリクス引数) だけを走査する
    fn walk_inner(&mut self, expr: &syn::ExprPath) {
        if let Some(q) = &expr.qself {
            self.visit_qself(q);
        };

        syn::visit::visit_path(self, &expr.path);
    }
}

impl<'ast> Visit<'ast> for Visitor<'_> {
    /// 関数呼び出しの関数側を `Callee` として通知し，その内側と引数を走査する
    ///
    /// 既定の走査に任せると，関数側が `Value` としても届くため，自分で分けて走査する．
    /// 関数側がパスでないもの (`(f)(x)` など) は，既定の走査に任せる
    /// - 例: `Command::new(x)` -> `Command::new` (`Callee`)，`x` (`Value`)
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        // 関数側がパスでなければ，既定の走査に任せる
        let syn::Expr::Path(func) = &*call.func else {
            syn::visit::visit_expr_call(self, call);
            return;
        };

        let path_ref = self.cx.path_ref(func.qself.as_ref(), &func.path);
        self.emit_path(&path_ref, PathPos::Callee);

        for check in self.checks {
            // 各ルールの `call()` フックを呼ぶ
            check.call(&mut self.cx, &path_ref, call);
        }

        self.walk_inner(func);

        for arg in &call.args {
            self.visit_expr(arg);
        }
    }

    /// 値として現れたパスを `Value` として通知し，その内側を走査する
    /// - 例: `let f = Command::new;` -> `Command::new` (`Value`)
    fn visit_expr_path(&mut self, expr: &'ast syn::ExprPath) {
        let path_ref = self.cx.path_ref(expr.qself.as_ref(), &expr.path);
        self.emit_path(&path_ref, PathPos::Value);
        self.walk_inner(expr);
    }

    /// 型や構造体式などのパスを `Other` として通知し，ジェネリクス引数を走査する
    /// - 例: `Vec<Command>` -> `Vec` (`Other`)，`Command` (`Other`)
    fn visit_path(&mut self, path: &'ast syn::Path) {
        let path_ref = self.cx.path_ref(None, path);
        self.emit_path(&path_ref, PathPos::Other);
        syn::visit::visit_path(self, path);
    }

    /// `use` 文を1項目ずつに分け，`Use` として通知する
    /// - 例: `use std::{fs, net::*};` -> `std::fs` (`Use`)，`std::net::*` (`Use`)
    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        let use_entries = flatten_use(item);
        for entry in use_entries {
            let path_ref = self.cx.use_ref(&entry);
            self.emit_path(&path_ref, PathPos::Use);
        }
    }

    /// `extern crate` を各ルールに通知する．`syn::Path` を持たないため，`path()` フックには届かない
    /// - 例: `extern crate ureq as u;` -> `extern_crate()` フックに `item`
    fn visit_item_extern_crate(&mut self, item: &'ast syn::ItemExternCrate) {
        for check in self.checks {
            check.extern_crate(&mut self.cx, item);
        }
    }

    /// メソッド呼び出しを各ルールに通知し，レシーバと引数を走査する
    /// - 例: `perms.set_mode(0o755)` -> `method_call()` フックに `call`
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        for check in self.checks {
            check.method_call(&mut self.cx, call);
        }
        syn::visit::visit_expr_method_call(self, call);
    }

    /// マクロ呼び出しを各ルールに通知する．マクロ名と中身は走査しない
    /// - 例: `println!("{:?}", Command::new("sh"))` -> `macro_call()` フックに `mac` のみ
    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        for check in self.checks {
            check.macro_call(&mut self.cx, mac);
        }
    }

    /// 属性は操作ではないため，何もしない (既定の走査では `cfg` などが `Other` として届く)
    /// - 例: `#[cfg(unix)]` -> 通知なし
    fn visit_attribute(&mut self, _attr: &'ast syn::Attribute) {}
}

/// `checks` のルールで `file` を巡回し，発見した `finding` を返す
fn run(
    file: &syn::File,
    source: &Source,
    aliases: &Aliases,
    checks: &[&dyn Check],
) -> Vec<Finding> {
    let cx = Context { source, aliases, findings: Vec::new() };
    let mut visitor = Visitor { cx, checks };
    visitor.visit_file(file); // 巡回開始
    visitor.cx.findings
}

/// 全てのルール (`CHECKS`) で build script を判定する
/// - 例: `fn main() {}` -> `[]`
pub fn judge(file: &syn::File, source: &Source, aliases: &Aliases) -> Vec<Finding> {
    run(file, source, aliases, CHECKS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{names::flatten_use, source::tests::span_of};
    use std::cell::RefCell;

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

    /// 届いた通知を順に記録するルール
    #[derive(Default)]
    struct Recorder(RefCell<Vec<String>>);

    impl Check for Recorder {
        fn path(&self, _cx: &mut Context, path: &PathRef, pos: PathPos) {
            self.0.borrow_mut().push(format!("{} {:?}", path.display, pos));
        }

        fn call(&self, _cx: &mut Context, callee: &PathRef, _call: &syn::ExprCall) {
            self.0.borrow_mut().push(format!("call {}", callee.display));
        }

        fn method_call(&self, _cx: &mut Context, call: &syn::ExprMethodCall) {
            self.0.borrow_mut().push(format!("method {}", call.method));
        }

        fn extern_crate(&self, _cx: &mut Context, item: &syn::ItemExternCrate) {
            self.0.borrow_mut().push(format!("extern {}", item.ident));
        }

        fn macro_call(&self, _cx: &mut Context, mac: &syn::Macro) {
            self.0.borrow_mut().push(format!("macro {}", segments(&mac.path).join(SEPARATOR)));
        }
    }

    /// `src` を巡回し，届いた通知を順に返す
    /// - 例: `fn f(c: Command) {}` -> `["Command Other"]`
    fn record(src: &str) -> Vec<String> {
        let file = syn::parse_file(src).unwrap();
        let aliases = Aliases::build(&file);
        let source = Source::new("build.rs".to_string(), String::new());
        let recorder = Recorder::default();
        let _ = run(&file, &source, &aliases, &[&recorder]);
        recorder.0.into_inner()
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

    /// スニペットは前後の空白を除いてから，`MAX_SNIPPET_CHARS` 文字に切り詰める
    /// - 行全体を複製すると，1行に大量の `finding` がある入力でメモリを使い切るため
    #[test]
    fn at_truncates_long_snippet() {
        let max = config::MAX_SNIPPET_CHARS;

        // (行の内容，位置を求める識別子，期待するスニペット)
        let cases = [
            // 上限ちょうど．行頭の空白は文字数に含めない
            (format!("    {}", "a".repeat(max)), "a".repeat(max), "a".repeat(max)),
            (
                format!("    {}", "a".repeat(max + 1)),
                "a".repeat(max + 1),
                format!("{}…", "a".repeat(max)),
            ),
            // バイト数ではなく文字数で数える
            ("あ".repeat(max), "あ".repeat(max), "あ".repeat(max)),
            // 切り詰めた範囲より後ろにある `finding` でも，行の先頭から切り出す
            (
                format!("{}target", "b;".repeat(max)),
                "target".to_owned(),
                format!("{}…", "b;".repeat(max / 2)),
            ),
        ];

        for (i, (text, name, want)) in cases.into_iter().enumerate() {
            let source = Source::new("build.rs".to_owned(), text);
            let finding = Finding::at(Rule::Net, &source, span_of(&source, &name), String::new());
            assert_eq!(finding.site.unwrap().snippet, want, "case {i}");
        }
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

    /// 構文ごとに，届く通知の種類と順番を確認する
    #[test]
    fn visitor_notifies_checks() {
        // [(src, 期待値)]
        let cases: [(&str, &[&str]); 11] = [
            ("fn main() {}", &[]),
            ("fn f(c: Command) {}", &["Command Other"]),
            (
                "fn m() { foo(Command::new(x)); }",
                &["foo Callee", "call foo", "Command::new Callee", "call Command::new", "x Value"],
            ),
            ("fn m() { let f = Command::new; }", &["Command::new Value"]),
            (
                "fn m() { <Command>::new(x); }",
                &["<Command>::new Callee", "call <Command>::new", "Command Other", "x Value"],
            ),
            (
                "fn m() { Vec::<std::net::TcpStream>::new(); }",
                &["Vec::new Callee", "call Vec::new", "std::net::TcpStream Other"],
            ),
            ("use std::{fs, net::*};", &["std::fs Use", "std::net::* Use"]),
            ("extern crate ureq as u;", &["extern ureq"]),
            (
                "fn m() { Command::new(x).arg(y).spawn(); }",
                &[
                    "method spawn",
                    "method arg",
                    "Command::new Callee",
                    "call Command::new",
                    "x Value",
                    "y Value",
                ],
            ),
            (r#"fn m() { println!("{:?}", Command::new("sh")); }"#, &["macro println"]),
            ("#[cfg(unix)] fn m() {}", &[]),
        ];

        for (src, want) in cases {
            assert_eq!(record(src), want, "{src}");
        }
    }

    /// ルールが報告した `finding` を `run()` が返す
    #[test]
    fn run_returns_reported_findings() {
        // (src, 期待値(件数))
        let (src, want_message, want_count) = ("fn m() { Command::new(x); }", "Command::new", 1);
        let file = syn::parse_file(src).unwrap();
        let aliases = Aliases::build(&file);
        let source = Source::new("build.rs".to_string(), src.to_string());
        let checks: &[&dyn Check] = &[&Dummy];

        let findings = run(&file, &source, &aliases, checks);

        assert_eq!(findings.len(), want_count);
        assert_eq!(findings[0].message, want_message);
        assert_eq!(findings[0].site.as_ref().unwrap().snippet, src);
    }

    /// 空の build script では `finding` が0件になる
    #[test]
    fn judge_empty_build_script() {
        // (src, 期待値(件数))
        let (src, want_count) = ("fn main() {}", 0);
        let file = syn::parse_file(src).unwrap();
        let aliases = Aliases::build(&file);
        let source = Source::new("build.rs".to_string(), src.to_string());
        let findings = judge(&file, &source, &aliases);

        assert_eq!(findings.len(), want_count);
    }
}
