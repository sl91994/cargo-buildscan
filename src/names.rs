use std::collections::HashMap;

use syn::{UseTree, ext::IdentExt};

use crate::{
    config::unanalyzable::{GLOB_FORBIDDEN_MODULES, GLOB_FORBIDDEN_PREFIXES, INCLUDE_MACROS},
    judge::{Finding, Rule},
    source::Source,
};

/// パスの区切り文字
pub const SEPARATOR: &str = "::";
/// パスのセグメント列 (識別子のみ．ジェネリクス引数，先頭の `::`，`r#` は除く)
pub type Segments = Vec<String>;

/// 連鎖の解決で，1回に作るパスの数の上限
const MAX_CHAINED_PATHS: usize = 16 * 1024;
/// 連鎖した別名をたどる回数の上限
const MAX_CHAIN_ROUNDS: usize = 4;
/// 1つの名前に対して保持する候補数の上限 (循環した別名による候補数の爆発を防ぐ)
const MAX_CANDIDATES: usize = 64;

/// `syn::Path` をセグメント列にする (例: `std::string::String` -> `vec!["std", "string", "String"]`)
///
/// - 先頭の `::` は除く
pub fn segments(path: &syn::Path) -> Segments {
    path.segments.iter().map(|s| ident_name(&s.ident)).collect::<Segments>()
}

/// 識別子を照合用の文字列にする．`r#fs` と `fs` は同じ名前を指すため，`r#` を除く
pub(crate) fn ident_name(ident: &syn::Ident) -> String {
    ident.unraw().to_string()
}

/// `path` の先頭が `prefix` に一致するか照合する (セグメント単位)
pub(crate) fn starts_with(path: &[String], prefix: &[&str]) -> bool {
    // path の先頭から prefix と同じ長さで切り出す
    let head = path.get(..prefix.len());
    // prefix と先頭比較する
    head.is_some_and(|h| h == prefix)
}

/// `path` の末尾が `suffix` に一致するか照合する (セグメント単位)
pub(crate) fn ends_with(path: &[String], suffix: &[&str]) -> bool {
    // suffix の方が長い場合は末尾一致が起き得ないため false を返す
    let Some(start) = path.len().checked_sub(suffix.len()) else { return false };
    // start から末尾までを切り出し，suffix と比較する
    path.get(start..).is_some_and(|tail| tail == suffix)
}

/// 名前 -> 完全パスの表 (例: `String` -> `std::string::String`)
#[derive(Debug, Default)]
pub struct Aliases {
    /// 名前から対応する完全パス候補への対応表
    map: HashMap<String, Vec<Segments>>,
    /// 候補数か連鎖の回数の上限により，登録しきれなかった候補があるか
    truncated: bool,
}

impl Aliases {
    /// ファイル全体 (関数内，インライン mod 内を含む) の `use` / `extern crate` から表を作る
    pub fn build(file: &syn::File) -> Self {
        let items = collect(file);
        let mut aliases = Self::default();

        for item in &items.uses {
            for UseEntry { path, kind, .. } in flatten_use(item) {
                match kind {
                    UseKind::Name => {
                        // キーをセグメントの末尾要素，値を path 全体として登録
                        if let Some(name) = path.last().cloned() {
                            aliases.insert(name, path);
                        }
                    }
                    UseKind::Rename(r) => {
                        // (as _) は無視
                        if r != "_" {
                            aliases.insert(r, path);
                        }
                    }
                    UseKind::Glob => {
                        // Glob ではどの名前が持ち込まれるか不明であり，キーを決定できないため登録しない
                    }
                }
            }
        }

        for item in &items.externs {
            if item.ident == "self" {
                continue;
            }

            if let Some((_, r)) = &item.rename
                && r != "_"
            {
                aliases.insert(ident_name(r), vec![ident_name(&item.ident)]);
            }
        }

        // 別名連鎖の解決を行う
        aliases.resolve_chains();

        aliases
    }

    /// 先頭のセグメントを表で置き換えた候補を全て返す．元のパスも候補に含める
    pub fn expand(&self, path: &[String]) -> Vec<Segments> {
        let mut out = vec![path.to_vec()];
        let Some((head, rest)) = path.split_first() else { return out };
        if let Some(cands) = self.map.get(head) {
            for cand in cands {
                out.push(cand.iter().chain(rest).cloned().collect())
            }
        }
        out
    }

    /// 上限により，照合しきれない名前があるか．`true` なら見落としがあり得る
    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// 別名の値がさらに別名で始まる連鎖の解決
    /// 例: `use std::process as p; use p::Command;`
    fn resolve_chains(&mut self) {
        for _ in 0..MAX_CHAIN_ROUNDS {
            let mut changed = false;

            let chained_paths = self.chained_paths();
            // 上限に達していたら，未登録ありのフラグを立てて打ち切る
            if chained_paths.len() >= MAX_CHAINED_PATHS {
                self.truncated = true;
                return;
            }

            for (name, path) in chained_paths {
                changed |= self.insert(name, path);
            }

            // 何も増えなければ，最後までたどれている
            if !changed {
                return;
            }
        }

        // 件数が上限に達している，または is_new() なものが残っている場合 truncated にする
        let chained_paths = self.chained_paths();
        self.truncated |= chained_paths.len() >= MAX_CHAINED_PATHS
            || chained_paths.iter().any(|(name, path)| self.is_new(name, path));
    }

    /// 登録済みのパスの先頭を，もう1段だけ別名で置き換えた (名前, パス) の一覧を返す (登録済みのものも含む)
    /// - 例: `p -> std::process` と `Command -> p::Command` -> `(Command, std::process::Command)`
    fn chained_paths(&self) -> Vec<(String, Segments)> {
        let mut found = Vec::new();

        for (name, paths) in &self.map {
            for path in paths {
                let Some((head, rest)) = path.split_first() else { continue };

                // 先頭が自分自身ならスキップ (use foo::foo; が foo::foo::foo... となるのを防ぐ)
                if head == name {
                    continue;
                }

                for cand in self.map.get(head).into_iter().flatten() {
                    // 置き換え済みならスキップ
                    // (use time::{time, Duration}; の Duration が time::time::time::...::Duration と伸び続けるのを防ぐ)
                    if path.starts_with(cand) {
                        continue;
                    }

                    // 連鎖解決のパス数の上限に達したら，そこで打ち切って返す
                    if found.len() >= MAX_CHAINED_PATHS {
                        return found;
                    }

                    found.push((name.clone(), cand.iter().chain(rest).cloned().collect()));
                }
            }
        }

        found
    }

    /// `name` -> `path` が，登録すべき新しい候補か
    fn is_new(&self, name: &str, path: &Segments) -> bool {
        // 自己写像 (use foo; -> foo -> [foo]) は登録しない
        // 名前は同じだがセグメントが1ではない (use foo::foo; -> foo -> [foo, foo]) を正常に判断するため，path.len() == 1 を付ける
        let is_self_map = path.len() == 1 && path[0] == name;

        !is_self_map && !self.map.get(name).is_some_and(|paths| paths.contains(path))
    }

    /// 重複を避けて `name` -> `path` を登録する．新規追加で `true` を返す
    fn insert(&mut self, name: String, path: Segments) -> bool {
        // 重複を打ち切りに数えないよう，上限より先に調べる
        if !self.is_new(&name, &path) {
            return false;
        }

        let paths = self.map.entry(name).or_default();

        if paths.len() >= MAX_CANDIDATES {
            self.truncated = true;
            return false;
        }

        paths.push(path);
        true
    }
}

/// 単一の `use` の絶対パス
pub struct UseEntry {
    /// 完全パス．`self` は親のパスになる (`use std::process::{self}` -> `std::process`)
    pub path: Segments,
    /// `use` 変数の種類
    pub kind: UseKind,
    /// 末尾のセグメント (`self` ならそのトークン，グロブなら `*`) の span
    pub span: proc_macro2::Span,
}

/// `use` の変数の種類
#[derive(Debug, PartialEq, Eq)]
pub enum UseKind {
    /// `use a::b` (束縛名はパスの末尾)
    Name,
    /// `use a::b as c;`
    Rename(String),
    /// `use a::b::*` (path は `a::b`)
    Glob,
}

/// `UseTree` を prefix のスタックを持って再帰で辿り，`UseEntry` の一覧を返す
pub fn flatten_use(item: &syn::ItemUse) -> Vec<UseEntry> {
    fn walk(tree: &UseTree, prefix: &mut Segments, entries: &mut Vec<UseEntry>) {
        match tree {
            UseTree::Path(use_path) => {
                prefix.push(ident_name(&use_path.ident));
                walk(&use_path.tree, prefix, entries);
                prefix.pop();
            }
            UseTree::Name(use_name) => {
                let path = if use_name.ident == "self" {
                    prefix.clone()
                } else {
                    let mut path = prefix.clone();
                    path.push(ident_name(&use_name.ident)); // ["std", "process", "Command"]
                    path
                };
                entries.push(UseEntry { path, kind: UseKind::Name, span: use_name.ident.span() });
            }
            UseTree::Rename(use_rename) => {
                let path = if use_rename.ident == "self" {
                    prefix.clone()
                } else {
                    let mut path = prefix.clone();
                    path.push(ident_name(&use_rename.ident)); // ["std", "process", "Command"]
                    path
                };
                entries.push(UseEntry {
                    path,
                    kind: UseKind::Rename(ident_name(&use_rename.rename)),
                    span: use_rename.ident.span(), // as <別名> の位置ではなく，元のパス名の位置を使用する
                });
            }
            UseTree::Glob(use_glob) => {
                entries.push(UseEntry {
                    path: prefix.clone(),
                    kind: UseKind::Glob,
                    span: use_glob.star_token.span,
                });
            }
            UseTree::Group(use_group) => {
                for tree in &use_group.items {
                    walk(tree, prefix, entries);
                }
            }
        }
    }

    let mut entries = Vec::new();
    walk(&item.tree, &mut Vec::new(), &mut entries);
    entries
}

/// グロブインポートを禁止しているモジュールであるか
fn is_glob_forbidden(path: &Segments) -> bool {
    // GLOB_FORBIDDEN_MODULES のどれかと完全一致
    let found_mod = GLOB_FORBIDDEN_MODULES.iter().any(|module| path == module);

    // GLOB_FORBIDDEN_PREFIXES のどれかで始まる
    let found_prefix = GLOB_FORBIDDEN_PREFIXES.iter().any(|p| starts_with(path, p));

    found_mod || found_prefix
}

/// 禁止されたモジュールからのグロブインポートを `unanalyzable` にする
pub fn forbidden_globs(file: &syn::File, aliases: &Aliases, source: &Source) -> Vec<Finding> {
    let mut findings = Vec::new();

    for item in collect(file).uses {
        for entry in flatten_use(item) {
            // Glob でなければスキップ
            if entry.kind != UseKind::Glob {
                continue;
            }

            // どれも該当しなければスキップ
            if !(aliases.expand(&entry.path).iter().any(is_glob_forbidden)) {
                continue;
            }

            // finding を作る
            let message =
                format!("use {}::*; (glob import is not analyzed)", entry.path.join("::"));
            findings.push(Finding::at(Rule::Unanalyzable, source, entry.span, message));
        }
    }

    findings
}

/// `include!` 類を改名する `use` を `unanalyzable` にする
/// - 改名後の呼び出し (`inc!(..)`) は名前で照合できず，マクロの中にあれば見えないため，`use` の時点で報告する
/// - 自前の `mod` で再公開したものも捉えるため，パスの末尾だけで照合する
/// - 例: `use std::include as inc;` -> 1件，`use std::include;` -> 0件 (呼び出し側で検出できる)
pub fn renamed_includes(file: &syn::File, source: &Source) -> Vec<Finding> {
    let mut findings = Vec::new();

    for item in collect(file).uses {
        for entry in flatten_use(item) {
            let UseKind::Rename(rename) = &entry.kind else { continue };

            let is_include =
                entry.path.last().is_some_and(|name| INCLUDE_MACROS.contains(&name.as_str()));

            // `as _` は名前を束縛しないため，呼び出せない
            if !is_include || rename == "_" {
                continue;
            }

            let message = format!(
                "use {} as {rename}; (renamed include macro is not analyzed)",
                entry.path.join(SEPARATOR)
            );
            findings.push(Finding::at(Rule::Unanalyzable, source, entry.span, message));
        }
    }

    findings
}

/// ファイル内の全ての use / extern crate への参照を集める
#[derive(Default)]
struct UseItems<'ast> {
    uses: Vec<&'ast syn::ItemUse>,
    externs: Vec<&'ast syn::ItemExternCrate>,
}

impl<'ast> syn::visit::Visit<'ast> for UseItems<'ast> {
    // push するだけ
    fn visit_item_use(&mut self, i: &'ast syn::ItemUse) {
        self.uses.push(i);
    }

    fn visit_item_extern_crate(&mut self, i: &'ast syn::ItemExternCrate) {
        self.externs.push(i);
    }
}

fn collect(file: &syn::File) -> UseItems<'_> {
    let mut items = UseItems::default();
    // ファイルの全 item を既定の走査で巡回し，use のときだけ visit_item_use() が呼ばれる
    syn::visit::visit_file(&mut items, file);
    items
}

#[cfg(test)]
mod tests {
    use crate::{
        judge::{Finding, Rule},
        names::{
            Aliases, MAX_CANDIDATES, SEPARATOR, Segments, UseKind, collect, ends_with, flatten_use,
            forbidden_globs, renamed_includes, segments,
        },
        source::Source,
    };
    use syn::{parse_file, parse_str};

    /// `src` をパースし，別名表を作る
    fn build(src: &str) -> Aliases {
        Aliases::build(&parse_file(src).unwrap())
    }

    /// `src` をパースし，`forbidden_globs()` の結果を返す
    fn globs(src: &str) -> Vec<Finding> {
        let file = parse_file(src).unwrap();
        let source = Source::new("build.rs".to_string(), src.to_string());
        forbidden_globs(&file, &Aliases::build(&file), &source)
    }

    /// `src` をパースし，`renamed_includes()` の結果を返す
    fn renames(src: &str) -> Vec<Finding> {
        let file = parse_file(src).unwrap();
        let source = Source::new("build.rs".to_string(), src.to_string());
        renamed_includes(&file, &source)
    }

    /// `n` 個の異なる候補を持つ `f` を作り，最後に `last` を続ける
    /// 例: `(2, "use std::fs as f;")` -> `"use a0::x as f; use a1::x as f; use std::fs as f;"`
    fn colliding(n: usize, last: &str) -> String {
        (0..n).map(|i| format!("use a{i}::x as f; ")).collect::<String>() + last
    }

    /// `a0` から `an` まで，`n` 段の別名の連鎖を作る
    /// 例: `2` -> `"use std::fs as a0; use a0 as a1; use a1 as a2;"`
    fn chain(n: usize) -> String {
        let links: String = (0..n).map(|i| format!("use a{i} as a{}; ", i + 1)).collect();
        format!("use std::fs as a0; {links}")
    }

    /// `src` をパースし，`Aliases::build` の `expand(&args(path))` の結果に `segs(want)` が含まれるかを返す
    /// 入力例: `expands_to("use std::process::Command as C;", "C::new", "std::process::Command::new")`
    fn expands_to(src: &str, path: &str, want: &str) -> bool {
        build(src).expand(&segs(path)).contains(&segs(want))
    }

    /// `"std::fs"` を `::` で分割して，`Segments` にする
    fn segs(s: &str) -> Segments {
        s.split(SEPARATOR).map(String::from).collect()
    }

    /// `flatten_use()` が構文を正しく分解できるか
    #[test]
    fn test_flatten_use() {
        // (入力, 期待値([path, kind]))
        let cases: &[(&str, &[(&str, UseKind)])] = &[
            ("use a::b;", &[("a::b", UseKind::Name)]),
            ("use a::b as c;", &[("a::b", UseKind::Rename("c".to_string()))]),
            ("use a::b::*;", &[("a::b", UseKind::Glob)]),
            ("use a::b::{self};", &[("a::b", UseKind::Name)]),
            ("use a::b::{self as c};", &[("a::b", UseKind::Rename("c".to_string()))]),
            ("use ::std::fs;", &[("std::fs", UseKind::Name)]),
            (
                "use a::{b::{c, d}, e};",
                &[("a::b::c", UseKind::Name), ("a::b::d", UseKind::Name), ("a::e", UseKind::Name)],
            ),
        ];

        for (src, want) in cases {
            let item: syn::ItemUse = parse_str(src).unwrap();
            let use_entries = flatten_use(&item);
            let got: Vec<(Segments, &UseKind)> =
                use_entries.iter().map(|ue| (ue.path.clone(), &ue.kind)).collect();
            let want: Vec<(Segments, &UseKind)> =
                want.iter().map(|&(s, ref w)| (segs(s), w)).collect();

            assert_eq!(got, want, "{src}")
        }
    }

    /// `segments()` が先頭の `::`，ジェネリクス引数，`r#` を弾くこと
    /// 例: `::std::vec::Vec::<u8>::new` -> `std::vec::Vec::new`
    #[test]
    fn segments_drops_leading_colon_generics_and_raw_prefix() {
        // (入力, 期待値)
        let cases: [(&str, &str); 5] = [
            ("std::fs::write", "std::fs::write"),
            ("::std::fs::write", "std::fs::write"),
            ("std::vec::Vec::<u8>::new", "std::vec::Vec::new"),
            ("::std::vec::Vec::<u8>::new", "std::vec::Vec::new"),
            ("std::r#fs::r#write", "std::fs::write"),
        ];

        for (src, want) in cases {
            let path: syn::Path = parse_str(src).unwrap();
            assert_eq!(segments(&path), segs(want), "{src}")
        }
    }

    /// `collect()` が関数内とインラインmodまで到達すること
    #[test]
    fn collect_finds_nested_uses() {
        let file = syn::parse_file(
            r#"
        use a::b;
        fn main() { use c::d; }
        mod m { use e::f; extern crate g as h; }
        "#,
        )
        .unwrap();
        let items = collect(&file);

        assert_eq!(items.uses.len(), 3);
        assert_eq!(items.externs.len(), 1);
    }

    /// 別名連鎖が最後まで辿られること
    #[test]
    fn resolve_chains_follows_aliases() {
        const WANT: &str = "std::process::Command::new";

        // [(src, path)]
        let cases = [
            ("use std::process as p; use p::Command;", "Command::new"),
            ("use p::Command; use std::process as p;", "Command::new"), // 逆順
            ("use std as s; use s::process as p; use p::Command as C;", "C::new"), // 3段の連鎖
            ("extern crate std as s; use s::process::Command;", "Command::new"),
            ("use std::process::Command; mod m { use x as std; }", "Command::new"), // 元の候補が残る
        ];

        for (src, path) in cases {
            assert!(expands_to(src, path, WANT), "{src}")
        }
    }

    /// 別名連鎖が循環時に停止すること
    #[test]
    fn resolve_chains_stops_on_cycle() {
        // 自分自身で始まる値は辿らないため，候補は増えない
        let aliases = build("use foo::foo;");
        assert_eq!(aliases.map["foo"], vec![segs("foo::foo")]);

        // 互いを指す循環は回数の上限で止まる (build() が戻れば成功)
        build("use a::b; use b::a;");
    }

    /// 候補数が上限を超えないこと
    #[test]
    fn resolve_chains_caps_candidates() {
        // a と b が互いを指す候補を3つずつ持つ
        let aliases = build(
            r#"
        use b::x as a; use b::y as a; use b::z as a;
        use a::x as b; use a::y as b; use a::z as b;
        "#,
        );

        for (name, candidates) in &aliases.map {
            assert!(candidates.len() <= MAX_CANDIDATES, "{name}: {}", candidates.len());
        }
    }

    /// 候補数の上限を超えたときだけ，打ち切りとして記録されること
    #[test]
    fn truncated_by_candidates() {
        let full = MAX_CANDIDATES;
        // [(src, 期待値)]
        let cases = [
            (colliding(full - 1, "use std::fs as f;"), false), // 上限ちょうど
            (colliding(full, "use std::fs as f;"), true),
            (colliding(full, "use a0::x as f;"), false), // 重複は数えない
        ];

        for (i, (src, want)) in cases.iter().enumerate() {
            assert_eq!(build(src).is_truncated(), *want, "case {i}");
        }
    }

    /// 連鎖をたどりきれなかったときだけ，打ち切りとして記録されること
    #[test]
    fn truncated_by_chain() {
        // [(src, 期待値)]
        let cases = [
            ("use std::process as p; use p::Command;".to_string(), false),
            (chain(4), false),
            (chain(40), true),
            // クレートと同名の項目: 同じ置き換えの繰り返しは，連鎖に数えない
            ("use time::{time, Duration};".to_string(), false),
            ("use quote::{self, quote, format_ident};".to_string(), false),
            ("use a::b; use b::a;".to_string(), true), // 互いを指す循環は終わらない
        ];

        for (src, want) in &cases {
            assert_eq!(build(src).is_truncated(), *want, "{src}");
        }

        // 打ち切られなければ，最後の名前まで解決できている
        assert!(expands_to(&chain(4), "a4::write", "std::fs::write"));
    }

    /// 別名が完全パスに展開されること
    #[test]
    fn expand_resolves_aliases() {
        // [(src, path, want)]
        let cases = [
            ("use std::process::Command as C;", "C::new", "std::process::Command::new"),
            ("use std::fs::write;", "write", "std::fs::write"),
            ("use std::process::{self};", "process::Command", "std::process::Command"),
            ("use std::process::{self as p};", "p::Command", "std::process::Command"),
            ("extern crate ureq as u;", "u::get", "ureq::get"),
            // `r#` は除く
            ("use std::r#process::r#Command as r#C;", "C::new", "std::process::Command::new"),
            ("extern crate r#ureq as r#u;", "u::get", "ureq::get"),
            ("fn main() { use std::fs::write; }", "write", "std::fs::write"), // 関数内
            ("use std::fs::write;", "std::env::var", "std::env::var"),        // 元のパスが残る
            // スコープを区別しないため，同名の候補を全て返す
            ("use a::X; mod m { use b::X; }", "X", "a::X"),
            ("use a::X; mod m { use b::X; }", "X", "b::X"),
        ];

        for (src, path, want) in cases {
            assert!(expands_to(src, path, want), "{src}: {path} -> {want}");
        }
    }

    /// 無関係なパスが展開されないこと
    #[test]
    fn expand_ignores_unrelated_paths() {
        // [(src, path, want)]
        let cases = [
            ("use std::process::Command as C;", "D::new", "std::process::Command::new"),
            ("use std::fs::write;", "x::write", "x::std::fs::write"), // 先頭以外は置き換えない
            ("extern crate self as me;", "me::f", "self::f"),
        ];

        for (src, path, want) in cases {
            assert!(!expands_to(src, path, want), "{src}: {path} -> {want}");
        }
    }

    /// `as _` は名前を束縛しないため，登録されないこと
    #[test]
    fn build_ignores_underscore() {
        for src in ["use a::T as _;", "extern crate a as _;"] {
            assert!(build(src).map.is_empty(), "{src}");
        }
    }

    /// 禁止されたモジュールからのグロブインポートだけが報告されること
    #[test]
    fn forbidden_globs_counts() {
        // [(src, 件数)]
        let cases = [
            ("use std::*;", 1),
            ("use std::process::*;", 1),
            ("use std::fs::*;", 1),
            ("use std::env::*;", 1),
            ("use std::os::unix::prelude::*;", 1), // 配下
            ("use std::{fs::*, io};", 1),
            ("use std::{fs::*, env::*};", 2),
            ("use std::fs as f; use f::*;", 1), // 別名経由
            ("use std::r#fs::*;", 1),           // `r#` 付き
            ("fn main() { use std::fs::*; }", 1),
            ("use std::collections::*;", 0),
            ("use std::net::*;", 0),
            ("use std::fs;", 0),        // グロブでない
            ("use my::std::fs::*;", 0), // 先頭一致でない
        ];

        for (src, want) in cases {
            assert_eq!(globs(src).len(), want, "{src}");
        }
    }

    /// 報告の rule，message と位置 (`*` の行・列)
    #[test]
    fn forbidden_globs_reports_star_location() {
        let findings = globs("\nuse std::fs::*;");
        assert_eq!(findings.len(), 1);

        let finding = &findings[0];
        assert_eq!(finding.rule, Rule::Unanalyzable);
        assert_eq!(finding.message, "use std::fs::*; (glob import is not analyzed)");

        let site = finding.site.as_ref().unwrap();
        assert_eq!((site.location.line, site.location.column), (2, 14));
    }

    /// `include!` 類を改名する `use` だけが報告されること
    #[test]
    fn renamed_includes_counts() {
        // [(src, 件数)]
        let cases = [
            ("use std::include as inc;", 1),
            ("use core::include_str as s;", 1),
            ("use ::std::include_bytes as b;", 1),
            ("use std::{include as a, include_str as b, fs as c};", 2),
            ("use std::prelude::v1::include as inc;", 1),
            ("use std as s; use s::include as inc;", 1),
            ("use std::r#include as inc;", 1), // `r#` 付き
            ("fn main() { use std::include as inc; }", 1),
            // 自前の mod で再公開したもの (パスは std で始まらない)
            ("mod m { pub use std::include; } use m::include as inc;", 1),
            ("use std::include;", 0), // 改名しなければ，呼び出し側で検出できる
            ("use std::include as _;", 0), // 名前を束縛しない
            ("use std::fs as include;", 0), // 改名後の名前は見ない
            ("use std::includes as inc;", 0),
            ("use include::x as inc;", 0), // 末尾でない
        ];

        for (src, want) in cases {
            assert_eq!(renames(src).len(), want, "{src}");
        }
    }

    /// 報告の rule，message と位置 (元のマクロ名の行・列)
    #[test]
    fn renamed_includes_reports_macro_location() {
        let findings = renames("\nuse std::include as inc;");
        assert_eq!(findings.len(), 1);

        let finding = &findings[0];
        assert_eq!(finding.rule, Rule::Unanalyzable);
        assert_eq!(
            finding.message,
            "use std::include as inc; (renamed include macro is not analyzed)"
        );

        let site = finding.site.as_ref().unwrap();
        assert_eq!((site.location.line, site.location.column), (2, 10));
    }

    /// ends_with() のテスト
    #[test]
    fn test_ends_with() {
        // (path, suffix, 期待値)
        let cases: &[(&str, &str, bool)] = &[
            // 一致: 末尾が suffix と一致する
            ("a::Command::new", "Command::new", true),
            ("a::b::c", "c", true),
            // 完全一致: path と suffix が同じ
            ("Command::new", "Command::new", true),
            ("a::b::c", "a::b::c", true),
            // 空の suffix は常に一致する (starts_with と同じ挙動)
            ("a::b::c", "", true),
            ("", "", true),
            // suffix の方が長い
            ("new", "Command::new", false),
            ("a::b::c", "z::a::b::c", false),
            ("", "a", false),
            // 途中だけ一致: Command::new::x の末尾は x
            ("Command::new::x", "Command::new", false),
            // セグメント単位で比較: MyCommand::new の末尾は Command ではない
            ("MyCommand::new", "Command::new", false),
            ("abc", "bc", false),
            // 不一致
            ("a::b::c", "a::b", false),
            ("a::b::c", "x::b::c", false),
        ];

        for (i, (path, suffix, expected)) in cases.iter().enumerate() {
            let path = if path.is_empty() { Vec::new() } else { segs(path) };
            let suffix = if suffix.is_empty() { Vec::new() } else { segs(suffix) };
            assert_eq!(
                ends_with(&path, &suffix.iter().map(String::as_str).collect::<Vec<_>>()),
                *expected,
                "case {i}: path={path:?}, suffix={suffix:?}"
            );
        }
    }
}
