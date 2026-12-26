use proc_macro2::Span;

use crate::{
    config::{ModulePath, PathSuffix},
    names::{Segments, ends_with, starts_with},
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
    /// 位置を持たない finding (ルートファイルのサイズ超過等) では `None`
    pub site: Option<Site>,
    /// 検出した操作と理由 (`ureq::get`，`std::fs::write (destination not under OUT_DIR)` 等)
    pub message: String,
}

impl Finding {
    /// span の位置にある finding を作る．span は `source` を解析したものに限る
    pub fn at(rule: Rule, source: &Source, span: Span, message: String) -> Self {
        let location = source.location(span);
        // 取得できない場合は panic を避けて，空文字列にフォールバック
        let snippet = source.line_text(location.line).unwrap_or_default().trim().to_owned();
        let site: Site = Site { location, snippet };

        Self { rule, file: source.path.to_string(), site: Some(site), message }
    }

    /// 位置を持たない finding を作る．(ルートファイルのサイズ超過等)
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
    /// 元の表記 (`env::temp_dir`)．message に使う
    pub display: String,
    /// `Aliases::expand` の結果
    /// `use` の別名を展開して得た，そのパスが指しうる絶対パス
    pub candidates: Vec<Segments>,
    /// 先頭のセグメントの `span`
    pub span: Span,
}

impl PathRef {
    /// 関数・型: いずれかの候補の末尾が `suffix` に一致
    /// 使用例: `spawn` / `fs_write`
    pub fn ends_with(&self, suffix: PathSuffix) -> bool {
        self.candidates.iter().any(|candidate| ends_with(candidate, suffix))
    }

    /// モジュール: いずれかの候補の先頭が `module` に一致
    /// 使用例: `net`
    pub fn starts_with(&self, module: ModulePath) -> bool {
        self.candidates.iter().any(|candidate| starts_with(candidate, module))
    }

    /// いずれかの候補の最後のセグメントが `names` のどれか
    /// 使用例: `set-executable`
    pub fn last_is(&self, names: &[&str]) -> bool {
        self.candidates
            .iter()
            .any(|candidate| candidate.last().is_some_and(|name| names.contains(&name.as_str())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::tests::span_of;

    /// 候補の一覧から `PathRef` を組み立てる
    /// 例: `["a::b"]` -> candidates が `[["a", "b"]]`
    fn path_ref_of(candidates: &[&str]) -> PathRef {
        let candidates =
            candidates.iter().map(|s| s.split("::").map(|seg| seg.to_string()).collect()).collect();
        PathRef { display: "dummy_display".to_string(), candidates, span: Span::call_site() }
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
}
