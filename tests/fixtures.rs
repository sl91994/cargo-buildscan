//! fixture テスト
//!
//! `tests/fixtures/<分類>/*.rs.txt` を1つずつ build script のルートファイルとして解析し，
//! ファイル内のマーカーに書いた期待値と比較する
//!
//! - `//~ net spawn`: その行に `net` と `spawn` が1件ずつ出る (同じ rule が2件なら `//~ net net`)
//! - `//~? unanalyzable`: 位置なしの `unanalyzable` が1件出る (どの行に書いてもよい)
//!
//! 分類は `benign` (`finding` が0件) と `malicious` (1件以上) の2つ

use std::{
    fs,
    path::{Path, PathBuf},
};

use cargo_buildscan::{judge::Finding, scan::analyze_source, source::Source};

/// (行, rule の ID)．位置なしの finding は行 0
type Key = (usize, String);

/// 期待する `finding` を書くコメントの印
const MARKER: &str = "//~";

/// fixture の拡張子．誤ってビルドされないように `.rs` にはしない
const EXTENSION: &str = ".rs.txt";

/// `//~ rule1 rule2` (その行) と `//~? rule` (位置なし) を読み，ソートして返す
fn expectations(text: &str) -> Vec<Key> {
    let mut keys: Vec<Key> = Vec::new();

    for (index, line_text) in text.lines().enumerate() {
        let Some((_, marked)) = line_text.split_once(MARKER) else { continue };

        let (line, rules) = match marked.strip_prefix('?') {
            Some(rules) => (0, rules),
            None => (index + 1, marked), // Location::line に合わせて1始まりにする
        };

        keys.extend(rules.split_whitespace().map(|rule| (line, rule.to_string())));
    }

    keys.sort();
    keys
}

/// `finding` の行．位置なしは 0
fn line_of(finding: &Finding) -> usize {
    finding.site.as_ref().map_or(0, |site| site.location.line)
}

/// `finding` を `Key` に変換し，ソートして返す
fn actual(findings: &[Finding]) -> Vec<Key> {
    let mut keys: Vec<Key> =
        findings.iter().map(|finding| (line_of(finding), finding.rule.id().to_string())).collect();

    keys.sort();
    keys
}

/// fixture のテキストを解析して期待値と比較し，不一致なら説明を返す
fn compare(category: &str, file_name: &str, text: &str) -> Option<String> {
    let has_marker = text.contains(MARKER);

    match category {
        "benign" if has_marker => {
            return Some(format!("benign fixture must not contain `{MARKER}`"));
        }
        // 期待値の書き忘れと検出漏れが重なると，0件どうしで一致してしまうため
        "malicious" if !has_marker => {
            return Some(format!("malicious fixture must contain `{MARKER}`"));
        }
        "benign" | "malicious" => {}
        _ => return Some(format!("unknown category `{category}`")),
    }

    let findings = analyze_source(Source::new(file_name.to_string(), text.to_string()));
    let (want, got) = (expectations(text), actual(&findings));

    // ソート済みの Vec を比べるため，同じ行に同じ rule が重複した場合も検出する
    if want == got {
        return None;
    }

    let mut report = format!("expected: {want:?}\n  actual:   {got:?}");
    for finding in &findings {
        let (line, rule) = (line_of(finding), finding.rule.id());
        report.push_str(&format!("\n    {line}: {rule} {}", finding.message));
    }

    Some(report)
}

/// 1ファイルを検査し，不一致なら説明を返す
fn check(category: &str, path: &Path) -> Option<String> {
    let file_name = path.file_name().unwrap_or_default().to_string_lossy();

    // 無視すると，拡張子を誤った fixture が検査されないまま通ってしまう
    let mismatch = if !file_name.ends_with(EXTENSION) {
        Some(format!("file name must end with `{EXTENSION}`"))
    } else {
        match fs::read_to_string(path) {
            Ok(text) => compare(category, &file_name, &text),
            Err(err) => Some(format!("failed to read: {err}")),
        }
    };

    mismatch.map(|reason| format!("{category}/{file_name}\n  {reason}"))
}

/// `dir` の直下のパスをソートして返す (`read_dir()` の順序は不定のため)
fn entries(dir: &Path) -> Vec<PathBuf> {
    let read_dir = fs::read_dir(dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));

    let mut paths: Vec<PathBuf> = read_dir
        .map(|entry| entry.unwrap_or_else(|err| panic!("{}: {err}", dir.display())).path())
        .collect();

    paths.sort();
    paths
}

/// すべての fixture を検査し，不一致をまとめて報告する
#[test]
fn fixtures() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut count = 0;
    let mut failures: Vec<String> = Vec::new();

    for dir in entries(&root) {
        let category = dir.file_name().unwrap_or_default().to_string_lossy();

        for path in entries(&dir) {
            count += 1;
            failures.extend(check(&category, &path));
        }
    }

    // パスの誤りなどで，1件も検査せずに通ることを防ぐ
    assert!(count > 0, "no fixtures found in {}", root.display());
    assert!(
        failures.is_empty(),
        "{} of {count} fixtures failed\n\n{}",
        failures.len(),
        failures.join("\n\n")
    );
}

/// `expectations()` に関するテスト
#[test]
fn test_expectations() {
    let cases: &[(&str, &[(usize, &str)])] = &[
        ("fn main() {}", &[]),
        ("a\nb //~ net", &[(2, "net")]),
        // ソートして返す
        ("a //~ spawn net", &[(1, "net"), (1, "spawn")]),
        // 重複を残す
        ("a //~ net net", &[(1, "net"), (1, "net")]),
        // 位置なしは行 0
        ("a //~ net\n//~? unanalyzable", &[(0, "unanalyzable"), (1, "net")]),
        ("a //~ net\r\nb //~ spawn\r\n", &[(1, "net"), (2, "spawn")]),
        // URL と通常のコメントはマーカーではない
        ("get(\"https://example.invalid/~x\"); // net", &[]),
    ];

    for (text, want) in cases {
        let want: Vec<Key> = want.iter().map(|(line, rule)| (*line, rule.to_string())).collect();
        assert_eq!(expectations(text), want, "{text}");
    }
}

/// `compare()` が不一致を見逃さないこと
#[test]
fn test_compare() {
    // [(分類, テキスト, 説明に含まれる文字列 (一致するなら None))]
    let cases: &[(&str, &str, Option<&str>)] = &[
        ("benign", "fn main() {}", None),
        ("benign", "fn main() { ureq::get(u); }", Some("actual:   [(1, \"net\")]")),
        ("benign", "fn main() { ureq::get(u); } //~ net", Some("must not contain")),
        ("malicious", "fn main() { ureq::get(u); } //~ net", None),
        ("malicious", "fn main() {}", Some("must contain")),
        // 検出漏れ，行の違い，rule の違い，件数の違い
        ("malicious", "fn main() {} //~ net", Some("actual:   []")),
        ("malicious", "fn main() { ureq::get(u); }\n//~ net", Some("expected: [(2, \"net\")]")),
        ("malicious", "fn main() { ureq::get(u); } //~ spawn", Some("1: net ureq::get")),
        ("malicious", "fn main() { ureq::get(u); } //~ net net", Some("actual:   [(1, \"net\")]")),
        ("bening", "fn main() {}", Some("unknown category")),
    ];

    for (category, text, want) in cases {
        let got = compare(category, "build.rs.txt", text);

        match (want, &got) {
            (None, None) => {}
            (Some(part), Some(report)) if report.contains(part) => {}
            _ => panic!("{category}: {text}\nwant: {want:?}\ngot: {got:?}"),
        }
    }
}
