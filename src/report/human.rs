use std::fmt::{self, Write};

use crate::{
    config::MAX_SNIPPET_CHARS,
    judge::{Finding, Severity},
    report::sanitize::{escape, truncate},
    scan::{Outcome, ScanResult, ScriptReport, Status, Summary},
};

/// 位置の列と rule の列の間の余白
const LOCATION_GAP: usize = 2;

/// rule の列と message の間の余白
const RULE_GAP: usize = 3;

/// human 出力の文字列を作る
pub fn render(result: &ScanResult) -> String {
    let mut out = String::new();
    render_all(result, &mut out).expect("writing to a String never fails");
    out
}

/// 件数の行に続けて，reported を重大度の順に，最後に error を書く
fn render_all(result: &ScanResult, out: &mut String) -> fmt::Result {
    let mut scripts: Vec<&ScriptReport> =
        result.scripts.iter().filter(|script| script.status() != Status::Recognized).collect();
    // error の max_severity() は None で Some より前になるため，先に error かどうかで分ける
    scripts.sort_by_key(|script| {
        (script.status() == Status::Error, script.max_severity(), &script.name, &script.version)
    });
    let widths = column_widths(&scripts);

    render_summary(&result.summary(), out)?;
    for script in scripts {
        render_script(script, widths, out)?;
    }

    Ok(())
}

/// 件数の行を書く．proc macro が0件なら2行目を省く
fn render_summary(summary: &Summary, out: &mut String) -> fmt::Result {
    const PREFIX: &str = "cargo-buildscan: ";

    let build_scripts = count(summary.build_scripts, "build script");
    let errors = count(summary.errors, "error");
    writeln!(
        out,
        "{PREFIX}{build_scripts}, {} recognized, {} reported, {errors}",
        summary.recognized, summary.reported
    )?;

    if summary.proc_macros > 0 {
        let proc_macros = count(summary.proc_macros, "proc-macro crate");
        let indent = PREFIX.len(); // 1 行目の件数と揃える
        writeln!(out, "{:indent$}{proc_macros} not analyzed", "")?;
    }

    Ok(())
}

/// build script 1つ分を書く (空行，見出し，`finding` または error の理由)．
/// 列幅は `column_widths()` の結果
fn render_script(
    script: &ScriptReport,
    (location_width, rule_width): (usize, usize),
    out: &mut String,
) -> fmt::Result {
    let label = script.max_severity().map_or("ERROR", Severity::label);
    let name = escape(&script.name);
    // pre-release と build の部分はクレート由来
    let version = script.version.to_string();
    let version = escape(&version);
    let source = source_label(script);

    writeln!(out)?;
    writeln!(out, "[{label}] {name} {version} ({source})")?;

    match &script.outcome {
        Outcome::Analyzed(findings) => {
            let mut findings: Vec<&Finding> = findings.iter().collect();
            // 位置なし (None) はファイル内の先頭になる
            findings.sort_by_key(|finding| {
                (&finding.file, finding.site.as_ref().map(|site| site.location))
            });

            for finding in findings {
                let location = location_label(finding);
                let rule = finding.rule.id();
                // 逆の順にすると，`\u{1b}` の途中で切れることがある
                let message = truncate(&finding.message, MAX_SNIPPET_CHARS);
                let message = escape(&message);
                writeln!(out, "  {location:<location_width$}{rule:<rule_width$}{message}")?;
            }
        }
        Outcome::Error(reason) => writeln!(out, "  {}", escape(reason))?,
    }

    Ok(())
}

/// 位置と `rule` の列幅 (表示する全 `finding` の最大の文字数 + 余白)
/// - 例: `build.rs:19:15` の `fs-write` と `build.rs:21:9` の `set-executable` -> `(16, 17)`
fn column_widths(scripts: &[&ScriptReport]) -> (usize, usize) {
    let (mut location_width, mut rule_width) = (0, 0);

    for script in scripts {
        let Outcome::Analyzed(findings) = &script.outcome else { continue };
        for finding in findings {
            // エスケープで長さが変わるため，表示する文字列で数える
            location_width = location_width.max(location_label(finding).chars().count());
            rule_width = rule_width.max(finding.rule.id().len());
        }
    }

    (location_width + LOCATION_GAP, rule_width + RULE_GAP)
}

/// 入手元の表記 (`crates.io`，`source` の文字列，`path` 依存ならパッケージルート)．エスケープ済み
fn source_label(script: &ScriptReport) -> String {
    match &script.source {
        Some(source) if source.is_crates_io() => "crates.io".to_string(),
        Some(source) => escape(&source.repr).into_owned(),
        None => escape(script.root.as_str()).into_owned(),
    }
}

/// 位置の表記 (`build.rs:12:5`，位置なしなら `Cargo.toml`)．エスケープ済み
fn location_label(finding: &Finding) -> String {
    let file = escape(&finding.file);
    match &finding.site {
        Some(site) => format!("{file}:{}:{}", site.location.line, site.location.column),
        None => file.into_owned(),
    }
}

/// 件数と単位．1 件だけ単数形にする (`1 error`，`0 errors`)
fn count(n: usize, noun: &str) -> String {
    let plural = if n == 1 { "" } else { "s" };
    format!("{n} {noun}{plural}")
}

#[cfg(test)]
mod tests {
    use cargo_metadata::{Source, semver::Version};

    use crate::{
        config::MAX_SNIPPET_CHARS,
        judge::{Finding, Rule, Site},
        report::human::render,
        scan::{Outcome, ScanResult, ScriptReport},
        source::Location,
    };

    const CRATES_IO: Option<&str> = Some("registry+https://github.com/rust-lang/crates.io-index");

    /// 指定した内容の `ScriptReport` を作る (`root` は固定)
    fn script(name: &str, version: &str, source: Option<&str>, outcome: Outcome) -> ScriptReport {
        ScriptReport {
            name: name.to_string(),
            version: Version::parse(version).unwrap(),
            source: source.map(|repr| Source { repr: repr.to_string() }),
            root: "/work/\x1bdep".into(),
            outcome,
        }
    }

    /// 指定した内容の `finding` を作る．`location` は (行, 列)
    fn finding(rule: Rule, file: &str, location: Option<(usize, usize)>, message: &str) -> Finding {
        let site = location.map(|(line, column)| Site {
            location: Location { line, column },
            snippet: String::new(),
        });
        Finding { rule, file: file.to_string(), site, message: message.to_string() }
    }

    /// README の表示例と一致すること
    #[test]
    fn test_readme_example() {
        // 並べ替えを確かめるため，表示とは逆の順に入れる
        let mut scripts = vec![
            script(
                "some-crate",
                "0.3.1",
                CRATES_IO,
                Outcome::Analyzed(vec![finding(
                    Rule::Spawn,
                    "build.rs",
                    Some((31, 5)),
                    "Command::new(\"git\")",
                )]),
            ),
            script(
                "vendored-sys",
                "0.2.0",
                CRATES_IO,
                Outcome::Analyzed(vec![finding(
                    Rule::Unanalyzable,
                    "build.rs",
                    Some((3, 1)),
                    "mod util; (external module is not loaded)",
                )]),
            ),
            script(
                "example-dropper",
                "1.0.0",
                CRATES_IO,
                Outcome::Analyzed(vec![
                    finding(
                        Rule::Spawn,
                        "build.rs",
                        Some((22, 9)),
                        "Command::new (program is not rustc)",
                    ),
                    finding(Rule::SetExecutable, "build.rs", Some((21, 9)), "set_mode"),
                    finding(Rule::FsWrite, "build.rs", Some((19, 15)), "env::temp_dir"),
                    finding(Rule::Net, "build.rs", Some((12, 5)), "ureq::get"),
                ]),
            ),
        ];
        for _ in 0..44 {
            scripts.push(script("clean", "1.0.0", CRATES_IO, Outcome::Analyzed(vec![])));
        }

        insta::assert_snapshot!(render(&ScanResult { scripts, proc_macros: 12 }), @r#"
        cargo-buildscan: 47 build scripts, 44 recognized, 3 reported, 0 errors
                         12 proc-macro crates not analyzed

        [HIGH] example-dropper 1.0.0 (crates.io)
          build.rs:12:5   net              ureq::get
          build.rs:19:15  fs-write         env::temp_dir
          build.rs:21:9   set-executable   set_mode
          build.rs:22:9   spawn            Command::new (program is not rustc)

        [HIGH] vendored-sys 0.2.0 (crates.io)
          build.rs:3:1    unanalyzable     mod util; (external module is not loaded)

        [MEDIUM] some-crate 0.3.1 (crates.io)
          build.rs:31:5   spawn            Command::new("git")
        "#);
    }

    /// すべて recognized なら件数の行だけになること
    #[test]
    fn test_all_recognized() {
        let scripts = vec![script("clean", "1.0.0", CRATES_IO, Outcome::Analyzed(vec![]))];

        // insta は末尾の改行の違いを無視するため，`assert_eq!` で比べる
        assert_eq!(
            render(&ScanResult { scripts, proc_macros: 0 }),
            "cargo-buildscan: 1 build script, 1 recognized, 0 reported, 0 errors\n"
        );
    }

    /// 重大度，名前，バージョンの順に並べて error を最後にすること，入手元と位置なしの表記
    #[test]
    fn test_order_and_source() {
        let spawn = || {
            Outcome::Analyzed(vec![finding(
                Rule::Spawn,
                "build.rs",
                Some((1, 1)),
                "Command::new (used as a value)",
            )])
        };
        let scripts = vec![
            script("broken", "0.1.0", CRATES_IO, Outcome::Error("build.rs: not found".into())),
            script("same", "0.10.0", CRATES_IO, spawn()), // 文字列として比べると 0.9.0 より前になる
            script("same", "0.9.0", Some("git+https://example.invalid/x#abc"), spawn()),
            script("other", "1.0.0", CRATES_IO, spawn()),
            script(
                "z",
                "1.0.0",
                CRATES_IO,
                Outcome::Analyzed(vec![
                    finding(Rule::Net, "build.rs", Some((10, 1)), "ureq::get"),
                    finding(Rule::Net, "build.rs", Some((9, 1)), "use ureq"),
                    finding(Rule::Net, "Cargo.toml", None, "build-dependency `ureq`"),
                ]),
            ),
        ];

        insta::assert_snapshot!(render(&ScanResult { scripts, proc_macros: 1 }), @r"
        cargo-buildscan: 5 build scripts, 0 recognized, 4 reported, 1 error
                         1 proc-macro crate not analyzed

        [HIGH] z 1.0.0 (crates.io)
          Cargo.toml     net     build-dependency `ureq`
          build.rs:9:1   net     use ureq
          build.rs:10:1  net     ureq::get

        [MEDIUM] other 1.0.0 (crates.io)
          build.rs:1:1   spawn   Command::new (used as a value)

        [MEDIUM] same 0.9.0 (git+https://example.invalid/x#abc)
          build.rs:1:1   spawn   Command::new (used as a value)

        [MEDIUM] same 0.10.0 (crates.io)
          build.rs:1:1   spawn   Command::new (used as a value)

        [ERROR] broken 0.1.0 (crates.io)
          build.rs: not found
        ");
    }

    /// クレート由来の文字列をすべてエスケープし，その長さで列を揃えること
    #[test]
    fn test_escapes_untrusted_text() {
        let long = format!("\x1b{}", "a".repeat(MAX_SNIPPET_CHARS));
        let truncated = format!(r"\u{{1b}}{}…", "a".repeat(MAX_SNIPPET_CHARS - 1));
        let scripts = vec![
            script(
                "evil\x1b[2J",
                "1.0.0",
                Some("git+\x1b"),
                Outcome::Analyzed(vec![
                    // 改行で偽の行を作れない
                    finding(Rule::Net, "\x1b.rs", Some((2, 1)), "a\n[HIGH] fake"),
                    finding(Rule::Net, "build.rs", Some((1, 1)), &long), // 位置よりファイルを優先する
                ]),
            ),
            // path 依存は root を表示する
            script("path", "1.0.0", None, Outcome::Error("\x1b.rs: not found".into())),
        ];
        let out = render(&ScanResult { scripts, proc_macros: 0 });

        insta::assert_snapshot!(out.replace(&truncated, "<truncated>"), @r"
        cargo-buildscan: 2 build scripts, 0 recognized, 1 reported, 1 error

        [HIGH] evil\u{1b}[2J 1.0.0 (git+\u{1b})
          \u{1b}.rs:2:1  net   a\u{a}[HIGH] fake
          build.rs:1:1   net   <truncated>

        [ERROR] path 1.0.0 (/work/\u{1b}dep)
          \u{1b}.rs: not found
        ");
    }
}
