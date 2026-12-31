use std::{panic, thread};

use cargo_metadata::{Metadata, camino::Utf8PathBuf};

use crate::{
    cli::ScanOpts,
    config::ANALYSIS_STACK_BYTES,
    error::Result,
    judge::{self, Finding, Rule, Severity, net},
    load::{self, Loaded},
    locate::{self, BuildScript, Located},
    names::{self, Aliases},
    resolve,
    source::Source,
};

/// build script 1つ分の結果
pub struct ScriptReport {
    /// build script を持つパッケージの名前
    pub name: String,
    /// パッケージのバージョン
    pub version: cargo_metadata::semver::Version,
    /// パッケージの入手元 (crates.io など)．None は path 依存
    pub source: Option<cargo_metadata::Source>,
    /// パッケージルート．path 依存では入手元の代わりに表示する
    pub root: Utf8PathBuf,
    /// 解析の結果．`status()` と `max_severity()` はここから導出する
    pub outcome: Outcome,
}

/// build script 1つの解析の結果
pub enum Outcome {
    /// 読み込めた場合の `finding` の一覧 (構文エラーなどの `unanalyzable` も含む)．空なら検出なし
    Analyzed(Vec<Finding>),
    /// 読み込みの失敗の理由 (クレート由来のパスを含むため表示時にエスケープする)
    Error(String),
}

/// build script の分類．`Outcome` から導出し，件数の集計と終了コードに使う
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// 報告すべきものは発見されなかった
    Recognized,
    /// 報告すべきものが発見された
    Reported,
    /// 読み込みの失敗 (I/O エラー)．構文エラーなどは `unanalyzable` として `Reported` になる
    Error,
}

impl ScriptReport {
    /// `outcome` から導出する
    pub fn status(&self) -> Status {
        match &self.outcome {
            Outcome::Analyzed(findings) => {
                // finding が無い場合は報告事項無し
                if findings.is_empty() { Status::Recognized } else { Status::Reported }
            }
            Outcome::Error(_) => Status::Error,
        }
    }

    /// 表示順に使用する．finding がなければ None
    pub fn max_severity(&self) -> Option<Severity> {
        match &self.outcome {
            Outcome::Analyzed(findings) => {
                // Severity は High < Medium < Low の順なため，最も重いものが最小になる
                findings.iter().map(|finding| finding.rule.severity()).min()
            }
            Outcome::Error(_) => None,
        }
    }
}

/// スキャン全体の結果
pub struct ScanResult {
    /// build script ごとの結果．`resolve::dependencies()` の順で，表示時に並べ替える
    pub scripts: Vec<ScriptReport>,
    /// proc macro のパッケージ数．解析はせず，件数だけを報告する
    pub proc_macros: usize,
}

/// 出力の先頭に表示する件数の集計
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Summary {
    /// build script の総数 (`recognized`，`reported`，`errors` の合計)
    pub build_scripts: usize,
    /// `Status::Recognized` の件数
    pub recognized: usize,
    /// `Status::Reported` の件数
    pub reported: usize,
    /// `Status::Error` の件数
    pub errors: usize,
    /// 解析していない proc macro のパッケージ数
    pub proc_macros: usize,
}

impl ScanResult {
    /// `status` ごとの件数を数える
    pub fn summary(&self) -> Summary {
        let build_scripts = self.scripts.len();
        let proc_macros = self.proc_macros;
        let (mut recognized, mut reported, mut errors) = (0, 0, 0);

        for script_report in &self.scripts {
            match script_report.status() {
                Status::Recognized => recognized += 1,
                Status::Reported => reported += 1,
                Status::Error => errors += 1,
            }
        }

        Summary { build_scripts, recognized, reported, errors, proc_macros }
    }

    /// `reported` か `error` があれば 1，なければ 0
    pub fn exit_code(&self) -> u8 {
        if self.scripts.iter().all(|script| script.status() == Status::Recognized) { 0 } else { 1 } // すべて Recognized なら 0
    }
}

/// 読み込みの結果から `finding` を集める (`scan_script()` と `analyze_source()` で共有する)
fn analyze(loaded: Loaded) -> Vec<Finding> {
    match loaded {
        Loaded::Parsed { source, file, mut findings } => {
            let aliases = Aliases::build(&file);
            findings.extend(names::forbidden_globs(&file, &aliases, &source));
            findings.extend(names::renamed_includes(&file, &source));

            // 別名を照合しきれないと見落としになるため，そのまま報告する
            if aliases.is_truncated() {
                findings.push(Finding::without_location(
                    Rule::Unanalyzable,
                    source.path.clone(),
                    "too many `use` aliases (not fully resolved)".to_string(),
                ));
            }

            findings.extend(judge::judge(&file, &source, &aliases));

            findings
        }
        Loaded::Unanalyzable(finding) => vec![finding],
    }
}

/// テキストから `finding` を求める
pub fn analyze_source(source: Source) -> Vec<Finding> {
    with_large_stack(|| {
        let loaded = load::parse(source);
        analyze(loaded)
    })
}

/// build script 1つを解析する．読み込みに失敗しても `Outcome::Error` にして返す
fn scan_script(located: &Located, script: &BuildScript) -> ScriptReport {
    let name = located.package.name.to_string();
    let version = located.package.version.clone();
    let source = located.package.source.clone();
    let root = script.root.clone();

    let outcome = match load::load(script) {
        Ok(loaded) => {
            let mut findings = analyze(loaded);
            findings.extend(net::check_build_deps(&located.build_deps));
            Outcome::Analyzed(findings)
        }
        Err(err) => Outcome::Error(format!("{}: {err}", script.display_path)),
    };

    ScriptReport { name, version, source, root, outcome }
}

/// 依存パッケージをすべて調べ，結果を集める
pub fn scan_metadata(meta: &Metadata) -> ScanResult {
    let mut proc_macros = 0;
    let mut scripts: Vec<ScriptReport> = Vec::new();

    for package in resolve::dependencies(meta) {
        let located = locate::locate(package);

        if located.is_proc_macro {
            proc_macros += 1;
        }

        if let Some(script) = &located.build_script {
            scripts.push(scan_script(&located, script));
        }
    }

    ScanResult { scripts, proc_macros }
}

/// 大きいスタックサイズ (`ANALYSIS_STACK_BYTES`) を持つスレッドで `f` を実行し，その結果を返す
/// - スタックを使い切ると，プロセス全体が abort するため
fn with_large_stack<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    thread::scope(|scope| {
        let handle = thread::Builder::new()
            .stack_size(ANALYSIS_STACK_BYTES)
            .spawn_scoped(scope, f)
            .expect("failed to spawn analysis thread");

        match handle.join() {
            Ok(val) => val,
            Err(payload) => panic::resume_unwind(payload),
        }
    })
}

/// `cargo metadata` を実行してスキャンする．`Err` はツール自体の失敗だけ
pub fn scan(opts: &ScanOpts) -> Result<ScanResult> {
    let meta = resolve::run(opts)?;
    Ok(with_large_stack(|| scan_metadata(&meta)))
}

#[cfg(test)]
mod tests {
    use std::{env, fs, path::Path, process};

    use cargo_metadata::{Metadata, camino::Utf8PathBuf, semver::Version};
    use serde_json::{Value, json};

    use crate::{
        judge::{Finding, Rule, Severity},
        scan::{Outcome, ScanResult, ScriptReport, Status, Summary, analyze_source, scan_metadata},
        source::Source,
    };

    /// `(rule の ID, 行)` の一覧にする
    fn keys(findings: &[Finding]) -> Vec<(&'static str, usize)> {
        let mut result: Vec<(&'static str, usize)> = Vec::new();

        for finding in findings {
            let rule_id = finding.rule.id();

            // 位置有りはその値．位置無しは行0
            let line = finding.site.as_ref().map(|site| site.location.line).unwrap_or(0);
            result.push((rule_id, line));
        }

        result
    }

    /// 指定したルールの finding を作る (位置なし)
    fn finding(rule: Rule) -> Finding {
        Finding::without_location(rule, "build.rs".to_string(), "".to_string())
    }

    /// 指定した結果を持つ `ScriptReport` を作る
    fn report(outcome: Outcome) -> ScriptReport {
        ScriptReport {
            name: "buildscan".to_string(),
            version: Version::new(1, 0, 0),
            source: None,
            root: Utf8PathBuf::new(),
            outcome,
        }
    }

    /// `analyze_source()` に関するテスト
    #[test]
    fn test_analyze_source() {
        let aliases: String = (0..63).map(|i| format!("use a{i} as f;")).collect();
        let group = |n: usize| (0..n).map(|i| format!("b{i}")).collect::<Vec<_>>().join(", ");
        let cases: &[(&str, &[(&str, usize)])] = &[
            ("fn main() {}", &[]),
            // Load，names，Judge の finding がすべて入る
            (
                "mod a;\nuse std::fs::*;\nfn main() { ureq::get(u); }",
                &[("unanalyzable", 1), ("unanalyzable", 2), ("net", 3)],
            ),
            // 別名表が judge() に渡っている
            ("use std::process::Command as C;\nfn main() { C::new(\"sh\"); }", &[("spawn", 2)]),
            // 構文エラーは1件だけ
            ("fn main() { ureq::get(u);", &[("unanalyzable", 1)]),
            // proc-macro1 型
            (
                "fn main() {\n    let b = ureq::get(u);\n    let p = env::temp_dir().join(n);\n    fs::write(&p, b);\n    fs::set_permissions(&p, m);\n    Command::new(&p).spawn();\n}",
                &[("net", 2), ("fs-write", 3), ("set-executable", 5), ("spawn", 6)],
            ),
            // 識別子の長さ (128 は上限ちょうど)
            (&format!("use {}::b;", "a".repeat(128)), &[]),
            (&format!("use {}::b;", "a".repeat(129)), &[("unanalyzable", 1)]),
            (&format!("extern crate {} as f;", "a".repeat(129)), &[("unanalyzable", 1)]),
            // 別名63個 + グループ import
            (&format!("{aliases}use f::{{{}}};", group(100)), &[]),
            (&format!("{aliases}use f::{{{}}};", group(300)), &[("unanalyzable", 0)]),
        ];

        for (src, want) in cases {
            let got = analyze_source(Source::new("build.rs".into(), src.to_string()));
            assert_eq!(keys(&got), *want, "{src}");
        }
    }

    /// 深い入れ子でも abort せず，上限を超えたものは `unanalyzable` になること
    #[test]
    fn deep_nesting_does_not_overflow() {
        let cases: Vec<(String, &[(&str, usize)])> = vec![
            (format!("fn main() {{ let _ = {}1{}; }}", "(".repeat(5000), ")".repeat(5000)), &[]),
            (format!("#[cfg(any())] use a{};", "::a".repeat(20000)), &[("unanalyzable", 1)]),
            (format!("fn main() {{ {}1{}; }}", "f(".repeat(128), ")".repeat(128)), &[]),
            (
                format!("fn main() {{ {}1{}; }}", "f(".repeat(129), ")".repeat(129)),
                &[("unanalyzable", 1)],
            ),
            (format!("use a {};", "::a".repeat(32)), &[]),
            (format!("use a {};", "::a".repeat(33)), &[("unanalyzable", 1)]),
        ];

        for (i, (src, want)) in cases.into_iter().enumerate() {
            let got = analyze_source(Source::new("build.rs".into(), src.to_string()));
            assert_eq!(keys(&got), *want, "{i}");
        }
    }

    /// `include!` 類の改名と別名の打ち切りが，`finding` なしにならないこと
    #[test]
    fn analyze_source_reports_evasive_aliases() {
        // 別名の候補の上限を，無関係な候補で埋めてから本物を置く
        let decoys: String = (0..64).map(|i| format!("use a{i}::x as f; ")).collect();
        let collided =
            format!("{decoys}\nuse std::fs as f;\nfn main() {{ f::write(\"/tmp/x\", b); }}");

        let cases: &[(&str, &[(&str, usize)])] = &[
            ("use std::include as inc;\ninc!(\"evil.rs\");", &[("unanalyzable", 1)]),
            // 改名後の呼び出しがマクロの中にある
            (
                "use std::include_str as s;\nfn main() { println!(\"{}\", s!(\"x\")); }",
                &[("unanalyzable", 1)],
            ),
            (&collided, &[("unanalyzable", 0)]),
        ];

        for (src, want) in cases {
            let got = analyze_source(Source::new("build.rs".into(), src.to_string()));
            assert_eq!(keys(&got), *want, "{src}");
        }
    }

    /// `ScriptReport::status()` と `ScriptReport::max_severity()` に関するテスト
    #[test]
    fn test_status_and_max_severity() {
        let cases = [
            (Outcome::Analyzed(vec![]), Status::Recognized, None),
            (
                Outcome::Analyzed(vec![finding(Rule::Spawn)]),
                Status::Reported,
                Some(Severity::Medium),
            ),
            (
                // 最も重いものを返す (順序によらない)
                Outcome::Analyzed(vec![
                    finding(Rule::Spawn),
                    finding(Rule::Net),
                    finding(Rule::FsWrite),
                ]),
                Status::Reported,
                Some(Severity::High),
            ),
            (Outcome::Error("e".into()), Status::Error, None),
        ];

        for (i, (outcome, want_status, want_max_severity)) in cases.into_iter().enumerate() {
            let report = report(outcome);
            assert_eq!(report.status(), want_status, "case {i}");
            assert_eq!(report.max_severity(), want_max_severity, "case {i}");
        }
    }

    /// `summary()` と `exit_code()` に関するテスト
    #[test]
    fn test_summary_and_exit_code() {
        // [(scripts, 期待する Summary, 期待する終了コード)]
        let cases: Vec<(Vec<ScriptReport>, Summary, u8)> = vec![
            (
                vec![],
                Summary { build_scripts: 0, recognized: 0, reported: 0, errors: 0, proc_macros: 2 },
                0,
            ),
            (
                vec![report(Outcome::Analyzed(vec![]))],
                Summary { build_scripts: 1, recognized: 1, reported: 0, errors: 0, proc_macros: 2 },
                0,
            ),
            (
                vec![report(Outcome::Analyzed(vec![finding(Rule::Spawn)]))],
                Summary { build_scripts: 1, recognized: 0, reported: 1, errors: 0, proc_macros: 2 },
                1,
            ),
            (
                vec![report(Outcome::Error("e".into()))],
                Summary { build_scripts: 1, recognized: 0, reported: 0, errors: 1, proc_macros: 2 },
                1,
            ),
            (
                vec![
                    report(Outcome::Analyzed(vec![])),
                    report(Outcome::Analyzed(vec![])),
                    report(Outcome::Analyzed(vec![])),
                    report(Outcome::Analyzed(vec![finding(Rule::Spawn)])),
                    report(Outcome::Analyzed(vec![finding(Rule::Spawn)])),
                    report(Outcome::Error("e".into())),
                ],
                Summary { build_scripts: 6, recognized: 3, reported: 2, errors: 1, proc_macros: 2 },
                1,
            ),
        ];

        for (i, (scripts, want_summary, want_exit_code)) in cases.into_iter().enumerate() {
            let result = ScanResult { scripts, proc_macros: 2 };
            assert_eq!(result.summary(), want_summary, "case {i}");
            assert_eq!(result.exit_code(), want_exit_code, "case {i}");
        }
    }

    /// `scan_metadata()` に関するテスト
    #[test]
    fn test_scan_metadata() {
        let temp = env::temp_dir().join(format!("cargo-buildscan-scan-{}", process::id()));
        let clean = temp.join("clean.rs");
        let bad = temp.join("bad.rs");
        let missing = temp.join("missing/build.rs"); // 作らない

        let target = |kind: &str, src_path: &Path| {
            json!({
                "name": "target",
                "kind": [kind],
                "src_path": src_path,
            })
        };
        let package = |name: &str, targets: Vec<Value>, dependencies: Vec<Value>| {
            json!({
                "name": name,
                "version": "0.1.0",
                "id": name,
                "source": null,
                "dependencies": dependencies,
                "targets": targets,
                "features": {},
                "manifest_path": temp.join(name).join("Cargo.toml"),
            })
        };
        let reqwest = json!({
            "name": "reqwest",
            "req": "*",
            "kind": "build",
            "optional": false,
            "uses_default_features": true,
            "features": [],
        });

        let lib = Path::new("/lib.rs"); // build script ではないため読み込まれない
        let metadata: Metadata = serde_json::from_value(json!({
            "packages": [
                // ワークスペースメンバーは対象外
                package("member", vec![target("custom-build", &bad)], vec![]),
                // build script がなければ build-dependency も調べない
                package("no-script", vec![target("lib", lib)], vec![reqwest.clone()]),
                package("macro", vec![target("proc-macro", lib)], vec![]),
                package("missing", vec![target("custom-build", &missing)], vec![]),
                package("clean", vec![target("custom-build", &clean)], vec![]),
                package("bad", vec![target("custom-build", &bad)], vec![reqwest]),
                // proc macro の件数に数えたうえで，build script も解析する
                package(
                    "macro-script",
                    vec![target("proc-macro", lib), target("custom-build", &clean)],
                    vec![],
                ),
            ],
            "workspace_members": ["member"],
            "resolve": null,
            "workspace_root": temp,
            "target_directory": temp.join("target"),
            "version": 1,
        }))
        .unwrap();

        fs::create_dir(&temp).unwrap(); // 既存なら失敗する
        fs::write(&clean, "fn main() {}").unwrap();
        fs::write(&bad, "fn main() { ureq::get(u); }").unwrap();
        let result = scan_metadata(&metadata);
        // 以降の検査が失敗しても残らないように，先に消す
        fs::remove_dir_all(&temp).unwrap();

        let statuses: Vec<(&str, Status)> =
            result.scripts.iter().map(|script| (script.name.as_str(), script.status())).collect();
        assert_eq!(
            statuses,
            [
                ("missing", Status::Error), // 失敗しても続ける
                ("clean", Status::Recognized),
                ("bad", Status::Reported),
                ("macro-script", Status::Recognized),
            ]
        );
        assert_eq!(result.proc_macros, 2);

        // 読み込みの失敗の理由は，パスから始まる (後半は OS ごとに異なる)
        assert_eq!(result.scripts[0].root, temp.join("missing"));
        let Outcome::Error(reason) = &result.scripts[0].outcome else {
            panic!("missing should be an error")
        };
        assert!(reason.starts_with("build.rs: "), "{reason}");

        // build script と build-dependency の両方の finding が入る
        let Outcome::Analyzed(findings) = &result.scripts[2].outcome else {
            panic!("bad should be analyzed")
        };
        assert_eq!(keys(findings), [("net", 1), ("net", 0)]);
    }
}
