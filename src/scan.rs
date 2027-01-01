//! Pipeline that connects the stages from Resolve to Judge, and the types of its result.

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

/// Result for one build script.
pub struct ScriptReport {
    /// Name of the package that has the build script.
    pub name: String,
    /// Version of the package.
    pub version: cargo_metadata::semver::Version,
    /// Where the package comes from (crates.io and so on). None for a path dependency.
    pub source: Option<cargo_metadata::Source>,
    /// Package root. Shown instead of the source for a path dependency.
    pub root: Utf8PathBuf,
    /// Result of the analysis. `status()` and `max_severity()` are derived from this.
    pub outcome: Outcome,
}

/// Result of analyzing one build script.
pub enum Outcome {
    /// The `finding`s when the file could be read, including `unanalyzable` (such as syntax errors)
    /// and those for build-dependencies. Empty if nothing was detected.
    Analyzed(Vec<Finding>),
    /// Reason why reading failed (escaped when shown, because it contains a path from the crate).
    Error(String),
}

/// Classification of a build script. Derived from `Outcome`, and used for the counts and the exit
/// code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Nothing to report was found.
    Recognized,
    /// Something to report was found.
    Reported,
    /// Reading failed (I/O error). Syntax errors and the like are `Reported` as `unanalyzable`.
    Error,
}

impl ScriptReport {
    /// Derived from `outcome`.
    pub fn status(&self) -> Status {
        match &self.outcome {
            Outcome::Analyzed(findings) => {
                // Without any finding, there is nothing to report
                if findings.is_empty() { Status::Recognized } else { Status::Reported }
            }
            Outcome::Error(_) => Status::Error,
        }
    }

    /// Severity of the most severe `finding`. Used for the label in the heading and the display
    /// order. None if there are no findings or if reading failed.
    pub fn max_severity(&self) -> Option<Severity> {
        match &self.outcome {
            Outcome::Analyzed(findings) => {
                // Severity is ordered High < Medium < Low, so the most severe is the minimum
                findings.iter().map(|finding| finding.rule.severity()).min()
            }
            Outcome::Error(_) => None,
        }
    }
}

/// Result of the whole scan.
pub struct ScanResult {
    /// Result for each build script, in the order of `resolve::dependencies()`. Sorted when shown.
    pub scripts: Vec<ScriptReport>,
    /// Number of proc macro packages. The proc macros are only counted, not analyzed (if the
    /// package has a build script, it is analyzed like any other).
    pub proc_macros: usize,
}

/// Counts shown at the top of the output.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Summary {
    /// Total number of build scripts (the sum of `recognized`, `reported`, and `errors`).
    pub build_scripts: usize,
    /// Number of `Status::Recognized`.
    pub recognized: usize,
    /// Number of `Status::Reported`.
    pub reported: usize,
    /// Number of `Status::Error`.
    pub errors: usize,
    /// Number of proc macro packages that were not analyzed.
    pub proc_macros: usize,
}

impl ScanResult {
    /// Counts the build scripts in each `status`.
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

    /// Returns 1 if there is any `reported` or `error`, and 0 otherwise.
    pub fn exit_code(&self) -> u8 {
        if self.scripts.iter().all(|script| script.status() == Status::Recognized) { 0 } else { 1 } // 0 if all are Recognized
    }
}

/// Collects `finding`s from the result of loading (shared by `scan_script()` and
/// `analyze_source()`).
fn analyze(loaded: Loaded) -> Vec<Finding> {
    match loaded {
        Loaded::Parsed { source, file, mut findings } => {
            let aliases = Aliases::build(&file);
            findings.extend(names::forbidden_globs(&file, &aliases, &source));
            findings.extend(names::renamed_includes(&file, &source));

            // Aliases that cannot be fully matched would cause misses, so report that fact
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

/// Returns the `finding`s for the given text.
pub fn analyze_source(source: Source) -> Vec<Finding> {
    with_large_stack(|| {
        let loaded = load::parse(source);
        analyze(loaded)
    })
}

/// Analyzes one build script. A failure to read it becomes `Outcome::Error`, so that the scan can
/// continue.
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

/// Examines all dependency packages and collects the results.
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

/// Runs `f` in a thread with a large stack (`ANALYSIS_STACK_BYTES`) and returns its result.
/// - This is because the whole process aborts if the stack is exhausted.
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

/// Runs `cargo metadata` and scans. `Err` is only for failures of the tool itself.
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

    /// Converts to a list of `(rule ID, line)`.
    fn keys(findings: &[Finding]) -> Vec<(&'static str, usize)> {
        let mut result: Vec<(&'static str, usize)> = Vec::new();

        for finding in findings {
            let rule_id = finding.rule.id();

            // Use the line if there is a location, or line 0 if not
            let line = finding.site.as_ref().map(|site| site.location.line).unwrap_or(0);
            result.push((rule_id, line));
        }

        result
    }

    /// Creates a finding of the given rule (without a location).
    fn finding(rule: Rule) -> Finding {
        Finding::without_location(rule, "build.rs".to_string(), "".to_string())
    }

    /// Creates a `ScriptReport` with the given result.
    fn report(outcome: Outcome) -> ScriptReport {
        ScriptReport {
            name: "buildscan".to_string(),
            version: Version::new(1, 0, 0),
            source: None,
            root: Utf8PathBuf::new(),
            outcome,
        }
    }

    /// Tests for `analyze_source()`.
    #[test]
    fn test_analyze_source() {
        let aliases: String = (0..63).map(|i| format!("use a{i} as f;")).collect();
        let group = |n: usize| (0..n).map(|i| format!("b{i}")).collect::<Vec<_>>().join(", ");
        let cases: &[(&str, &[(&str, usize)])] = &[
            ("fn main() {}", &[]),
            // Includes the findings of Load, names, and Judge
            (
                "mod a;\nuse std::fs::*;\nfn main() { ureq::get(u); }",
                &[("unanalyzable", 1), ("unanalyzable", 2), ("net", 3)],
            ),
            // The alias table is passed to judge()
            ("use std::process::Command as C;\nfn main() { C::new(\"sh\"); }", &[("spawn", 2)]),
            // Only one finding for a syntax error
            ("fn main() { ureq::get(u);", &[("unanalyzable", 1)]),
            // Like proc-macro1
            (
                "fn main() {\n    let b = ureq::get(u);\n    let p = env::temp_dir().join(n);\n    fs::write(&p, b);\n    fs::set_permissions(&p, m);\n    Command::new(&p).spawn();\n}",
                &[("net", 2), ("fs-write", 3), ("set-executable", 5), ("spawn", 6)],
            ),
            // Identifier length (128 is exactly the limit)
            (&format!("use {}::b;", "a".repeat(128)), &[]),
            (&format!("use {}::b;", "a".repeat(129)), &[("unanalyzable", 1)]),
            (&format!("extern crate {} as f;", "a".repeat(129)), &[("unanalyzable", 1)]),
            // 63 aliases of `f` + a group import. With 100 items, each name has exactly
            // MAX_CANDIDATES (64) candidates. With 300 items, the paths exceed MAX_CHAINED_PATHS
            (&format!("{aliases}use f::{{{}}};", group(100)), &[]),
            (&format!("{aliases}use f::{{{}}};", group(300)), &[("unanalyzable", 0)]),
        ];

        for (src, want) in cases {
            let got = analyze_source(Source::new("build.rs".into(), src.to_string()));
            assert_eq!(keys(&got), *want, "{src}");
        }
    }

    /// Checks that deep nesting does not abort, and that anything over the limit is `unanalyzable`.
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

    /// Checks that renaming the `include!` family, or exceeding the limit on aliases, still results
    /// in a `finding`.
    #[test]
    fn analyze_source_reports_evasive_aliases() {
        // Fill the candidate limit of an alias with unrelated candidates, then add the real one
        let decoys: String = (0..64).map(|i| format!("use a{i}::x as f; ")).collect();
        let collided =
            format!("{decoys}\nuse std::fs as f;\nfn main() {{ f::write(\"/tmp/x\", b); }}");

        let cases: &[(&str, &[(&str, usize)])] = &[
            ("use std::include as inc;\ninc!(\"evil.rs\");", &[("unanalyzable", 1)]),
            // The renamed call is inside a macro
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

    /// Tests for `ScriptReport::status()` and `ScriptReport::max_severity()`.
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
                // Returns the most severe one (regardless of order)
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

    /// Tests for `summary()` and `exit_code()`.
    #[test]
    fn test_summary_and_exit_code() {
        // [(scripts, expected Summary, expected exit code)]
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

    /// Tests for `scan_metadata()`.
    #[test]
    fn test_scan_metadata() {
        let temp = env::temp_dir().join(format!("cargo-buildscan-scan-{}", process::id()));
        let clean = temp.join("clean.rs");
        let bad = temp.join("bad.rs");
        let missing = temp.join("missing/build.rs"); // not created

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

        let lib = Path::new("/lib.rs"); // not loaded, because it is not a build script
        let metadata: Metadata = serde_json::from_value(json!({
            "packages": [
                // Workspace members are not scanned
                package("member", vec![target("custom-build", &bad)], vec![]),
                // Without a build script, build-dependencies are not checked either
                package("no-script", vec![target("lib", lib)], vec![reqwest.clone()]),
                package("macro", vec![target("proc-macro", lib)], vec![]),
                package("missing", vec![target("custom-build", &missing)], vec![]),
                package("clean", vec![target("custom-build", &clean)], vec![]),
                package("bad", vec![target("custom-build", &bad)], vec![reqwest]),
                // Counted as a proc macro, and its build script is analyzed too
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

        fs::create_dir(&temp).unwrap(); // fails if it already exists
        fs::write(&clean, "fn main() {}").unwrap();
        fs::write(&bad, "fn main() { ureq::get(u); }").unwrap();
        let result = scan_metadata(&metadata);
        // Remove it first, so that it does not remain if the checks below fail
        fs::remove_dir_all(&temp).unwrap();

        let statuses: Vec<(&str, Status)> =
            result.scripts.iter().map(|script| (script.name.as_str(), script.status())).collect();
        assert_eq!(
            statuses,
            [
                ("missing", Status::Error), // continues even after a failure
                ("clean", Status::Recognized),
                ("bad", Status::Reported),
                ("macro-script", Status::Recognized),
            ]
        );
        assert_eq!(result.proc_macros, 2);

        // The reason for a read failure starts with the path (the rest differs by OS)
        assert_eq!(result.scripts[0].root, temp.join("missing"));
        let Outcome::Error(reason) = &result.scripts[0].outcome else {
            panic!("missing should be an error")
        };
        assert!(reason.starts_with("build.rs: "), "{reason}");

        // Includes findings of both the build script and the build-dependency
        let Outcome::Analyzed(findings) = &result.scripts[2].outcome else {
            panic!("bad should be analyzed")
        };
        assert_eq!(keys(findings), [("net", 1), ("net", 0)]);
    }
}
