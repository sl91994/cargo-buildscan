//! Human-readable output.

use std::fmt::{self, Write};

use crate::{
    config::MAX_SNIPPET_CHARS,
    judge::{Finding, Severity},
    report::sanitize::{escape, truncate},
    scan::{Outcome, ScanResult, ScriptReport, Status, Summary},
};

/// Space between the location column and the rule column.
const LOCATION_GAP: usize = 2;

/// Space between the rule column and the message.
const RULE_GAP: usize = 3;

/// Creates the string for the human output.
pub fn render(result: &ScanResult) -> String {
    let mut out = String::new();
    render_all(result, &mut out).expect("writing to a String never fails");
    out
}

/// Writes the counts, followed by reported in order of severity, and error last.
fn render_all(result: &ScanResult, out: &mut String) -> fmt::Result {
    let mut scripts: Vec<&ScriptReport> =
        result.scripts.iter().filter(|script| script.status() != Status::Recognized).collect();
    // max_severity() of an error is None, which comes before Some, so first separate by whether it
    // is an error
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

/// Writes the counts. The second line is omitted if there are 0 proc macros.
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
        let indent = PREFIX.len(); // align with the counts on the first line
        writeln!(out, "{:indent$}{proc_macros} not analyzed", "")?;
    }

    Ok(())
}

/// Writes one build script (an empty line, the heading, and the `finding`s or the reason for the
/// error).
/// The column widths are the result of `column_widths()`.
fn render_script(
    script: &ScriptReport,
    (location_width, rule_width): (usize, usize),
    out: &mut String,
) -> fmt::Result {
    let label = script.max_severity().map_or("ERROR", Severity::label);
    let name = escape(&script.name);
    // The pre-release and build parts come from the crate
    let version = script.version.to_string();
    let version = escape(&version);
    let source = source_label(script);

    writeln!(out)?;
    writeln!(out, "[{label}] {name} {version} ({source})")?;

    match &script.outcome {
        Outcome::Analyzed(findings) => {
            let mut findings: Vec<&Finding> = findings.iter().collect();
            // Those without a location (None) come first within a file
            findings.sort_by_key(|finding| {
                (&finding.file, finding.site.as_ref().map(|site| site.location))
            });

            for finding in findings {
                let location = location_label(finding);
                let rule = finding.rule.id();
                // In the reverse order, `\u{1b}` could be cut in the middle
                let message = truncate(&finding.message, MAX_SNIPPET_CHARS);
                let message = escape(&message);
                writeln!(out, "  {location:<location_width$}{rule:<rule_width$}{message}")?;
            }
        }
        Outcome::Error(reason) => writeln!(out, "  {}", escape(reason))?,
    }

    Ok(())
}

/// Widths of the location and `rule` columns (the longest of all `finding`s shown, in characters,
/// plus the space).
/// - Example: `fs-write` at `build.rs:19:15` and `set-executable` at `build.rs:21:9` -> `(16, 17)`
fn column_widths(scripts: &[&ScriptReport]) -> (usize, usize) {
    let (mut location_width, mut rule_width) = (0, 0);

    for script in scripts {
        let Outcome::Analyzed(findings) = &script.outcome else { continue };
        for finding in findings {
            // Escaping changes the length, so count the string that is shown
            location_width = location_width.max(location_label(finding).chars().count());
            rule_width = rule_width.max(finding.rule.id().len());
        }
    }

    (location_width + LOCATION_GAP, rule_width + RULE_GAP)
}

/// Label of the source (`crates.io`, the `source` string, or the package root for a `path`
/// dependency). Already escaped.
fn source_label(script: &ScriptReport) -> String {
    match &script.source {
        Some(source) if source.is_crates_io() => "crates.io".to_string(),
        Some(source) => escape(&source.repr).into_owned(),
        None => escape(script.root.as_str()).into_owned(),
    }
}

/// Label of the location (`build.rs:12:5`, or `Cargo.toml` without a location). Already escaped.
fn location_label(finding: &Finding) -> String {
    let file = escape(&finding.file);
    match &finding.site {
        Some(site) => format!("{file}:{}:{}", site.location.line, site.location.column),
        None => file.into_owned(),
    }
}

/// Count and unit. Singular only for 1 (`1 error`, `0 errors`).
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

    /// Creates a `ScriptReport` with the given contents (`root` is fixed).
    fn script(name: &str, version: &str, source: Option<&str>, outcome: Outcome) -> ScriptReport {
        ScriptReport {
            name: name.to_string(),
            version: Version::parse(version).unwrap(),
            source: source.map(|repr| Source { repr: repr.to_string() }),
            root: "/work/\x1bdep".into(),
            outcome,
        }
    }

    /// Creates a `finding` with the given contents. `location` is (line, column).
    fn finding(rule: Rule, file: &str, location: Option<(usize, usize)>, message: &str) -> Finding {
        let site = location.map(|(line, column)| Site {
            location: Location { line, column },
            snippet: String::new(),
        });
        Finding { rule, file: file.to_string(), site, message: message.to_string() }
    }

    /// Checks that the output matches the example in the README.
    #[test]
    fn test_readme_example() {
        // Inserted in the reverse of the displayed order, to check sorting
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

    /// Checks that only the counts are shown if all are recognized.
    #[test]
    fn test_all_recognized() {
        let scripts = vec![script("clean", "1.0.0", CRATES_IO, Outcome::Analyzed(vec![]))];

        // insta ignores differences in trailing newlines, so compare with `assert_eq!`
        assert_eq!(
            render(&ScanResult { scripts, proc_macros: 0 }),
            "cargo-buildscan: 1 build script, 1 recognized, 0 reported, 0 errors\n"
        );
    }

    /// Checks that the output is sorted by severity, name, and version with error last, and checks
    /// the labels for the source and for findings without a location.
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
            script("same", "0.10.0", CRATES_IO, spawn()), // as a string, this would come before 0.9.0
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

    /// Checks that all strings from crates are escaped, and that columns are aligned by that
    /// length.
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
                    // A newline cannot create a fake line
                    finding(Rule::Net, "\x1b.rs", Some((2, 1)), "a\n[HIGH] fake"),
                    finding(Rule::Net, "build.rs", Some((1, 1)), &long), // file takes priority over location
                ]),
            ),
            // A path dependency shows root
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
