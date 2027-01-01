//! Fixture tests.
//!
//! Analyzes each `tests/fixtures/<category>/*.rs.txt` as the root file of a build script, and
//! compares the result with the expected values written in markers in the file.
//!
//! - `//~ net spawn`: one `net` and one `spawn` on that line (`//~ net net` for two of the same
//!   rule)
//! - `//~? unanalyzable`: one `unanalyzable` without a location (may be written on any line)
//!
//! There are two categories: `benign` (0 `finding`s) and `malicious` (1 or more).

use std::{
    fs,
    path::{Path, PathBuf},
};

use cargo_buildscan::{judge::Finding, scan::analyze_source, source::Source};

/// (line, rule ID). A finding without a location is on line 0.
type Key = (usize, String);

/// Mark of a comment that gives the expected `finding`s.
const MARKER: &str = "//~";

/// Extension of fixtures. Not `.rs`, so that they are not built by mistake.
const EXTENSION: &str = ".rs.txt";

/// Reads `//~ rule1 rule2` (on that line) and `//~? rule` (without a location), and returns them
/// sorted.
fn expectations(text: &str) -> Vec<Key> {
    let mut keys: Vec<Key> = Vec::new();

    for (index, line_text) in text.lines().enumerate() {
        let Some((_, marked)) = line_text.split_once(MARKER) else { continue };

        let (line, rules) = match marked.strip_prefix('?') {
            Some(rules) => (0, rules),
            None => (index + 1, marked), // make it one-based, to match Location::line
        };

        keys.extend(rules.split_whitespace().map(|rule| (line, rule.to_string())));
    }

    keys.sort();
    keys
}

/// Line of a `finding`. 0 if it has no location.
fn line_of(finding: &Finding) -> usize {
    finding.site.as_ref().map_or(0, |site| site.location.line)
}

/// Converts `finding`s to `Key`s and returns them sorted.
fn actual(findings: &[Finding]) -> Vec<Key> {
    let mut keys: Vec<Key> =
        findings.iter().map(|finding| (line_of(finding), finding.rule.id().to_string())).collect();

    keys.sort();
    keys
}

/// Analyzes the text of a fixture, compares it with the expected values, and returns an explanation
/// if they do not match.
fn compare(category: &str, file_name: &str, text: &str) -> Option<String> {
    let has_marker = text.contains(MARKER);

    match category {
        "benign" if has_marker => {
            return Some(format!("benign fixture must not contain `{MARKER}`"));
        }
        // If a forgotten marker coincides with a missed detection, both would be 0 and would match
        "malicious" if !has_marker => {
            return Some(format!("malicious fixture must contain `{MARKER}`"));
        }
        "benign" | "malicious" => {}
        _ => return Some(format!("unknown category `{category}`")),
    }

    let findings = analyze_source(Source::new(file_name.to_string(), text.to_string()));
    let (want, got) = (expectations(text), actual(&findings));

    // Sorted Vecs are compared, so duplicates of the same rule on the same line are also detected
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

/// Checks one file, and returns an explanation if it does not match.
fn check(category: &str, path: &Path) -> Option<String> {
    let file_name = path.file_name().unwrap_or_default().to_string_lossy();

    // If this were ignored, a fixture with the wrong extension would pass without being checked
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

/// Returns the paths directly under `dir`, sorted (the order of `read_dir()` is not defined).
fn entries(dir: &Path) -> Vec<PathBuf> {
    let read_dir = fs::read_dir(dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));

    let mut paths: Vec<PathBuf> = read_dir
        .map(|entry| entry.unwrap_or_else(|err| panic!("{}: {err}", dir.display())).path())
        .collect();

    paths.sort();
    paths
}

/// Checks all fixtures and reports the mismatches together.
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

    // Guards against passing without checking any file, for example because of a wrong path
    assert!(count > 0, "no fixtures found in {}", root.display());
    assert!(
        failures.is_empty(),
        "{} of {count} fixtures failed\n\n{}",
        failures.len(),
        failures.join("\n\n")
    );
}

/// Tests for `expectations()`.
#[test]
fn test_expectations() {
    let cases: &[(&str, &[(usize, &str)])] = &[
        ("fn main() {}", &[]),
        ("a\nb //~ net", &[(2, "net")]),
        // Returned sorted
        ("a //~ spawn net", &[(1, "net"), (1, "spawn")]),
        // Duplicates are kept
        ("a //~ net net", &[(1, "net"), (1, "net")]),
        // Without a location, the line is 0
        ("a //~ net\n//~? unanalyzable", &[(0, "unanalyzable"), (1, "net")]),
        ("a //~ net\r\nb //~ spawn\r\n", &[(1, "net"), (2, "spawn")]),
        // URLs and ordinary comments are not markers
        ("get(\"https://example.invalid/~x\"); // net", &[]),
    ];

    for (text, want) in cases {
        let want: Vec<Key> = want.iter().map(|(line, rule)| (*line, rule.to_string())).collect();
        assert_eq!(expectations(text), want, "{text}");
    }
}

/// Checks that `compare()` does not overlook mismatches.
#[test]
fn test_compare() {
    // [(category, text, string contained in the explanation (None if they match))]
    let cases: &[(&str, &str, Option<&str>)] = &[
        ("benign", "fn main() {}", None),
        ("benign", "fn main() { ureq::get(u); }", Some("actual:   [(1, \"net\")]")),
        ("benign", "fn main() { ureq::get(u); } //~ net", Some("must not contain")),
        ("malicious", "fn main() { ureq::get(u); } //~ net", None),
        ("malicious", "fn main() {}", Some("must contain")),
        // Missed detection, different line, different rule, different count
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
