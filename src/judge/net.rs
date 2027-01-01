//! The `net` rule. The watched names are in `config::net`.

use crate::{
    config::net::{HTTP_CRATES, MODULES},
    judge::{Check, Context, Finding, PathPos, PathRef, Rule},
    names,
};

/// `net`: rule that reports use of the network.
pub struct Net;

impl Check for Net {
    /// Reports paths that refer to a watched module or an HTTP crate.
    fn path(&self, cx: &mut Context, path: &PathRef, pos: PathPos) {
        let matched_module = MODULES.iter().any(|module| path.starts_with(module));
        let matched_http = uses_http_crate(path, pos);

        if matched_http || matched_module {
            let message = match &pos {
                PathPos::Use => format!("use {}", path.display), // display lacks `use`, so prepend it
                _ => path.display.clone(),
            };
            cx.report(Rule::Net, path.span, message);
        }
    }

    /// Reports `extern crate` of a known HTTP crate.
    fn extern_crate(&self, cx: &mut Context, item: &syn::ItemExternCrate) {
        let name = names::ident_name(&item.ident);
        let matched_http = HTTP_CRATES.contains(&name.as_str());

        if matched_http {
            cx.report(Rule::Net, item.ident.span(), format!("extern crate {}", name));
        }
    }
}

/// Whether any candidate is a path of a known HTTP crate.
/// - Condition: the start of the candidate is in `HTTP_CRATES`, and either `pos == PathPos::Use` or
///   the candidate has 2 or more segments.
/// - A candidate with 1 segment is excluded except in `use`, because it cannot be told apart from a
///   variable (`let curl = ..`).
fn uses_http_crate(path: &PathRef, pos: PathPos) -> bool {
    path.candidates.iter().any(|candidate| {
        (pos == PathPos::Use || candidate.len() >= 2)
            && candidate.first().is_some_and(|name| HTTP_CRATES.contains(&name.as_str()))
    })
}

/// Makes each known HTTP crate in the build-dependencies a `finding` without a location.
pub fn check_build_deps(build_deps: &[&str]) -> Vec<Finding> {
    let mut findings: Vec<Finding> = Vec::new();
    for dep_name in build_deps {
        let normalized = normalize(dep_name);

        // Report only if the normalized dep_name matches HTTP_CRATES
        if HTTP_CRATES.contains(&normalized.as_str()) {
            let finding = Finding::without_location(
                Rule::Net,
                "Cargo.toml".into(),
                format!("build-dependency `{dep_name}`"),
            );
            findings.push(finding);
        }
    }

    findings
}

/// Changes `-` in a package name to `_` (`http-req` -> `http_req`).
fn normalize(name: &str) -> String {
    name.replace("-", "_")
}

#[cfg(test)]
mod tests {
    use crate::{
        judge::{
            Check, Rule,
            net::{Net, check_build_deps},
            run,
        },
        names::Aliases,
        source::Source,
    };

    /// Judges `src` with `Net` only, and returns `[(column, message)]`.
    /// - Example: `fn m() { ureq::get(url); }` -> `[(10, "ureq::get")]`
    fn net_findings(src: &str) -> Vec<(usize, String)> {
        let mut result: Vec<(usize, String)> = Vec::new();
        let file = syn::parse_file(src).unwrap();
        let aliases = Aliases::build(&file);
        let source = Source::new("build.rs".to_string(), src.to_string());
        let checks: &[&dyn Check] = &[&Net];

        let findings = run(&file, &source, &aliases, checks);

        for finding in findings {
            assert_eq!(finding.rule, Rule::Net, "{src}");
            let column = finding.site.unwrap().location.column;
            let message = finding.message;
            result.push((column, message));
        }

        result
    }

    /// Paths and `extern crate` that are reported and not reported.
    #[test]
    fn reports_network_usage() {
        let cases: &[(&str, &[(usize, &str)])] = &[
            // Watched modules
            (
                "fn m() { std::net::TcpStream::connect(a); }",
                &[(10, "std::net::TcpStream::connect")],
            ),
            (
                "use std::net::TcpStream; fn m() { TcpStream::connect(a); }",
                &[(15, "use std::net::TcpStream"), (35, "TcpStream::connect")],
            ),
            ("use std::net::*;", &[(15, "use std::net::*")]),
            ("use std::os::unix::net::UnixStream;", &[(25, "use std::os::unix::net::UnixStream")]),
            ("fn f(s: std::net::TcpStream) {}", &[(9, "std::net::TcpStream")]),
            (
                "extern crate std as s; fn m() { s::net::TcpStream::connect(a); }",
                &[(33, "s::net::TcpStream::connect")],
            ),
            // HTTP crates
            ("fn m() { ureq::get(url); }", &[(10, "ureq::get")]),
            ("fn m() { let f = ureq::get; }", &[(18, "ureq::get")]),
            ("use ureq;", &[(5, "use ureq")]),
            ("use ureq as u; fn m() { u::get(url); }", &[(5, "use ureq"), (25, "u::get")]),
            ("use ureq::get; fn m() { get(url); }", &[(11, "use ureq::get"), (25, "get")]),
            ("extern crate ureq;", &[(14, "extern crate ureq")]),
            (
                "extern crate ureq as u; fn m() { u::get(url); }",
                &[(14, "extern crate ureq"), (34, "u::get")],
            ),
            // Not reported
            ("use std::io;", &[]),
            ("fn m() { my::net::f(); }", &[]), // does not start with std
            ("fn m() { x::reqwest::get(); }", &[]), // does not start with the crate name
            ("fn m() { let curl = 1; f(curl); }", &[]), // variable
            ("extern crate std as s;", &[]),   // not an HTTP crate
            ("extern crate internet;", &[]),   // not a partial match
            (r#"fn m() { println!("{:?}", ureq::get(url)); }"#, &[]), // macro contents are not analyzed
        ];

        for (src, want) in cases {
            let findings = net_findings(src);
            let got: Vec<(usize, &str)> =
                findings.iter().map(|(column, message)| (*column, message.as_str())).collect();
            assert_eq!(got, *want, "{src}");
        }
    }

    /// Checks which build-dependencies are reported, and that `message` keeps the original name.
    #[test]
    fn check_build_deps_reports_http_crates() {
        let cases: &[(&[&str], &[&str])] = &[
            // Not reported
            (&[], &[]),
            (&["cc", "serde"], &[]),
            (&["curl-sys"], &[]), // not a partial match
            // Reported
            (&["reqwest"], &["build-dependency `reqwest`"]),
            (&["http-req"], &["build-dependency `http-req`"]), // matched after normalizing, shown as is
            (&["http_req"], &["build-dependency `http_req`"]),
            // Returns only those that match, in the order given
            (
                &["cc", "reqwest", "http-req"],
                &["build-dependency `reqwest`", "build-dependency `http-req`"],
            ),
        ];

        for (build_deps, want) in cases {
            let findings = check_build_deps(build_deps);
            let messages: Vec<&str> = findings.iter().map(|f| f.message.as_str()).collect();
            assert_eq!(messages, *want, "{build_deps:?}");

            // Has no location, because it is judged from metadata
            for finding in &findings {
                assert_eq!(finding.rule, Rule::Net, "{build_deps:?}");
                assert_eq!(finding.file, "Cargo.toml", "{build_deps:?}");
                assert_eq!(finding.site, None, "{build_deps:?}");
            }
        }
    }
}
