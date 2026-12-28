use crate::{
    config::net::{HTTP_CRATES, MODULES},
    judge::{Check, Context, Finding, PathPos, PathRef, Rule},
    names,
};

/// `net`: ネットワークの使用を報告するルール
pub struct Net;

impl Check for Net {
    /// 監視対象のモジュールかHTTPクレートを指すパスを報告する
    fn path(&self, cx: &mut Context, path: &PathRef, pos: PathPos) {
        let matched_module = MODULES.iter().any(|module| path.starts_with(module));
        let matched_http = uses_http_crate(path, pos);

        if matched_http || matched_module {
            let message = match &pos {
                PathPos::Use => format!("use {}", path.display), // display に use は含まれないため，use を先頭に付加する
                _ => path.display.clone(),
            };
            cx.report(Rule::Net, path.span, message);
        }
    }

    /// 既知のHTTPクレートの `extern crate` を報告する
    fn extern_crate(&self, cx: &mut Context, item: &syn::ItemExternCrate) {
        let name = names::ident_name(&item.ident);
        let matched_http = HTTP_CRATES.contains(&name.as_str());

        if matched_http {
            cx.report(Rule::Net, item.ident.span(), format!("extern crate {}", name));
        }
    }
}

/// いずれかの候補が既知のHTTPクレートのパスか
/// - 検知条件: 候補の先頭が `HTTP_CRATES` にあり，かつ (`pos == PathPos::Use` または候補が2セグメント以上)
/// - ただし，1セグメントの値は変数 (`let curl = ..`) なので除く
fn uses_http_crate(path: &PathRef, pos: PathPos) -> bool {
    path.candidates.iter().any(|candidate| {
        (pos == PathPos::Use || candidate.len() >= 2)
            && candidate.first().is_some_and(|name| HTTP_CRATES.contains(&name.as_str()))
    })
}

/// build-dependency にある既知のHTTPクレートを，位置なしの `finding` にする
pub fn check_build_deps(build_deps: &[&str]) -> Vec<Finding> {
    let mut findings: Vec<Finding> = Vec::new();
    for dep_name in build_deps {
        let normalized = normalize(dep_name);

        // HTTP_CRATES と正規化した dep_name が一致した場合のみ報告する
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

/// パッケージ名の `-` を `_` に揃える (`http-req` -> `http_req`)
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

    /// `src` を `Net` だけで判定し，`[(列, message)]` を返す
    /// - 例: `fn m() { ureq::get(url); }` -> `[(10, "ureq::get")]`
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

    /// パスと `extern crate` の該当・非該当
    #[test]
    fn reports_network_usage() {
        let cases: &[(&str, &[(usize, &str)])] = &[
            // 監視対象のモジュール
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
            // HTTPクレート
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
            // 非該当
            ("use std::io;", &[]),
            ("fn m() { my::net::f(); }", &[]), // 先頭が std ではない
            ("fn m() { x::reqwest::get(); }", &[]), // 先頭がクレート名ではない
            ("fn m() { let curl = 1; f(curl); }", &[]), // 変数
            ("extern crate std as s;", &[]),   // HTTP クレートではない
            ("extern crate internet;", &[]),   // 部分一致ではない
            (r#"fn m() { println!("{:?}", ureq::get(url)); }"#, &[]), // マクロの中は解析しない
        ];

        for (src, want) in cases {
            let findings = net_findings(src);
            let got: Vec<(usize, &str)> =
                findings.iter().map(|(column, message)| (*column, message.as_str())).collect();
            assert_eq!(got, *want, "{src}");
        }
    }

    /// build-dependency の該当・非該当と，`message` に元の名前が残ること
    #[test]
    fn check_build_deps_reports_http_crates() {
        let cases: &[(&[&str], &[&str])] = &[
            // 非該当
            (&[], &[]),
            (&["cc", "serde"], &[]),
            (&["curl-sys"], &[]), // 部分一致ではない
            // 該当
            (&["reqwest"], &["build-dependency `reqwest`"]),
            (&["http-req"], &["build-dependency `http-req`"]), // 照合は正規化後，表示は元の名前
            (&["http_req"], &["build-dependency `http_req`"]),
            // 該当するものだけを，渡した順に返す
            (
                &["cc", "reqwest", "http-req"],
                &["build-dependency `reqwest`", "build-dependency `http-req`"],
            ),
        ];

        for (build_deps, want) in cases {
            let findings = check_build_deps(build_deps);
            let messages: Vec<&str> = findings.iter().map(|f| f.message.as_str()).collect();
            assert_eq!(messages, *want, "{build_deps:?}");

            // メタデータによる判定のため，位置を持たない
            for finding in &findings {
                assert_eq!(finding.rule, Rule::Net, "{build_deps:?}");
                assert_eq!(finding.file, "Cargo.toml", "{build_deps:?}");
                assert_eq!(finding.site, None, "{build_deps:?}");
            }
        }
    }
}
