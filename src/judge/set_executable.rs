use crate::{
    config::set_executable::NAMES,
    judge::{Check, Context, PathPos, PathRef, Rule},
    names,
};

/// `set-executable`: 権限付与を報告するルール
pub struct SetExecutable;
impl Check for SetExecutable {
    /// 名前が `NAMES` にあるパスを，出現位置によらず報告する
    fn path(&self, cx: &mut Context, path: &PathRef, pos: PathPos) {
        let matched_name = path.last_is(NAMES);

        if matched_name {
            let message = match &pos {
                PathPos::Use => format!("use {}", path.display),
                _ => path.display.clone(),
            };
            cx.report(Rule::SetExecutable, path.span, message);
        }
    }

    /// 名前が `NAMES` にあるメソッド呼び出しを報告する
    fn method_call(&self, cx: &mut Context, call: &syn::ExprMethodCall) {
        let method_name = names::ident_name(&call.method);
        let matched_name = NAMES.contains(&method_name.as_str());

        if matched_name {
            cx.report(Rule::SetExecutable, call.method.span(), method_name);
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        judge::{Check, Rule, run, set_executable::SetExecutable},
        names::Aliases,
        source::Source,
    };

    /// `src` を `SetExecutable` だけで判定し，`[(列, message)]` を返す
    fn set_executable_findings(src: &str) -> Vec<(usize, String)> {
        let mut result: Vec<(usize, String)> = Vec::new();
        let file = syn::parse_file(src).unwrap();
        let aliases = Aliases::build(&file);
        let source = Source::new("build.rs".to_string(), src.to_string());
        let checks: &[&dyn Check] = &[&SetExecutable];

        let findings = run(&file, &source, &aliases, checks);

        for finding in findings {
            assert_eq!(finding.rule, Rule::SetExecutable, "{src}");
            let column = finding.site.unwrap().location.column;
            let message = finding.message;
            result.push((column, message));
        }

        result
    }

    /// パスとメソッド呼び出しの該当・非該当
    #[test]
    fn reports_set_executable() {
        let cases: &[(&str, &[(usize, &str)])] = &[
            // 該当
            ("fn m() { perms.set_mode(0o755); }", &[(16, "set_mode")]),
            ("fn m() { perms.r#set_mode(0o755); }", &[(16, "set_mode")]),
            ("fn m() { file.set_permissions(perms); }", &[(15, "set_permissions")]),
            (
                "fn m() { <Permissions as PermissionsExt>::from_mode(0o755); }",
                &[(10, "<Permissions as PermissionsExt>::from_mode")],
            ),
            (
                "fn m() { fs::set_permissions(p, Permissions::from_mode(0o755)); }",
                &[(10, "fs::set_permissions"), (33, "Permissions::from_mode")],
            ),
            ("fn m() { let f = fs::set_permissions; }", &[(18, "fs::set_permissions")]),
            (
                "use std::fs::set_permissions as sp; fn m() { sp(p, perms); }",
                &[(14, "use std::fs::set_permissions"), (46, "sp")],
            ),
            // 非該当
            ("fn m() { file.set_len(0); }", &[]),  // 別の名前
            ("fn set_mode() {}", &[]),             // 定義はパスではない
            ("fn m() { opts.mode(0o755); }", &[]), // v0.1対象外
            ("fn m() { reset_mode(); }", &[]),     // 部分一致ではない
            ("fn m() { set_mode::run(); }", &[]),  // 末尾のセグメントではない
            ("use std::os::unix::fs::PermissionsExt;", &[]), // トレイトの import だけでは報告しない
            // 過検出: 同名の変数も報告する
            ("fn m() { let set_mode = true; f(set_mode); }", &[(33, "set_mode")]),
        ];

        for (src, want) in cases {
            let findings = set_executable_findings(src);
            let got: Vec<(usize, &str)> =
                findings.iter().map(|(column, message)| (*column, message.as_str())).collect();
            assert_eq!(got, *want, "{src}");
        }
    }
}
