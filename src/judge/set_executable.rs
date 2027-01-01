//! The `set-executable` rule. The watched names are in `config::set_executable`.

use crate::{
    config::set_executable::NAMES,
    judge::{Check, Context, PathPos, PathRef, Rule},
    names,
};

/// `set-executable`: rule that reports names used to grant execute permission. The value of the
/// permissions is not examined.
pub struct SetExecutable;
impl Check for SetExecutable {
    /// Reports paths whose name is in `NAMES`, regardless of where they appear.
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

    /// Reports method calls whose name is in `NAMES`.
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

    /// Judges `src` with `SetExecutable` only, and returns `[(column, message)]`.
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

    /// Paths and method calls that are reported and not reported.
    #[test]
    fn reports_set_executable() {
        let cases: &[(&str, &[(usize, &str)])] = &[
            // Reported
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
            // Not reported
            ("fn m() { file.set_len(0); }", &[]), // different name
            ("fn set_mode() {}", &[]),            // a definition is not a path
            ("fn m() { opts.mode(0o755); }", &[]), // out of scope for v0.1
            ("fn m() { reset_mode(); }", &[]),    // not a partial match
            ("fn m() { set_mode::run(); }", &[]), // not the last segment
            ("use std::os::unix::fs::PermissionsExt;", &[]), // importing the trait alone is not reported
            // False positive: a variable with the same name is reported too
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
