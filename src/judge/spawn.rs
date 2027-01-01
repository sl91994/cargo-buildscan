//! The `spawn` rule. The watched names and the allowed programs are in `config::spawn`.

use crate::{
    config::spawn::{
        ALLOWED_PROGRAM_ENVS, ALLOWED_PROGRAM_LITERALS, ENV_READ_FNS, FNS, PASSTHROUGH_FNS,
    },
    judge::{Check, Context, PathPos, PathRef, Rule},
};

/// `spawn`: rule that reports starting a process that cannot be determined to be rustc.
pub struct Spawn;
impl Check for Spawn {
    /// Reports a match with `FNS` at `PathPos::Value`.
    fn path(&self, cx: &mut Context, path: &PathRef, pos: PathPos) {
        if pos == PathPos::Value {
            let matched_fns = path.ends_with_any(FNS);
            if matched_fns {
                let message = format!("{} (used as a value)", path.display);
                cx.report(Rule::Spawn, path.span, message);
            }
        }
    }
    /// On a match with `FNS`, checks the first argument with `is_allowed_program()`, and reports it
    /// if it is not allowed.
    fn call(&self, cx: &mut Context, callee: &PathRef, call: &syn::ExprCall) {
        if !callee.ends_with_any(FNS) {
            return; // not watched
        }

        let program = call.args.first();
        if program.is_some_and(|arg| is_allowed_program(arg, cx)) {
            return; // determined to start rustc
        }

        let message = match program.and_then(str_literal) {
            Some(value) => format!("{}({value:?})", callee.display),
            None => format!("{} (program is not rustc)", callee.display),
        };

        cx.report(Rule::Spawn, callee.span, message);
    }
}

/// Whether the program expression can be determined to start rustc.
/// - For a method call, only the receiver and the arguments are checked, not the method name
///   (`"rustc".anything()` is also allowed).
fn is_allowed_program(expr: &syn::Expr, cx: &Context) -> bool {
    match expr {
        syn::Expr::Lit(_) => {
            // A Lit::Str string that is one of the allowed literals
            str_literal(expr)
                .is_some_and(|value| ALLOWED_PROGRAM_LITERALS.contains(&value.as_str()))
        }
        syn::Expr::Reference(expr_reference) => is_allowed_program(&expr_reference.expr, cx),
        syn::Expr::Try(expr_try) => is_allowed_program(&expr_try.expr, cx),
        syn::Expr::Paren(expr_paren) => is_allowed_program(&expr_paren.expr, cx),
        syn::Expr::Group(expr_group) => is_allowed_program(&expr_group.expr, cx),
        syn::Expr::Unary(expr_unary) => {
            // Recurse into the inside only for UnOp::Deref
            matches!(expr_unary.op, syn::UnOp::Deref(_)) && is_allowed_program(&expr_unary.expr, cx)
        }
        syn::Expr::MethodCall(expr_method_call) => {
            // Recurse into the receiver and all arguments
            is_allowed_program(&expr_method_call.receiver, cx)
                && expr_method_call.args.iter().all(|arg| is_allowed_program(arg, cx))
        }
        syn::Expr::Closure(expr_closure) => {
            // Recurse into the body of the closure
            is_allowed_program(&expr_closure.body, cx)
        }
        syn::Expr::Call(expr_call) => is_allowed_call(expr_call, cx),
        syn::Expr::Path(expr_path) => {
            // Matches PASSTHROUGH_FNS (variables do not match)
            let path = cx.path_ref(expr_path.qself.as_ref(), &expr_path.path);
            path.ends_with_any(PASSTHROUGH_FNS)
        }
        _ => false, // unknown forms are not allowed and are reported
    }
}

/// Whether a function call can be determined to return the rustc program.
/// - Example: `env::var("RUSTC")` -> `true`, `env::var("CC")` -> `false`
fn is_allowed_call(call: &syn::ExprCall, cx: &Context) -> bool {
    // Not allowed if the function side is not a path (such as (f)(x))
    let syn::Expr::Path(func) = &*call.func else { return false };
    let callee = cx.path_ref(func.qself.as_ref(), &func.path);

    // Reading an environment variable: 1 argument, with an allowed function name and literal
    if callee.ends_with_any(ENV_READ_FNS) {
        return call.args.len() == 1
            && str_literal(&call.args[0])
                .is_some_and(|name| ALLOWED_PROGRAM_ENVS.contains(&name.as_str()));
    }

    // Functions that just wrap their arguments: all arguments must be allowed. Other functions are
    // not allowed
    callee.ends_with_any(PASSTHROUGH_FNS) && call.args.iter().all(|arg| is_allowed_program(arg, cx))
}

/// Returns the value if the expression is a string literal (`"git"` -> `Some("git")`).
fn str_literal(expr: &syn::Expr) -> Option<String> {
    match expr {
        syn::Expr::Lit(syn::ExprLit { lit: syn::Lit::Str(lit_str), .. }) => Some(lit_str.value()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use crate::{judge::run, names::Aliases, source::Source};

    use super::*;

    /// Judges the expression `src` with `is_allowed_program()`.
    fn is_allowed(src: &str) -> bool {
        let expr = syn::parse_str::<syn::Expr>(src).unwrap();
        let aliases = Aliases::default(); // no aliases
        let source = Source::new("build.rs".to_string(), src.to_string());
        let cx = Context { source: &source, aliases: &aliases, findings: Vec::new() };
        is_allowed_program(&expr, &cx)
    }

    /// Judges `src` with `Spawn` only, and returns `[(column, message)]`.
    fn spawn_findings(src: &str) -> Vec<(usize, String)> {
        let mut result: Vec<(usize, String)> = Vec::new();
        let file = syn::parse_file(src).unwrap();
        let aliases = Aliases::build(&file);
        let source = Source::new("build.rs".to_string(), src.to_string());
        let checks: &[&dyn Check] = &[&Spawn];

        let findings = run(&file, &source, &aliases, checks);

        for finding in findings {
            assert_eq!(finding.rule, Rule::Spawn, "{src}");
            let column = finding.site.unwrap().location.column;
            let message = finding.message;
            result.push((column, message));
        }

        result
    }

    /// Tests for `is_allowed_program()`.
    #[test]
    fn test_is_allowed_program() {
        let cases: &[(&str, bool)] = &[
            // Allowed
            (r#""rustc""#, true),
            (r#"("rustc")"#, true),                    // parentheses
            (r#"env::var("RUSTC")?"#, true),           // `?`
            (r#"&*env::var("RUSTC").unwrap()"#, true), // reference and dereference
            (r#"env::var_os("RUSTC_WRAPPER").unwrap()"#, true),
            (r#"env::var_os("RUSTC_WORKSPACE_WRAPPER").unwrap()"#, true),
            (r#"env::var_os("RUSTC").unwrap_or_else(|| "rustc".into())"#, true), // closure
            (r#"env::var_os("RUSTC").map(PathBuf::from).unwrap()"#, true), // function passed as a value
            (r#"env::var("RUSTC").unwrap_or(String::from("rustc"))"#, true),
            (r#"<OsString>::from("rustc")"#, true),
            (r#"Some("rustc").unwrap()"#, true),
            (r#"Ok(env::var("RUSTC")?)"#, true),
            // Not allowed: literals
            (r#""git""#, false),
            (r#"b"rustc""#, false), // not a string literal
            // Not allowed: variables, fields, macros
            ("rustc", false),
            ("from", false), // the end of `PathBuf::from` alone does not match
            ("self.rustc", false),
            (r#"format!("rustc")"#, false),
            // Not allowed: function calls
            (r#"cargo_env_var("RUSTC")"#, false), // helper function
            (r#"(f)("rustc")"#, false),           // the function side is not a path
            (r#"evil::var("RUSTC")"#, false),     // not `env::var`
            (r#"env::var("CC")"#, false),
            (r#"env::var("rustc")"#, false), // the name of an environment variable, not a program
            ("env::var(name)", false),       // the name is not a literal
            (r#"String::from("sh")"#, false),
            // Not allowed: method calls
            (r#""sh".to_string()"#, false), // receiver
            (r#"env::var("RUSTC").unwrap_or("sh".into())"#, false), // argument
            (r#""rustc".replace("rustc", "sh")"#, false), // second argument
            (r#"env::var("RUSTC").map(|_| "sh")"#, false), // body of the closure
            // False positive: starts rustc, but is not allowed
            (r#"env::var("RUSTC").expect("RUSTC is not set")"#, false),
            (r#"env::var_os("RUSTC").unwrap_or_else(|| { "rustc".into() })"#, false),
        ];

        for (src, want) in cases {
            assert_eq!(&is_allowed(src), want, "{src}");
        }
    }

    /// Paths and child process calls that are reported and not reported.
    #[test]
    fn reports_spawn() {
        let cases: &[(&str, &[(usize, &str)])] = &[
            // Reported: calls
            (r#"fn m() { Command::new("git"); }"#, &[(10, r#"Command::new("git")"#)]),
            (r#"fn m() { Command::new("a\"b"); }"#, &[(10, r#"Command::new("a\"b")"#)]), // escaping of quotes
            ("fn m() { Command::new(x); }", &[(10, "Command::new (program is not rustc)")]),
            ("fn m() { Command::new(); }", &[(10, "Command::new (program is not rustc)")]), // no arguments
            (
                r#"use std::process::Command as C; fn m() { C::new("sh"); }"#,
                &[(42, r#"C::new("sh")"#)],
            ),
            (r#"fn m() { <Command>::new("sh"); }"#, &[(10, r#"<Command>::new("sh")"#)]),
            (
                r#"fn m() { tokio::process::Command::new("sh"); }"#,
                &[(10, r#"tokio::process::Command::new("sh")"#)],
            ),
            // Reported: appears as a value
            ("fn m() { let f = Command::new; }", &[(18, "Command::new (used as a value)")]),
            ("fn m() { x.map(Command::new); }", &[(16, "Command::new (used as a value)")]),
            // False positive: variables are not followed
            (
                r#"fn m() { let rustc = env::var("RUSTC")?; Command::new(rustc); }"#,
                &[(42, "Command::new (program is not rustc)")],
            ),
            // Not reported
            (r#"fn m() { Command::new("rustc").arg("git").spawn(); }"#, &[]), // only the program is checked
            (r#"use std::env::var_os as v; fn m() { Command::new(v("RUSTC")?); }"#, &[]), // alias
            ("use std::process::Command; fn f(c: Command) {}", &[]),          // use and type
            ("fn m() { Vec::new(); }", &[]),                                  // new of another type
            ("fn m() { x.unwrap_or_else(String::new); }", &[]),
            (r#"fn m() { println!("{:?}", Command::new("sh")); }"#, &[]), // macro contents are not analyzed
        ];

        for (src, want) in cases {
            let findings = spawn_findings(src);
            let got: Vec<(usize, &str)> =
                findings.iter().map(|(column, message)| (*column, message.as_str())).collect();
            assert_eq!(got, *want, "{src}");
        }
    }
}
