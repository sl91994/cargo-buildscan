use crate::{
    config::{
        PathSuffix,
        spawn::{
            ALLOWED_PROGRAM_ENVS, ALLOWED_PROGRAM_LITERALS, ENV_READ_FNS, FNS, PASSTHROUGH_FNS,
        },
    },
    judge::{Check, Context, PathPos, PathRef, Rule},
};

/// `spawn`: 子プロセスの使用を報告するルール
pub struct Spawn;
impl Check for Spawn {
    /// `PathPos::Value` で `FNS` に一致すれば報告する
    fn path(&self, cx: &mut Context, path: &PathRef, pos: PathPos) {
        if pos == PathPos::Value {
            let matched_fns = matches_any(path, FNS);
            if matched_fns {
                let message = format!("{} (used as a value)", path.display);
                cx.report(Rule::Spawn, path.span, message);
            }
        }
    }
    /// `FNS` に一致すれば第1引数を `is_allowed_program()` で検査し，許可できなければ報告する
    fn call(&self, cx: &mut Context, callee: &PathRef, call: &syn::ExprCall) {
        if !matches_any(callee, FNS) {
            return; // 監視対象ではない
        }

        let program = call.args.first();
        if program.is_some_and(|arg| is_allowed_program(arg, cx)) {
            return; // rustc の起動と判定した
        }

        let message = match program.and_then(str_literal) {
            Some(value) => format!("{}({value:?})", callee.display),
            None => format!("{} (program is not rustc)", callee.display),
        };

        cx.report(Rule::Spawn, callee.span, message);
    }
}

/// program の式が rustc の起動と判定できるか
fn is_allowed_program(expr: &syn::Expr, cx: &Context) -> bool {
    match expr {
        syn::Expr::Lit(_) => {
            // Lit::Str の文字列，かつ許可リテラルにある
            str_literal(expr)
                .is_some_and(|value| ALLOWED_PROGRAM_LITERALS.contains(&value.as_str()))
        }
        syn::Expr::Reference(expr_reference) => is_allowed_program(&expr_reference.expr, cx),
        syn::Expr::Try(expr_try) => is_allowed_program(&expr_try.expr, cx),
        syn::Expr::Paren(expr_paren) => is_allowed_program(&expr_paren.expr, cx),
        syn::Expr::Group(expr_group) => is_allowed_program(&expr_group.expr, cx),
        syn::Expr::Unary(expr_unary) => {
            // UnOp::Deref のときだけ中身を再帰する
            matches!(expr_unary.op, syn::UnOp::Deref(_)) && is_allowed_program(&expr_unary.expr, cx)
        }
        syn::Expr::MethodCall(expr_method_call) => {
            // レシーバと全引数を再帰する
            is_allowed_program(&expr_method_call.receiver, cx)
                && expr_method_call.args.iter().all(|arg| is_allowed_program(arg, cx))
        }
        syn::Expr::Closure(expr_closure) => {
            // クロージャの body を再帰する
            is_allowed_program(&expr_closure.body, cx)
        }
        syn::Expr::Call(expr_call) => is_allowed_call(expr_call, cx),
        syn::Expr::Path(expr_path) => {
            // PASSTHROUGH_FNS に一致する (変数は不一致)
            let path = cx.path_ref(expr_path.qself.as_ref(), &expr_path.path);
            matches_any(&path, PASSTHROUGH_FNS)
        }
        _ => false, // 不明な形は許可せず報告する
    }
}

/// 関数呼び出しが rustc の program を返すと判定できるか
/// - 例: `env::var("RUSTC")` -> `true`，`env::var("CC")` -> `false`
fn is_allowed_call(call: &syn::ExprCall, cx: &Context) -> bool {
    // 関数側がパスでなければ不許可 ((f)(x) など)
    let syn::Expr::Path(func) = &*call.func else { return false };
    let callee = cx.path_ref(func.qself.as_ref(), &func.path);

    // 環境変数の読み取り: 引数が1つで，許可された名前の関数とリテラルか
    if matches_any(&callee, ENV_READ_FNS) {
        return call.args.len() == 1
            && str_literal(&call.args[0])
                .is_some_and(|name| ALLOWED_PROGRAM_ENVS.contains(&name.as_str()));
    }

    // 引数をそのまま包む関数: 全ての引数が許可されるか．それ以外の関数は不許可
    matches_any(&callee, PASSTHROUGH_FNS) && call.args.iter().all(|arg| is_allowed_program(arg, cx))
}

/// 式が文字列リテラルなら，その値を返す (`"git"` -> `Some("git")`)
fn str_literal(expr: &syn::Expr) -> Option<String> {
    match expr {
        syn::Expr::Lit(syn::ExprLit { lit: syn::Lit::Str(lit_str), .. }) => Some(lit_str.value()),
        _ => None,
    }
}

/// いずれかの `suffixes` にパスの末尾が一致するか
fn matches_any(path: &PathRef, suffixes: &[PathSuffix]) -> bool {
    suffixes.iter().any(|suffix| path.ends_with(suffix))
}

#[cfg(test)]
mod tests {
    use crate::{judge::run, names::Aliases, source::Source};

    use super::*;

    /// 式 `src` を `is_allowed_program()` で判定する
    fn is_allowed(src: &str) -> bool {
        let expr = syn::parse_str::<syn::Expr>(src).unwrap();
        let aliases = Aliases::default(); // 別名なし
        let source = Source::new("build.rs".to_string(), src.to_string());
        let cx = Context { source: &source, aliases: &aliases, findings: Vec::new() };
        is_allowed_program(&expr, &cx)
    }

    /// `src` を `Spawn` だけで判定し，`[(列, message)]` を返す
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

    /// `is_allowed_program()` に関するテスト
    #[test]
    fn test_is_allowed_program() {
        let cases: &[(&str, bool)] = &[
            // 許可
            (r#""rustc""#, true),
            (r#"("rustc")"#, true),                    // 括弧
            (r#"env::var("RUSTC")?"#, true),           // `?`
            (r#"&*env::var("RUSTC").unwrap()"#, true), // 参照・参照外し
            (r#"env::var_os("RUSTC_WRAPPER").unwrap()"#, true),
            (r#"env::var_os("RUSTC_WORKSPACE_WRAPPER").unwrap()"#, true),
            (r#"env::var_os("RUSTC").unwrap_or_else(|| "rustc".into())"#, true), // クロージャ
            (r#"env::var_os("RUSTC").map(PathBuf::from).unwrap()"#, true), // 関数を値として渡す
            (r#"env::var("RUSTC").unwrap_or(String::from("rustc"))"#, true),
            (r#"<OsString>::from("rustc")"#, true),
            (r#"Some("rustc").unwrap()"#, true),
            (r#"Ok(env::var("RUSTC")?)"#, true),
            // 不許可: リテラル
            (r#""git""#, false),
            (r#"b"rustc""#, false), // 文字列リテラルではない
            // 不許可: 変数，フィールド，マクロ
            ("rustc", false),
            ("from", false), // `PathBuf::from` の末尾だけでは一致しない
            ("self.rustc", false),
            (r#"format!("rustc")"#, false),
            // 不許可: 関数呼び出し
            (r#"cargo_env_var("RUSTC")"#, false), // ヘルパー関数
            (r#"(f)("rustc")"#, false),           // 関数側がパスではない
            (r#"evil::var("RUSTC")"#, false),     // `env::var` ではない
            (r#"env::var("CC")"#, false),
            (r#"env::var("rustc")"#, false), // 環境変数の名前であり，program ではない
            ("env::var(name)", false),       // 名前がリテラルではない
            (r#"String::from("sh")"#, false),
            // 不許可: メソッド呼び出し
            (r#""sh".to_string()"#, false), // レシーバ
            (r#"env::var("RUSTC").unwrap_or("sh".into())"#, false), // 引数
            (r#""rustc".replace("rustc", "sh")"#, false), // 2番目の引数
            (r#"env::var("RUSTC").map(|_| "sh")"#, false), // クロージャの本体
            // 過検出: rustc の起動だが許可しない
            (r#"env::var("RUSTC").expect("RUSTC is not set")"#, false),
            (r#"env::var_os("RUSTC").unwrap_or_else(|| { "rustc".into() })"#, false),
        ];

        for (src, want) in cases {
            assert_eq!(&is_allowed(src), want, "{src}");
        }
    }

    /// パスと子プロセス呼び出しの該当・非該当
    #[test]
    fn reports_spawn() {
        let cases: &[(&str, &[(usize, &str)])] = &[
            // 該当: 呼び出し
            (r#"fn m() { Command::new("git"); }"#, &[(10, r#"Command::new("git")"#)]),
            (r#"fn m() { Command::new("a\"b"); }"#, &[(10, r#"Command::new("a\"b")"#)]), // 引用符のエスケープ
            ("fn m() { Command::new(x); }", &[(10, "Command::new (program is not rustc)")]),
            ("fn m() { Command::new(); }", &[(10, "Command::new (program is not rustc)")]), // 引数なし
            (
                r#"use std::process::Command as C; fn m() { C::new("sh"); }"#,
                &[(42, r#"C::new("sh")"#)],
            ),
            (r#"fn m() { <Command>::new("sh"); }"#, &[(10, r#"<Command>::new("sh")"#)]),
            (
                r#"fn m() { tokio::process::Command::new("sh"); }"#,
                &[(10, r#"tokio::process::Command::new("sh")"#)],
            ),
            // 該当: 値としての出現
            ("fn m() { let f = Command::new; }", &[(18, "Command::new (used as a value)")]),
            ("fn m() { x.map(Command::new); }", &[(16, "Command::new (used as a value)")]),
            // 過検出: 変数はたどらない
            (
                r#"fn m() { let rustc = env::var("RUSTC")?; Command::new(rustc); }"#,
                &[(42, "Command::new (program is not rustc)")],
            ),
            // 非該当
            (r#"fn m() { Command::new("rustc").arg("git").spawn(); }"#, &[]), // program だけを見る
            (r#"use std::env::var_os as v; fn m() { Command::new(v("RUSTC")?); }"#, &[]), // 別名
            ("use std::process::Command; fn f(c: Command) {}", &[]),          // use と型
            ("fn m() { Vec::new(); }", &[]),                                  // 別の型の new
            ("fn m() { x.unwrap_or_else(String::new); }", &[]),
            (r#"fn m() { println!("{:?}", Command::new("sh")); }"#, &[]), // マクロの中は解析しない
        ];

        for (src, want) in cases {
            let findings = spawn_findings(src);
            let got: Vec<(usize, &str)> =
                findings.iter().map(|(column, message)| (*column, message.as_str())).collect();
            assert_eq!(got, *want, "{src}");
        }
    }
}
