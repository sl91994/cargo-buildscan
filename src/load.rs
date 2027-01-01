//! Load / Parse: reads the root file of a build script and builds its syntax tree.
//!
//! Inputs that stop the analysis, external `mod` declarations, and the `include!` family become
//! `unanalyzable` here. Glob imports and renamed `include!` macros are handled in `names.rs`.

use std::{
    fmt::Display,
    fs::File,
    io::{self, Read},
};

use proc_macro2::TokenTree;
use syn::{Expr, Lit, Meta, MetaNameValue, visit::Visit};

use crate::{
    config::{
        self,
        unanalyzable::{self, MAX_IDENT_BYTES},
    },
    judge::{Finding, Rule},
    locate::BuildScript,
    names::ident_name,
    source::Source,
};

/// Result of Load / Parse.
pub enum Loaded {
    /// The file could be parsed. `findings` holds the external `mod` declarations and the
    /// `include!` family.
    Parsed { source: Source, file: syn::File, findings: Vec<Finding> },
    /// The file cannot be analyzed any further (too large, not UTF-8, a syntax error, nested too
    /// deeply, or an identifier that is too long).
    Unanalyzable(Finding),
}

/// Reads the file and passes it to `parse()`.
/// - `Err` is only for a file that cannot be opened or read. A file that is too large or not UTF-8
///   is `Loaded::Unanalyzable`.
pub fn load(script: &BuildScript) -> io::Result<Loaded> {
    let mut buf: Vec<u8> = Vec::new();
    File::open(&script.src_path)?.take(config::MAX_FILE_BYTES + 1).read_to_end(&mut buf)?;

    // Check the size limit
    if buf.len() as u64 > config::MAX_FILE_BYTES {
        return Ok(Loaded::Unanalyzable(Finding::without_location(
            Rule::Unanalyzable,
            script.display_path.clone(),
            format!("file exceeds {} bytes (not analyzed)", config::MAX_FILE_BYTES),
        )));
    }

    let text = match String::from_utf8(buf) {
        Ok(s) => s,
        Err(e) => {
            return Ok(Loaded::Unanalyzable(Finding::without_location(
                Rule::Unanalyzable,
                script.display_path.clone(),
                format!("file is not valid UTF-8 ({e})"),
            )));
        }
    };

    Ok(parse(Source::new(script.display_path.clone(), text)))
}

/// Parses text that has already been read.
/// - Does not check the size (`load()` does).
pub fn parse(source: Source) -> Loaded {
    let parsed = match syn::parse_file(&source.text) {
        Ok(f) => f,
        Err(e) => {
            return Loaded::Unanalyzable(Finding::at(
                Rule::Unanalyzable,
                &source,
                e.span(),
                format!("syntax error: {e}"),
            ));
        }
    };

    // Check for nesting that is too deep and identifiers that are too long
    let mut limits = Limits::default();
    limits.visit_file(&parsed);

    // If a limit is exceeded, return Unanalyzable
    if let Some((span, message)) = limits.exceeded {
        return Loaded::Unanalyzable(Finding::at(Rule::Unanalyzable, &source, span, message));
    }

    // Pass the parsed file to the visitor and receive its `findings`
    let mut v = ExternalInputs { source: &source, findings: Vec::new() };
    v.visit_file(&parsed);
    let findings = v.findings;

    Loaded::Parsed { source, file: parsed, findings }
}

/// Builds `message`: `mod util; (external module is not loaded)` (path is the value of `#[path]`).
fn external_mod_message(name: impl Display, path: Option<&str>) -> String {
    match path {
        Some(p) => {
            format!("#[path = {p:?}] mod {name}; (external module is not loaded)")
        }
        None => format!("mod {name}; (external module is not loaded)"),
    }
}

/// Builds `message`: `include_str!("x.md") (included file is not loaded)` (`(..)` if the argument
/// is missing or is not a string literal).
fn include_message(name: &syn::Ident, arg: Option<&str>) -> String {
    let name = ident_name(name);

    match arg {
        Some(a) => format!("{name}!({a:?}) (included file is not loaded)"),
        None => format!("{name}!(..) (included file is not loaded)"),
    }
}

/// Whether the name is a macro of the `include!` family (`r#include` is treated as the same name).
fn is_include_macro(name: &syn::Ident) -> bool {
    unanalyzable::INCLUDE_MACROS.contains(&ident_name(name).as_str())
}

/// Returns the value of the string literal if the token stream starts with one.
fn first_str_lit(tokens: proc_macro2::TokenStream) -> Option<String> {
    let token = tokens.into_iter().next()?;

    let TokenTree::Literal(lit) = token else { return None };

    match syn::Lit::new(lit) {
        Lit::Str(s) => Some(s.value()),
        _ => None,
    }
}

/// Visitor that collects external mods and the `include!` family.
struct ExternalInputs<'a> {
    source: &'a Source,
    findings: Vec<Finding>,
}

impl ExternalInputs<'_> {
    /// Adds an unanalyzable finding with a location.
    fn report(&mut self, span: proc_macro2::Span, message: String) {
        self.findings.push(Finding::at(Rule::Unanalyzable, self.source, span, message));
    }

    /// Returns the value of `#[path = "..."]`, or None if there is none.
    fn path_attr(attrs: &[syn::Attribute]) -> Option<String> {
        attrs.iter().filter(|a| a.path().is_ident("path")).find_map(|a| match &a.meta {
            Meta::NameValue(MetaNameValue {
                value: Expr::Lit(syn::ExprLit { lit: Lit::Str(s), .. }),
                ..
            }) => Some(s.value()),
            _ => None, // ignore unexpected forms such as `#[path]` and `#[path(...)]`
        })
    }

    /// Searches the token stream for the `include!` family and for `mod x;` (recurses into Groups).
    fn scan_tokens(&mut self, tokens: proc_macro2::TokenStream) {
        let tokens = tokens.into_iter().collect::<Vec<TokenTree>>();

        for i in 0..tokens.len() {
            match &tokens[i..] {
                // include_str!
                [TokenTree::Ident(name), TokenTree::Punct(bang), rest @ ..]
                    if is_include_macro(name) && bang.as_char() == '!' =>
                {
                    // Get the argument of include!
                    let arg = match rest.first() {
                        Some(TokenTree::Group(g)) => first_str_lit(g.stream()),
                        _ => None,
                    };

                    self.report(name.span(), include_message(name, arg.as_deref()));
                }
                // mod foo ;
                [TokenTree::Ident(kw), TokenTree::Ident(name), TokenTree::Punct(semi), ..]
                    if kw == "mod" && semi.as_char() == ';' =>
                {
                    self.report(kw.span(), external_mod_message(name, None));
                }
                // mod $n; inside macro_rules!
                [
                    TokenTree::Ident(kw),
                    TokenTree::Punct(dollar), // prefix of a metavariable
                    TokenTree::Ident(name),   // name of a metavariable
                    TokenTree::Punct(semi),
                    ..,
                ] if kw == "mod" && dollar.as_char() == '$' && semi.as_char() == ';' => {
                    self.report(kw.span(), external_mod_message(format_args!("${name}"), None));
                }
                // Otherwise, recurse: (..)[..]{..}
                [TokenTree::Group(g), ..] => {
                    self.scan_tokens(g.stream());
                }
                _ => {}
            }
        }
    }
}

impl<'ast> syn::visit::Visit<'ast> for ExternalInputs<'_> {
    fn visit_item_mod(&mut self, m: &'ast syn::ItemMod) {
        // Only a mod declaration (mod <...>;), with its contents in another file
        if m.content.is_none() {
            // Look for the value of #[path = ".."]
            let path_attr_value: Option<String> = Self::path_attr(&m.attrs);

            let message = external_mod_message(&m.ident, path_attr_value.as_deref());

            self.report(m.mod_token.span, message);
        }

        syn::visit::visit_item_mod(self, m);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        // Report if the end of mac.path is in INCLUDE_MACROS
        if let Some(seg) = mac.path.segments.last()
            && is_include_macro(&seg.ident)
        {
            // Get the argument of include!
            let arg = first_str_lit(mac.tokens.clone());
            self.report(
                seg.ident.span(), // position of the macro name
                include_message(&seg.ident, arg.as_deref()),
            );
        }

        // Scan the token stream
        self.scan_tokens(mac.tokens.clone());

        syn::visit::visit_macro(self, mac);
    }
}

/// Visitor that looks for nesting too deep, or identifiers too long, to continue the analysis.
#[derive(Default)]
struct Limits {
    /// Call depth at the current position.
    call_depth: usize,
    /// Position and `message` of the first place that exceeded a limit.
    exceeded: Option<(proc_macro2::Span, String)>,
}

impl<'ast> Visit<'ast> for Limits {
    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        if use_too_deep(&item.tree, unanalyzable::MAX_USE_DEPTH) {
            self.exceeded.get_or_insert((
                item.use_token.span,
                "use path is too deep (not analyzed)".to_string(),
            ));
        } else {
            // Within the limit, go inside (so that visit_ident() reaches the identifiers in the
            // use)
            syn::visit::visit_item_use(self, item);
        }
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        self.call_depth += 1;

        // Go inside if within the limit (MAX_CALL_DEPTH)
        if unanalyzable::MAX_CALL_DEPTH >= self.call_depth {
            syn::visit::visit_expr_call(self, call);
        } else {
            // Over the limit, record it in exceeded and do not go inside
            self.exceeded.get_or_insert((
                call.paren_token.span.open(),
                "calls are nested too deeply (not analyzed)".to_string(),
            ));
        }

        self.call_depth -= 1;
    }

    /// Records an identifier in `exceeded` if it is too long.
    /// - This is because the path is copied for each item of a `use`, so a long identifier could
    ///   exhaust memory and cause an abort.
    fn visit_ident(&mut self, ident: &'ast proc_macro2::Ident) {
        let len = ident.to_string().len();

        if len > MAX_IDENT_BYTES {
            self.exceeded
                .get_or_insert((ident.span(), "identifier is too long (not analyzed)".to_string()));
        }
    }
}

/// Whether the depth of a `use` exceeds `left` (`Path` uses up one level; `Group` uses none, and
/// each of its items is checked).
fn use_too_deep(tree: &syn::UseTree, left: usize) -> bool {
    match &tree {
        syn::UseTree::Path(use_path) => {
            if left == 0 {
                true
            } else {
                use_too_deep(&use_path.tree, left - 1)
            }
        }
        syn::UseTree::Group(use_group) => {
            use_group.items.iter().any(|use_tree| use_too_deep(use_tree, left))
        }
        _ => false, // false, because this is a leaf
    }
}

#[cfg(test)]
mod tests {
    use std::{
        env,
        fs::{self, OpenOptions},
        io::Write,
        process,
    };

    use crate::{config::MAX_FILE_BYTES, load::first_str_lit};

    use super::*;
    use cargo_metadata::camino::Utf8PathBuf;
    use proc_macro2::TokenStream;

    /// Parses and returns the findings. Panics if Unanalyzable.
    fn findings_of(text: &str) -> Vec<Finding> {
        let source = Source::new("build.rs".into(), text.into());

        match parse(source) {
            Loaded::Parsed { findings, .. } => findings,
            Loaded::Unanalyzable(f) => panic!("expected Parsed, got {f:?}"),
        }
    }

    /// Parses and returns the Unanalyzable Finding. Panics if Parsed.
    fn unanalyzable_of(text: &str) -> Finding {
        let source = Source::new("build.rs".into(), text.into());

        match parse(source) {
            Loaded::Parsed { findings, .. } => panic!("expected Unanalyzable, got {findings:?}"),
            Loaded::Unanalyzable(finding) => finding,
        }
    }

    /// Line and column of a finding. None if it has no location.
    fn location(f: &Finding) -> Option<(usize, usize)> {
        f.site.as_ref().map(|s| (s.location.line, s.location.column))
    }

    // For load
    /// Path of a temporary file for tests (the file is not created).
    fn temp_path(name: &str) -> Utf8PathBuf {
        let temp_dir = env::temp_dir();
        let path = temp_dir.join(format!("cargo-buildscan-{}-{name}", process::id()));
        Utf8PathBuf::from_path_buf(path).unwrap()
    }

    /// Writes a temporary file and returns its path.
    fn write_temp(name: &str, bytes: &[u8]) -> Utf8PathBuf {
        let utf8_path = temp_path(name);

        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true) // fails if the file exists (links are not followed either)
            .open(&utf8_path)
            .unwrap();
        file.write_all(bytes).unwrap();

        utf8_path
    }

    /// Writes to a temporary file, loads it, removes the file, and then returns the result.
    fn load_bytes(name: &str, bytes: &[u8]) -> io::Result<Loaded> {
        let path = write_temp(name, bytes);
        let script = script_at(path);
        let loaded = load(&script);
        let _ = fs::remove_file(&script.src_path);

        loaded
    }

    /// `BuildScript` for tests.
    fn script_at(path: Utf8PathBuf) -> BuildScript {
        BuildScript {
            root: path.parent().unwrap().to_owned(),
            src_path: path,
            display_path: "build.rs".to_owned(),
        }
    }

    /// Loads and returns the Unanalyzable Finding. Panics otherwise.
    fn load_unanalyzable(name: &str, bytes: &[u8]) -> Finding {
        match load_bytes(name, bytes) {
            Ok(Loaded::Unanalyzable(f)) => f,
            Ok(Loaded::Parsed { findings, .. }) => {
                panic!("{name}: expected Unanalyzable, got Parsed with {findings:?}")
            }
            Err(e) => panic!("{name}: expected Unanalyzable, got Err({e})"),
        }
    }

    /// Loads and returns the findings of Parsed. Panics otherwise.
    fn load_parsed(name: &str, bytes: &[u8]) -> Vec<Finding> {
        match load_bytes(name, bytes) {
            Ok(Loaded::Parsed { findings, .. }) => findings,
            Ok(Loaded::Unanalyzable(f)) => panic!("{name}: expected Parsed, got {f:?}"),
            Err(e) => panic!("{name}: expected Parsed, got Err({e})"),
        }
    }

    /// One case of a table-driven test: (input, expected findings: ((line, column), message)).
    type Case = (&'static str, &'static [((usize, usize), &'static str)]);

    /// Table-driven test. Checks that every finding of each input is unanalyzable, with the
    /// expected location and message.
    ///
    /// - The expected message is matched as a prefix, not exactly (because it may change).
    fn check_cases_using_findings_of(cases: &[Case]) {
        for (text, expected) in cases {
            let findings = findings_of(text);
            assert!(
                findings.iter().all(|f| f.rule == Rule::Unanalyzable),
                "input: {text}, findings: {findings:?}"
            );

            let actual: Vec<((usize, usize), &str)> = findings
                .iter()
                .enumerate()
                .map(|(i, f)| {
                    let location = location(f).expect("finding without location");
                    let msg = f.message.as_str();
                    // If the expected message matches as a prefix, use the expected value
                    // (otherwise the actual value remains and appears in the diff)
                    let msg = match expected.get(i) {
                        Some(&(_, exp)) if msg.starts_with(exp) => exp,
                        _ => msg,
                    };
                    ((location.0, location.1), msg)
                })
                .collect();

            assert_eq!(actual, *expected, "input: {text}");
        }
    }

    /// One case of a table-driven test: (input, expected single finding: ((line, column),
    /// message)).
    type UnitCase<'a> = (&'a str, ((usize, usize), &'a str));

    /// Table-driven test. Checks that the finding is unanalyzable, with the expected location and
    /// message.
    ///
    /// - The expected message is matched as a prefix, not exactly (because it may change).
    fn check_cases_using_unanalyzable_of(cases: &[UnitCase]) {
        for &(text, expected) in cases {
            let finding = unanalyzable_of(text);
            assert!(finding.rule == Rule::Unanalyzable, "input: {text}, finding: {finding:?}");

            let pos = location(&finding).expect("finding without location");
            let msg = finding.message.as_str();
            // If the expected message matches as a prefix, use the expected value
            // (otherwise the actual value remains and appears in the diff)
            let msg = if msg.starts_with(expected.1) { expected.1 } else { msg };

            assert_eq!((pos, msg), expected, "input: {text}");
        }
    }

    // parse: external mod
    #[test]
    fn external_mod() {
        // With #[path], the location is the mod keyword
        check_cases_using_findings_of(&[
            // Ordinary external mod
            ("mod util;", &[((1, 1), "mod util;")]),
            // Nested external mods (inside an inline mod, inside a function)
            ("mod a { mod b; }", &[((1, 9), "mod b;")]),
            ("fn main() { mod c; }", &[((1, 13), "mod c;")]),
            // An inline mod is not reported
            ("mod a { fn f() {} }", &[]),
            // External mods with a path attribute
            (r#"#[path = "p.rs"] mod p;"#, &[((1, 18), r#"#[path = "p.rs"] mod p;"#)]),
            (
                r#"#[cfg(unix)] #[path = "u.rs"] mod sys;"#,
                &[((1, 31), r#"#[path = "u.rs"] mod sys;"#)],
            ),
            // Unexpected path attributes are reported
            (r#"#[path = 1] mod x;"#, &[((1, 13), "mod x;")]),
            (r#"#[cfg_attr(unix, path = "u.rs")] mod sys;"#, &[((1, 34), "mod sys;")]),
            // Multiple findings
            ("mod a; mod b;", &[((1, 1), "mod a;"), ((1, 8), "mod b;")]),
            // syn skips a shebang (a leading `#!` line), so it is not a syntax error
            ("#!/usr/bin/env x\nmod x;", &[((2, 1), "mod x;")]),
        ]);
    }

    // parse: include!
    #[test]
    fn include_macros() {
        check_cases_using_findings_of(&[
            // Ordinary macros of the include! family
            (r#"include!("x");"#, &[((1, 1), r#"include!("x")"#)]),
            (r#"include_str!("x");"#, &[((1, 1), r#"include_str!("x")"#)]),
            (r#"include_bytes!("x");"#, &[((1, 1), r#"include_bytes!("x")"#)]),
            // Macros of the include! family with a path
            (r#"fn f() { ::std::include!("x"); }"#, &[((1, 17), r#"include!("x")"#)]),
            (r#"fn f() { core::include_bytes!("x"); }"#, &[((1, 16), r#"include_bytes!("x")"#)]),
            // Macros of the include! family with arguments
            (r#"fn f() { include_str!("x"); }"#, &[((1, 10), r#"include_str!("x")"#)]),
            (r#"fn f() { include_str!(r"x"); }"#, &[((1, 10), r#"include_str!("x")"#)]),
            (r#"fn f() { include_str!("x",); }"#, &[((1, 10), r#"include_str!("x")"#)]),
            (r#"include!(concat!(env!("OUT_DIR"), "/b.rs"));"#, &[((1, 1), r#"include!(..)"#)]),
            // With `r#`
            (r#"fn f() { r#include_str!("x"); }"#, &[((1, 10), r#"include_str!("x")"#)]),
            (r#"fn f() { std::r#include!("x"); }"#, &[((1, 15), r#"include!("x")"#)]),
            // Macros of the include! family inside attributes
            (
                r#"#[doc = include_str!("README.md")] fn f() {}"#,
                &[((1, 9), r#"include_str!("README.md")"#)],
            ),
        ]);
    }

    // parse: inside macros (scan_tokens)
    #[test]
    fn include_inside_macro() {
        check_cases_using_findings_of(&[
            // Macros of the include! family inside macros
            (r#"println!("{}", include_str!("x"));"#, &[((1, 16), r#"include_str!("x")"#)]),
            (r#"vec![format!("{}", include_str!("x"))];"#, &[((1, 20), r#"include_str!("x")"#)]),
            // With `r#`
            (r#"println!("{}", r#include_str!("x"));"#, &[((1, 16), r#"include_str!("x")"#)]),
            // External mods inside macros
            (r#"cfg_if! { if #[cfg(unix)] { mod unix; } }"#, &[((1, 29), r#"mod unix;"#)]),
            (r#"m! { pub mod x; }"#, &[((1, 10), r#"mod x;"#)]),
            // Inline mods inside macros
            (r#"m! {mod x { } }"#, &[]),
            // External mods inside macro_rules! (the name is a metavariable: mod $n;)
            (r#"macro_rules! m { ($n:ident) => { mod $n; } }"#, &[((1, 34), r#"mod $n;"#)]),
            // The visibility is a metavariable too ($v mod $n;)
            (
                r#"macro_rules! m { ($v:vis $n:ident) => { $v mod $n; } }"#,
                &[((1, 44), r#"mod $n;"#)],
            ),
            // Inside a repetition $( .. )* (recursion into Groups)
            (
                r#"macro_rules! m { ($($n:ident),*) => { $(mod $n;)* } }"#,
                &[((1, 41), r#"mod $n;"#)],
            ),
            // An item fragment specifier inside macro_rules!
            (
                r#"macro_rules! m { ($i:item) => { $i } } m!(mod payload;);"#,
                &[((1, 43), r#"mod payload;"#)],
            ),
            // Macros of the include! family inside macro_rules!
            (
                r#"macro_rules! m { () => { include_str!("x") } }"#,
                &[((1, 26), r#"include_str!("x")"#)],
            ),
        ]);
    }

    // parse: not reported
    #[test]
    fn not_reported() {
        check_cases_using_findings_of(&[
            ("", &[]),
            (r#"fn f() { println!("mod x;"); }"#, &[]),
            ("/// mod x;\n// include!(\"y\")\nfn f() {}", &[]),
            (r#"fn f() { my_include!("x"); include_strs!("x"); }"#, &[]),
            (r#"fn f() { let include = 1; }"#, &[]),
            (r#"macro_rules! m { ($n:ident) => { mod $n { } } }"#, &[]),
        ]);
    }

    // parse: syntax errors and their locations
    #[test]
    fn syntax_error() {
        check_cases_using_unanalyzable_of(&[
            // The location of a syntax error is the span of the syn error (the `;` where an
            // expression should be)
            ("fn f() {\n let x = ;\n}", ((2, 10), "syntax error:")),
            // Even with an external mod, a syntax error gives Unanalyzable, not Parsed
            // (an unclosed bracket fails at the lexing stage)
            ("mod x;\nfn (", ((2, 4), "syntax error:")),
        ]);
    }

    #[test]
    fn test_first_str_lit() {
        let cases: &[(&str, Option<&str>); 5] = &[
            ("\"x\"", Some("x")),
            ("\"x\", y", Some("x")),
            ("concat!(\"x\")", None),
            ("42", None),
            ("", None),
        ];

        for case in cases {
            let input = case.0;
            let tokens = input
                .parse::<TokenStream>()
                .unwrap_or_else(|e| panic!("failed to parse {input}: {e}"));

            let is_lit = first_str_lit(tokens);

            assert_eq!(is_lit, case.1.map(|x| x.to_string()));
        }
    }

    // load: temporary files
    /// One byte over the limit gives `unanalyzable` without a location, and the file is not
    /// analyzed.
    #[test]
    fn load_too_large() {
        let max = usize::try_from(MAX_FILE_BYTES).unwrap();
        let f = load_unanalyzable("too_large", &vec![b' '; max + 1]);

        assert_eq!(f.rule, Rule::Unanalyzable);
        assert_eq!(f.site, None);
        // The file of a finding is display_path, not src_path (an absolute path)
        assert_eq!(f.file, "build.rs");
        assert!(f.message.contains("exceeds"), "{f:?}");
    }

    /// A file exactly at the limit is analyzed (boundary: guards against an off-by-one error in
    /// `take(MAX + 1)` and `>`).
    #[test]
    fn load_exactly_max_size() {
        let max = usize::try_from(MAX_FILE_BYTES).unwrap();
        let mut bytes = b"//".to_vec();
        bytes.resize(max, b'a');

        let findings = load_parsed("exactly_max_size", &bytes);

        assert!(findings.is_empty(), "{findings:?}");
    }

    /// A file that is not UTF-8 gives `unanalyzable` without a location, not an I/O error.
    #[test]
    fn load_not_utf8() {
        let f = load_unanalyzable("not_utf8", &[0xff, 0xfe]);

        assert_eq!(f.rule, Rule::Unanalyzable);
        assert_eq!(f.site, None);
        assert_eq!(f.file, "build.rs");
        assert!(f.message.contains("UTF-8"), "{f:?}");
    }

    /// load removes the BOM through `Source::new` (the location is not shifted by the BOM).
    #[test]
    fn load_strips_bom() {
        let findings = load_parsed("strips_bom", b"\xEF\xBB\xBFmod x;");

        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(location(&findings[0]), Some((1, 1)));
        assert_eq!(findings[0].file, "build.rs");
        assert!(findings[0].message.starts_with("mod x;"), "{:?}", findings[0]);
    }

    /// A failure to read is Err.
    #[test]
    fn load_missing_file() {
        let script = script_at(temp_path("missing_file"));

        assert!(load(&script).is_err());
    }
}
