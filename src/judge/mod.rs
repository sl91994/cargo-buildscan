//! Judge: walks the syntax tree and matches it against the rules.
//!
//! `Visitor` notifies the rules in `CHECKS` of what it finds, through the hooks of `Check`.
//! `Finding`, which Load and Report also use, is defined here too.

pub mod fs_write;
pub mod net;
pub mod set_executable;
pub mod spawn;

use proc_macro2::Span;
use syn::visit::Visit;

use crate::{
    config::{self, ModulePath, PathSuffix},
    names::{
        Aliases, SEPARATOR, Segments, UseEntry, UseKind, ends_with, flatten_use, segments,
        starts_with,
    },
    report::sanitize::truncate,
    source::{Location, Source},
};

/// Rules that the visitor notifies.
/// - `Rule::Unanalyzable` has no entry here, because `load.rs`, `names.rs`, and `scan.rs` report
///   it.
/// - Build-dependencies are not checked through this list, because they are not in the syntax tree
///   (`net::check_build_deps()` checks them).
const CHECKS: &[&dyn Check] =
    &[&net::Net, &set_executable::SetExecutable, &spawn::Spawn, &fs_write::FsWrite];

/// Classification of a `finding`. Converted to a string such as "set-executable" for output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Rule {
    /// Use of `std::net` or `std::os::unix::net`.
    /// Use of a known HTTP crate (`reqwest`, `ureq`, `curl`, `hyper`, `attohttpc`, `minreq`, and so
    /// on), or having one as a build-dependency.
    Net,
    /// Functions, methods, and paths named `set_mode`, `from_mode`, or `set_permissions`.
    SetExecutable,
    /// Inputs that are not analyzed: files that are too large or not UTF-8, syntax errors, nesting
    /// that is too deep, identifiers that are too long, `mod` in external files, the `include!`
    /// family (including a `use` that renames one), glob imports from forbidden modules (`std::fs`
    /// and so on), and too many `use` aliases.
    Unanalyzable,
    /// `Command::new` whose program cannot be determined to be rustc, or that is used as a value.
    Spawn,
    /// Use of `env::temp_dir` / `env::home_dir`, calls that write, remove, or rename a path whose
    /// expression contains a dangerous literal, and such functions used as values.
    FsWrite,
}

impl Rule {
    /// ID used for output (`"set-executable"` and so on).
    pub fn id(self) -> &'static str {
        match self {
            Rule::Net => "net",
            Rule::SetExecutable => "set-executable",
            Rule::Unanalyzable => "unanalyzable",
            Rule::Spawn => "spawn",
            Rule::FsWrite => "fs-write",
        }
    }

    /// Severity of a violation of the rule.
    pub fn severity(self) -> Severity {
        match self {
            Rule::Net => Severity::High,
            Rule::SetExecutable => Severity::High,
            Rule::Unanalyzable => Severity::High,
            Rule::Spawn => Severity::Medium,
            Rule::FsWrite => Severity::Medium,
        }
    }
}

/// Used only for display (the label in the heading and the order). Uniquely determined by `Rule`
/// (High < Medium < Low).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    High,
    Medium,
    Low,
}

impl Severity {
    /// Label used for output (`"HIGH"` and so on).
    pub fn label(self) -> &'static str {
        match self {
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
        }
    }
}

/// Location of a finding and the snippet (source code) of its line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    pub location: Location,
    /// Source code of the line, trimmed and truncated to `MAX_SNIPPET_CHARS`. Not used for display.
    pub snippet: String,
}

/// A single detection result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub rule: Rule,
    /// Path used for output. Relative to the package root, unless the file is outside it
    /// (`BuildScript::display_path`). `Cargo.toml` for a build-dependency.
    pub file: String,
    /// `None` for a `finding` without a location (such as a root file that is too large).
    pub site: Option<Site>,
    /// The detected operation and the reason (such as `ureq::get` or
    /// `fs::write ("/tmp/x" is outside OUT_DIR)`).
    pub message: String,
}

impl Finding {
    /// Creates a `finding` at the location of `span`. `span` must come from parsing `source`.
    pub fn at(rule: Rule, source: &Source, span: Span, message: String) -> Self {
        let location = source.location(span);
        // If it cannot be obtained, fall back to an empty string instead of panicking
        let snippet = source.line_text(location.line).unwrap_or_default().trim();
        let truncated = truncate(snippet, config::MAX_SNIPPET_CHARS).into_owned();
        let site: Site = Site { location, snippet: truncated };

        Self { rule, file: source.path.to_string(), site: Some(site), message }
    }

    /// Creates a `finding` without a location (such as for a root file that is too large).
    pub fn without_location(rule: Rule, file: String, message: String) -> Self {
        Self { rule, file, site: None, message }
    }
}

/// Where a path appears.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathPos {
    /// The function side of a function call (`Command::new(..)`).
    Callee,
    /// As a value (`let f = Command::new;`, `.map(PathBuf::from)`), or as a path pattern
    /// (`a::B => ..`).
    Value,
    /// A use statement.
    Use,
    /// Types, patterns with fields (`a::C(_)`, `a::D { .. }`), struct expressions, and so on.
    Other,
}

/// A path with its candidates after replacement.
#[derive(Debug)]
pub struct PathRef {
    /// Notation before alias replacement (`env::temp_dir`), without generic arguments, the leading
    /// `::`, or `r#`. Used in `message`.
    pub display: String,
    /// Paths used for matching (the result of `Aliases::expand`): the original path, and those with
    /// the first segment replaced using `use` aliases.
    /// - Example: `C::new` with `use std::process::Command as C;` -> `C::new` and
    ///   `std::process::Command::new`
    pub candidates: Vec<Segments>,
    /// `span` of a segment.
    /// - `path_ref()` (`C::new`): the first segment
    /// - `path_ref()` (`<C>::new`): `<`
    /// - `use_ref()`: the last segment (`*` for a glob)
    pub span: Span,
}

impl PathRef {
    /// Functions and types: the end of any candidate matches `suffix`.
    /// - Used by: `spawn` / `fs_write`
    pub fn ends_with(&self, suffix: PathSuffix) -> bool {
        self.candidates.iter().any(|candidate| ends_with(candidate, suffix))
    }

    /// Modules: the start of any candidate matches `module`.
    /// - Used by: `net`
    pub fn starts_with(&self, module: ModulePath) -> bool {
        self.candidates.iter().any(|candidate| starts_with(candidate, module))
    }

    /// The last segment of any candidate is one of `names`.
    /// - Used by: `set-executable`
    pub fn last_is(&self, names: &[&str]) -> bool {
        self.candidates
            .iter()
            .any(|candidate| candidate.last().is_some_and(|name| names.contains(&name.as_str())))
    }

    /// Functions and types: the end of any candidate matches one of `suffixes`.
    pub fn ends_with_any(&self, suffixes: &[PathSuffix]) -> bool {
        suffixes.iter().any(|suffix| self.ends_with(suffix))
    }
}

/// Context passed to each rule.
/// - Converts paths in the syntax tree to `PathRef`, and collects `finding`s.
pub struct Context<'a> {
    pub source: &'a Source,
    pub aliases: &'a Aliases,
    findings: Vec<Finding>, // added only through report
}

impl Context<'_> {
    /// Converts a path, including `<type>::function`, to a `PathRef`.
    pub fn path_ref(&self, qself: Option<&syn::QSelf>, path: &syn::Path) -> PathRef {
        let segs = segments(path); // convert to segments
        // Ordinary path: qself is None
        let Some(q) = qself else {
            let display = segs.join(SEPARATOR); // join with "::"
            let candidates = self.aliases.expand(&segs); // original path + first segment replaced using aliases
            let span = path.segments[0].ident.span(); // the first segment

            return PathRef { display, candidates, span };
        };

        // <type>::function: qself is Some
        let rest = &segs[q.position..]; // the rest, without the trait name
        let mut candidates: Vec<Segments> = Vec::new();
        let ty_segs = type_path(&q.ty).map(segments);
        match &ty_segs {
            // The type is a path
            Some(ty) => {
                // Treat <C>::new as C::new
                let full = [ty.as_slice(), rest].concat();
                candidates.extend(self.aliases.expand(&full));
            }
            // The type is not a path
            None => {
                // [u8] and the like have no name, so aliases cannot be looked up
                candidates.push(rest.to_vec());
            }
        }

        // Also expand and add the whole of segs (Trait::f)
        if q.position > 0 {
            // Match as Tr::new too
            candidates.extend(self.aliases.expand(&segs));
        }

        let ty_name = ty_segs.map(|ty| ty.join(SEPARATOR)).unwrap_or_else(|| "_".to_owned());
        let rest_name = rest.join(SEPARATOR);
        let display = if q.position > 0 {
            let trait_name = segs[..q.position].join(SEPARATOR);
            format!("<{} as {}>::{}", ty_name, trait_name, rest_name)
        } else {
            format!("<{}>::{}", ty_name, rest_name)
        };
        let span = q.lt_token.span; // position of <

        PathRef { display, candidates, span }
    }

    /// Converts one item of a `use` statement to a `PathRef`.
    pub fn use_ref(&self, entry: &UseEntry) -> PathRef {
        let display = match &entry.kind {
            UseKind::Glob => format!("{}::*", entry.path.join(SEPARATOR)), // for Glob, add "::*" to the end
            _ => entry.path.join(SEPARATOR),
        };
        let candidates = self.aliases.expand(&entry.path);
        let span = entry.span;

        PathRef { display, candidates, span }
    }

    /// Records a problem found by a rule as a `finding`.
    pub fn report(&mut self, rule: Rule, span: Span, message: String) {
        let finding = Finding::at(rule, self.source, span, message);
        self.findings.push(finding);
    }
}

/// Removes parentheses, and returns the path if the type is a path.
/// - Example: `(Command)` -> `Command`
fn type_path(mut ty: &syn::Type) -> Option<&syn::Path> {
    // Go inward until there are no more parentheses
    loop {
        match ty {
            syn::Type::Paren(t) => ty = &t.elem, // go inside the parentheses
            syn::Type::Group(t) => ty = &t.elem, // same as above
            syn::Type::Path(t) => return Some(&t.path),
            _ => return None,
        }
    }
}

/// Hooks that each rule implements. The default implementations do nothing.
/// - For a function call, both `path()` (with `PathPos::Callee`) and `call()` are called.
#[allow(unused_variables)]
pub trait Check {
    /// A path, including the function side of a call and each item of a `use` statement.
    /// - Not called for attributes, macro names, the contents of macros, or `extern crate`.
    fn path(&self, cx: &mut Context, path: &PathRef, pos: PathPos) {}
    /// A function call whose function side is a path.
    fn call(&self, cx: &mut Context, callee: &PathRef, call: &syn::ExprCall) {}
    /// A method call (`x.f(..)`). The type of the receiver (`x`) is not known.
    fn method_call(&self, cx: &mut Context, call: &syn::ExprMethodCall) {}
    /// An `extern crate ..;`.
    fn extern_crate(&self, cx: &mut Context, item: &syn::ItemExternCrate) {}
    /// A macro call (`m!(..)`). Its contents are available only as a token stream. None of the
    /// current rules use this.
    fn macro_call(&self, cx: &mut Context, mac: &syn::Macro) {}
}

/// Walks the syntax tree, converts what it finds to `PathRef`, and notifies the hooks of each rule.
struct Visitor<'a> {
    /// Conversion to `PathRef` and collection of `finding`s.
    cx: Context<'a>,
    /// Rules to notify.
    checks: &'a [&'a dyn Check],
}

impl Visitor<'_> {
    /// Calls the `path()` hook of every rule.
    fn emit_path(&mut self, path: &PathRef, pos: PathPos) {
        for check in self.checks {
            check.path(&mut self.cx, path, pos);
        }
    }

    /// Walks only the inside (the type of `qself` and the generic arguments) of a path that the
    /// rules have already been notified of.
    fn walk_inner(&mut self, expr: &syn::ExprPath) {
        if let Some(q) = &expr.qself {
            self.visit_qself(q);
        };

        syn::visit::visit_path(self, &expr.path);
    }
}

impl<'ast> Visit<'ast> for Visitor<'_> {
    /// Notifies the function side of a call as `Callee`, and walks its inside and the arguments.
    ///
    /// The default walk would also deliver the function side as `Value`, so they are walked
    /// separately here.
    /// If the function side is not a path (such as `(f)(x)`), it is left to the default walk.
    /// - Example: `Command::new(x)` -> `Command::new` (`Callee`), `x` (`Value`)
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        // If the function side is not a path, leave it to the default walk
        let syn::Expr::Path(func) = &*call.func else {
            syn::visit::visit_expr_call(self, call);
            return;
        };

        let path_ref = self.cx.path_ref(func.qself.as_ref(), &func.path);
        self.emit_path(&path_ref, PathPos::Callee);

        for check in self.checks {
            // Call the `call()` hook of each rule
            check.call(&mut self.cx, &path_ref, call);
        }

        self.walk_inner(func);

        for arg in &call.args {
            self.visit_expr(arg);
        }
    }

    /// Notifies a path that appears as a value as `Value`, and walks its inside.
    /// - Example: `let f = Command::new;` -> `Command::new` (`Value`)
    fn visit_expr_path(&mut self, expr: &'ast syn::ExprPath) {
        let path_ref = self.cx.path_ref(expr.qself.as_ref(), &expr.path);
        self.emit_path(&path_ref, PathPos::Value);
        self.walk_inner(expr);
    }

    /// Notifies a path in a type, struct expression, and so on as `Other`, and walks its generic
    /// arguments.
    /// - Example: `Vec<Command>` -> `Vec` (`Other`), `Command` (`Other`)
    fn visit_path(&mut self, path: &'ast syn::Path) {
        let path_ref = self.cx.path_ref(None, path);
        self.emit_path(&path_ref, PathPos::Other);
        syn::visit::visit_path(self, path);
    }

    /// Splits a `use` statement into single items and notifies each as `Use`.
    /// - Example: `use std::{fs, net::*};` -> `std::fs` (`Use`), `std::net::*` (`Use`)
    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        let use_entries = flatten_use(item);
        for entry in use_entries {
            let path_ref = self.cx.use_ref(&entry);
            self.emit_path(&path_ref, PathPos::Use);
        }
    }

    /// Notifies each rule of an `extern crate`. It has no `syn::Path`, so it does not reach the
    /// `path()` hook.
    /// - Example: `extern crate ureq as u;` -> `item` to the `extern_crate()` hook
    fn visit_item_extern_crate(&mut self, item: &'ast syn::ItemExternCrate) {
        for check in self.checks {
            check.extern_crate(&mut self.cx, item);
        }
    }

    /// Notifies each rule of a method call, and walks the receiver and the arguments.
    /// - Example: `perms.set_mode(0o755)` -> `call` to the `method_call()` hook
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        for check in self.checks {
            check.method_call(&mut self.cx, call);
        }
        syn::visit::visit_expr_method_call(self, call);
    }

    /// Notifies each rule of a macro call. The macro name and contents are not walked.
    /// - Example: `println!("{:?}", Command::new("sh"))` -> only `mac` to the `macro_call()` hook
    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        for check in self.checks {
            check.macro_call(&mut self.cx, mac);
        }
    }

    /// Does nothing, because attributes are not operations (the default walk would deliver `cfg`
    /// and so on as `Other`).
    /// - Example: `#[cfg(unix)]` -> no notification
    fn visit_attribute(&mut self, _attr: &'ast syn::Attribute) {}
}

/// Walks `file` with the rules in `checks` and returns the `finding`s.
fn run(
    file: &syn::File,
    source: &Source,
    aliases: &Aliases,
    checks: &[&dyn Check],
) -> Vec<Finding> {
    let cx = Context { source, aliases, findings: Vec::new() };
    let mut visitor = Visitor { cx, checks };
    visitor.visit_file(file); // start walking
    visitor.cx.findings
}

/// Judges a build script with all rules (`CHECKS`).
/// - Example: `fn main() {}` -> `[]`
pub fn judge(file: &syn::File, source: &Source, aliases: &Aliases) -> Vec<Finding> {
    run(file, source, aliases, CHECKS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{names::flatten_use, source::tests::span_of};
    use std::cell::RefCell;

    /// Rule that only reports `Command::new`.
    struct Dummy;

    impl Check for Dummy {
        fn path(&self, cx: &mut Context, path: &PathRef, _pos: PathPos) {
            let suffix: &[&str] = &["Command", "new"];
            if path.ends_with(suffix) {
                cx.report(Rule::Spawn, path.span, path.display.clone());
            }
        }
    }

    /// Rule that records the notifications it receives, in order.
    #[derive(Default)]
    struct Recorder(RefCell<Vec<String>>);

    impl Check for Recorder {
        fn path(&self, _cx: &mut Context, path: &PathRef, pos: PathPos) {
            self.0.borrow_mut().push(format!("{} {:?}", path.display, pos));
        }

        fn call(&self, _cx: &mut Context, callee: &PathRef, _call: &syn::ExprCall) {
            self.0.borrow_mut().push(format!("call {}", callee.display));
        }

        fn method_call(&self, _cx: &mut Context, call: &syn::ExprMethodCall) {
            self.0.borrow_mut().push(format!("method {}", call.method));
        }

        fn extern_crate(&self, _cx: &mut Context, item: &syn::ItemExternCrate) {
            self.0.borrow_mut().push(format!("extern {}", item.ident));
        }

        fn macro_call(&self, _cx: &mut Context, mac: &syn::Macro) {
            self.0.borrow_mut().push(format!("macro {}", segments(&mac.path).join(SEPARATOR)));
        }
    }

    /// Walks `src` and returns the notifications received, in order.
    /// - Example: `fn f(c: Command) {}` -> `["Command Other"]`
    fn record(src: &str) -> Vec<String> {
        let file = syn::parse_file(src).unwrap();
        let aliases = Aliases::build(&file);
        let source = Source::new("build.rs".to_string(), String::new());
        let recorder = Recorder::default();
        let _ = run(&file, &source, &aliases, &[&recorder]);
        recorder.0.into_inner()
    }

    /// Builds a `PathRef` from a list of candidates.
    /// Example: `["a::b"]` -> candidates is `[["a", "b"]]`
    fn path_ref_of(candidates: &[&str]) -> PathRef {
        let candidates =
            candidates.iter().map(|s| s.split("::").map(|seg| seg.to_string()).collect()).collect();
        PathRef { display: "dummy_display".to_string(), candidates, span: Span::call_site() }
    }

    /// Builds the alias table from `uses`, passes `expr` to `path_ref()`, and returns
    /// (`display`, `candidates`).
    fn path_ref_from(uses: &str, expr: &str) -> (String, Vec<String>) {
        let file = syn::parse_file(uses).unwrap();
        let aliases = Aliases::build(&file);
        let source = Source::new("build.rs".to_string(), String::new());
        let cx = Context { source: &source, aliases: &aliases, findings: Vec::new() };

        let expr_path = syn::parse_str::<syn::ExprPath>(expr).unwrap();
        let path = cx.path_ref(expr_path.qself.as_ref(), &expr_path.path);
        let candidates =
            path.candidates.iter().map(|candidate| candidate.join(SEPARATOR)).collect();

        (path.display, candidates)
    }

    /// Passes every `use` in `src` to `use_ref()`, and returns [(`display`, `candidates`, column)]
    /// in order.
    fn use_refs_from(src: &str) -> Vec<(String, Vec<String>, usize)> {
        let mut result: Vec<(String, Vec<String>, usize)> = Vec::new();
        let file = syn::parse_file(src).unwrap();
        let aliases = Aliases::build(&file);
        let source = Source::new("build.rs".to_string(), src.to_string());
        let cx = Context { source: &source, aliases: &aliases, findings: Vec::new() };

        for item in &file.items {
            if let syn::Item::Use(item) = item {
                let flatten = flatten_use(item);
                for use_entry in flatten {
                    let path = cx.use_ref(&use_entry);
                    let candidates =
                        path.candidates.iter().map(|candidate| candidate.join(SEPARATOR)).collect();

                    result.push((path.display, candidates, source.location(path.span).column));
                }
            }
        }

        result
    }

    #[test]
    fn rule_ids_and_severities_match_readme() {
        let table = [
            (Rule::Net, "net", Severity::High),
            (Rule::SetExecutable, "set-executable", Severity::High),
            (Rule::Unanalyzable, "unanalyzable", Severity::High),
            (Rule::Spawn, "spawn", Severity::Medium),
            (Rule::FsWrite, "fs-write", Severity::Medium),
        ];

        for (rule, id, severity) in table {
            assert_eq!(rule.id(), id);
            assert_eq!(rule.severity(), severity, "{id}");
        }
    }

    #[test]
    fn severities_sort_high_first() {
        let mut severities = [Severity::Low, Severity::High, Severity::Medium];
        severities.sort();
        assert_eq!(severities, [Severity::High, Severity::Medium, Severity::Low]);
    }

    #[test]
    fn at_records_location_and_trimmed_snippet() {
        let source = Source::new(
            "src/build/mod.rs".to_owned(),
            "fn main() {\n    let url = \"日本語\"; ureq::get(url);\n}\n".to_owned(),
        );
        let span = span_of(&source, "ureq");

        let finding = Finding::at(Rule::Net, &source, span, "ureq::get".to_owned());

        assert_eq!(
            finding,
            Finding {
                rule: Rule::Net,
                file: "src/build/mod.rs".to_owned(),
                site: Some(Site {
                    location: Location { line: 2, column: 22 },
                    snippet: "let url = \"日本語\"; ureq::get(url);".to_owned(),
                }),
                message: "ureq::get".to_owned(),
            }
        );
    }

    /// Snippets are trimmed of surrounding whitespace and then truncated to `MAX_SNIPPET_CHARS`
    /// characters.
    /// - This is because copying the whole line would exhaust memory for an input with a large
    ///   number of `finding`s on one line.
    #[test]
    fn at_truncates_long_snippet() {
        let max = config::MAX_SNIPPET_CHARS;

        // (contents of the line, identifier that gives the location, expected snippet)
        let cases = [
            // Exactly the limit. Leading whitespace is not counted
            (format!("    {}", "a".repeat(max)), "a".repeat(max), "a".repeat(max)),
            (
                format!("    {}", "a".repeat(max + 1)),
                "a".repeat(max + 1),
                format!("{}…", "a".repeat(max)),
            ),
            // Counted in characters, not bytes
            ("あ".repeat(max), "あ".repeat(max), "あ".repeat(max)),
            // Taken from the start of the line even if the `finding` is beyond the truncated range
            (
                format!("{}target", "b;".repeat(max)),
                "target".to_owned(),
                format!("{}…", "b;".repeat(max / 2)),
            ),
        ];

        for (i, (text, name, want)) in cases.into_iter().enumerate() {
            let source = Source::new("build.rs".to_owned(), text);
            let finding = Finding::at(Rule::Net, &source, span_of(&source, &name), String::new());
            assert_eq!(finding.site.unwrap().snippet, want, "case {i}");
        }
    }

    #[test]
    fn without_location_has_no_site() {
        let finding = Finding::without_location(
            Rule::Unanalyzable,
            "build.rs".to_owned(),
            "file exceeds size limit".to_owned(),
        );

        assert_eq!(finding.file, "build.rs");
        assert_eq!(finding.site, None);
    }

    /// Tests for each method of `PathRef`.
    /// [(candidates, argument, expected)]
    mod path_ref_methods {
        use super::*;
        /// Tests for `PathRef::ends_with()`.
        #[test]
        fn test_ends_with() {
            let cases = [
                (vec!["C::new", "std::process::Command::new"], &["Command", "new"][..], true),
                (vec!["C::new", "std::fs::write"], &["Command", "new"][..], false),
                (vec![], &["Command", "new"][..], false),
                (vec![], &[][..], false),
            ];

            for (candidates, suffix, want) in cases {
                assert_eq!(path_ref_of(&candidates).ends_with(suffix), want, "{candidates:?}");
            }
        }

        /// Tests for `PathRef::starts_with()`.
        #[test]
        fn test_starts_with() {
            let cases = [
                (vec!["TcpStream", "std::net::TcpStream"], &["std", "net"][..], true),
                (vec!["my::std::net"], &["std", "net"][..], false),
                (vec![], &[][..], false),
            ];

            for (candidates, prefix, want) in cases {
                assert_eq!(path_ref_of(&candidates).starts_with(prefix), want, "{candidates:?}");
            }
        }

        /// Tests for `PathRef::last_is()`.
        #[test]
        fn test_last_is() {
            let cases = [
                (vec!["fs::set_permissions"], &["set_mode", "set_permissions"][..], true),
                (vec!["set_mode::x"], &["set_mode"][..], false),
                (vec!["sp", "std::fs::set_permissions"], &["set_permissions"][..], true),
                (vec![], &[][..], false),
            ];

            for (candidates, names, want) in cases {
                assert_eq!(path_ref_of(&candidates).last_is(names), want, "{candidates:?}");
            }
        }
    }

    /// Tests for each method of `Context`.
    mod context_methods {
        use super::*;

        /// Tests for `Context::path_ref()`.
        #[test]
        fn path_ref_expands_aliases() {
            // [((uses, expr), (expected(display, candidates)))]
            let cases = &[
                (
                    ("use std::process::Command as C;", "C::new"),
                    ("C::new", &["C::new", "std::process::Command::new"][..]),
                ),
                (
                    ("use std::env;", "env::temp_dir"),
                    ("env::temp_dir", &["env::temp_dir", "std::env::temp_dir"][..]),
                ),
                (("", "::std::fs::write"), ("std::fs::write", &["std::fs::write"][..])),
                (("", "Vec::<u8>::new"), ("Vec::new", &["Vec::new"][..])),
                (
                    ("use std::process::Command as C;", "<C>::new"),
                    ("<C>::new", &["C::new", "std::process::Command::new"][..]),
                ),
                (
                    ("use std::process::Command as C;", "<(C)>::new"),
                    ("<C>::new", &["C::new", "std::process::Command::new"][..]),
                ),
                (
                    ("use std::process::Command as C;", "<C as Tr>::new"),
                    ("<C as Tr>::new", &["C::new", "std::process::Command::new", "Tr::new"][..]),
                ),
                (("", "<T as a::b::Tr>::f"), ("<T as a::b::Tr>::f", &["T::f", "a::b::Tr::f"][..])),
                (("use std::fs::write;", "<[u8]>::write"), ("<_>::write", &["write"][..])),
                (("", "<dyn PermissionsExt>::from_mode"), ("<_>::from_mode", &["from_mode"][..])),
            ];

            for ((uses, expr), (want_display, want_candidates)) in cases {
                let (display, candidates) = path_ref_from(uses, expr);
                assert_eq!(display, *want_display, "{uses} | {expr}");
                assert_eq!(candidates, *want_candidates, "{uses} | {expr}");
            }
        }

        /// Tests for `Context::use_ref()`.
        #[test]
        fn use_ref_expands_aliases() {
            type Want<'a> = (&'a str, &'a [&'a str], usize);

            // [(uses, list of expected values)]
            let cases: &[(&str, &[Want])] = &[
                (
                    "use std::net::TcpStream;",
                    &[("std::net::TcpStream", &["std::net::TcpStream"], 15)],
                ),
                ("use std::net::*;", &[("std::net::*", &["std::net"], 15)]),
                (
                    "use std::process as p; use p::Command;",
                    &[
                        ("std::process", &["std::process"], 10),
                        ("p::Command", &["p::Command", "std::process::Command"], 31),
                    ],
                ),
            ];

            for (uses, want) in cases {
                let got = use_refs_from(uses);
                assert_eq!(got.len(), want.len(), "{uses}");
                for (got, want) in got.iter().zip(want.iter()) {
                    assert_eq!(got.0, *want.0, "{uses}");
                    assert_eq!(got.1, *want.1, "{uses}");
                    assert_eq!(got.2, want.2, "{uses}");
                }
            }
        }

        /// Tests for `Context::report()`.
        #[test]
        fn test_report() {
            let source = Source::new(
                "build.rs".to_string(),
                "fn main() {\n ureq::get(url);\n}\n".to_string(),
            );
            let aliases = Aliases::default();
            let mut cx = Context { source: &source, aliases: &aliases, findings: Vec::new() };
            let span = span_of(&source, "ureq");
            cx.report(Rule::Net, span, "ureq::get".to_string());

            let want_finding = Finding::at(Rule::Net, &source, span, "ureq::get".to_string());

            assert_eq!(cx.findings, vec![want_finding], "report");
        }
    }

    /// Checks that a rule can be called through `&dyn Check`.
    #[test]
    fn test_check_call() {
        let checks: &[&dyn Check] = &[&Dummy];
        let source = Source::new("build.rs".to_string(), String::new());
        let aliases = Aliases::default();
        let mut cx = Context { source: &source, aliases: &aliases, findings: Vec::new() };

        // One finding is added
        checks[0].path(&mut cx, &path_ref_of(&["Command::new"]), PathPos::Callee);
        assert_eq!(cx.findings.len(), 1, "Command::new is reported");

        // No finding is added
        checks[0].path(&mut cx, &path_ref_of(&["fs::write"]), PathPos::Callee);
        assert_eq!(cx.findings.len(), 1, "fs::write is not reported");

        // No finding is added (the empty default implementation is called)
        let item = syn::parse_str::<syn::ItemExternCrate>("extern crate ureq;").unwrap();
        checks[0].extern_crate(&mut cx, &item);
        assert_eq!(cx.findings.len(), 1, "the empty default implementation is called");
    }

    /// Checks the kind and order of notifications for each syntax.
    #[test]
    fn visitor_notifies_checks() {
        // [(src, expected)]
        let cases: [(&str, &[&str]); 11] = [
            ("fn main() {}", &[]),
            ("fn f(c: Command) {}", &["Command Other"]),
            (
                "fn m() { foo(Command::new(x)); }",
                &["foo Callee", "call foo", "Command::new Callee", "call Command::new", "x Value"],
            ),
            ("fn m() { let f = Command::new; }", &["Command::new Value"]),
            (
                "fn m() { <Command>::new(x); }",
                &["<Command>::new Callee", "call <Command>::new", "Command Other", "x Value"],
            ),
            (
                "fn m() { Vec::<std::net::TcpStream>::new(); }",
                &["Vec::new Callee", "call Vec::new", "std::net::TcpStream Other"],
            ),
            ("use std::{fs, net::*};", &["std::fs Use", "std::net::* Use"]),
            ("extern crate ureq as u;", &["extern ureq"]),
            (
                "fn m() { Command::new(x).arg(y).spawn(); }",
                &[
                    "method spawn",
                    "method arg",
                    "Command::new Callee",
                    "call Command::new",
                    "x Value",
                    "y Value",
                ],
            ),
            (r#"fn m() { println!("{:?}", Command::new("sh")); }"#, &["macro println"]),
            ("#[cfg(unix)] fn m() {}", &[]),
        ];

        for (src, want) in cases {
            assert_eq!(record(src), want, "{src}");
        }
    }

    /// Checks that `run()` returns the `finding`s reported by the rules.
    #[test]
    fn run_returns_reported_findings() {
        // (src, expected message, expected count)
        let (src, want_message, want_count) = ("fn m() { Command::new(x); }", "Command::new", 1);
        let file = syn::parse_file(src).unwrap();
        let aliases = Aliases::build(&file);
        let source = Source::new("build.rs".to_string(), src.to_string());
        let checks: &[&dyn Check] = &[&Dummy];

        let findings = run(&file, &source, &aliases, checks);

        assert_eq!(findings.len(), want_count);
        assert_eq!(findings[0].message, want_message);
        assert_eq!(findings[0].site.as_ref().unwrap().snippet, src);
    }

    /// Checks that an empty build script has 0 `finding`s.
    #[test]
    fn judge_empty_build_script() {
        // (src, expected(count))
        let (src, want_count) = ("fn main() {}", 0);
        let file = syn::parse_file(src).unwrap();
        let aliases = Aliases::build(&file);
        let source = Source::new("build.rs".to_string(), src.to_string());
        let findings = judge(&file, &source, &aliases);

        assert_eq!(findings.len(), want_count);
    }
}
