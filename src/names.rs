//! Name matching: the table of `use` aliases, and the detection of glob imports and renamed
//! `include!` macros that become `unanalyzable`.
//!
//! `syn` does not resolve names, so the start of a path is replaced using this table before it is
//! matched.

use std::collections::HashMap;

use syn::{UseTree, ext::IdentExt};

use crate::{
    config::unanalyzable::{GLOB_FORBIDDEN_MODULES, GLOB_FORBIDDEN_PREFIXES, INCLUDE_MACROS},
    judge::{Finding, Rule},
    source::Source,
};

/// Separator of paths.
pub const SEPARATOR: &str = "::";
/// Segments of a path (identifiers only, without generic arguments, the leading `::`, or `r#`).
pub type Segments = Vec<String>;

/// Maximum number of paths created in one round of resolving chains.
const MAX_CHAINED_PATHS: usize = 16 * 1024;
/// Maximum number of rounds of following chained aliases.
const MAX_CHAIN_ROUNDS: usize = 4;
/// Maximum number of candidates kept for one name (prevents circular aliases from causing an
/// explosion of candidates).
const MAX_CANDIDATES: usize = 64;

/// Converts a `syn::Path` to segments
/// (example: `std::string::String` -> `vec!["std", "string", "String"]`).
///
/// - The leading `::` is removed.
pub fn segments(path: &syn::Path) -> Segments {
    path.segments.iter().map(|s| ident_name(&s.ident)).collect::<Segments>()
}

/// Converts an identifier to a string for matching. `r#` is removed, because `r#fs` and `fs` are
/// the same name.
pub(crate) fn ident_name(ident: &syn::Ident) -> String {
    ident.unraw().to_string()
}

/// Checks whether the start of `path` matches `prefix` (by segment).
pub(crate) fn starts_with(path: &[String], prefix: &[&str]) -> bool {
    // Take the same length as prefix from the start of path
    let head = path.get(..prefix.len());
    // Compare it with prefix
    head.is_some_and(|h| h == prefix)
}

/// Checks whether the end of `path` matches `suffix` (by segment).
pub(crate) fn ends_with(path: &[String], suffix: &[&str]) -> bool {
    // If suffix is longer, the end cannot match, so return false
    let Some(start) = path.len().checked_sub(suffix.len()) else { return false };
    // Take everything from start to the end and compare it with suffix
    path.get(start..).is_some_and(|tail| tail == suffix)
}

/// Table of name -> paths that it may refer to (example: `String` -> `std::string::String`).
/// - Scopes are not distinguished. Names from every function and inline `mod` go into one table, so
///   a name can have more than one candidate.
/// - Only the first segment of a path is looked up, so aliases used through `self::`, `crate::`, or
///   an inline `mod` (`self::C::new`) are not resolved.
#[derive(Debug, Default)]
pub struct Aliases {
    /// Maps a name to its candidate paths (as written in `use` / `extern crate`, and after
    /// resolving chains).
    map: HashMap<String, Vec<Segments>>,
    /// Whether some candidates could not be registered because of a limit (`MAX_CANDIDATES`,
    /// `MAX_CHAIN_ROUNDS`, or `MAX_CHAINED_PATHS`).
    truncated: bool,
}

impl Aliases {
    /// Builds the table from every `use` / `extern crate` in the file (including those inside
    /// functions and inline mods).
    pub fn build(file: &syn::File) -> Self {
        let items = collect(file);
        let mut aliases = Self::default();

        for item in &items.uses {
            for UseEntry { path, kind, .. } in flatten_use(item) {
                match kind {
                    UseKind::Name => {
                        // Register the last segment as the key and the whole path as the value
                        if let Some(name) = path.last().cloned() {
                            aliases.insert(name, path);
                        }
                    }
                    UseKind::Rename(r) => {
                        // Ignore (as _)
                        if r != "_" {
                            aliases.insert(r, path);
                        }
                    }
                    UseKind::Glob => {
                        // Not registered, because a glob does not tell which names it brings in, so
                        // there is no key
                    }
                }
            }
        }

        for item in &items.externs {
            if item.ident == "self" {
                continue;
            }

            if let Some((_, r)) = &item.rename
                && r != "_"
            {
                aliases.insert(ident_name(r), vec![ident_name(&item.ident)]);
            }
        }

        // Resolve chains of aliases
        aliases.resolve_chains();

        aliases
    }

    /// Returns all candidates with the first segment replaced using the table. The original path is
    /// also included.
    pub fn expand(&self, path: &[String]) -> Vec<Segments> {
        let mut out = vec![path.to_vec()];
        let Some((head, rest)) = path.split_first() else { return out };
        if let Some(cands) = self.map.get(head) {
            for cand in cands {
                out.push(cand.iter().chain(rest).cloned().collect())
            }
        }
        out
    }

    /// Whether some names cannot be fully matched because of the limits. If `true`, there may be
    /// misses.
    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// Resolves chains, where the value of an alias starts with another alias.
    /// Example: `use std::process as p; use p::Command;`
    fn resolve_chains(&mut self) {
        for _ in 0..MAX_CHAIN_ROUNDS {
            let mut changed = false;

            let chained_paths = self.chained_paths();
            // If the limit has been reached, set the flag for unregistered candidates and stop
            if chained_paths.len() >= MAX_CHAINED_PATHS {
                self.truncated = true;
                return;
            }

            for (name, path) in chained_paths {
                changed |= self.insert(name, path);
            }

            // If nothing was added, every chain has been followed to the end
            if !changed {
                return;
            }
        }

        // Set truncated if the limit has been reached or if anything that is_new() remains
        let chained_paths = self.chained_paths();
        self.truncated |= chained_paths.len() >= MAX_CHAINED_PATHS
            || chained_paths.iter().any(|(name, path)| self.is_new(name, path));
    }

    /// Returns a list of (name, path) in which the start of each registered path is replaced by an
    /// alias for just one more step (including those already registered).
    /// - Example: `p -> std::process` and `Command -> p::Command` ->
    ///   `(Command, std::process::Command)`
    fn chained_paths(&self) -> Vec<(String, Segments)> {
        let mut found = Vec::new();

        for (name, paths) in &self.map {
            for path in paths {
                let Some((head, rest)) = path.split_first() else { continue };

                // Skip if it starts with itself (keeps use foo::foo; from becoming
                // foo::foo::foo...)
                if head == name {
                    continue;
                }

                for cand in self.map.get(head).into_iter().flatten() {
                    // Skip if it has already been replaced
                    // (keeps Duration in use time::{time, Duration}; from growing into
                    // time::time::time::...::Duration)
                    if path.starts_with(cand) {
                        continue;
                    }

                    // If the limit on paths for resolving chains is reached, stop and return
                    if found.len() >= MAX_CHAINED_PATHS {
                        return found;
                    }

                    found.push((name.clone(), cand.iter().chain(rest).cloned().collect()));
                }
            }
        }

        found
    }

    /// Whether `name` -> `path` is a new candidate that should be registered.
    fn is_new(&self, name: &str, path: &Segments) -> bool {
        // Do not register a self-mapping (use foo; -> foo -> [foo])
        // path.len() == 1 is needed to handle a path with the same name but more than 1 segment
        // (use foo::foo; -> foo -> [foo, foo])
        let is_self_map = path.len() == 1 && path[0] == name;

        !is_self_map && !self.map.get(name).is_some_and(|paths| paths.contains(path))
    }

    /// Registers `name` -> `path` without duplicates. Returns `true` if it was newly added.
    fn insert(&mut self, name: String, path: Segments) -> bool {
        // Check this before the limit, so that duplicates are not counted as truncation
        if !self.is_new(&name, &path) {
            return false;
        }

        let paths = self.map.entry(name).or_default();

        if paths.len() >= MAX_CANDIDATES {
            self.truncated = true;
            return false;
        }

        paths.push(path);
        true
    }
}

/// A single item of a `use` statement.
pub struct UseEntry {
    /// Path including the prefixes of groups. Aliases are not replaced (`use p::Command;` ->
    /// `p::Command`). `self` becomes the parent path (`use std::process::{self}` ->
    /// `std::process`).
    pub path: Segments,
    /// Kind of the `use` item.
    pub kind: UseKind,
    /// Span of the last segment (the token itself for `self`, or `*` for a glob).
    pub span: proc_macro2::Span,
}

/// Kind of a `use` item.
#[derive(Debug, PartialEq, Eq)]
pub enum UseKind {
    /// `use a::b` (the bound name is the end of the path).
    Name,
    /// `use a::b as c;`
    Rename(String),
    /// `use a::b::*` (path is `a::b`).
    Glob,
}

/// Walks a `UseTree` recursively with a stack of prefixes, and returns a list of `UseEntry`.
pub fn flatten_use(item: &syn::ItemUse) -> Vec<UseEntry> {
    fn walk(tree: &UseTree, prefix: &mut Segments, entries: &mut Vec<UseEntry>) {
        match tree {
            UseTree::Path(use_path) => {
                prefix.push(ident_name(&use_path.ident));
                walk(&use_path.tree, prefix, entries);
                prefix.pop();
            }
            UseTree::Name(use_name) => {
                let path = if use_name.ident == "self" {
                    prefix.clone()
                } else {
                    let mut path = prefix.clone();
                    path.push(ident_name(&use_name.ident)); // ["std", "process", "Command"]
                    path
                };
                entries.push(UseEntry { path, kind: UseKind::Name, span: use_name.ident.span() });
            }
            UseTree::Rename(use_rename) => {
                let path = if use_rename.ident == "self" {
                    prefix.clone()
                } else {
                    let mut path = prefix.clone();
                    path.push(ident_name(&use_rename.ident)); // ["std", "process", "Command"]
                    path
                };
                entries.push(UseEntry {
                    path,
                    kind: UseKind::Rename(ident_name(&use_rename.rename)),
                    span: use_rename.ident.span(), // position of the original name, not the alias
                });
            }
            UseTree::Glob(use_glob) => {
                entries.push(UseEntry {
                    path: prefix.clone(),
                    kind: UseKind::Glob,
                    span: use_glob.star_token.span,
                });
            }
            UseTree::Group(use_group) => {
                for tree in &use_group.items {
                    walk(tree, prefix, entries);
                }
            }
        }
    }

    let mut entries = Vec::new();
    walk(&item.tree, &mut Vec::new(), &mut entries);
    entries
}

/// Whether glob imports from the module are forbidden.
fn is_glob_forbidden(path: &Segments) -> bool {
    // Exactly matches one of GLOB_FORBIDDEN_MODULES
    let found_mod = GLOB_FORBIDDEN_MODULES.iter().any(|module| path == module);

    // Starts with one of GLOB_FORBIDDEN_PREFIXES
    let found_prefix = GLOB_FORBIDDEN_PREFIXES.iter().any(|p| starts_with(path, p));

    found_mod || found_prefix
}

/// Makes glob imports from forbidden modules `unanalyzable`.
pub fn forbidden_globs(file: &syn::File, aliases: &Aliases, source: &Source) -> Vec<Finding> {
    let mut findings = Vec::new();

    for item in collect(file).uses {
        for entry in flatten_use(item) {
            // Skip if it is not a glob
            if entry.kind != UseKind::Glob {
                continue;
            }

            // Skip if none of them match
            if !(aliases.expand(&entry.path).iter().any(is_glob_forbidden)) {
                continue;
            }

            // Create the finding
            let message =
                format!("use {}::*; (glob import is not analyzed)", entry.path.join("::"));
            findings.push(Finding::at(Rule::Unanalyzable, source, entry.span, message));
        }
    }

    findings
}

/// Makes a `use` that renames one of the `include!` family `unanalyzable`.
/// - The renamed call (`inc!(..)`) cannot be matched by name, and cannot be seen inside a macro, so
///   it is reported at the `use`.
/// - Only the end of the path is matched, to also catch macros re-exported through the crate's own
///   `mod`.
/// - Example: `use std::include as inc;` -> 1, `use std::include;` -> 0 (detected at the call)
pub fn renamed_includes(file: &syn::File, source: &Source) -> Vec<Finding> {
    let mut findings = Vec::new();

    for item in collect(file).uses {
        for entry in flatten_use(item) {
            let UseKind::Rename(rename) = &entry.kind else { continue };

            let is_include =
                entry.path.last().is_some_and(|name| INCLUDE_MACROS.contains(&name.as_str()));

            // `as _` does not bind a name, so it cannot be called
            if !is_include || rename == "_" {
                continue;
            }

            let message = format!(
                "use {} as {rename}; (renamed include macro is not analyzed)",
                entry.path.join(SEPARATOR)
            );
            findings.push(Finding::at(Rule::Unanalyzable, source, entry.span, message));
        }
    }

    findings
}

/// Collects references to every use / extern crate in the file.
#[derive(Default)]
struct UseItems<'ast> {
    uses: Vec<&'ast syn::ItemUse>,
    externs: Vec<&'ast syn::ItemExternCrate>,
}

impl<'ast> syn::visit::Visit<'ast> for UseItems<'ast> {
    // Just push
    fn visit_item_use(&mut self, i: &'ast syn::ItemUse) {
        self.uses.push(i);
    }

    fn visit_item_extern_crate(&mut self, i: &'ast syn::ItemExternCrate) {
        self.externs.push(i);
    }
}

/// Collects every `use` / `extern crate` in the file, including those inside functions and inline
/// mods, but not those inside macros.
fn collect(file: &syn::File) -> UseItems<'_> {
    let mut items = UseItems::default();
    // Visit every item in the file with the default walk. visit_item_use() is called only for use
    syn::visit::visit_file(&mut items, file);
    items
}

#[cfg(test)]
mod tests {
    use crate::{
        judge::{Finding, Rule},
        names::{
            Aliases, MAX_CANDIDATES, SEPARATOR, Segments, UseKind, collect, ends_with, flatten_use,
            forbidden_globs, renamed_includes, segments,
        },
        source::Source,
    };
    use syn::{parse_file, parse_str};

    /// Parses `src` and builds the alias table.
    fn build(src: &str) -> Aliases {
        Aliases::build(&parse_file(src).unwrap())
    }

    /// Parses `src` and returns the result of `forbidden_globs()`.
    fn globs(src: &str) -> Vec<Finding> {
        let file = parse_file(src).unwrap();
        let source = Source::new("build.rs".to_string(), src.to_string());
        forbidden_globs(&file, &Aliases::build(&file), &source)
    }

    /// Parses `src` and returns the result of `renamed_includes()`.
    fn renames(src: &str) -> Vec<Finding> {
        let file = parse_file(src).unwrap();
        let source = Source::new("build.rs".to_string(), src.to_string());
        renamed_includes(&file, &source)
    }

    /// Creates an `f` with `n` different candidates, followed by `last`.
    /// Example: `(2, "use std::fs as f;")` -> `"use a0::x as f; use a1::x as f; use std::fs as f;"`
    fn colliding(n: usize, last: &str) -> String {
        (0..n).map(|i| format!("use a{i}::x as f; ")).collect::<String>() + last
    }

    /// Creates a chain of aliases with `n` steps, from `a0` to `an`.
    /// Example: `2` -> `"use std::fs as a0; use a0 as a1; use a1 as a2;"`
    fn chain(n: usize) -> String {
        let links: String = (0..n).map(|i| format!("use a{i} as a{}; ", i + 1)).collect();
        format!("use std::fs as a0; {links}")
    }

    /// Parses `src` and returns whether the result of `expand(&args(path))` on `Aliases::build`
    /// contains `segs(want)`.
    /// Example input:
    /// `expands_to("use std::process::Command as C;", "C::new", "std::process::Command::new")`
    fn expands_to(src: &str, path: &str, want: &str) -> bool {
        build(src).expand(&segs(path)).contains(&segs(want))
    }

    /// Splits `"std::fs"` at `::` into `Segments`.
    fn segs(s: &str) -> Segments {
        s.split(SEPARATOR).map(String::from).collect()
    }

    /// Checks that `flatten_use()` breaks down the syntax correctly.
    #[test]
    fn test_flatten_use() {
        // (input, expected([path, kind]))
        let cases: &[(&str, &[(&str, UseKind)])] = &[
            ("use a::b;", &[("a::b", UseKind::Name)]),
            ("use a::b as c;", &[("a::b", UseKind::Rename("c".to_string()))]),
            ("use a::b::*;", &[("a::b", UseKind::Glob)]),
            ("use a::b::{self};", &[("a::b", UseKind::Name)]),
            ("use a::b::{self as c};", &[("a::b", UseKind::Rename("c".to_string()))]),
            ("use ::std::fs;", &[("std::fs", UseKind::Name)]),
            (
                "use a::{b::{c, d}, e};",
                &[("a::b::c", UseKind::Name), ("a::b::d", UseKind::Name), ("a::e", UseKind::Name)],
            ),
        ];

        for (src, want) in cases {
            let item: syn::ItemUse = parse_str(src).unwrap();
            let use_entries = flatten_use(&item);
            let got: Vec<(Segments, &UseKind)> =
                use_entries.iter().map(|ue| (ue.path.clone(), &ue.kind)).collect();
            let want: Vec<(Segments, &UseKind)> =
                want.iter().map(|&(s, ref w)| (segs(s), w)).collect();

            assert_eq!(got, want, "{src}")
        }
    }

    /// Checks that `segments()` drops the leading `::`, generic arguments, and `r#`.
    /// Example: `::std::vec::Vec::<u8>::new` -> `std::vec::Vec::new`
    #[test]
    fn segments_drops_leading_colon_generics_and_raw_prefix() {
        // (input, expected)
        let cases: [(&str, &str); 5] = [
            ("std::fs::write", "std::fs::write"),
            ("::std::fs::write", "std::fs::write"),
            ("std::vec::Vec::<u8>::new", "std::vec::Vec::new"),
            ("::std::vec::Vec::<u8>::new", "std::vec::Vec::new"),
            ("std::r#fs::r#write", "std::fs::write"),
        ];

        for (src, want) in cases {
            let path: syn::Path = parse_str(src).unwrap();
            assert_eq!(segments(&path), segs(want), "{src}")
        }
    }

    /// Checks that `collect()` reaches inside functions and inline mods.
    #[test]
    fn collect_finds_nested_uses() {
        let file = syn::parse_file(
            r#"
        use a::b;
        fn main() { use c::d; }
        mod m { use e::f; extern crate g as h; }
        "#,
        )
        .unwrap();
        let items = collect(&file);

        assert_eq!(items.uses.len(), 3);
        assert_eq!(items.externs.len(), 1);
    }

    /// Checks that chains of aliases are followed to the end.
    #[test]
    fn resolve_chains_follows_aliases() {
        const WANT: &str = "std::process::Command::new";

        // [(src, path)]
        let cases = [
            ("use std::process as p; use p::Command;", "Command::new"),
            ("use p::Command; use std::process as p;", "Command::new"), // reverse order
            ("use std as s; use s::process as p; use p::Command as C;", "C::new"), // chain of 3 steps
            ("extern crate std as s; use s::process::Command;", "Command::new"),
            ("use std::process::Command; mod m { use x as std; }", "Command::new"), // original candidate remains
        ];

        for (src, path) in cases {
            assert!(expands_to(src, path, WANT), "{src}")
        }
    }

    /// Checks that circular chains of aliases stop.
    #[test]
    fn resolve_chains_stops_on_cycle() {
        // A value that starts with itself is not followed, so the candidates do not increase
        let aliases = build("use foo::foo;");
        assert_eq!(aliases.map["foo"], vec![segs("foo::foo")]);

        // A cycle that refers to each other stops at the limit on rounds (success if build()
        // returns)
        build("use a::b; use b::a;");
    }

    /// Checks that the number of candidates does not exceed the limit.
    #[test]
    fn resolve_chains_caps_candidates() {
        // a and b each have 3 candidates that refer to the other
        let aliases = build(
            r#"
        use b::x as a; use b::y as a; use b::z as a;
        use a::x as b; use a::y as b; use a::z as b;
        "#,
        );

        for (name, candidates) in &aliases.map {
            assert!(candidates.len() <= MAX_CANDIDATES, "{name}: {}", candidates.len());
        }
    }

    /// Checks that truncation is recorded only when the limit on candidates is exceeded.
    #[test]
    fn truncated_by_candidates() {
        let full = MAX_CANDIDATES;
        // [(src, expected)]
        let cases = [
            (colliding(full - 1, "use std::fs as f;"), false), // exactly the limit
            (colliding(full, "use std::fs as f;"), true),
            (colliding(full, "use a0::x as f;"), false), // duplicates are not counted
        ];

        for (i, (src, want)) in cases.iter().enumerate() {
            assert_eq!(build(src).is_truncated(), *want, "case {i}");
        }
    }

    /// Checks that truncation is recorded only when a chain could not be followed to the end.
    #[test]
    fn truncated_by_chain() {
        // [(src, expected)]
        let cases = [
            ("use std::process as p; use p::Command;".to_string(), false),
            (chain(4), false),
            (chain(40), true),
            // An item with the same name as its crate: repeating the same replacement is not a
            // chain
            ("use time::{time, Duration};".to_string(), false),
            ("use quote::{self, quote, format_ident};".to_string(), false),
            ("use a::b; use b::a;".to_string(), true), // a cycle that refers to each other never ends
        ];

        for (src, want) in &cases {
            assert_eq!(build(src).is_truncated(), *want, "{src}");
        }

        // Without truncation, even the last name is resolved
        assert!(expands_to(&chain(4), "a4::write", "std::fs::write"));
    }

    /// Checks that aliases are expanded to full paths.
    #[test]
    fn expand_resolves_aliases() {
        // [(src, path, want)]
        let cases = [
            ("use std::process::Command as C;", "C::new", "std::process::Command::new"),
            ("use std::fs::write;", "write", "std::fs::write"),
            ("use std::process::{self};", "process::Command", "std::process::Command"),
            ("use std::process::{self as p};", "p::Command", "std::process::Command"),
            ("extern crate ureq as u;", "u::get", "ureq::get"),
            // `r#` is removed
            ("use std::r#process::r#Command as r#C;", "C::new", "std::process::Command::new"),
            ("extern crate r#ureq as r#u;", "u::get", "ureq::get"),
            ("fn main() { use std::fs::write; }", "write", "std::fs::write"), // inside a function
            ("use std::fs::write;", "std::env::var", "std::env::var"), // the original path remains
            // Scopes are not distinguished, so all candidates with the same name are returned
            ("use a::X; mod m { use b::X; }", "X", "a::X"),
            ("use a::X; mod m { use b::X; }", "X", "b::X"),
        ];

        for (src, path, want) in cases {
            assert!(expands_to(src, path, want), "{src}: {path} -> {want}");
        }
    }

    /// Checks that unrelated paths are not expanded.
    #[test]
    fn expand_ignores_unrelated_paths() {
        // [(src, path, want)]
        let cases = [
            ("use std::process::Command as C;", "D::new", "std::process::Command::new"),
            ("use std::fs::write;", "x::write", "x::std::fs::write"), // only the start is replaced
            ("extern crate self as me;", "me::f", "self::f"),
        ];

        for (src, path, want) in cases {
            assert!(!expands_to(src, path, want), "{src}: {path} -> {want}");
        }
    }

    /// Checks that `as _` is not registered, because it does not bind a name.
    #[test]
    fn build_ignores_underscore() {
        for src in ["use a::T as _;", "extern crate a as _;"] {
            assert!(build(src).map.is_empty(), "{src}");
        }
    }

    /// Checks that only glob imports from forbidden modules are reported.
    #[test]
    fn forbidden_globs_counts() {
        // [(src, count)]
        let cases = [
            ("use std::*;", 1),
            ("use std::process::*;", 1),
            ("use std::fs::*;", 1),
            ("use std::env::*;", 1),
            ("use std::os::unix::prelude::*;", 1), // under the module
            ("use std::{fs::*, io};", 1),
            ("use std::{fs::*, env::*};", 2),
            ("use std::fs as f; use f::*;", 1), // through an alias
            ("use std::r#fs::*;", 1),           // with `r#`
            ("fn main() { use std::fs::*; }", 1),
            ("use std::collections::*;", 0),
            ("use std::net::*;", 0),
            ("use std::fs;", 0),        // not a glob
            ("use my::std::fs::*;", 0), // does not match at the start
        ];

        for (src, want) in cases {
            assert_eq!(globs(src).len(), want, "{src}");
        }
    }

    /// The rule, message, and location (line and column of `*`) of the report.
    #[test]
    fn forbidden_globs_reports_star_location() {
        let findings = globs("\nuse std::fs::*;");
        assert_eq!(findings.len(), 1);

        let finding = &findings[0];
        assert_eq!(finding.rule, Rule::Unanalyzable);
        assert_eq!(finding.message, "use std::fs::*; (glob import is not analyzed)");

        let site = finding.site.as_ref().unwrap();
        assert_eq!((site.location.line, site.location.column), (2, 14));
    }

    /// Checks that only a `use` that renames one of the `include!` family is reported.
    #[test]
    fn renamed_includes_counts() {
        // [(src, count)]
        let cases = [
            ("use std::include as inc;", 1),
            ("use core::include_str as s;", 1),
            ("use ::std::include_bytes as b;", 1),
            ("use std::{include as a, include_str as b, fs as c};", 2),
            ("use std::prelude::v1::include as inc;", 1),
            ("use std as s; use s::include as inc;", 1),
            ("use std::r#include as inc;", 1), // with `r#`
            ("fn main() { use std::include as inc; }", 1),
            // Re-exported through the crate's own mod (the path does not start with std)
            ("mod m { pub use std::include; } use m::include as inc;", 1),
            ("use std::include;", 0), // without renaming, detected at the call
            ("use std::include as _;", 0), // does not bind a name
            ("use std::fs as include;", 0), // the new name is not checked
            ("use std::includes as inc;", 0),
            ("use include::x as inc;", 0), // not at the end
        ];

        for (src, want) in cases {
            assert_eq!(renames(src).len(), want, "{src}");
        }
    }

    /// The rule, message, and location (line and column of the original macro name) of the report.
    #[test]
    fn renamed_includes_reports_macro_location() {
        let findings = renames("\nuse std::include as inc;");
        assert_eq!(findings.len(), 1);

        let finding = &findings[0];
        assert_eq!(finding.rule, Rule::Unanalyzable);
        assert_eq!(
            finding.message,
            "use std::include as inc; (renamed include macro is not analyzed)"
        );

        let site = finding.site.as_ref().unwrap();
        assert_eq!((site.location.line, site.location.column), (2, 10));
    }

    /// Tests for ends_with().
    #[test]
    fn test_ends_with() {
        // (path, suffix, expected)
        let cases: &[(&str, &str, bool)] = &[
            // Match: the end matches suffix
            ("a::Command::new", "Command::new", true),
            ("a::b::c", "c", true),
            // Exact match: path and suffix are the same
            ("Command::new", "Command::new", true),
            ("a::b::c", "a::b::c", true),
            // An empty suffix always matches (the same behavior as starts_with)
            ("a::b::c", "", true),
            ("", "", true),
            // suffix is longer
            ("new", "Command::new", false),
            ("a::b::c", "z::a::b::c", false),
            ("", "a", false),
            // Matches only in the middle: the end of Command::new::x is x
            ("Command::new::x", "Command::new", false),
            // Compared by segment: the end of MyCommand::new is not Command
            ("MyCommand::new", "Command::new", false),
            ("abc", "bc", false),
            // No match
            ("a::b::c", "a::b", false),
            ("a::b::c", "x::b::c", false),
        ];

        for (i, (path, suffix, expected)) in cases.iter().enumerate() {
            let path = if path.is_empty() { Vec::new() } else { segs(path) };
            let suffix = if suffix.is_empty() { Vec::new() } else { segs(suffix) };
            assert_eq!(
                ends_with(&path, &suffix.iter().map(String::as_str).collect::<Vec<_>>()),
                *expected,
                "case {i}: path={path:?}, suffix={suffix:?}"
            );
        }
    }
}
