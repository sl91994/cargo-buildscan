//! Locate: finds the build script of a package, whether it is a proc macro, and its
//! build-dependencies.

use cargo_metadata::{
    DependencyKind, Package,
    camino::{Utf8Component, Utf8Path, Utf8PathBuf},
};

/// Result of running Locate on a package.
pub struct Located<'a> {
    pub package: &'a Package,
    /// Build script (None if there is none).
    pub build_script: Option<BuildScript>,
    /// Whether the package has a target whose kind includes proc-macro.
    pub is_proc_macro: bool,
    /// Names, before renaming, of the packages it depends on with kind build.
    pub build_deps: Vec<&'a str>,
}

/// Location of the build script of a package.
pub struct BuildScript {
    /// Package root (the parent of `manifest_path`).
    pub root: Utf8PathBuf,
    /// Absolute path of the root file (`Target::src_path`).
    pub src_path: Utf8PathBuf,
    /// Path used for output. Relative to root and separated by `/`.
    /// If the file is outside root, `src_path` is used as is.
    pub display_path: String,
}

/// Finds the build script of a package, whether it is a proc macro, and its build-dependencies.
pub fn locate(package: &Package) -> Located<'_> {
    // true if at least one target has a kind that includes proc-macro
    let is_proc_macro = package.targets.iter().any(|t| t.is_proc_macro());

    let build_script = package.targets.iter().find(|t| t.is_custom_build()).map(|t| {
        let root = package.manifest_path.parent().expect("manifest_path has a parent").to_owned();
        let display_path = display_path(&root, &t.src_path);
        BuildScript { root, src_path: t.src_path.clone(), display_path }
    });

    let build_deps = package
        .dependencies
        .iter()
        .filter(|d| d.kind == DependencyKind::Build)
        .map(|d| d.name.as_str())
        .collect();

    Located { package, build_script, is_proc_macro, build_deps }
}

/// Converts a source path to a path relative to the root, or returns the absolute path if it is
/// outside the root.
fn display_path(root: &Utf8Path, src_path: &Utf8Path) -> String {
    let Ok(rel) = src_path.strip_prefix(root) else {
        return src_path.to_string();
    };
    let mut parts = Vec::new();
    for c in rel.components() {
        match c {
            Utf8Component::Normal(s) => parts.push(s),
            // A remaining `..` or similar may point outside root, so use the path as is
            _ => return src_path.to_string(),
        }
    }
    parts.join("/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    /// JSON for one target.
    fn target(kind: &str, src_path: &str) -> Value {
        json!({
            "name": "target_name",
            "kind": [kind],
            "src_path": src_path
        })
    }

    /// JSON for one dependency.
    /// kind is None("normal") / Some("build") / Some("dev").
    fn dep(name: &str, kind: Option<&str>, rename: Option<&str>) -> Value {
        json!({
            "name": name,
            "req": "^1.0",
            "kind": kind,
            "optional": false,
            "rename": rename,
            "uses_default_features": true,
            "features": [],
        })
    }

    /// `manifest_path` is fixed to "/pkg/Cargo.toml", so root is "/pkg".
    fn package(targets: Vec<Value>, dependencies: Vec<Value>) -> Package {
        let json_str = json!({
            "name": "package",
            "version": "0.1.0",
            "id": "path+file:///pkg#0.1.0",
            "dependencies": dependencies,
            "targets": targets,
            "features": {},
            "manifest_path": "/pkg/Cargo.toml"
        });

        serde_json::from_value(json_str).unwrap()
    }

    /// Checks that `build_script` is Some with the 3 fields `root` / `src_path` / `display_path`,
    /// and that `is_proc_macro` is false.
    #[test]
    fn build_script_only() {
        let pkg = package(
            vec![target("lib", "/pkg/src/lib.rs"), target("custom-build", "/pkg/build.rs")],
            vec![],
        );
        let located = locate(&pkg);

        assert!(!located.is_proc_macro);

        let Some(BuildScript { root, src_path, display_path }) = &located.build_script else {
            panic!("build_script is None");
        };

        assert_eq!(root, "/pkg");
        assert_eq!(src_path, "/pkg/build.rs");
        assert_eq!(display_path, "build.rs");
    }

    /// Checks that `build_script` is None and `is_proc_macro` is true.
    #[test]
    fn proc_macro_only() {
        let pkg = package(vec![target("proc-macro", "/pkg/src/lib.rs")], vec![]);
        let located = locate(&pkg);

        assert!(located.is_proc_macro);
        assert!(located.build_script.is_none());
    }

    /// Checks that `build_script` is Some and `is_proc_macro` is true (both).
    #[test]
    fn proc_macro_with_build_script() {
        let pkg = package(
            vec![target("proc-macro", "/pkg/src/lib.rs"), target("custom-build", "/pkg/build.rs")],
            vec![],
        );
        let located = locate(&pkg);

        assert!(located.is_proc_macro);
        assert!(located.build_script.is_some());
    }

    /// None and false.
    #[test]
    fn neither() {
        let pkg = package(vec![target("lib", "/pkg/src/lib.rs")], vec![]);
        let located = locate(&pkg);

        assert!(!located.is_proc_macro);
        assert!(located.build_script.is_none());
    }

    /// Checks that the original name of a renamed dependency is returned, and that the new name is
    /// not included.
    #[test]
    fn build_deps_use_original_name_of_renamed_dependency() {
        let pkg = package(vec![], vec![dep("reqwest", Some("build"), Some("r"))]);
        let located = locate(&pkg);

        assert_eq!(located.build_deps, vec!["reqwest"]);
        assert!(!located.build_deps.contains(&"r"))
    }

    /// Checks that only build remains when normal / dev / build are mixed.
    #[test]
    fn build_deps_exclude_normal_and_dev_dependencies() {
        let pkg = package(
            vec![],
            vec![
                dep("normal_dep", None, None),
                dep("dev_dep", Some("dev"), None),
                dep("build_dep", Some("build"), None),
            ],
        );
        let located = locate(&pkg);

        assert_eq!(located.build_deps, vec!["build_dep"]);
    }

    /// Checks that a build script outside root (`build = "../x.rs"`) is shown with its absolute
    /// path.
    #[test]
    fn build_script_outside_root_uses_absolute_path() {
        let pkg = package(vec![target("custom-build", "/pkg/../build.rs")], vec![]);
        let located = locate(&pkg);

        let Some(BuildScript { root, src_path: _, display_path }) = &located.build_script else {
            panic!("build_script is None");
        };

        assert_eq!(root, "/pkg");
        assert_eq!(display_path, "/pkg/../build.rs");
    }

    /// Each branch of `display_path()`.
    #[test]
    fn display_path_cases() {
        let root = Utf8Path::new("/pkg");

        // (src_path, expected)
        let list = [
            ("/pkg/build.rs", "build.rs"),
            ("/pkg/build/main.rs", "build/main.rs"), // the separator is "/"
            ("/other/build.rs", "/other/build.rs"),  // strip_prefix fails
            ("/pkg/../build.rs", "/pkg/../build.rs"), // strip_prefix succeeds, but ParentDir remains
            ("/pkgfoo/build.rs", "/pkgfoo/build.rs"), // "/pkg" is a string prefix, but not a component match
        ];

        for (src_path, expected_value) in list {
            assert_eq!(
                display_path(root, src_path.into()),
                expected_value,
                "src_path = {src_path}"
            );
        }
    }
}
