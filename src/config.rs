//! Watched names, HTTP crates, dangerous literals, inputs that are not analyzed, characters to
//! escape, and limits.
//!
//! The limits on `use` aliases are in `names.rs`.

use std::ops::RangeInclusive;

/// Segments at the end of a path. Matched against the end of a normalized path.
/// - Example: `&["Command", "new"]` matches `std::process::Command::new` and `C::new`
///   (`use ... Command as C;`).
pub type PathSuffix = &'static [&'static str];

/// Path of a module. Matched against the start of a path.
/// - Example: `&["std", "net"]` matches `std::net::TcpStream` and `use std::net::*;`.
pub type ModulePath = &'static [&'static str];

/// Maximum size of a file to analyze.
/// - The stack needed for the analysis grows in proportion to the file size, so raising this
///   without raising `ANALYSIS_STACK_BYTES` can cause an abort.
pub const MAX_FILE_BYTES: u64 = 256 * 1024; // 256 KiB

/// Maximum length, in characters, of the snippet kept in a `finding` and of the `message` shown in
/// the output. Longer text is truncated at a character boundary.
pub const MAX_SNIPPET_CHARS: usize = 200;

/// Stack size of the analysis thread (only reserved; just the part that is used is consumed).
/// - Enough in release builds for the deepest nesting that fits in `MAX_FILE_BYTES`. Debug builds
///   use more stack per level, and abort on nesting close to that.
pub const ANALYSIS_STACK_BYTES: usize = 1024 * 1024 * 1024;

/// Characters to escape in addition to control characters (`char::is_control()`).
pub const ESCAPED_CHARS: &[RangeInclusive<char>] = &[
    '\u{061C}'..='\u{061C}',   // bidirectional control (for Arabic)
    '\u{200B}'..='\u{200F}',   // zero-width characters, bidirectional control
    '\u{2028}'..='\u{202E}',   // line and paragraph separators, bidirectional control
    '\u{2060}'..='\u{206F}',   // invisible characters, bidirectional control
    '\u{FEFF}'..='\u{FEFF}',   // BOM (zero-width)
    '\u{E0000}'..='\u{E007F}', // tag characters (invisible ASCII)
];

/// `unanalyzable`: inputs that are not analyzed.
pub mod unanalyzable {
    use super::ModulePath;

    /// Maximum depth of a `use` path, not counting the last name (`use a::b::c;` has a depth of 2).
    pub const MAX_USE_DEPTH: usize = 32;

    /// Maximum nesting depth of function calls.
    pub const MAX_CALL_DEPTH: usize = 128;

    /// Maximum length of an identifier (in bytes).
    pub const MAX_IDENT_BYTES: usize = 128;

    /// Macros that become `unanalyzable` without loading the file.
    pub const INCLUDE_MACROS: &[&str] = &["include", "include_str", "include_bytes"];

    /// Modules for which a glob import from the module itself becomes `unanalyzable`.
    pub const GLOB_FORBIDDEN_MODULES: &[ModulePath] = &[&["std"]];

    /// Modules for which a glob import from the module or anything under it becomes `unanalyzable`.
    pub const GLOB_FORBIDDEN_PREFIXES: &[ModulePath] =
        &[&["std", "process"], &["std", "fs"], &["std", "env"], &["std", "os"]];
}

/// `net`: use of the network.
pub mod net {
    use super::ModulePath;

    /// Modules whose use (including `use`) becomes a `finding`.
    pub const MODULES: &[ModulePath] = &[&["std", "net"], &["std", "os", "unix", "net"]];

    /// Known HTTP crates (`reqwest`, `ureq`, `curl`, `hyper`, `attohttpc`, `minreq`, and so on).
    /// - Written as the names used in code, with `-` normalized to `_`. Package names of
    ///   build-dependencies are also matched after normalizing `-` to `_`.
    pub const HTTP_CRATES: &[&str] =
        &["reqwest", "ureq", "curl", "hyper", "attohttpc", "minreq", "isahc", "surf", "http_req"];
}

/// `set-executable`: granting execute permission.
pub mod set_executable {
    /// Functions, methods, and ends of paths that are matched by name only.
    pub const NAMES: &[&str] = &["set_mode", "from_mode", "set_permissions"];
}

/// `spawn`: starting a process.
pub mod spawn {
    use super::PathSuffix;

    /// Functions checked as starting a process (`Command::new`). The first argument is the program.
    pub const FNS: &[PathSuffix] = &[&["Command", "new"]];

    /// Functions that read an environment variable and are allowed in the program expression.
    /// The first argument is the name.
    pub const ENV_READ_FNS: &[PathSuffix] = &[&["env", "var"], &["env", "var_os"]];

    /// Environment variables allowed in the program expression.
    pub const ALLOWED_PROGRAM_ENVS: &[&str] =
        &["RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"];

    /// Literals allowed in the program expression.
    pub const ALLOWED_PROGRAM_LITERALS: &[&str] = &["rustc"];

    /// Functions whose arguments are checked by the same rules as the program expression.
    /// A program expression that calls a function that is in neither this list nor `ENV_READ_FNS`
    /// becomes a `finding`.
    pub const PASSTHROUGH_FNS: &[PathSuffix] =
        &[&["OsString", "from"], &["PathBuf", "from"], &["String", "from"], &["Some"], &["Ok"]];
}

/// `fs-write`: writing, removing, or renaming outside `OUT_DIR`.
pub mod fs_write {
    use super::PathSuffix;

    /// Functions whose use becomes a `finding`, whether or not they are used for writing.
    pub const OUTSIDE_DIR_FNS: &[PathSuffix] = &[&["env", "temp_dir"], &["env", "home_dir"]];

    /// A function that writes, removes, or renames, and the positions of the arguments to check as
    /// write destinations.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct WriteFn {
        pub path: PathSuffix,
        /// Zero-based argument positions (`[1]`, the destination, for `fs::copy`; `[0, 1]` for
        /// `fs::rename`).
        pub targets: &'static [usize],
    }

    /// Functions whose write destinations are checked (`fs::write`, `File::create`, `fs::copy`,
    /// `fs::rename`, `remove_*`, `create_dir*`).
    pub const WRITE_FNS: &[WriteFn] = &[
        WriteFn { path: &["fs", "write"], targets: &[0] },
        WriteFn { path: &["File", "create"], targets: &[0] },
        WriteFn { path: &["File", "create_new"], targets: &[0] },
        WriteFn { path: &["fs", "create_dir"], targets: &[0] },
        WriteFn { path: &["fs", "create_dir_all"], targets: &[0] },
        WriteFn { path: &["fs", "remove_file"], targets: &[0] },
        WriteFn { path: &["fs", "remove_dir"], targets: &[0] },
        WriteFn { path: &["fs", "remove_dir_all"], targets: &[0] },
        WriteFn { path: &["fs", "copy"], targets: &[1] }, // the source is not checked
        WriteFn { path: &["fs", "rename"], targets: &[0, 1] }, // the source is removed too
    ];

    /// Prefixes of dangerous literals in a write destination. Drive letters (`C:`) are checked
    /// separately.
    pub const DANGEROUS_PREFIXES: &[&str] = &["/", "\\", "~"];

    /// Substrings that make a literal in a write destination dangerous.
    pub const DANGEROUS_SUBSTRINGS: &[&str] = &[".."];
}
