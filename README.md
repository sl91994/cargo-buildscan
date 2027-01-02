# cargo-buildscan

[![CI](https://github.com/sl91994/cargo-buildscan/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sl91994/cargo-buildscan/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/cargo-buildscan.svg)](https://crates.io/crates/cargo-buildscan)
[![Minimum Stable Rust Version](https://img.shields.io/badge/Rust-1.98.1-blue?color=fc8d62&logo=rust)](https://blog.rust-lang.org/2026/09/03/Rust-1.98.1/)
[![dependency status](https://deps.rs/repo/github/sl91994/cargo-buildscan/status.svg)](https://deps.rs/repo/github/sl91994/cargo-buildscan)


A `cargo` subcommand that statically analyzes the **build scripts (`build.rs`)** of dependency crates **without running them**. It reports operations that deserve attention, such as using the network, granting execute permission, starting processes other than rustc, and writing to absolute paths, together with their location in the code.

Its purpose is not defense but to provide **leads for review**. What it reports is not necessarily malicious, and what it does not report is not guaranteed to be safe.

> [!NOTE]
> v0.1 uses a **denylist**: it reports only a predefined set of operations.
> Confirming that a build script performs only routine operations (an allowlist), recording reviewed build scripts (a baseline), and JSON output are under consideration for v0.2 and later.

## Background

On August 20, 2026, `arrayref v0.3.10` and other crates were published from a maintainer account that is believed to have been hijacked, and `proc-macro1`, a typosquat (a fake crate with a similar name), was added to their dependencies. The malicious code was in the `build.rs` of `proc-macro1`. Just building the project made it write an executable fetched from an external server to a temporary directory, give it execute permission, and start it (see the write-ups by the [official Rust blog](https://blog.rust-lang.org/2026/08/20/supply-chain-attack-on-arrayref/), [JFrog](https://research.jfrog.com/post/arrayref-proc-macro1-crates-io/), and [SafeDep](https://safedep.io/arrayref-proc-macro1-rust-build-time-malware/)).

cargo-buildscan is meant to prompt a human to read build scripts like this one. However, it cannot report every operation. Analyzing code written in the same way as the published excerpt (the part for Unix) with **v0.1** gives the following results. They have not been checked against the actual crate.

| Operation                                                                | Result                                                          |
| ------------------------------------------------------------------------ | --------------------------------------------------------------- |
| Having `ureq` as a build-dependency                                      | `net`                                                           |
| `let path = PathBuf::from("/tmp/..")` followed by `fs::write(&path, ..)` | **Not reported** (the destination is passed through a variable) |
| Granting execute permission with `Command::new("chmod")`                 | `spawn` (not `set-executable`)                                  |
| Starting a process with `Command::new(&path)`                            | `spawn`                                                         |

## What it can and cannot do

**What it can do**

- Analyze the root file (usually `build.rs`) of each dependency crate's build script, without building anything.
- Report operations that deserve attention (see [Findings](#findings)) with their file, line, and column. Some findings have no location.
- Report inputs that it does not analyze, such as a `mod` in an external file or `include!`, as `unanalyzable`.
- Return the result as an exit code.

**What it cannot do**

- **Decide whether code is malicious.** Many legitimate crates are also reported. For example, among the dependencies of this repository at the time of development, 9 of 11 build scripts were reported (all of them for `spawn`).
- **Guarantee that malicious code is detected.** It is designed for code written without this tool in mind, and even then it can miss things. An attacker who knows the rules can easily evade it (see [Known limitations](#known-limitations)).
- **Prevent attacks.** It does not stop a build or isolate it in a sandbox. You need to run it and read the results before you build.
- **Exclude what you have already checked.** It has no way to record reviewed build scripts, so everything is reported every time. For this reason, it is not suited for direct use as a pass/fail check in CI.
- **Analyze anything other than build scripts.** For proc macros, it only shows the number of crates. It also does not analyze the library side of build-dependencies, C sources, `CMakeLists.txt`, and so on.
- **Analyze the contents of macros, or track values through variables.**

## Relationship to existing tools

The descriptions of each tool are based on published documentation and source code (as of January 2027).

| Tool                        | What it does                                                                                                                                          | Relationship to cargo-buildscan                                                                                                                       |
| --------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| cargo-audit                 | Checks `Cargo.lock` against known advisories in RustSec                                                                                               | cargo-audit covers problems that have been reported. buildscan covers the contents of build scripts, including problems that have not been reported.  |
| cargo-deny (`[bans.build]`) | Restricts which crates may have a build script, and detects bundled executables                                                                       | cargo-deny decides whether a crate may have a build script. buildscan gives leads about what is written in it.                                        |
| cargo-vet / cargo-crev      | Checks whether dependencies have been audited or reviewed, and shares those records                                                                   | buildscan does not record or share anything. It can be used at the stage of finding what to read in a review.                                         |
| cargo-audit-build           | Opens each `build.rs` in an editor and records a human's decision                                                                                     | buildscan shows where to read, but does not record decisions.                                                                                         |
| cargo-build-inspector       | Statically checks build scripts and proc macros with strings and regular expressions                                                                  | This is the tool with the closest purpose. buildscan matches against a syntax tree, but does not cover proc macros or reads of environment variables. |
| Cackle (cargo-acl)          | Checks crates while actually building them, based on a configuration of which APIs each crate may use. Can run build scripts in a sandbox. Linux only | buildscan needs neither a build nor configuration, but it does not restrict API use or isolate anything at run time.                                  |

buildscan does not examine bundled executables or scripts, so we recommend using it together with `[bans.build]` in cargo-deny. That check is enabled by adding `[bans.build]` to `deny.toml`. Detected scripts are not shown by default, so set an option such as `interpreted = "warn"`.

## Usage

### Installation

Rust 1.91 or later is required.

```sh
cargo install --locked cargo-buildscan
```

To install from source, run this in a directory where you have cloned this repository.

```sh
cargo install --locked --path .
```

### Command

```sh
cargo buildscan [OPTIONS]
```

This command, which runs the scan, is the only one. There are currently no subcommands below it. Running `cargo-buildscan [OPTIONS]` directly does the same thing.

| Option                   | Default                                                                                     | Description                                                                                                                    |
| ------------------------ | ------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| `--manifest-path <PATH>` | The first `Cargo.toml` found by searching from the current directory up through its parents | Path to the `Cargo.toml` of the target project. A directory cannot be given.                                                   |
| `--locked`               | Off                                                                                         | Fails if `Cargo.lock` needs to be created or updated.                                                                          |
| `--offline`              | Off                                                                                         | Does not access the network. Fails if a required crate is not available locally. `Cargo.lock` may still be created or updated. |
| `-h`, `--help`           |                                                                                             | Prints help.                                                                                                                   |
| `-V`, `--version`        |                                                                                             | Prints the version.                                                                                                            |

```sh
# Scan the project in the current directory
cargo buildscan

# Scan another project without accessing the network or changing Cargo.lock
cargo buildscan --manifest-path ../app/Cargo.toml --locked --offline
```

### Exit codes

| Code | Meaning                                                                                   |
| ---- | ----------------------------------------------------------------------------------------- |
| 0    | There are no reported or error build scripts. **This does not mean that they are safe.**  |
| 1    | There is at least one reported or error build script. Severity has no effect.             |
| 2    | An error in the tool itself (an invalid option, a failure of `cargo metadata`, and so on) |

### Scope

- Of the packages returned by `cargo metadata --all-features`, all except workspace members are scanned. Packages are not filtered by platform, so dependencies that your own build does not use are included.
- Build scripts of workspace members themselves are not scanned. **`path` dependencies inside the workspace directory are not scanned either, because cargo automatically treats them as members.**

### Side effects

Build scripts are not run, but `cargo metadata` is run internally, which has the following effects.

- It downloads the sources of dependencies (`--offline` prevents this).
- It may create or update `Cargo.lock` (`--locked` prevents this).
- It follows the cargo configuration of the target project. A program set as `rustc-wrapper` in `.cargo/config.toml` **is executed**, so check the configuration before you run this tool on a project that you do not trust.

## Classification

Each build script is classified as one of the following.

| Status     | Meaning                                                                                                                                     |
| ---------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| recognized | No findings. This only means that none of the operations in the table below were found. It **does not mean that the build script is safe**. |
| reported   | One or more findings. The build script should be reviewed by a human. It does not mean that the build script is malicious.                  |
| error      | The build script file could not be read.                                                                                                    |

### Findings

| ID               | Description                                                                                                                                                                                                                                                                                                          | Severity |
| ---------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------- |
| `net`            | Use of `std::net`, `std::os::unix::net`, or a known HTTP crate (`reqwest`, `ureq`, `curl`, `hyper`, `attohttpc`, `minreq`, `isahc`, `surf`, `http_req`). Having one of these crates as a build-dependency (no location)                                                                                              | high     |
| `set-executable` | Use of a function or method named `set_mode`, `from_mode`, or `set_permissions`. The permissions being set are not examined                                                                                                                                                                                          | high     |
| `unanalyzable`   | An input that is not analyzed (see below)                                                                                                                                                                                                                                                                            | high     |
| `spawn`          | A `Command::new` whose program cannot be determined to be rustc (`"rustc"`, or an environment variable such as `RUSTC`). Using the function as a value is also included                                                                                                                                              | medium   |
| `fs-write`       | Use of `env::temp_dir` or `env::home_dir`. A call to `fs::write`, `File::create`, `fs::copy`, `fs::remove_file`, and so on, where the expression for the target path has a string literal that starts with `/`, `\`, `~`, or a drive letter, or that contains `..`. Using these functions as values is also included | medium   |

Severity is used only for display order and does not measure the degree of danger. For the detailed conditions, see §3 of [DESIGN.md](DESIGN.md).

The following inputs become `unanalyzable`.

- Syntax errors, files that are not UTF-8, and files larger than 256 KiB.
- `mod foo;` in an external file, and `include!` / `include_str!` / `include_bytes!`. A `use` that renames one of these macros is also included.
- Glob imports from `std`, or from `std::process`, `std::fs`, `std::env`, `std::os`, and anything under them (`use std::fs::*;`).
- Anything beyond the analysis limits: too many `use` aliases, a `use` path deeper than 32 levels, function calls nested more than 128 levels deep, or an identifier longer than 128 bytes.

**False positives**: Legitimate code is also reported. Typical cases are as follows.

- Starting rustc through a variable (`let rustc = env::var("RUSTC")?; Command::new(rustc)`). This is because `spawn` looks only at the program expression.
- Something else with the same name as a watched item (such as your own `my::Command::new`). This is because matching is by name, and types are not checked.

## Output format

Results are written to standard output, and errors in the tool itself to standard error. The only format is human-readable text.

```
cargo-buildscan: 47 build scripts, 44 recognized, 3 reported, 0 errors
                 12 proc-macro crates not analyzed

[HIGH] example-dropper 1.0.0 (crates.io)
  build.rs:12:5   net              ureq::get
  build.rs:19:15  fs-write         env::temp_dir
  build.rs:21:9   set-executable   set_mode
  build.rs:22:9   spawn            Command::new (program is not rustc)

[HIGH] vendored-sys 0.2.0 (crates.io)
  build.rs:3:1    unanalyzable     mod util; (external module is not loaded)

[MEDIUM] some-crate 0.3.1 (crates.io)
  build.rs:31:5   spawn            Command::new("git")
```

The crate names and numbers are fictional.

- **First lines**: The number of build scripts in each status, and the number of proc macro crates that were not analyzed (omitted if 0). For recognized, only the count is shown.
- **Heading**: `[highest severity] name version (source)`. For a `path` dependency, the source is the package directory.
- **Finding lines**: `file:line:column  ID  what was detected`. Lines and columns are counted from 1.
- **Order**: Sorted by severity, name, and version, with errors shown last.

A finding without a location shows only the file name, and an error shows the reason.

```
[HIGH] example-http 0.1.0 (/path/to/example-http)
  Cargo.toml  net   build-dependency `ureq`

[ERROR] example-missing 0.1.0 (/path/to/example-missing)
  build.rs: No such file or directory (os error 2)
```

Control characters in strings that come from crates (ANSI escapes, Unicode bidirectional control characters, and so on) are escaped before they are shown. Long content is truncated.

## Known limitations

v0.1 uses a denylist, and attackers can learn the rules of this tool. The following are not reported.

- Operations that are not on the denylist. This includes reading files or environment variables, writing through `OpenOptions`, creating links, FFI, and arguments that specify an external program (`cc::Build::compiler`, `cargo:rustc-link-arg`, `-Clinker=..` passed when starting rustc, and so on).
- Operations through crates that are not on the list. This includes network access through `tokio::net` or `socket2`, starting processes through `duct` or `libc::system`, and writing through `fs_err::write`. However, items whose trailing names are the same as a watched item, such as `tokio::process::Command::new` and `fs_err::File::create`, are still matched.
- Granting execute permission without a name such as `set_mode` appearing in the code. This includes extracting archives (`tar`, `zip`, and so on), permissions carried over by `fs::copy`, `mode(0o755)` of `OpenOptions`, and `libc::chmod`. Starting the `chmod` command is reported as `spawn`, not `set-executable`.
- Operations inside macros (such as `println!("{:?}", Command::new("sh").spawn())`).
- Write destinations passed through a variable (`let p = "/tmp/x"; fs::write(p, ..)`), and names that go through a `type` alias. The write in the incident described in [Background](#background) also takes this form.
- `use` aliases that are used through `self::`, `crate::`, or an inline `mod` (`self::C::new("sh")` after `use std::process::Command as C;`).
- Writes to relative paths (`fs::write("src/generated.rs", ..)`). These write into the package source instead of `OUT_DIR`, but they are not reported unless the path contains `..`.
- Malicious processing placed in the library side of a build-dependency, or in external files (C sources, scripts used in the build, bundled executables).
- A build-dependency on an HTTP crate in a crate that has no build script.
- Build scripts of `path` dependencies placed inside the workspace directory (see [Scope](#scope)).

If there are too many `use` aliases to match them all, this is reported as `unanalyzable`, but the report does not show which operations are hidden.

## License

You may use this project under either of the following licenses, at your option (`MIT OR Apache-2.0`).

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))
