# How cargo-buildscan works: an overview (v0.1)

This document helps people who read or change the code of cargo-buildscan to understand the whole picture. It describes what v0.1 actually does, with a focus on how detection works and how data flows through the program.
This document is revised as needed with each release.

For usage, see the [README](README.md). For the development process, see [CONTRIBUTING](CONTRIBUTING.md).

## 1. Overview

cargo-buildscan reads the build scripts of dependency crates **without running them**, and reports operations that deserve attention together with their location in the code. It reports only a predefined set of operations (a **denylist**). It does not decide whether code is malicious. It gives leads about which build scripts a human should read.

```
cargo metadata -> find dependency build scripts -> parse the syntax -> match rules -> output and exit code
(Resolve)         (Locate)                         (Load / Parse)      (Judge)        (Report)
```

### 1.1 Example input and output

Suppose that the `build.rs` of a dependency crate `example-crate` has the following content.

```rust
use std::{env, fs, process::Command};

fn main() {
    let path = env::temp_dir().join("x");
    fs::write(&path, "data").unwrap();
    Command::new("sh").arg(&path).status().unwrap();
}
```

Running `cargo buildscan` in a project that depends on this crate prints the following and returns exit code `1`.

```
cargo-buildscan: 1 build script, 0 recognized, 1 reported, 0 errors

[MEDIUM] example-crate 0.1.0 (/path/to/example-crate)
  build.rs:4:16  fs-write   env::temp_dir
  build.rs:6:5   spawn      Command::new("sh")
```

The `fs::write` on line 5 is not reported. Its destination is the variable `path`, and the contents of variables are not examined ([2.1 Known limitations](#21-known-limitations)).

## 2. What it can and cannot do

**What it can do**

- Analyze the root file of the build script of each dependency crate, except workspace members.
- Report use of the network, granting of execute permission, starting of processes other than rustc, and writes that appear to be outside `OUT_DIR` ([3.3 Rules](#33-rules)).
- Report inputs that it does not analyze as `unanalyzable`, instead of silently missing them ([3.4 Inputs that are not analyzed](#34-inputs-that-are-not-analyzed-unanalyzable)).
- Return the result as an exit code ([5.2 Output](#52-output)).

**What it cannot do**

- Decide whether code is malicious, stop a build, or isolate it in a sandbox.
- Record or exclude reviewed build scripts. Everything is reported on every run.
- Analyze anything other than the root file. It does not read external `mod` files, files included with `include!`, C sources, bundled executables, or the library side of build-dependencies.
- Analyze proc macros. It only shows the number of crates.
- Analyze the contents of macros, infer types, or track values through variables.
- Evaluate `#[cfg(..)]`. All code is analyzed regardless of conditions.

**Attacks it is designed for**: Malicious build scripts published on crates.io that were written without this tool in mind. Even among these, it can miss things. **An attacker who knows the rules can evade it just by putting an operation inside a macro or behind a variable.**

**What it trusts**: `cargo`, the crates.io index, the user's environment variables, and the cargo configuration (including `.cargo/config.toml` of the project being scanned).

### 2.1 Known limitations

The following are not reported.

**Operations and crates that are not on the list**

- Reading files or environment variables, writing through `OpenOptions`, creating links, and FFI (calling functions written in other languages).
- Arguments that specify an external program, such as `cc::Build::compiler`, `cargo:rustc-link-arg`, and arguments passed when starting rustc (`Command::new("rustc").arg("-Clinker=..")`).
- Network access through `tokio::net` or `socket2`, starting processes through `duct` or `libc::system`, writing through `fs_err::write`, and so on. However, items whose trailing names are the same as a watched item (such as `tokio::process::Command::new`) do match ([3.2 Name matching](#32-name-matching)).
- Granting execute permission without the names `set_mode`, `from_mode`, or `set_permissions` appearing. This includes extracting archives (`tar`, `zip`, and so on), permissions carried over by `fs::copy`, `mode(0o755)` of `OpenOptions`, and `libc::chmod`. Starting the `chmod` command becomes `spawn`, not `set-executable`.

**Limitations that depend on how the code is written**

- Operations inside macros (`println!("{:?}", Command::new("sh").spawn())`). There are two exceptions: the `include!` family and external `mod` declarations, and strings in macros within a write destination expression.
- Write destinations passed through a variable (`let p = "/tmp/x"; fs::write(p, ..)`).
- Writes to relative paths that do not contain `..` (`fs::write("src/generated.rs", ..)`). These write into the package source, not `OUT_DIR`.
- Aliases made with `type` (`C::new("sh")` after `type C = std::process::Command;`).
- `use` aliases that are used through `self::`, `crate::`, or an inline `mod` (`self::C::new("sh")` after `use std::process::Command as C;`). This is because only the first segment of a path is replaced with its alias.

**Limitations that depend on the scope**

- Build scripts of `path` dependencies inside the workspace directory. They are out of scope because cargo automatically treats them as workspace members.
- Processing placed in the library side of a build-dependency or in external files.
- A build-dependency on an HTTP crate in a crate that has no build script.

If there are too many `use` aliases to match them all, `unanalyzable` is reported, but the report does not show which operations are hidden.

### 2.2 False positives

Legitimate code is also reported. The main cases are as follows.

- **Starting rustc through a variable or helper function** (`let rustc = env::var("RUSTC")?; Command::new(rustc)`). This is the most common false positive.
- **Something else with the same name.** Types are not checked, so `clap::Command::new("app")` also becomes `spawn`.
- **Concatenating a string to `OUT_DIR`.** `fs::write(out + "/gen.rs", ..)` and `concat!(env!("OUT_DIR"), "/gen.rs")` become `fs-write` because they contain a literal that starts with `/`. `out.join("gen.rs")` and `format!("{}/gen.rs", out)` are not reported.
- **Unused code.** Code inside `#[cfg(windows)]` or `#[cfg(test)]` is also reported.

A finding is created for each occurrence. If the code has both `use std::net::TcpStream;` and `TcpStream::connect(..)`, there are 2 `net` findings.

## 3. How detection works

### 3.1 Basic approach

1. Parse the single root file, and walk its syntax tree with a visitor.
2. If an operation that meets the conditions of a rule appears, make it a finding.
3. Make inputs that are not analyzed findings as well. Complex inputs are not forced through analysis. They are reported to a human instead.
4. If there is at least one finding, the build script is reported. Otherwise, it is recognized.

When a watched item appears in a form that cannot be judged, the handling depends on whether legitimate build scripts often use that form.

- **Common forms are not reported.** Example: `fs::write(p, ..)`, which uses a variable as the destination.
- **Rare forms are reported.** Example: `let f = fs::write;`, which uses a function as a value.
- **The program of `spawn` is an exception.** Using a variable is common, but it is reported because the program being started is unknown.

### 3.2 Name matching

`syn` handles only syntax and does not resolve what a name refers to. For this reason, a table of aliases is built from `use`, and paths are replaced before they are matched (`names.rs`).

When `C::new("sh")` appears in a file that has `use std::process::Command as C;`, the steps are as follows.

| Step                               | Value                                                                  |
| ---------------------------------- | ---------------------------------------------------------------------- |
| Original path                      | `["C", "new"]`                                                         |
| Alias table                        | `C` → `["std", "process", "Command"]`                                  |
| Candidates used for matching       | `["C", "new"]`, `["std", "process", "Command", "new"]`                 |
| Match against `["Command", "new"]` | The end of the second candidate matches, so the `spawn` check proceeds |

**Alias table**

- It is built from every `use` that is not a glob (`*`), and from `extern crate .. as ..`.
- Module and function scopes are not distinguished. If a name has more than one candidate, all of them are matched.
- If an alias itself starts with another alias (`use std::process as p; use p::Command;`), it is followed and added to the candidates.
- The `r#` of identifiers and the leading `::` of paths are removed.
- To limit processing time and memory, following aliases is repeated at most 4 times, a name can have at most 64 candidates, and one round of following can create at most 16,384 paths. If some candidates remain unmatched, the result is `unanalyzable`.

**How matching works**

| Target                    | Method                        | Example                                                                                                                    |
| ------------------------- | ----------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| Functions                 | The end of the path matches   | `Command::new` matches both `std::process::Command::new` and `x::Command::new`                                             |
| Modules                   | The start of the path matches | `std::net` matches `std::net::TcpStream`                                                                                   |
| HTTP crates               | The first segment matches     | `ureq` matches `ureq::get`. A single-segment `curl` cannot be told apart from a variable, so it is ignored except in `use` |
| Names in `set-executable` | The last segment matches      | `set_permissions` matches `fs::set_permissions`                                                                            |
| Method calls              | The method name matches       | `perms.set_mode(0o755)`. The type of the receiver (the left side of `.`) is not checked                                    |

### 3.3 Rules

Severity is used only for display order and does not affect the exit code.

| ID               | Severity | Reported when                                                                                                                                                       |
| ---------------- | -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `net`            | high     | `std::net`, `std::os::unix::net`, or a known HTTP crate is used (including `use` and `extern crate`). A known HTTP crate is a build-dependency (no location)        |
| `set-executable` | high     | A function or method named `set_mode`, `from_mode`, or `set_permissions` is used (including `use`). The value of the permissions being set is not examined          |
| `unanalyzable`   | high     | The input is one of those in [3.4 Inputs that are not analyzed](#34-inputs-that-are-not-analyzed-unanalyzable)                                                      |
| `spawn`          | medium   | `Command::new` is called with a program (the first argument) that cannot be determined to be rustc. `Command::new` is used as a value                               |
| `fs-write`       | medium   | `env::temp_dir` or `env::home_dir` is used (including `use`). The destination of a write function contains a dangerous literal. A write function is used as a value |

- **Known HTTP crates**: `reqwest`, `ureq`, `curl`, `hyper`, `attohttpc`, `minreq`, `isahc`, `surf`, `http_req`.
- **Write functions**: `fs::write`, `File::create`, `File::create_new`, `fs::create_dir`, `fs::create_dir_all`, `fs::remove_file`, `fs::remove_dir`, `fs::remove_dir_all`, `fs::copy` (the second argument is examined), `fs::rename` (both arguments are examined).
- **`env::temp_dir` and `env::home_dir`** are reported whether or not they are used for writing. Legitimate build scripts write to `OUT_DIR` and rarely use these functions. This also catches writes that go through a variable ([1.1 Example input and output](#11-example-input-and-output)).
- **build-dependencies** are judged by the original package name returned by `cargo metadata`. They are recognized even if they are renamed in `Cargo.toml` (`r = { package = "ureq" }`). Only crates whose build script could be read are covered.

The watched names and limits are collected in [src/config.rs](src/config.rs), except for the alias limits, which are in `names.rs`.

### 3.4 Inputs that are not analyzed (`unanalyzable`)

**Inputs that stop the analysis of the file.** This is then the only finding for the code, and no other operations are reported.

| Input                                                          | Reason                                                                  |
| -------------------------------------------------------------- | ----------------------------------------------------------------------- |
| A file larger than 256 KiB (no location)                       | The stack needed for analysis grows in proportion to the file size      |
| A file that is not UTF-8 (no location)                         | rustc cannot compile it either                                          |
| A syntax error                                                 | A syntax tree cannot be built                                           |
| A `use` path deeper than 32 levels, not counting the last name | Later processing could take a sharply growing amount of time or memory  |
| Function calls nested more than 128 levels deep                | Same as above                                                           |
| An identifier longer than 128 bytes                            | The path is copied for each item in a `use`, which could exhaust memory |

**Inputs that are reported while the rest of the analysis continues**

| Input                                                                                                       | Reason                                                         |
| ----------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------- |
| `mod foo;` in an external file (including with `#[path]`)                                                   | The file is not loaded. An inline `mod foo { .. }` is analyzed |
| `include!`, `include_str!`, `include_bytes!`                                                                | The file is not loaded                                         |
| A `use` that renames one of the `include!` family (`use std::include as inc;`)                              | The renamed `inc!(..)` cannot be matched by name               |
| A glob import from `std`, or from `std::process`, `std::fs`, `std::env`, `std::os`, and anything under them | Unqualified names such as `write(..)` cannot be matched        |
| `use` aliases beyond the limits (no location)                                                               | Some names remain that cannot be fully matched                 |

- External `mod` declarations and the `include!` family are searched for in the token stream, even inside macro arguments and `macro_rules!`.
- `use std::net::*;` becomes `net`, not `unanalyzable`. `use std::os::unix::net::*;` matches both, so there are 2 findings.

### 3.5 Checking arguments

`spawn` and `fs-write` are judged only from what is written in the argument expression.

**Program (`spawn`)**: If the expression consists only of the following, it is treated as starting rustc and is not reported.

- The string literal `"rustc"`.
- `env::var` or `env::var_os` reading `"RUSTC"`, `"RUSTC_WRAPPER"`, or `"RUSTC_WORKSPACE_WRAPPER"`.
- Forms that wrap these: references, dereferences, `?`, parentheses, closures, method calls, `OsString::from`, `PathBuf::from`, `String::from`, `Some`, and `Ok`. For a method call, the receiver and all arguments are checked by the same rules. For a closure, the body is checked.

| Input                                                                    | Result                                        |
| ------------------------------------------------------------------------ | --------------------------------------------- |
| `Command::new("rustc")`                                                  | Not reported                                  |
| `Command::new(env::var_os("RUSTC").unwrap_or_else(\|\| "rustc".into()))` | Not reported                                  |
| `Command::new("git")`                                                    | `spawn` `Command::new("git")`                 |
| `Command::new(rustc)` (variable)                                         | `spawn` `Command::new (program is not rustc)` |
| `Command::new(env!("RUSTC"))` (macro)                                    | `spawn` `Command::new (program is not rustc)` |

**Write destination (`fs-write`)**: The call is reported if the expression contains one of the following string literals. For macros (such as `format!`), string literals are taken from the token stream.

- A literal that starts with `/`, `\`, `~`, or a drive letter (such as `C:`).
- A literal that contains `..`.

| Input                                    | Result                                                   |
| ---------------------------------------- | -------------------------------------------------------- |
| `fs::write("/tmp/x", ..)`                | `fs-write` `fs::write ("/tmp/x" is outside OUT_DIR)`     |
| `File::create(format!("/tmp/{}", name))` | `fs-write` `File::create ("/tmp/{}" is outside OUT_DIR)` |
| `fs::copy(src, "../../x")`               | `fs-write` `fs::copy ("../../x" is outside OUT_DIR)`     |
| `fs::write(out_dir.join("x"), ..)`       | Not reported                                             |
| `fs::write(p, ..)` (variable)            | Not reported                                             |

## 4. Processing flow

`main.rs` parses the arguments, and `scan.rs` calls the following stages in order.

| Stage        | Location               | Main functions                                                   | Input → output                                  |
| ------------ | ---------------------- | ---------------------------------------------------------------- | ----------------------------------------------- |
| Resolve      | `resolve.rs`           | `run`, `dependencies`                                            | `ScanOpts` → `Metadata` → dependency `Package`s |
| Locate       | `locate.rs`            | `locate`                                                         | `Package` → `Located`                           |
| Load / Parse | `load.rs`, `source.rs` | `load`, `parse`                                                  | `BuildScript` → `Loaded`                        |
| Judge        | `names.rs`, `judge/`   | `Aliases::build`, `forbidden_globs`, `renamed_includes`, `judge` | syntax tree → `Vec<Finding>`                    |
| Report       | `report/`              | `human::render`                                                  | `ScanResult` → `String`                         |

- **Resolve**: Runs `cargo metadata --all-features` and selects the packages that are not workspace members. Packages are not filtered by platform, so dependencies that your own build does not use are included.
- **Locate**: Extracts the path of the build script, whether the package is a proc macro, and the names of its build-dependencies.
- **Load / Parse**: Reads the root file and builds a syntax tree. Of the inputs in [3.4 Inputs that are not analyzed](#34-inputs-that-are-not-analyzed-unanalyzable), those that stop the analysis, external `mod` declarations, and the `include!` family are detected here.
- **Judge**: Builds the alias table, walks the syntax tree, and matches it against the rules. Of the inputs in [3.4 Inputs that are not analyzed](#34-inputs-that-are-not-analyzed-unanalyzable), those that can be determined from `use` are also detected here.
- **Report**: Sorts the results and turns them into a string.

If a file cannot be read, it is recorded as an error and the scan continues. The whole run fails with exit code 2 only for invalid arguments or a failure of `cargo metadata`.

### 4.1 Result types

```
ScanResult
├─ proc_macros: usize                number of proc macro crates
└─ scripts: Vec<ScriptReport>        result for each build script
   └─ outcome: Outcome
      ├─ Analyzed(Vec<Finding>)      recognized if empty, reported if there is 1 or more
      └─ Error(String)               reason why reading failed
```

recognized / reported / error is not stored but derived from `Outcome`. This makes it impossible to create a contradiction such as "reported, but with 0 findings".

### 4.2 How rules are called

The visitor in `judge/mod.rs` walks the syntax tree and notifies each rule of what it finds through the hooks (functions called at specific points) of the `Check` trait. Each rule implements only the hooks it needs.

| Hook           | Called for                                             | Used by                                    |
| -------------- | ------------------------------------------------------ | ------------------------------------------ |
| `path`         | Any occurrence of a path, including in `use` and types | All rules                                  |
| `call`         | A function call `f(..)`                                | `spawn`, `fs-write` (to examine arguments) |
| `method_call`  | A method call `x.f(..)`                                | `set-executable`                           |
| `extern_crate` | `extern crate ..;`                                     | `net`                                      |
| `macro_call`   | A macro call `m!(..)`                                  | None                                       |

A path is passed as a `PathRef`, which holds the original notation, the candidates after alias replacement, and the location. The `path` hook also receives how the path appears (`PathPos`), which distinguishes `Callee` (the function side of a call), `Value` (a value), `Use` (a `use` statement), and `Other` (types and so on). Paths inside attributes are not notified.

### 4.3 Reserving the stack

Parsing and walking are recursive. If deep nesting exhausts the stack, the whole process terminates abnormally (aborts), and the results for other crates are lost as well. To prevent this, everything from Locate to Judge runs in a thread that reserves a 1 GiB stack. Only the memory that is actually used is consumed.

The stack that is needed is proportional to the file size, so this works in combination with the 256 KiB limit. Debug builds use more stack per level, and abort on a file with parentheses nested close to the limit.

## 5. Input and output

### 5.1 Input

- **Arguments**: `--manifest-path`, `--locked`, and `--offline` are passed to `cargo metadata`. They are listed in the [README](README.md#command).
- **Files that are read**: Only the root file of the build script of each dependency crate. If `build` in `Cargo.toml` points outside the package, or if the file is a symbolic link, the file it points to is read.
- **What is executed**: Only `cargo metadata`. Build scripts are not run. However, cargo starts rustc internally, so a program set as `rustc-wrapper` in `.cargo/config.toml` **is executed**.

### 5.2 Output

Results are written to standard output, and errors in the tool itself to standard error. The format is as shown in [1.1 Example input and output](#11-example-input-and-output).

- For recognized, only the count is shown.
- Build scripts are sorted by severity (that of the most severe finding), name, and version, with errors placed last.
- Findings are sorted by file name and location. A location is a line and a column (in characters), both counted from 1.
- A finding without a location shows only the file name, without a line and column (``Cargo.toml  net  build-dependency `ureq` ``).

| Exit code | Meaning                                                                                   |
| --------- | ----------------------------------------------------------------------------------------- |
| 0         | There are no reported or error build scripts (showing help or the version also returns 0) |
| 1         | There is at least one reported or error build script                                      |
| 2         | Invalid arguments, or a failure of `cargo metadata`                                       |

### 5.3 Output safety

An attacker can control crate names, paths, code fragments, and errors from `cargo metadata`. To prevent them from spoofing what the terminal shows, the following processing is applied before display (`report/sanitize.rs`).

- Control characters (such as ANSI escapes), bidirectional control characters (characters that change the direction of text), and zero-width characters are escaped in the form `\u{1b}`.
- `message` is truncated to 200 characters. It is truncated before it is escaped, so that an escape is never cut in the middle.

A finding also holds the source code of its line (`snippet`), but this is not used for display.

## 6. Dependency policy

Because this tool examines the supply chain, it keeps its own dependencies few.

| Dependency       | Purpose                                                 |
| ---------------- | ------------------------------------------------------- |
| `cargo_metadata` | Running `cargo metadata` and reading its result         |
| `syn`            | Parsing and the visitor                                 |
| `proc-macro2`    | Getting token streams and locations (lines and columns) |
| `lexopt`         | Parsing arguments                                       |
| `insta`          | Development only. Snapshot tests of the output          |
| `serde_json`     | Development only. Creating metadata for tests           |

- For `syn` and `proc-macro2`, default features are disabled and only the necessary features are enabled.
- This crate has no build script. `anyhow` and `thiserror` have build scripts, so they are not used directly, and the error type is defined in `error.rs`.
- The crate is split into a lib and a bin, but the lib exists only for the bin and tests, and its API is not guaranteed to be stable.

## 7. Tests

- **Unit tests**: Located at the end of the module they test. For each rule, they check both code that is reported and code that is not.
- **Fixture tests**: Each build script in `tests/fixtures/` is analyzed one file at a time, and the rules and lines are compared with the expected values written in comments in the file. The extension is `.rs.txt` so that the files are not built by mistake.
  - `malicious/`: Expected findings are written like `//~ net`. These are synthetic examples that imitate only the structure, and they contain no working payload. `proc_macro1.rs.txt` is not a reproduction of the actual attack code either.
  - `benign/`: Files that should have 0 findings.
- **Self-scan**: Scans this repository itself and checks that no file fails to be read. The contents of the findings are not compared.

Some tests run `cargo metadata` with `--offline`, so `cargo fetch --locked` must be run first.

## 8. Where to look when making changes

| What you want to change                        | Where to look                                                                                                                                                                                                 |
| ---------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Watched names, HTTP crates, limits             | `config.rs`                                                                                                                                                                                                   |
| Conditions of existing rules                   | `judge/net.rs`, `judge/set_executable.rs`, `judge/spawn.rs`, `judge/fs_write.rs`                                                                                                                              |
| Adding a rule                                  | `Rule` (ID and severity) and `CHECKS` (the list of rules) in `judge/mod.rs`, and a `judge/<rule>.rs` that implements `Check`. Also add the ID and severity to the `rule_ids_and_severities_match_readme` test |
| Name matching, aliases                         | `names.rs`, `PathRef` in `judge/mod.rs`                                                                                                                                                                       |
| Inputs that become `unanalyzable`              | `load.rs` (files, `mod`, the `include!` family, nesting), `names.rs` (globs, renames, alias limits)                                                                                                           |
| Which packages are covered                     | `resolve.rs`, `locate.rs`                                                                                                                                                                                     |
| How stages are connected, statuses, exit codes | `scan.rs`. Exit code 2 is in `main.rs`                                                                                                                                                                        |
| Display                                        | `report/human.rs`. Escaping is in `report/sanitize.rs`                                                                                                                                                        |
| Arguments, errors                              | `cli.rs`, `error.rs`                                                                                                                                                                                          |

When you change detection, update this document and the README as well. "Known limitations" in the README corresponds to [2.1 Known limitations](#21-known-limitations).
