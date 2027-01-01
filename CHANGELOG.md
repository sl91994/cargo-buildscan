# Changelog

Changes that affect users, such as rules, exit codes, output, and the required Rust version, are recorded here. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2027-01-01

Initial release. For what it cannot report, see [Known limitations](https://github.com/sl91994/cargo-buildscan#known-limitations).

### Added

- `cargo buildscan`, which statically analyzes the build scripts of dependency crates without running them.
- Five rules: `net`, `set-executable`, `unanalyzable`, `spawn`, and `fs-write`.
- Exit codes: 0 if nothing is reported, 1 if a build script is reported or cannot be read, and 2 for an error in the tool itself.
- Options that are passed to `cargo metadata`: `--manifest-path`, `--locked`, and `--offline`.

[Unreleased]: https://github.com/sl91994/cargo-buildscan/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/sl91994/cargo-buildscan/releases/tag/v0.1.0
