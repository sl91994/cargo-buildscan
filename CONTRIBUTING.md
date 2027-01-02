# Contributing to cargo-buildscan

Thank you for your interest in contributing.

This project follows a [Code of Conduct](CODE_OF_CONDUCT.md). By participating, you agree to uphold it.

**Please follow the templates when you open an issue or a pull request, and write in English.** GitHub loads them automatically.

## Issues

Search the [existing issues](https://github.com/sl91994/cargo-buildscan/issues) first, then choose the template that fits:

| Template                                                              | Use it for                                                                      |
| --------------------------------------------------------------------- | ------------------------------------------------------------------------------- |
| [Bug report](.github/ISSUE_TEMPLATE/bug_report.yml)                   | Crashes, wrong exit codes, broken output, or errors in the documentation        |
| [Feature request](.github/ISSUE_TEMPLATE/feature_request.yml)         | New rules, missed or mistaken detections, options, output formats, or other improvements |

Fill in every required field. Never include a working payload or a live malicious URL; use `example.invalid` instead.

## Pull requests

1. For a new rule or a large change, open an issue first so that the approach can be discussed.
2. Keep each pull request to one topic.
3. Fill in the [pull request template](.github/PULL_REQUEST_TEMPLATE.md). Keep every section, and write "None" if one does not apply.
4. If the change affects users (rules, exit codes, output, or the required Rust version), add a line under `Unreleased` in [CHANGELOG.md](CHANGELOG.md).
5. Complete the checklist. If an item is not done, explain why.

Do not change the version in `Cargo.toml` or add a version heading to `CHANGELOG.md`. Only the maintainer makes releases.

A pull request that does not follow the template may need to be updated before it is reviewed.

## Development

The Rust version is pinned in [rust-toolchain.toml](rust-toolchain.toml). Run the same checks as CI before you open a pull request:

```sh
cargo fetch --locked   # some tests run `cargo metadata --offline`
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
```

### Changing detection rules

- [DESIGN.md](DESIGN.md) defines the rules and the reasons behind them. Update it together with the code.
- Update [README.md](README.md) as well. Its known limitations must match section 2.1 of `DESIGN.md`.
- Add unit tests for code that should be reported and for code that should not.

### Adding fixtures

Fixtures are complete build scripts in `tests/fixtures/`. They are only parsed, never compiled or run.

- Put the file in `malicious/` or `benign/`, and end its name with `.rs.txt`.
- In `malicious/`, mark each expected finding with a comment on the same line, such as `//~ net`. Use `//~? unanalyzable` for a finding without a location.
- In `benign/`, do not use markers. These files must produce no findings.
- Do not include a working payload. Write your own code instead of copying a build script from another crate.

### Dependencies

cargo-buildscan is a supply chain tool, so it keeps its dependencies few. Explain the reason in the pull request if you need a new direct dependency. The policy is in section 6 of `DESIGN.md`.
