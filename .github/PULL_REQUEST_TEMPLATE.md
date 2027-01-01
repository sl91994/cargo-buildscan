<!--
Please write in English and keep every section.
If a section does not apply, write "None". See CONTRIBUTING.md for details.
-->

## Summary

<!-- What does this pull request change, and why? -->

## Related issues

<!-- Example: Closes #123 -->

## Changes

<!-- List the main changes. Point out anything that needs careful review. -->

-

## Example

<!--
For changes to detection or output: show a short build script and the report before and after.
Use `example.invalid` for URLs, and do not include a working payload.
-->

## Checklist

- [ ] `cargo fmt --all -- --check` passes
- [ ] `cargo clippy --all-targets --all-features -- -D warnings` passes
- [ ] `cargo test --all-features` passes
- [ ] Tests cover the change (for a rule: both reported and not reported cases)
- [ ] `README.md` and `DESIGN.md` match the new behavior, including the known limitations
- [ ] `CHANGELOG.md` has a line under `Unreleased`, if the change affects users
- [ ] No new direct dependency, or the reason is explained above
