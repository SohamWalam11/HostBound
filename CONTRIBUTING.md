# Contributing

## Before a pull request

```text
cargo fmt
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
cargo run --release --example audit_baseline   # if you touched src/hostile.rs
```

Rules for library code (`src/`):

- No `unsafe` (`#![forbid(unsafe_code)]`).
- No `unwrap`, `expect` or `panic!` on any path a guest or a policy can
  reach. Return `Error`.
- Every security claim in docs or comments needs a test or a hostile guest
  that shows it. If a limit is only approximate, say so.
- New policy fields need a strict default, a check in `Policy::validate`,
  and a row in the README defaults table.

Adding a hostile guest: see "Adding a hostile guest" in `ARCHITECTURE.md`.

Security issues: do not open a public issue. Use GitHub's private
vulnerability reporting on this repository.

## Supported versions

- **MSRV:** 1.97, which is Wasmtime 51's minimum. It is raised only together
  with a Wasmtime upgrade.
- **Wasmtime:** one major version at a time. The current one is 51.

## Versioning

Semantic versioning. While the version is `0.x`:

- A Wasmtime major upgrade is a minor bump (`0.1` to `0.2`), because
  `hostbound` re-exports `wasmtime` and its types appear in the public API.
- A changed default in `Policy` is a minor bump, and the CHANGELOG lists it
  under **Changed defaults**. Defaults are security behavior.
- New `Violation` or `ViolationKind` variants are not breaking changes,
  since both enums are `#[non_exhaustive]`.
- Wasmtime security patch releases get a patch release of `hostbound` within
  a few days, raising the minimum Wasmtime version.

## Release checklist

1. `cargo update`, then run the full check list above on Linux, macOS and
   Windows (CI).
2. Re-run `cargo run --release --example audit_baseline` and
   `cargo bench --bench overhead`. Update the README tables only with
   measured numbers, and include the machine description.
3. Check the Wasmtime security advisories since the last release. Confirm
   the defaults still cover them.
4. Update `CHANGELOG.md`. Move items from Unreleased, and call out changed
   defaults.
5. Bump `version` in `Cargo.toml`.
6. `cargo publish --dry-run`, then review the packaged file list.
7. Tag `vX.Y.Z`, push the tag, and run `cargo publish`.
8. Create the GitHub release from the CHANGELOG section.

The Python package (`python/`) has its own version. To release it, bump
`version` in `python/Cargo.toml`, then tag `python-vX.Y.Z` with the same
version and push the tag. The Python workflow builds the wheels and the
sdist and publishes them to PyPI; it refuses a tag that does not match.
