# Contributing to NgirX

Thanks for your interest! NgirX is young, so bug reports, design feedback and
small focused pull requests are all very welcome.

## Getting started

You need a recent stable Rust toolchain (see `rust-version` in `Cargo.toml`
for the minimum).

```sh
cargo build
cargo test --workspace
cargo run -p ngirx -- --config examples/ngirx.toml
```

## Before you open a pull request

CI runs the same checks; running them locally saves a round trip:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
cargo audit            # cargo install cargo-audit
```

Please:

- Keep PRs focused on one change. Open an issue first for larger features,
  especially anything on the roadmap, so we can agree on the design.
- Add tests for new behaviour. The end-to-end tests in
  `crates/core/tests/` start a real upstream and a real server; prefer that
  style for anything touching the request path.
- Treat everything from the network as untrusted. Changes to header handling,
  path handling or parsing need a test for the hostile case.
- Keep resource use in mind: avoid per-request allocations and new
  dependencies unless they clearly pay for themselves.
- Update `docs/configuration.md` and `examples/ngirx.toml` when you add a
  config option, and add a line to `CHANGELOG.md` under "Unreleased".

## Commit messages

Short imperative summary (`Add gzip compression for static files`), with a
body explaining *why* when it is not obvious.

## Reporting security issues

Please do **not** open a public issue for security problems. Use GitHub's
[private vulnerability reporting](https://github.com/lqviet45/ngirx/security/advisories/new)
instead.

## License

By contributing, you agree that your contributions will be dual licensed
under the MIT and Apache-2.0 licenses, as described in the README.
