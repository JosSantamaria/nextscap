# Contributing to NextSCAP

## Developer Certificate of Origin (DCO)

Every commit must be signed off (`git commit -s`), certifying the
[DCO 1.1](https://developercertificate.org/). CI rejects commits without a
`Signed-off-by:` line. We do not require a CLA.

## Clean-room rule

NextSCAP is an independent implementation.

- Do **not** copy code from OpenSCAP or any LGPL/GPL project.
- Specifications and published standards are the normative source.
- OpenSCAP may be run as a black box to compare observable results
  (differential testing). Record differences, not source.
- Every test fixture needs provenance and a compatible license
  (see `content/` and `docs/licensing/AUDIT.md`). CIS Benchmarks must not be added.

## Dependencies

Read [docs/dependency-policy.md](docs/dependency-policy.md) before adding any crate or module.
New dependencies need justification in the pull request.

## Development

- Rust: stable toolchain pinned in `rust-toolchain.toml`.
  `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`,
  `cargo deny check`.
<!-- REUSE-IgnoreStart -->
- Every source file starts with an SPDX header (`SPDX-License-Identifier: Apache-2.0`).
<!-- REUSE-IgnoreEnd -->
- Never turn a collection error or an unimplemented feature into `Pass`;
  use `Unknown` or `Error`.
- No secrets, internal hostnames or personal data in code, fixtures or commits.

## Pull requests

Small, focused changes with tests. Parsers must come with hostile-input tests.
