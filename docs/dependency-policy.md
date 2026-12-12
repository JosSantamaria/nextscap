# Dependency policy

Goal: few, stable, auditable dependencies. Prefer the standard library.

## Rules
1. Justify every new dependency in the PR: what it does, why std is not enough, maintenance status, license, transitive count.
2. Licenses allowed: Apache-2.0, MIT, BSD-2/3, ISC, Zlib, Unicode-3.0 (enforced by `deny.toml`). Copyleft needs an ADR.
3. No git or unknown-registry dependencies.
4. Security-sensitive crates (crypto, TLS, XML, serialization) are pinned and reviewed on upgrade (`cargo vet`).
5. Dependabot proposes updates; a human reviews them.

## Approved baseline (planned)
- Rust: serde, a read-only XML parser without DTD support (roxmltree 0.21, adopted in Task 2: no required dependencies, DTD disabled, node limit), rustls, tonic/prost, rusqlite, ed25519, official Windows crates, Tauri 2.
- Go: standard library, pgx, Ent, Atlas, connect-go, nats.go, go-oidc.
- UI: React, CodeMirror 6, Vite.

## Tooling
`cargo deny check`, `cargo vet`, SBOM generation in CI, gitleaks, REUSE lint.
