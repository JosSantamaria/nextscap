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

## Workbench-only dependencies (separate Cargo workspace)

The desktop app lives in its own workspace (`apps/workbench/src-tauri`) so its larger dependency
tree never reaches the core. Additions there, with the reason std is not enough:

| Crate | Why |
|---|---|
| `ureq` (rustls, no default features) | HTTPS client for the optional content download. Blocking, small, no async runtime. Redirects are followed by hand so each hop is checked against the host allowlist. |
| `sha2` | SHA-512 to verify a published checksum while streaming a download. |
| `zip` (deflate only) | Lists and extracts the XML files of a downloaded release archive. Entry names are flattened and sanitized; extraction never overwrites. |
| `serde_json` | Already pulled in by Tauri; used for settings and the release metadata. |

Network use is off until the user turns it on, and only the hosts in `content.rs` are reachable.

## Core addition: `regex` (oval-engine)

OVAL tests match files with regular expressions (`textfilecontent54`, `pattern match`). The `regex`
crate is the standard Rust engine: it runs in time linear in the input, so a hostile pattern in
untrusted content cannot cause catastrophic backtracking, and it has no `unsafe`-free alternative worth
writing ourselves. Default features are off (only `std`, `unicode`, `perf`). PCRE-only syntax
(lookaround, backreferences) is not supported and is reported as an error, never guessed.
