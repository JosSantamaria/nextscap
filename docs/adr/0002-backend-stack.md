# 0002: Go backend stack

Status: accepted (2026-12-12)

## Decision
Idiomatic Go with Ent (schema as code) and Atlas (versioned migrations embedded in the binary and applied at startup under an advisory lock), Connect/gRPC, PostgreSQL, NATS JetStream, go-oidc for federation (Keycloak or any OIDC IdP).

## Alternatives considered
- Goravel (Laravel-style, MIT): fast to start, but its own ORM has no verified maturity with gRPC streaming, RLS and large scale. A spike could revisit this for admin-only modules.
- Loco (Rust, Rails-style): would move the control plane to Rust and targets small projects.

## Consequences
More explicit code than a full-stack framework, offset by code generation. Dependencies are kept to the minimum in docs/dependency-policy.md.
