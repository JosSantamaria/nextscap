# 0001: Rust for core and endpoints, Go for the control plane

Status: accepted (2026-12-12)

## Context
The product parses untrusted SCAP content and runs with elevated privileges on
endpoints. The control plane is a distributed service with streaming and eventing.

## Decision
- Rust: compliance core, workbench (Tauri 2), agent and CLI. `unsafe_code` is forbidden by default in workspace lints; exceptions need an ADR or a reviewed comment.
- Go: control plane (API, IAM, tenants, policies, results, AI gateway), statically linked single binary.
- TypeScript: workbench and console UI.

## Consequences
Memory-safety guarantees sit where hostile input is processed. Two toolchains must be maintained. Contracts (protobuf, JSON Schema) are language neutral so components can be replaced.
