# Initial threat model (draft)

Scope: workbench, CLI, agent, core library, control plane. Date: 2026-12-12. To be revised each task.

## Assets
- Integrity of evaluation results and policies.
- Endpoint privileges held by the agent and evaluator.
- Tenant data and evidence.
- Signing keys and enrollment tokens.

## Trust boundaries
1. Untrusted SCAP/XML content -> parser.
2. Parser/evaluator process -> UI or agent (local socket).
3. Webview (UI) -> Rust core (Tauri IPC with capabilities).
4. Agent <-> control plane (mTLS).
5. Tenant <-> tenant (RLS).
6. LLM output / untrusted text -> policy draft (human approval).

## Threats and mitigations

| ID | Threat | Mitigation | Status |
|---|---|---|---|
| T1 | Hostile XML: entity expansion, XXE, deep nesting, huge input | Hardened reader with hard limits, no DTD/network, fuzzing | Planned (Task 2) |
| T2 | Memory corruption in parsers | Safe Rust, `unsafe_code` forbidden, fuzzing | Lints in place |
| T3 | Malicious content triggers command execution | No generic shell provider; typed providers; remediation separate and approved | Planned (Tasks 7, 15) |
| T4 | Webview XSS/RCE via content | Strict CSP, minimal capabilities, no HTML rendering of content | Planned (Task 5) |
| T5 | Tampered or downgraded policy | Signed policies (DSSE), version monotonicity | Planned (Task 13) |
| T6 | Agent impersonation, replay | Per-device identity, short-lived certs, mTLS, nonces | Planned (Task 13) |
| T7 | Cross-tenant data access | RLS + Ent privacy + negative tests | Planned (Task 12) |
| T8 | Supply-chain compromise | cargo-deny, cargo-vet, SBOM, pinned toolchain, signed releases | CI started |
| T9 | Prompt injection through findings/docs | Treat as data, validation, human approval, read-only MCP | Planned (Task 16) |
| T10 | Collection error reported as Pass | Status semantics enforced by type and tests | Implemented (model) |
