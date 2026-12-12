# NextSCAP

A next-generation, cross-platform security compliance toolkit with SCAP interoperability.

> **Status: pre-alpha (foundation).** Nothing here is production-ready yet.

## What is it?

NextSCAP is an independent implementation. It is **not** a fork or a port of
OpenSCAP, and it is **not affiliated with or endorsed by NIST, OpenSCAP, or
the SCAP community**. It aims to read, validate, edit and evaluate SCAP content
(XCCDF, OVAL, CPE, DataStream) with a memory-safe core.

It is **not SCAP-validated or certified**. Functional compatibility and formal
validation are different things; any claim of conformance will be backed by a
published compatibility matrix and test results.

## Planned components

| Component | Language | Description |
|---|---|---|
| `crates/` | Rust | Core library: hardened XML reader, SCAP parsers, policy IR, evaluator, platform providers |
| `apps/workbench` | Rust + TypeScript (Tauri 2) | Desktop workbench for macOS, Windows, Linux: view, validate, tailor, edit, scan |
| `apps/cli` | Rust | `nextscap` command line |
| `apps/agent` | Rust | Endpoint agent |
| `platform/` | Go | Multi-tenant control plane (Ent + Atlas, PostgreSQL, NATS, gRPC) |
| `ai/` | Go | Optional AI assistance layer (never decides compliance) |

Design principles: deterministic evaluation, memory safety on untrusted input,
least privilege, offline-first, minimal dependencies, open standards.

## Editions

- **Community** (this repository): Apache-2.0.
- **Enterprise**: separate, commercially licensed modules that build on this core.

## Documentation

- [Architecture decisions](docs/adr/)
- [Threat model](docs/threat-model/initial.md)
- [Dependency policy](docs/dependency-policy.md)
- [License audit](docs/licensing/AUDIT.md)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Contributions require a DCO sign-off
(`git commit -s`). Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
