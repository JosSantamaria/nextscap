# Third-party materials and license audit

Status: **in progress**. Items marked "to verify" must be confirmed from the
upstream license text before any redistribution. Do not rely on this table as legal advice.

| Material | Intended use | Upstream license | Redistribute in repo? | Status |
|---|---|---|---|---|
| NIST SCAP schemas/XSD (XCCDF, OVAL, CPE, ARF...) | CI conformance checks | Published by NIST; terms to verify per artifact | Only if terms allow | to verify |
| OVAL schemas (community) | Conformance checks | to verify | to verify | to verify |
| ComplianceAsCode / SCAP Security Guide content (release v0.1.83) | Local-only test inputs via `NEXTSCAP_FIXTURES` (never committed) | Repository LICENSE is BSD-3-Clause (verified 2026-12-12); built content may include material derived from third-party benchmarks, so it is **not** redistributed here | No (downloaded to a local cache; release sha512 verified) | partially verified |
| DISA STIG content | Test fixtures | Public distribution; terms to verify | Only verified subsets | to verify |
| CIS Benchmarks | None | Restrictive | **No** | excluded |
| OpenSCAP | Black-box reference binary for differential tests | LGPL (to verify exact version) | No source or binaries copied | reference only |
| Rust/Go dependencies | Runtime | Checked by `cargo deny` / Go license scan | n/a | automated |

## Rules
- Every directory under `content/` has a `PROVENANCE.md` (source URL, retrieval date, license, SHA-256).
- No code is copied from OpenSCAP or other copyleft projects (ADR 0004).
- Keep the README disclaimer: independent, unaffiliated, not SCAP-validated.
- Name check (trademarks and existing projects named "nextscap") is tracked in docs/publication-checklist.md.
