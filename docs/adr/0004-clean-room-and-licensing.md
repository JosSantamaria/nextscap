# 0004: Clean-room implementation and licensing

Status: accepted (2026-12-12)

## Decision
- NextSCAP is an independent implementation. Specifications are the normative source. No code is copied from OpenSCAP or other copyleft projects.
- OpenSCAP is used as a black-box reference for differential testing only.
- Community code is Apache-2.0 with SPDX headers. Contributions use DCO sign-off.
- Fixtures need provenance and a compatible license. CIS Benchmarks are not redistributed.

## Consequences
Third-party materials are tracked in docs/licensing/AUDIT.md. The README must not claim SCAP validation or affiliation.
