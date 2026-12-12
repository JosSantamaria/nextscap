# 0003: Internal representation and evaluation semantics

Status: accepted (2026-12-12)

## Decision
XCCDF, OVAL and the native policy format are normalized into an internal representation (IR). Original identifiers are preserved for lossless export.

Statuses: Pass, Fail, Unknown, NotApplicable, Error.
- A collection error is never Pass (it is Error).
- An unimplemented feature is Unknown, never Pass.
- Results record engine, provider, policy and benchmark versions.

## Consequences
The system does not depend directly on SCAP XML. Compatibility is published as a matrix; unsupported features are reported, not hidden.
