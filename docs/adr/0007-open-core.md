# 0007: Community and Enterprise editions

Status: accepted (2026-12-12)

## Decision
- Community (public, Apache-2.0): core, workbench, CLI, agent, contracts, base control plane in single-tenant mode.
- Enterprise (private repository, commercial license): advanced multi-tenancy, SSO/SCIM, remediation approvals, advanced AI, full air-gapped support, integrations, licensing. It imports the community core as a dependency.
- SCAP interoperability and the evaluation engine are never moved behind the commercial license.

## Consequences
The core must expose extension points (traits, plugin contracts) so enterprise modules do not require forking.
