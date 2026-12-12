# 0005: Multi-tenancy

Status: accepted (2026-12-12)

## Decision
Shared schema with `tenant_id` on tenant-owned tables, PostgreSQL Row-Level Security as the primary guard (`SET LOCAL app.tenant_id` per transaction), Ent privacy rules as a second layer, and negative isolation tests. The community edition runs with a single default tenant using the same code path.

## Consequences
Every tenant-owned table needs an RLS policy and a test. Connection handling must always set the tenant context inside the transaction.
