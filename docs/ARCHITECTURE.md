# Architecture

## Scope

Two independent Rust services plus one shared contract crate:

- `tenant-service`: tenants, members, departments, roles, permissions, authorization context, revision-based cache invalidation.
- `audit-service`: CloudEvents-style ingest, MySQL-authoritative audit store, optional Elasticsearch replica, outbox, strict query validation, exports, security alerts.
- `tenant-audit-common`: response envelope, error codes, tenant context, event envelope, request IDs, nonce guard, tenant boundary helpers.

This repository is infrastructure, not a business application. Upstream applications integrate over HTTP and must never write the `sta_*` tables directly.

**Transaction boundary**: HTTP integration means an upstream business change and its audit event are NOT atomically committed — see [TRANSACTION_BOUNDARY.md](TRANSACTION_BOUNDARY.md). The `sta_event_outbox` table is shipped with DDL and read/updated by the relay, but the producer is outside this repository.

## Data ownership

| Area | Authoritative store | Notes |
| --- | --- | --- |
| Tenant / member / department / RBAC | MySQL `sta_*` tables | Tenant service is the only writer |
| Audit event | MySQL `sta_audit_event` | Elasticsearch is a rebuildable replica |
| Outbox | MySQL `sta_event_outbox` | Kafka relay is optional (`--features kafka`) |
| Authorization revision | MySQL `sta_auth_revision` | Clients poll `/internal/v1/authorization/revision` |

## Request flow

1. Gateway or trusted client sends request with `X-Internal-Token`.
2. Middleware strips untrusted `X-User-Id` / `X-Tenant-Id` headers.
3. Tenant service builds `TenantContext` from server-side identity and membership lookup.
4. Handlers use typed context; resource ownership is checked server-side.
5. Audit service validates queries with field whitelist, tenant filter, size cap, and 90-day range cap.

## Security invariants

- `/internal/v1` must never be exposed publicly.
- `INTERNAL_SERVICE_TOKEN` is mandatory; missing token fails startup.
- `DEV_ALLOW_UNAUTHENTICATED=true` is local-only.
- Platform-wide audit queries require `PLATFORM_SCOPE_TOKEN` in addition to a verified internal token.
- If `tenantId` is present, a forged `X-Platform-Scope: true` header cannot bypass tenant filtering.
- Audit payloads must not contain secrets, full identity documents, or raw credentials.

## Non-goals

No UI, no business workflows, no user login page, no object storage worker, no mTLS termination, no Kafka deployment by default.
