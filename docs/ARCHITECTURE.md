# Architecture

## Scope

Two independent Rust services plus one shared contract crate:

- `tenant-service`: tenants, members, departments, roles, permissions, authorization context, revision-based cache invalidation.
- `audit-service`: CloudEvents-style ingest, MySQL-authoritative audit store, optional Elasticsearch replica, outbox, strict query validation, exports, security alerts.
- `tenant-audit-common`: response envelope, error codes, tenant context, event envelope, request IDs, nonce guard, tenant boundary helpers, **ABAC condition engine** (pure functions).

**ABAC policy engine (ADR-ABAC-001)**: a five-element policy model `[effect, action, resource, principal, condition]` layered on RBAC. `tenant-service` loads policies + principal/resource tags from MySQL (`sta_abac_policy`, `sta_principal_tag`, `sta_resource_tag`), builds an `AbacContext`, and calls the IO-free engine in `tenant-audit-common::abac`. Decision order: explicit DENY > ALLOW > NOT_APPLICABLE. Operators cover string/numeric/bool/IP-CIDR/date/null/set-quantifier, aligned with AWS IAM condition operators and Alibaba Cloud RAM / Tencent CAM condition semantics. GCP CEL arbitrary expressions are intentionally out of scope (see ADR).

This repository is infrastructure, not a business application. Upstream applications integrate over HTTP and must never write the `sta_*` tables directly.

**Transaction boundary**: HTTP integration means an upstream business change and its audit event are NOT atomically committed — see [TRANSACTION_BOUNDARY.md](TRANSACTION_BOUNDARY.md). The `sta_event_outbox` table is shipped with DDL and read/updated by the relay, but the producer is outside this repository.

## Data ownership

| Area | Authoritative store | Notes |
| --- | --- | --- |
| Tenant / member / department / RBAC | MySQL `sta_*` tables | Tenant service is the only writer |
| Audit event | MySQL `sta_audit_event` | Elasticsearch is a rebuildable replica |
| Outbox | MySQL `sta_event_outbox` | Kafka relay is optional (`--features kafka`) |
| Audit integrity chain | MySQL `sta_audit_event.seq_no/prev_hash/event_hash` + `sta_audit_seq` | Hash chain, verified by recompute; seq allocated under row lock |
| Signed digests | MySQL `sta_audit_digest` | RSA-PSS/SHA-256 deterministic signatures; append-only |
| Retention & archives | MySQL `sta_retention_policy`, `sta_audit_archive_manifest` | Logical tiering (HOT/WARM/COLD); append-only manifest; no physical deletion |
| Alert rules & SIEM | MySQL `sta_alert_rule`, `sta_alert_channel`, `sta_siem_export` | Rules (static/dynamic threshold), notification channels (payload only), append-only SIEM export |
| Redaction rules | MySQL `sta_redaction_rule` | Applied in ingest before any write (MySQL/ES/hash-chain); raw sensitive values never land |
| Propagation SLA | MySQL `sta_auth_revision_event`, `sta_auth_propagation`, `sta_auth_sla_policy` | Node ACK reporting; p50/p95/p99 + compliance rate; default 30s SLA |
| Multi-destination delivery | MySQL `sta_delivery_destination`, `sta_delivery_outbox` | Fan-out with per-destination outbox status and retry |
| Authorization revision | MySQL `sta_auth_revision` | Clients poll `/internal/v1/authorization/revision` |
| ABAC policies & tags | MySQL `sta_abac_policy`, `sta_principal_tag`, `sta_resource_tag` | Tenant service is the only writer; resource tags may be populated by upstream |
| Permission boundaries | MySQL `sta_permission_boundary` | Maximum-permission envelope, intersect semantics; append-only with status-only deactivation |
| Org hierarchy | MySQL `sta_org_node`, `sta_account_factory_template`, `sta_org_delegation` | OU tree (adjacency + materialized path), account factory (idempotent), delegated admin (scope subtree) |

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
- Audit events and digests are append-only: MySQL `BEFORE UPDATE/DELETE` triggers reject modifications (WORM, ADR-WORM-001). Hash-chain integrity is verifiable offline; sign digests with `AUDIT_SIGNING_KEY_PEM` (private) and verify with the public key. DDL-level privilege leakage can drop triggers — deployment must audit DDL.

## Non-goals

No UI, no business workflows, no user login page, no object storage worker, no mTLS termination, no Kafka deployment by default.
