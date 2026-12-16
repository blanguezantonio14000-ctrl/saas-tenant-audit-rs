# HTTP API

All responses use `ApiEnvelope`: `{ "code": "OK", "message": "ok", "data": ..., "timestamp": "...", "requestId": "...", "traceId": "..." }`.

## Tenant service (default :8081)

Public: `GET /health`, `GET /ready`.

Internal (requires `X-Internal-Token`):

- `GET|POST /internal/v1/tenants`
- `GET|PATCH /internal/v1/tenants/{tenant_id}`
- `POST /internal/v1/tenants/{tenant_id}/suspend`
- `POST /internal/v1/tenants/{tenant_id}/activate`
- `GET|POST /internal/v1/tenants/{tenant_id}/members`
- `DELETE /internal/v1/tenants/{tenant_id}/members/{user_id}`
- `GET|POST /internal/v1/tenants/{tenant_id}/departments`
- `POST /internal/v1/authorization/tenant-context`
- `GET /internal/v1/authorization/check`
- `GET /internal/v1/permissions/me`
- `GET|POST /internal/v1/tenants/{tenant_id}/roles`
- `PATCH|DELETE /internal/v1/tenants/{tenant_id}/roles/{role_id}`
- `PUT /internal/v1/tenants/{tenant_id}/roles/{role_id}/permissions`
- `PUT /internal/v1/tenants/{tenant_id}/members/{user_id}/role`
- `GET /internal/v1/tenants/{tenant_id}/permissions`
- `GET /internal/v1/tenants/{tenant_id}/permissions/matrix`
- `GET /internal/v1/authorization/revision`

### ABAC policy management (V5, ADR-ABAC-001)

Five-element policies `[effect, action, resource, principal, condition]` layered on top of RBAC:

- `GET|POST /internal/v1/tenants/{tenant_id}/policies`
- `DELETE /internal/v1/tenants/{tenant_id}/policies/{policy_id}`
- `POST /internal/v1/authorization/abac-check` (pure-function check, caller supplies attributes)

Save policy body:
```json
{
  "policyId": "pol_finance_read",
  "effect": "ALLOW",
  "actions": ["document:read"],
  "resources": ["document:*"],
  "principals": ["role:FINANCE"],
  "conditions": [
    { "key": "principal.tag.department", "operator": "StringEquals", "values": ["finance"], "ifExists": false },
    { "key": "aws:SourceIp", "operator": "IpAddress", "values": ["10.0.0.0/8"], "ifExists": false }
  ],
  "priority": 10,
  "status": "ACTIVE"
}
```

Supported operators: `StringEquals`, `StringNotEquals`, `StringEqualsIgnoreCase`, `StringLike`,
`StringNotLike`, `NumericEquals/NotEquals/LessThan/LessThanEquals/GreaterThan/GreaterThanEquals`,
`Bool`, `IpAddress`, `NotIpAddress`, `DateEquals`, `DateLessThan`, `DateGreaterThan`, `Null`,
`ForAllValuesStringEquals`, `ForAnyValueStringEquals`.

Decision: explicit `DENY` wins over `ALLOW`; no applicable policy → `NOT_APPLICABLE` (caller falls back to RBAC).

### Permission boundaries & governance (V7, ADR-GOV-001)

- `GET|POST /internal/v1/tenants/{tenant_id}/boundaries` — list / create permission boundary
- `POST /internal/v1/tenants/{tenant_id}/boundaries/{boundary_id}/deactivate` — deactivate (append-only: only ACTIVE→INACTIVE allowed)
- `GET /internal/v1/tenants/{tenant_id}/governance/analyze` — static over-privilege analysis

Create boundary body:
```json
{
  "boundaryId": "bnd_doc_only",
  "principals": ["role:MEMBER"],
  "maximumActions": ["document:*"],
  "maximumResources": ["document:*"]
}
```

A boundary is a **maximum permission envelope**: it never grants, it only caps. Multiple applicable boundaries intersect (AWS semantics). Decision adds `BOUNDARY_EXCEEDED` (caller treats as Deny + alert). Governance findings: `WILDCARD_ACTION`, `WILDCARD_RESOURCE`, `PRINCIPAL_ANY`, `UNKNOWN_PERMISSION`, `CONDITIONLESS_SENSITIVE`, `REDUNDANT_DENY`, `CONFLICT_PAIR`, each with severity + recommendation; summary includes an `overPrivilegedScore` (0-100 heuristic). Findings are candidates requiring human confirmation, not proven vulnerabilities.

The same handlers are also mounted under `/api/v1` for a trusted gateway.

### Organization hierarchy (V8, ADR-ORG-001)

- `GET|POST /internal/v1/org/{organization_id}/nodes` — list / create OU tree nodes (creation validates cycles)
- `POST /internal/v1/org/account-factory/{template_id}/create` — create a child account from a template (idempotent)
- `POST /internal/v1/org/delegation/check` — delegated admin decision

Create OU node body: `{ "orgId": 100, "parentOrgId": 10, "nodeType": "OU", "name": "Sales" }` — `nodeType` ∈ ROOT / OU / ACCOUNT. Creation runs pure-function cycle/broken-link/cross-org validation and computes materialized `path` + `depth`.

Account factory body: `{ "accountCodeSuffix": "sales", "accountName": "Sales Co", "orgId": 100, "parentTenantId": 1, "tagsOverride": {} }`. Delegation check body: `{ "organizationId": 1, "userId": 42, "action": "member:invite", "targetOrgId": 100 }`. Delegation grants only within the delegated `scopeOrg` subtree (inclusive), and is still subject to permission boundaries and explicit Deny. Scope: OU tree + account factory + delegated admin data model; real cloud resource provisioning, SCP inheritance and cross-region replication are out of scope (ADR §2).

## Audit service (default :8082)

Public: `GET /health`, `GET /ready`.

Protected (requires `X-Internal-Token`):

- `POST /internal/v1/audit/events`
- `GET /api/v1/audit/events`
- `GET /api/v1/audit/events/{event_id}`
- `GET /api/v1/audit/resources/{resource_type}/{resource_id}`
- `GET /api/v1/operation/logs`
- `GET /api/v1/security/logs`
- `POST /api/v1/audit/exports`
- `GET /api/v1/audit/exports/{export_id}`
- `GET /api/v1/audit/alerts`
- `GET /api/v1/audit/alerts/{alert_id}`
- `POST /api/v1/audit/alerts/{alert_id}/handle`

## Audit integrity / WORM (V6, ADR-WORM-001)

Append-only audit trail with hash chain + RSA-PSS signed digests + DB read-only triggers:

- `GET /api/v1/audit/integrity/verify?fromSeq=1&toSeq=100` — recompute hash chain; 409 `INTEGRITY_BROKEN` if any entry changed
- `POST /api/v1/audit/integrity/digest` body `{ "toSeq": 100 }` — sign a digest (requires `AUDIT_SIGNING_KEY_PEM`)
- `GET /api/v1/audit/integrity/digest/{digestId}/verify` — offline signature verification (requires `AUDIT_PUBLIC_KEY_PEM`)
- `GET /api/v1/audit/integrity/public-key` — fetch verification public key + SHA-256 fingerprint

Digest signing is deterministic PSS (salt derived from digest content), so the same range yields the same signature — aligned with AWS's stable signed digest files. Each audit event stores `seq_no`, `prev_hash`, `event_hash` (`SHA256(canonical(event‖seqNo) ‖ prev_hash)`). MySQL triggers reject UPDATE/DELETE on `sta_audit_event` and `sta_audit_digest`. Object-storage WORM (Azure immutable Blob / GCP locked bucket) requires deployment-side retention config — see ADR §2.1 L4.

### Retention / tiering / archive (V9, ADR-RET-001)

- `GET|POST /internal/v1/retention/policies` — list / save retention policy (compliance-validated)
- `GET /internal/v1/retention/policies/{tenantId}/compliance` — compliance report (等保 ≥180 days)
- `GET /internal/v1/retention/tiers/{tenantId}` — tier summary (HOT/WARM/COLD counts)
- `POST /internal/v1/retention/archive/manifest` — generate an archive manifest (PENDING)
- `GET /internal/v1/retention/archive/manifests/{tenantId}` — list manifests
- `POST /internal/v1/retention/archive/manifest/{tenantId}/{batchId}/publish` — worker marks PUBLISHED

Save policy body: `{ "policyId": "p1", "tenantId": 1, "onlineDays": 90, "analyzeDays": 730, "archiveDays": 4380 }` (analyzeDays ≥ 180, strictly increasing). Generate manifest body: `{ "tenantId": 1, "batchId": "b1", "limit": 1000 }`.

Tiers: HOT (< onlineDays) / WARM (online→analyzeDays, object storage standard) / COLD (analyze→archiveDays, archive tier / data lake) / EXPIRED. **Archive does not delete audit rows** (WORM triggers forbid DELETE): it produces an append-only manifest with deterministic SHA-256 + object_key; a deployment-side worker writes the objects and marks PUBLISHED (reusing the outbox state machine). Over-90-day queries read from object storage by object_key via the caller, not this service.

### Alert engineering & SIEM export (V10, ADR-ALERT-001)

- `GET /internal/v1/alerts/rules/{tenantId}` — list alert rules
- `POST /internal/v1/alerts/rules` — save rule (static count / dynamic baseline threshold)
- `GET /internal/v1/alerts/channels/{tenantId}` — list channels (endpoint masked)
- `POST /internal/v1/alerts/channels` — save channel (WEBHOOK/SLACK/EMAIL)
- `GET /internal/v1/alerts/siem/exports/{tenantId}` — list SIEM exports
- `POST /internal/v1/alerts/siem/exports/{tenantId}/{siemEventId}/publish` — worker marks PUBLISHED

Save rule body: `{ "ruleId": "r1", "tenantId": 1, "alertType": "ADMIN_CREATED", "mode": "DYNAMIC_BASELINE", "windowMinutes": 5, "baselineMultiplier": 2.0, "minBaseline": 2, "severity": "CRITICAL" }`. `mode` = STATIC_COUNT (observed ≥ thresholdCount) or DYNAMIC_BASELINE (observed > mean + k×stddev, guarded by minBaseline). When the 4 whitelist events fires, `maybe_raise_alert` writes the alert as before then evaluates rules (fire-and-forget) and emits an append-only SIEM export (PENDING→PUBLISHED→DEAD_LETTER) with a deterministic SHA-256. Notification payloads are built (not sent); the actual webhook/email/SIEM delivery is a deployment-side sink, consistent with this repo's thin-core philosophy. Channel endpoints are masked in list responses.

### P1 capabilities: redaction / audit-self-defense / propagation SLA / reachability / multi-destination (V11, ADR-P1-001)

Audit service:
- `GET|POST /internal/v1/redaction/rules/{tenantId}` — list / save write-time redaction rules
- `GET|POST /internal/v1/delivery/destinations/{tenantId}` — list / save delivery destinations
- `POST /internal/v1/delivery/fanout` — fan out one event to all (or selected) destinations, one outbox row each
- `GET /internal/v1/delivery/outbox/{tenantId}` — list per-destination delivery status
- `POST /internal/v1/delivery/outbox/{tenantId}/{destinationId}/{deliveryId}/publish` — worker marks PUBLISHED

Redaction rule body: `{ "ruleId": "r1", "tenantId": 1, "fieldPath": "data.idCard", "action": "PARTIAL", "keepPrefix": 3, "keepSuffix": 4 }`. Actions: MASK / DELETE / HASH (SHA-256 first 16 hex) / PARTIAL. Applied in `ingest` **before** any MySQL/ES/hash-chain write, and to alert details — raw sensitive values never land. `fieldPath` supports dot paths with `*` single-level wildcard (e.g. `items.*.email`).

Audit self-defense: whitelist adds `security.audit.stopped.v1` / `security.audit.deleted.v1` → `AUDIT_PROTECTION`, fixed `CRITICAL` severity (DB trigger rejects downgrade). Fan-out body: `{ "deliveryId": "d1", "tenantId": 1, "topic": "audit.event", "payload": {...}, "destinationIds": [] }` (empty = all active destinations for tenant + global).

Tenant service:
- `POST /internal/v1/authorization/propagation/ack` — node reports revision ACK `{ "nodeId": "n1", "revision": 42, "ackMs": 1700000000000 }`
- `GET /internal/v1/authorization/propagation/sla?revision=42` — SLA report (p50/p95/p99, compliance rate, violating nodes; default SLA 30s)
- `GET /internal/v1/authorization/policies/reachability?tenantId=1` — unreachable-policy findings

## Audit event example

```bash
curl -X POST http://127.0.0.1:8082/internal/v1/audit/events \
  -H 'Content-Type: application/json' \
  -H 'X-Internal-Token: <token>' \
  -d '{
    "specversion":"1.0",
    "id":"evt_example_1",
    "source":"saas-tenant-audit/demo",
    "type":"document.downloaded.v1",
    "time":"2026-12-13T00:00:00.000Z",
    "datacontenttype":"application/json",
    "tenantid":"1",
    "data":{"action":"document:download","resourceType":"document","resourceId":"10001","result":"SUCCESS"}
  }'
```
