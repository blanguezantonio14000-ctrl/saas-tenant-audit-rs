# YuanHeng · Rust Multi-Tenant Security Governance & Intelligent Operations Platform

> Infrastructure extracted from a recruitment platform and made generic. **Yuan** (垣) stands for the tenant boundary; **Heng** (衡) stands for authorization balance and audit traceability.
>
> The repository name stays `saas-tenant-audit-rs`. Alternative Chinese name:「多租户审计基座」. 中文说明见 [`README.md`](README.md).

Three Rust services (tenant / audit / agent), one shared contract crate. No business code, no UI, no binding to any identity vendor. Upstream applications integrate over HTTP and **must not** read or write the `sta_*` tables directly.

---

## 1. What does it actually do

In one sentence: **it fills in the two missing pieces of any multi-tenant SaaS — "who can see what" and "who did what"**. The former is tenant-service, the latter is audit-service.

### 1.1 tenant-service: tenant & authorization base (default :8081)

| Capability | Interface / implementation | Problem it solves |
| --- | --- | --- |
| Tenant lifecycle | create, query, suspend, activate tenants | Onboarding/offboarding tenants and cutting off access with one switch |
| Members & departments | members / departments CRUD | Organization tree and membership ownership; cross-tenant members are isolated |
| Roles & permissions | roles CRUD, role-permission binding, member-role binding, permission matrix export | Full RBAC; permission codes must exist in the dictionary, unknown codes are rejected |
| Authorization context | `POST /internal/v1/authorization/tenant-context` | Context is built from server-side membership; handlers never trust client-reported identity |
| Permission checks | `GET /internal/v1/authorization/check`, `GET /permissions/me` | Business code only asks "may this user do this action" |
| Cache invalidation | `GET /internal/v1/authorization/revision` + global revision table | Business nodes poll revision and clear local caches after permission changes |

**Key constraints**: built-in roles (`is_system=1`) cannot be deleted or modified, preventing "orphan tenants with no admin"; cross-tenant resources always return 404, so existence of another tenant's resource is never leaked.

### 1.2 audit-service: audit & traceability base (default :8082)

| Capability | Interface / implementation | Problem it solves |
| --- | --- | --- |
| CloudEvents-style ingest | `POST /internal/v1/audit/events` | Any business event is reported through one envelope |
| MySQL authoritative store | `sta_audit_event` is the source of truth | Audit data lands in the database first, independent of external components |
| Optional Elasticsearch replica | controlled DSL generated from a field whitelist | Faster search when needed; ES downtime never blocks writes |
| Outbox + Kafka relay | `sta_event_outbox` + `--features kafka` | Reliable delivery with retry; unrecoverable messages go to dead-letter |
| Strict query validation | page size 1–200, time range ≤ 90 days, field whitelist + regex | Prevents full-table pulls and DSL injection |
| Operation / security logs | `/operation/logs`, `/security/logs` | Ops troubleshooting and security events are queried separately |
| Export tasks | `POST /audit/exports`, `GET /audit/exports/{id}` | Trackable audit exports (file-generation worker is not included) |
| Security alerts | `/audit/alerts` and handling endpoints | Anomalies are aggregated into alerts and processed |

### 1.3 tenant-audit-common: shared contract crate

A unified `ApiEnvelope` (code / message / data / timestamp / requestId / traceId), error-code registry, `TenantContext`, event envelope, request/trace IDs, nonce replay guard, and cross-tenant boundary helpers. Both services share the same types to **avoid implementation drift**.

### 1.4 V1.0 additions: Agent layer + deterministic guardrails

On top of the tenant/audit base, V1.0 adds two layers. **Core idea: AI analyzes and proposes; deterministic Rust programs enforce safety.**

| Layer | Crate | Capability |
| --- | --- | --- |
| Observability | `telemetry-collector` | Sensitive-value stripping, Trace/Tenant correlation, bounded buffer with drop metrics (degrades without blocking business) |
| Deterministic guardrails | `traffic-engine` | TokenBucket / GCRA rate limiting, concurrency gate, bounded queue, conservative degradation when Redis is down, versioned policy rollback |
| Deterministic guardrails | `resource-guard` | Separate budgets for memory/pool/model/background tasks, deadlines, cancellation, priority queue, core-request protection under load |
| Deterministic guardrails | `data-security` | Trusted tenant-context binding, default-deny permissions, export risk grading, secret handles (never on disk) |
| Deterministic guardrails | `policy-engine` | L0–L4 risk grading, unified arbitration, tool allowlist, cross-tenant check, approval requirement, rollback plan. Safety denies outrank performance suggestions |
| Agent Runtime | `agent-runtime` | Task state machine, tool registry with least privilege, idempotency keys, timeout/retry/backoff, pluggable `ModelAdapter` (offline stub never fabricates conclusions) |
| Three Agents | `agent-scheduler` / `agent-log-analyzer` / `agent-security` | Pure-function engines for capacity analysis, log evidence analysis, security risk discovery |
| Closed loop | `task-executor` | Executes only policy-approved structured actions; idempotency, verification, rollback fully recorded |
| Service | `agent-service` | Standalone process (:18093), nine internal APIs from SRS §11.1, `X-Internal-Token` auth |

**Safety rules**: deterministic paths (rate limiting / auth / isolation) never call an LLM; agents use least-privilege tool allowlists; L3 requires manual approval; L4 is forbidden for agents even with approval; every decision keeps evidence refs and a policy version. The default offline model stub returns `confident=false`, so all auto-execution requests are DENIED until a real model is wired in.

See [`docs/AGENT_SERVICE_API.md`](docs/AGENT_SERVICE_API.md) and the architecture ADR under [`docs/architecture/`](docs/architecture/).

---

## 2. Architecture & data ownership

![YuanHeng V1.0 architecture](docs/diagrams/垣衡_架构图_V1.0.png)

> The "traffic governance / Agent scheduling / policy execution / observability" layers were all implemented in V1.0 (2026-12-17); the earlier "planned" status has been updated.

```mermaid
flowchart LR
  C[Trusted client / gateway] -->|X-Internal-Token + signature headers| T[tenant-service :8081]
  C -->|X-Internal-Token + signature headers| A[audit-service :8082]
  T --> M[(MySQL<br/>sta_* tables)]
  A --> M
  A -.optional.-> E[(Elasticsearch<br/>rebuildable replica)]
  A -.optional kafka feature.-> K[(Kafka outbox relay)]
```

| Data domain | Authoritative store | Notes |
| --- | --- | --- |
| Tenant / member / department / RBAC | MySQL `sta_*` tables | Only tenant-service writes |
| Audit event | MySQL `sta_audit_event` | Elasticsearch is a rebuildable replica, not the source of truth |
| Outbox | MySQL `sta_event_outbox` | Kafka relay is optional and off by default |
| Authorization revision | MySQL `sta_auth_revision` | Clients poll `/internal/v1/authorization/revision` |

A request flows like this: the gateway sends `X-Internal-Token` → middleware strips untrusted `X-User-Id` / `X-Tenant-Id` → tenant-service builds `TenantContext` from server-side identity and membership → handlers use the typed context → cross-tenant ownership is enforced by shared middleware → the audit side validates query parameters against a whitelist.

---

## 3. Compared with the Java Spring ecosystem: advantages, differences, trade-offs

The reference point is the common Spring Boot + Spring Security + Spring Data JPA / MyBatis stack. To be clear: **this is not a replacement for Spring — it is a thinner, harder, lighter implementation of the specific slice "tenant isolation and auditing."** If your stack is already Spring, this repository works as a standalone sidecar over HTTP.

### 3.1 Advantages over Spring

| Dimension | This repo (Rust / axum / sqlx) | Typical Spring implementation | Concrete benefit |
| --- | --- | --- | --- |
| Memory footprint | Tens of MB per service in steady state | Hundreds of MB per JVM app | Fits multi-instance deployments on small nodes |
| Cold start | Native binary, seconds to serving | JVM warm-up + bean wiring, slower cold start | Better for scale-out and serverless |
| Type safety | `TenantContext` / `ValidatedAuditQuery` are compile-time types; handlers never see raw unvalidated input | `Map<String,Object>` + runtime validation is common | Removes a whole class of "forgot to validate → privilege escalation" bugs |
| Boundary consistency | Cross-tenant checks live in shared-crate middleware; new endpoints inherit them | Often hand-placed in controllers, easy to miss | Lowers the risk of a new endpoint forgetting the tenant check |
| Query safety | Raw ES DSL is never accepted; server generates DSL from whitelist + regex | Passing through query conditions or building DSL is common | Blocks DSL injection and full-table pulls |
| Failure mode | Missing `INTERNAL_SERVICE_TOKEN` fails startup; platform queries fail-closed without a token | Defaults and runtime checks are more common | Misconfiguration surfaces at startup instead of silently allowing access |
| Dependency surface | No JVM, no Spring container, no annotation processors | Larger dependency tree | Smaller supply-chain surface, thinner images |

### 3.2 Differences you must accept

- **Ecosystem maturity**: Spring Security's OAuth2 / OIDC / SAML ecosystem is far larger. This repo's `oidc` mode is basic; a complete authentication server still belongs in your gateway.
- **Developer experience**: Java IDE completion, debugging, and hot reload are more mature. Rust's strict compile-time checks raise the initial learning cost.
- **ORM capabilities**: This repo uses sqlx with explicit SQL — no JPA-style change tracking. The trade is visible SQL and no implicit N+1 queries.
- **Dynamic configuration**: Spring Cloud Config / Nacos hot reload is out of the box. This repo uses environment variables; runtime changes need a restart or your own config center.
- **Team skills**: If your team is Java-first, adding Rust services brings new operational and troubleshooting requirements.

### 3.3 When to use / when not to

**Use it when**: your system is already heterogeneous (Go/Node/Java mix) and needs a unified tenant + audit base; containers are resource-constrained; you require strong guarantees around privilege escalation and audit integrity; you want boundary logic in one place rather than spread across business repos.

**Skip it when**: you have a monolithic Spring app with a simple tenant model; you need a full OAuth2 authorization server; your team has no Rust maintenance capacity; you depend heavily on Spring's annotation-driven extensions.

---

## 4. Design innovations (concrete, not buzzwords)

1. **Cross-tenant ownership checks pushed down into shared middleware**. `requested_tenant_id()` is a pure function that parses both path segments and `tenantId` / `tenant_id` query parameters. Identity comes only from the gateway-injected `X-Auth-Login-Id`, mapped to `user_id` via a table. A missing mapping or failed ownership check returns 403 — **never fail-open**. New endpoints cannot forget the tenant check.

2. **Authorization cache invalidation via a global revision broadcast**. Any successful write to members / roles / departments / tenants bumps a global revision in one middleware layer; nodes poll and clear local caches on change. This removes per-request cross-service RTT while keeping permission changes effective within the polling window. A failed revision bump only warns — the business request is not blocked and the cache expires by TTL.

3. **Controlled DSL for audit queries**. Clients submit only whitelisted fields with regex/enum-constrained values; the ES query body is generated entirely by server-side `build_es_dsl()`. Once `tenantId` is present, tenant filtering is forced even if the caller forges `X-Platform-Scope: true`. Platform-wide queries require a separate `PLATFORM_SCOPE_TOKEN` and emit an audit event; without the token they are rejected (fail-closed).

4. **Service-to-service signing with nonce replay guard**. HMAC-SHA256 covers a canonical METHOD / PATH / timestamp / nonce message, compared in constant time to avoid timing side channels. A process-local `NonceGuard` deduplicates with TTL, rejecting replay within the window. When the three signature headers are absent the original token check is used; when present, signature verification is strict.

5. **Layered audit storage**: MySQL is authoritative, ES is a rebuildable replica, Outbox guarantees delivery, and Kafka is an optional relay. Failed deliveries retry; unrecoverable messages go to dead-letter with an alert. Kafka is off by default so small teams can run on MySQL alone.

6. **Dual-mode mounting**: the same handlers are mounted under both `/internal/v1` (service-to-service) and `/api/v1` (trusted gateway), so two caller styles never require two code paths.

### ⚠️ Transaction boundary (read this first)

Outbox guarantees reliable delivery **after** a commit — it does **not** guarantee cross-service atomicity. YuanHeng provides idempotent audit-event persistence, an optional ES replica, and an Outbox relay that reads/dispatches; `ingest()` runs three separate statements with no explicit local transaction, and this repository contains no INSERT into `sta_event_outbox` (the producer lives outside). An upstream business change and its audit event are separated by a business `COMMIT` plus an HTTP call; a crash in between can leave business data without an audit event.

- For true atomicity, use **Plan A**: the business service writes its own outbox row in the same local transaction as the business change, then a relay publishes by stable `event_id`.
- The current default is **Plan B**: an independent Audit Service over HTTP with a short inconsistency window, mitigated by retries, idempotency, compensation, and reconciliation.

See [`docs/TRANSACTION_BOUNDARY.md`](docs/TRANSACTION_BOUNDARY.md) for the Plan A SQL example and the Plan B checklist. Do not describe the current design as "business data and audit events atomically committed in one transaction".

---

## 5. Quick start

```bash
cp .env.example .env
# Replace every change-me placeholder in .env
make up
make smoke
```

Services:

- tenant-service: `http://127.0.0.1:8081`
- audit-service: `http://127.0.0.1:8082`
- agent-service (V1.0): `http://127.0.0.1:18093` (requires `INTERNAL_SERVICE_TOKEN`)
- MySQL: `127.0.0.1:3307`

`db/migrations/*.sql` (including V12 with 12 Agent/guardrail tables) are mounted into MySQL's init directory for first boot. For production, apply them with your migration tool instead.

Start the Agent service:

```bash
INTERNAL_SERVICE_TOKEN='change-me-internal-token' cargo run -p agent-service
# Default offline model stub: every auto-execution request is DENIED (no fabricated conclusions)
```

## 6. Local development

```bash
cargo fmt --all -- --check
cargo check --workspace
cargo test --workspace

AUTH_MODE=dev DEV_ALLOW_UNAUTHENTICATED=true \
DATABASE_URL='mysql://sta_app:change-me@127.0.0.1:3307/sta_db' \
INTERNAL_SERVICE_TOKEN='change-me-internal-token' \
cargo run -p tenant-service

# another terminal
DATABASE_URL='mysql://sta_app:change-me@127.0.0.1:3307/sta_db' \
INTERNAL_SERVICE_TOKEN='change-me-internal-token' \
SERVICE_MODE=all \
cargo run -p audit-service
```

Requires Rust 1.85+ (edition 2024), MySQL 8+, Docker Compose v2.

## 7. Configuration

| Variable | Required | Purpose |
| --- | --- | --- |
| `DATABASE_URL` | yes | MySQL connection string; inject credentials from secrets |
| `INTERNAL_SERVICE_TOKEN` | yes | Service-to-service authentication; startup fails if missing |
| `PLATFORM_SCOPE_TOKEN` | no | Separate token for platform-wide audit queries; without it those queries are rejected |
| `AUTH_MODE` | no | `dev`, `oidc`, or `trusted-header`; production uses `trusted-header` |
| `DEV_ALLOW_UNAUTHENTICATED` | no | Local-only anonymous fallback; must be false in production |
| `TENANT_BOUNDARY_ENABLED` | no | Enforce tenant ownership checks; default true |
| `TENANT_SERVICE_ADDR` | no | Default `0.0.0.0:8081` |
| `AUDIT_SERVICE_ADDR` | no | Default `0.0.0.0:8082` |
| `ELASTICSEARCH_URL` | no | Empty means MySQL-only audit store |
| `ES_INDEX_AUDIT` | no | Default `sta-audit-v1` |
| `SERVICE_MODE` | no | `http`, `relay`, `consumer`, `all` |

See `.env.example` for the full list. API endpoints are documented in `docs/API.md`, error codes in `docs/error-codes.yaml`, and design decisions in `docs/ARCHITECTURE.md`.

## 8. Security notes

- Never expose `/internal/v1` to the public internet.
- `DEV_ALLOW_UNAUTHENTICATED=true` is intentionally insecure and only for local development.
- Use `trusted-header` behind a gateway that injects identity headers, plus network isolation or mTLS.
- Audit event payloads must not contain raw secrets, identity documents, or full credentials.
- Report vulnerabilities privately via GitHub Security Advisories.

## 9. Known limitations

- No mTLS implementation and no full OIDC authorization server in this repository.
- No user login UI or identity provider.
- No object-storage export worker; export task records exist but file generation is not included.
- Kafka relay/consumer is source-ready behind `--features kafka` and is not enabled by default.
- Initial Compose bootstrap applies SQL only on an empty MySQL data volume.
- Nonce deduplication is process-local; for multi-instance deployments, replace it with shared storage if global dedup is required.

---

## 10. Help us make it fit your business 🐾

This repository is **a base extracted from a real product**, not a toy. Its boundary is deliberately tight: tenants, permissions, and auditing only — no business workflows. Real business needs vary widely, so **we strongly welcome change requests grounded in concrete scenarios**.

We especially want to hear about:

- **Tenant model mismatch**: do you need org tree + project groups + external collaborators beyond the current tenants / members / departments three levels?
- **Permission model extensions**: ABAC, row-level or field-level permissions, or integration with an existing permission system?
- **Audit compliance**: field requirements, retention periods, export formats, or masking rules from regulations such as GDPR or industry standards?
- **Integration style**: want an embedded SDK instead of HTTP calls, or integration with a specific gateway / identity vendor?
- **Performance & deployment**: global nonce dedup across instances, multi-region deployment, audit hot/cold tiering, longer query ranges?
- **Pain points**: anything that made you think "this design is wrong" deserves an Issue.

**How to contribute**:

1. Open an Issue: describe your business scenario, current behavior, and expected behavior, ideally with a minimal repro. Mark feature requests `enhancement`; report security issues privately via Security Advisories.
2. Open a PR: Fork → create a branch → change + tests → pass `cargo fmt --all` and `cargo test --workspace` → submit a Pull Request. For large changes, discuss the design in an Issue first to avoid wasted work.
3. Discuss trade-offs: architecture disagreements (for example, "why not allow raw ES DSL") are better settled in a Discussion with reasons spelled out than in code alone.

Before contributing, read `SECURITY.md`: never put real credentials, production data, or internal network information into Issues, PRs, or sample configuration.

## 10.5 Changelog (2026-12-16 ~ 12-17)

![YuanHeng V1.0 iteration](docs/diagrams/垣衡_今日迭代宣传图_V1.0.png)

### 2026-12-17 · V1.1 Closed-Loop Fixes (same-day follow-up)
A business-alignment audit found three "endpoint exists, behaviour does not" gaps in V1.0: approvals were written but never read at execution time, action query/rollback were hard-coded placeholders, and the V12 tables had no writer. V1.1 fixes all three:

- **Approvals actually release actions**: `AppState::reevaluate()` rebuilds the `ValidationContext` from a persisted snapshot and re-runs `policy_engine::evaluate`. It is not a manual verdict rewrite, so L4/version/tenant/risk-downgrade guards remain enforced.
- **Real action state machine**: `GET /actions/{id}` and `POST /actions/{id}/rollback` now return real state, reject illegal transitions, and are idempotent. Cancelled tasks cannot execute.
- **Tool/action consistency**: a read-only tool can no longer be used to propose a high-risk action.
- **Persistence**: new `agent-store` crate (`InMemoryStore` + `MySqlStore`, sqlx runtime queries) is the first writer of V12 tables. V14 adds `sta_agent_eval_context` and `sta_agent_action_meta` for re-evaluation and restart recovery.
- **Pluggable model layer**: `AppState.model` is `Arc<dyn ModelAdapter>`; the offline stub still returns `confident=false` and denies all automatic execution.

Set `AGENT_STORE_DSN=mysql://...` to enable MySQL persistence; leaving it empty keeps the in-memory demo mode. See `docs/AGENT_SERVICE_API.md` and ADR-2026-12-17-02.

Verification: `cargo test --workspace --offline` — **254 passed / 0 failed** (+15 over V1.0). New and modified core files were rustfmt-formatted; no workspace-wide reformat of pre-existing files was applied. HTTP-level integration tests cover the full L3 chain plus negative paths.

### 2026-12-17 · V1.0 Intelligent Operations Platform (tag `v1.0.0`)
All 5 phases of `YuanHeng_Enterprise_SRS_V1.0.md` shipped, upgrading the project from an audit base to an intelligent operations platform:

- **Observability**: `telemetry-collector` (sensitive-value stripping, Trace/Tenant correlation, bounded buffer with drop metrics)
- **Deterministic guardrails**: `traffic-engine` (TokenBucket/GCRA/degradation), `resource-guard` (budgets/priority queue/deadlines), `data-security` (tenant binding/export grading/secret handles), `policy-engine` (L0–L4 arbitration/approval/rollback)
- **Agent layer**: `agent-runtime` (state machine/tool allowlist/idempotency/pluggable `ModelAdapter`) + three pure-function Agents (scheduler, log analyzer, security)
- **Closed loop**: `task-executor` (executes only policy-approved actions, with idempotency/verification/rollback)
- **Integration & docs**: `agent-service` (standalone :18093, nine internal APIs), V12 migration (12 tables), architecture ADR, RTM, bilingual README, architecture diagram and iteration poster

Safety rules: deterministic paths never call an LLM; L3 requires approval; L4 is forbidden for agents; the offline model stub returns `confident=false`, so auto-execution is denied until a real model is wired in.

Verification: `cargo test --workspace --offline` — **239 passed / 0 failed**, no regression on the original 153; end-to-end tests cover L0/L3/L4 flows; negative testing caught and fixed 6 real defects.

### 2026-12-16 · Enterprise audit governance capabilities (commit `7a60ca3`)
- All G-1~G-6 benchmark gaps closed; P1-01~05 added; migrations V5–V11; unit tests grew from 66 to 153.
- Capabilities were also ported to two local HireMind directories with `sta_` → `hm_` normalization.

---

## 11. License

MIT. See `LICENSE`. 中文文档见 `README.md`.
