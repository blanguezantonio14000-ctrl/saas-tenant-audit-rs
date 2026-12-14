# SaaS Tenant Audit (Rust)

Multi-tenant authorization and audit infrastructure extracted into two small services.
No business domain code, no UI, no vendor-specific identity provider.

## What you get

- **tenant-service**: tenant lifecycle, members, departments, RBAC, permission matrix, authorization context, revision-based cache invalidation.
- **audit-service**: CloudEvents-style audit ingest, MySQL-authoritative storage, optional Elasticsearch replica, outbox, strict query validation, export tasks, security alerts.
- **tenant-audit-common**: shared response envelope, error codes, tenant context, event envelope, request/trace IDs, nonce guard, tenant boundary helpers.

## Architecture

```mermaid
flowchart LR
  C[Trusted client / gateway] -->|X-Internal-Token| T[tenant-service :8081]
  C -->|X-Internal-Token| A[audit-service :8082]
  T --> M[(MySQL<br/>sta_* tables)]
  A --> M
  A -.optional.-> E[(Elasticsearch)]
  A -.optional kafka feature.-> K[(Kafka outbox relay)]
```

## Quick start

```bash
cp .env.example .env
# Replace every change-me placeholder in .env
make up
make smoke
```

Services:

- tenant-service: `http://127.0.0.1:8081`
- audit-service: `http://127.0.0.1:8082`
- MySQL: `127.0.0.1:3307`

`db/migrations/*.sql` are mounted into MySQL's init directory for first boot. For production, apply them with your migration tool instead.

## Local development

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

## Configuration

| Variable | Required | Purpose |
| --- | --- | --- |
| `DATABASE_URL` | yes | MySQL connection string; inject credentials from secrets |
| `INTERNAL_SERVICE_TOKEN` | yes | Service-to-service authentication; startup fails if missing |
| `PLATFORM_SCOPE_TOKEN` | no | Separate token for platform-wide audit queries |
| `AUTH_MODE` | no | `dev`, `oidc`, or `trusted-header`; production uses `trusted-header` |
| `DEV_ALLOW_UNAUTHENTICATED` | no | Local-only anonymous fallback; must be false in production |
| `TENANT_BOUNDARY_ENABLED` | no | Enforce tenant ownership checks; default true |
| `TENANT_SERVICE_ADDR` | no | Default `0.0.0.0:8081` |
| `AUDIT_SERVICE_ADDR` | no | Default `0.0.0.0:8082` |
| `ELASTICSEARCH_URL` | no | Empty means MySQL-only audit store |
| `ES_INDEX_AUDIT` | no | Default `sta-audit-v1` |
| `SERVICE_MODE` | no | `http`, `relay`, `consumer`, `all` |

See `.env.example` for the full list.

## API

See `docs/API.md`. Error codes are registered in `docs/error-codes.yaml`.

## Security notes

- Never expose `/internal/v1` to the public internet.
- `DEV_ALLOW_UNAUTHENTICATED=true` is intentionally insecure and only for local development.
- Use `trusted-header` behind a gateway that injects identity headers, plus network isolation or mTLS.
- Audit event payloads must not contain raw secrets, identity documents, or full credentials.
- Report vulnerabilities privately via GitHub Security Advisories.

## Known limitations

- No mTLS implementation in this repository.
- No user login UI or identity provider.
- No object-storage export worker; export task records exist but file generation is not included.
- Kafka relay/consumer is source-ready behind `--features kafka` and is not enabled by default.
- Initial Compose bootstrap applies SQL only on an empty MySQL data volume.

## License

MIT. See `LICENSE`.
