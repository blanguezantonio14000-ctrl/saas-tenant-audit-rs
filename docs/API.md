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

The same handlers are also mounted under `/api/v1` for a trusted gateway.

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
