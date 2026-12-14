#!/usr/bin/env bash
set -euo pipefail

TOKEN="${INTERNAL_SERVICE_TOKEN:-change-me-internal-token}"
TENANT_URL="${TENANT_URL:-http://127.0.0.1:8081}"
AUDIT_URL="${AUDIT_URL:-http://127.0.0.1:8082}"

echo "== tenant health =="
curl -fsS "$TENANT_URL/health" >/dev/null
echo "== audit health =="
curl -fsS "$AUDIT_URL/health" >/dev/null

echo "== create tenant =="
curl -fsS -X POST "$TENANT_URL/internal/v1/tenants" \
  -H 'Content-Type: application/json' \
  -H "X-Internal-Token: $TOKEN" \
  -d '{"tenantCode":"demo","tenantName":"Demo tenant"}'

echo "== ingest audit event =="
curl -fsS -X POST "$AUDIT_URL/internal/v1/audit/events" \
  -H 'Content-Type: application/json' \
  -H "X-Internal-Token: $TOKEN" \
  -d '{"specversion":"1.0","id":"evt_demo_1","source":"saas-tenant-audit/demo","type":"document.downloaded.v1","time":"2026-12-13T00:00:00.000Z","datacontenttype":"application/json","tenantid":"1","data":{"action":"document:download","resourceType":"document","resourceId":"10001","result":"SUCCESS"}}'

echo "smoke ok"
