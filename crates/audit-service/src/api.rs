//! Audit Service HTTP API（需求文档 §7.2）。
//!
//! 查询侧**服务端强制注入 tenant_id 过滤**，不接受任意 ES DSL；
//! 平台级查询需显式 `X-Platform-Scope: true` 并留痕。

use crate::ingest::{IngestOutcome, ingest, row_to_json};
use crate::query::{TenantScope, resolve_scope, safe_id, validate, validate_time_range};
use crate::state::AppState;
use axum::{
    Json, Router,
    extract::{Path, Query, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{QueryBuilder, Row};
use tenant_audit_common::{
    ApiEnvelope, ApiError, ApiResult, EventEnvelope, codes, request_context_middleware, service_sig,
};

// ---------------------------------------------------------------- DTO

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditQuery {
    pub tenant_id: Option<i64>,
    pub event_type: Option<String>,
    pub actor_user_id: Option<i64>,
    pub resource_type: Option<String>,
    pub resource_id: Option<String>,
    pub result: Option<String>,
    pub request_id: Option<String>,
    pub trace_id: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub size: Option<i64>,
}

/// from / to 为导出条件预留，当前导出 Worker 尚未实现范围过滤。
#[allow(dead_code)]
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateExportRequest {
    pub tenant_id: Option<i64>,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub to: Option<String>,
}

// ---------------------------------------------------------------- 公共

async fn health() -> &'static str {
    "audit-service OK"
}

async fn ready(State(state): State<AppState>) -> ApiResult<ApiEnvelope<Value>> {
    sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(&state.db)
        .await
        .map_err(|e| ApiError::hidden(codes::SYSTEM_ERROR, StatusCode::SERVICE_UNAVAILABLE, e))?;
    Ok(ApiEnvelope::success(json!({
        "ready": true,
        "publisher": state.publisher.name(),
        "esEnabled": state.es.is_some(),
    })))
}

/// 内部服务认证：/internal 与查询接口都要求受信任调用方。
pub async fn internal_auth(State(state): State<AppState>, req: Request, next: Next) -> Response {
    if let Some(expected) = &state.config.internal_service_token {
        let provided = req
            .headers()
            .get("x-internal-token")
            .and_then(|v| v.to_str().ok());
        if provided != Some(expected.as_str()) {
            return ApiError::unauthorized("内部服务身份认证失败").into_response();
        }
        // P0-2：服务间签名校验（灰度：签名头缺失时按开关回退）
        let method = req.method().as_str();
        let path = req.uri().path();
        if service_sig::check_signature(
            expected.as_str(),
            method,
            path,
            req.headers(),
            &state.sig_guard,
            state.config.internal_sig_required,
            service_sig::DEFAULT_SKEW_SECS,
        )
        .is_err()
        {
            return ApiError::unauthorized("服务间请求签名校验失败").into_response();
        }
    }

    // P0-4：/api/v1/** 为网关转发的终端用户请求，带上可信身份头后校验目标租户归属；
    // /internal/v1/** 是受信任服务直连的写入/中继端点，无用户身份头，保持只校验服务间认证。
    if state.config.tenant_boundary_enabled && req.uri().path().starts_with("/api/v1/") {
        let path = req.uri().path().to_owned();
        let query = req.uri().query().map(str::to_owned);
        if let Err(e) = tenant_audit_common::tenant_boundary::guard_request(
            &state.db,
            req.headers(),
            &path,
            query.as_deref(),
        )
        .await
        {
            return e.into_response();
        }
    }
    next.run(req).await
}

/// 统一租户边界解析：严格参数校验、平台级独立令牌授权见 `query.rs`。
fn scope_of(state: &AppState, headers: &HeaderMap, tenant_id: Option<i64>) -> ApiResult<TenantScope> {
    resolve_scope(headers, tenant_id, state.config.platform_scope_token.as_deref())
}

/// 平台级查询必须产生审计事件（技术设计文档 §7.3）。
async fn record_platform_query(state: &AppState) {
    let env = EventEnvelope::new(
        "security.platform_audit_query.v1",
        "saas-tenant-audit/audit-service",
        None,
        json!({
            "action": "audit:platform_query",
            "resourceType": "audit",
            "result": "SUCCESS"
        }),
    );
    if let Err(e) = ingest(state, &env, &state.config.consumer_group).await {
        tracing::warn!(error = %e, "平台级查询审计留痕失败");
    }
}

const SELECT_COLS: &str = "SELECT event_id, tenant_id, actor_user_id, actor_type, event_type, \
     action, resource_type, resource_id, result, reason, request_id, trace_id, source_ip, \
     occurred_at FROM sta_audit_event WHERE 1=1";

async fn run_query(
    state: &AppState,
    headers: &HeaderMap,
    q: AuditQuery,
    type_prefix: Option<&str>,
) -> ApiResult<Value> {
    // 所有参数先经 query.rs 严格校验（白名单、字符集、上限、租户边界），
    // 再用于 SQL / ES；任何路径都不接受客户端提交的原始查询体。
    let v = validate(
        q,
        headers,
        state.config.platform_scope_token.as_deref(),
        type_prefix,
    )?;
    if matches!(v.scope, TenantScope::Platform) {
        record_platform_query(state).await;
    }

    let mut qb: QueryBuilder<sqlx::MySql> = QueryBuilder::new(SELECT_COLS);
    v.apply_sql(&mut qb);
    qb.push(" ORDER BY occurred_at DESC LIMIT ").push_bind(v.size);

    let rows = qb
        .build()
        .fetch_all(&state.db)
        .await
        .map_err(|e| ApiError::hidden(codes::SYSTEM_ERROR, StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let items: Vec<Value> = rows.iter().map(row_to_json).collect();
    Ok(json!({ "items": items, "size": items.len(), "limit": v.size }))
}

// ---------------------------------------------------------------- 接入

/// 接收非事务型审计事件（关键业务事件应由 Java 在事务内写 Outbox）。
async fn ingest_event(
    State(state): State<AppState>,
    Json(env): Json<EventEnvelope>,
) -> ApiResult<ApiEnvelope<Value>> {
    let outcome: IngestOutcome = ingest(&state, &env, &state.config.consumer_group).await?;
    // P0-5：关键事件同步产生安全告警。告警失败不阻断审计主流程。
    let alerted = match crate::alert::maybe_raise_alert(&state, &env).await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "安全告警写入失败，不影响审计接入");
            false
        }
    };
    Ok(ApiEnvelope::success(json!({
        "eventId": env.id,
        "outcome": outcome.as_str(),
        "alerted": alerted,
    })))
}

// ---------------------------------------------------------------- 查询

async fn query_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> ApiResult<ApiEnvelope<Value>> {
    Ok(ApiEnvelope::success(run_query(&state, &headers, q, None).await?))
}

async fn operation_logs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> ApiResult<ApiEnvelope<Value>> {
    Ok(ApiEnvelope::success(
        run_query(&state, &headers, q, Some("operation.")).await?,
    ))
}

async fn security_logs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> ApiResult<ApiEnvelope<Value>> {
    Ok(ApiEnvelope::success(
        run_query(&state, &headers, q, Some("security.")).await?,
    ))
}

async fn get_event(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(event_id): Path<String>,
    Query(q): Query<AuditQuery>,
) -> ApiResult<ApiEnvelope<Value>> {
    let scope = scope_of(&state, &headers, q.tenant_id)?;
    let event_id = safe_id(&event_id, "eventId")?;
    let mut qb: QueryBuilder<sqlx::MySql> = QueryBuilder::new(SELECT_COLS);
    qb.push(" AND event_id = ").push_bind(event_id);
    if let TenantScope::Tenant(t) = scope {
        qb.push(" AND tenant_id = ").push_bind(t);
    }
    let row = qb
        .build()
        .fetch_optional(&state.db)
        .await
        .map_err(|e| ApiError::hidden(codes::SYSTEM_ERROR, StatusCode::INTERNAL_SERVER_ERROR, e))?
        .ok_or_else(|| ApiError::not_found("审计事件不存在"))?;
    Ok(ApiEnvelope::success(row_to_json(&row)))
}

async fn resource_trail(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((resource_type, resource_id)): Path<(String, String)>,
    Query(mut q): Query<AuditQuery>,
) -> ApiResult<ApiEnvelope<Value>> {
    q.resource_type = Some(resource_type);
    q.resource_id = Some(resource_id);
    Ok(ApiEnvelope::success(run_query(&state, &headers, q, None).await?))
}

// ---------------------------------------------------------------- 导出

async fn create_export(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateExportRequest>,
) -> ApiResult<ApiEnvelope<Value>> {
    let scope = scope_of(&state, &headers, req.tenant_id)?;
    validate_time_range(req.from.as_deref(), req.to.as_deref())?;
    let tenant = match scope {
        TenantScope::Tenant(t) => Some(t),
        TenantScope::Platform => None,
    };
    let export_id = format!("exp_{}", uuid::Uuid::new_v4().simple());
    sqlx::query("INSERT INTO sta_audit_export (export_id, tenant_id, status) VALUES (?, ?, 'PENDING')")
        .bind(&export_id)
        .bind(tenant)
        .execute(&state.db)
        .await
        .map_err(|e| ApiError::hidden(codes::AUDIT_EXPORT_FAILED, StatusCode::INTERNAL_SERVER_ERROR, e))?;

    // 导出动作本身必须可追溯（LOG-002 / 需求文档 §6.6）。
    let mut env = EventEnvelope::new(
        "audit.export.requested.v1",
        "saas-tenant-audit/audit-service",
        tenant,
        json!({ "action": "audit:export", "resourceType": "audit_export", "resourceId": export_id, "result": "SUCCESS" }),
    );
    env.subject = Some(format!("audit_export/{}", export_id));
    if let Err(e) = ingest(&state, &env, &state.config.consumer_group).await {
        tracing::warn!(error = %e, "导出审计事件写入失败，不影响导出任务创建");
    }

    Ok(ApiEnvelope::success(
        json!({ "exportId": export_id, "status": "PENDING" }),
    ))
}

async fn get_export(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(export_id): Path<String>,
    Query(q): Query<AuditQuery>,
) -> ApiResult<ApiEnvelope<Value>> {
    let scope = scope_of(&state, &headers, q.tenant_id)?;
    let export_id = safe_id(&export_id, "exportId")?;
    let mut qb: QueryBuilder<sqlx::MySql> = QueryBuilder::new(
        "SELECT export_id, tenant_id, status, object_key, sha256, created_at, finished_at FROM sta_audit_export WHERE export_id = ",
    );
    qb.push_bind(export_id);
    if let TenantScope::Tenant(t) = scope {
        qb.push(" AND tenant_id = ").push_bind(t);
    }
    let row = qb
        .build()
        .fetch_optional(&state.db)
        .await
        .map_err(|e| ApiError::hidden(codes::SYSTEM_ERROR, StatusCode::INTERNAL_SERVER_ERROR, e))?
        .ok_or_else(|| ApiError::not_found("导出任务不存在"))?;

    Ok(ApiEnvelope::success(json!({
        "exportId": row.try_get::<String, _>("export_id").unwrap_or_default(),
        "status": row.try_get::<String, _>("status").unwrap_or_default(),
        "objectKey": row.try_get::<Option<String>, _>("object_key").ok().flatten(),
        "sha256": row.try_get::<Option<String>, _>("sha256").ok().flatten(),
    })))
}

// ---------------------------------------------------------------- Router

pub fn router(state: AppState) -> Router {
    let public = Router::new()
        .route("/health", get(health))
        .route("/ready", get(ready));

    let protected = Router::new()
        .route("/internal/v1/audit/events", post(ingest_event))
        .route("/api/v1/audit/events", get(query_events))
        .route("/api/v1/audit/events/{event_id}", get(get_event))
        .route(
            "/api/v1/audit/resources/{resource_type}/{resource_id}",
            get(resource_trail),
        )
        .route("/api/v1/operation/logs", get(operation_logs))
        .route("/api/v1/security/logs", get(security_logs))
        .route("/api/v1/audit/exports", post(create_export))
        .route("/api/v1/audit/exports/{export_id}", get(get_export))
        // P0-5：安全告警查询与处置
        .route("/api/v1/audit/alerts", get(crate::alert::list_alerts))
        .route("/api/v1/audit/alerts/{alert_id}", get(crate::alert::get_alert))
        .route(
            "/api/v1/audit/alerts/{alert_id}/handle",
            post(crate::alert::handle_alert),
        )
        .layer(middleware::from_fn_with_state(state.clone(), internal_auth))
        .layer(middleware::from_fn(request_context_middleware));

    Router::new().merge(public).merge(protected).with_state(state)
}

/// relay / consumer 进程专用：只暴露健康检查，不开放任何业务 API。
/// 这样三个进程都能被容器 healthcheck 探测，且 worker 进程不承载 HTTP 流量。
pub fn health_router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/ready", get(ready))
        .with_state(state)
}
