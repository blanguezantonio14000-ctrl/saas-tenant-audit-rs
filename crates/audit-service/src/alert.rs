//! P0-5：最小安全告警与处置留痕。
//!
//! 四类关键事件：ADMIN_CREATED / PERMISSION_CHANGED / AUDIT_CONFIG_CHANGED / AUDIT_EXPORTED。
//!
//! 设计红线：
//! - 租户过滤不可绕过：查询必须经 query::resolve_scope 校验，有 tenantId 一律强制过滤。
//! - 平台级查询需 PLATFORM_SCOPE_TOKEN，缺失 fail-closed。
//! - 处置为追加写，不修改历史；处置动作本身产生审计事件（ingest）。
//! - 告警写入由 ingest_event 在识别关键事件类型时调用（见 api.rs）。

use crate::ingest::ingest;
use crate::query::{TenantScope, resolve_scope};
use crate::state::AppState;
use axum::{
    Json,
    extract::{Path, Query, State},
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{QueryBuilder, Row};
use tenant_audit_common::{ApiEnvelope, ApiError, ApiResult, EventEnvelope, codes};

const VALID_ALERT_TYPES: &[&str] = &[
    "ADMIN_CREATED",
    "PERMISSION_CHANGED",
    "AUDIT_CONFIG_CHANGED",
    "AUDIT_EXPORTED",
    // P1-02：审计自身被审计（对标 AWS StopLogging 检测）。
    "AUDIT_PROTECTION",
];
const VALID_ACTIONS: &[&str] = &["ACK", "RESOLVE", "IGNORE"];

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AlertQuery {
    pub tenant_id: Option<i64>,
    pub status: Option<String>,
    pub alert_type: Option<String>,
    pub size: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HandleRequest {
    pub tenant_id: i64,
    pub action: String,
    #[serde(default)]
    pub note: Option<String>,
    pub operator_user_id: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertVo {
    pub alert_id: String,
    pub tenant_id: i64,
    pub alert_type: String,
    pub severity: String,
    pub title: String,
    pub status: String,
    pub actor_user_id: Option<i64>,
    pub created_at: String,
}

fn db_err(e: impl std::fmt::Display) -> ApiError {
    ApiError::hidden(
        codes::SYSTEM_ERROR,
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        e,
    )
}

fn fmt_dt(v: chrono::NaiveDateTime) -> String {
    v.and_utc().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

/// 关键事件 -> 告警类型的纯映射。非白名单事件返回 None。
pub fn alert_type_of(event_type: &str) -> Option<&'static str> {
    match event_type {
        "security.admin.created.v1" => Some("ADMIN_CREATED"),
        "security.permission.changed.v1" => Some("PERMISSION_CHANGED"),
        "security.audit_config.changed.v1" => Some("AUDIT_CONFIG_CHANGED"),
        "audit.export.requested.v1" => Some("AUDIT_EXPORTED"),
        // StopLogging 类：审计配置删除/停用/日志停止，专门防护。
        "security.audit.stopped.v1" => Some("AUDIT_PROTECTION"),
        "security.audit.deleted.v1" => Some("AUDIT_PROTECTION"),
        _ => None,
    }
}

/// 由 ingest_event 调用：把关键事件映射为安全告警。
/// 只有白名单内的事件类型才产生告警，其余返回 Ok(false)。
pub async fn maybe_raise_alert(state: &AppState, env: &EventEnvelope) -> ApiResult<bool> {
    let alert_type = match alert_type_of(&env.event_type) {
        Some(t) => t,
        None => return Ok(false),
    };
    let tenant_id = env
        .tenantid
        .as_deref()
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    if tenant_id <= 0 {
        // 平台级事件不落租户告警，避免产生无法归属的孤立告警。
        return Ok(false);
    }
    let alert_id = format!("alt_{}", uuid::Uuid::new_v4().simple());
    // P1-01：告警 detail 也走脱敏，避免告警泄露原始敏感值。
    let rules = crate::redaction_api::load_rules(state, tenant_id).await;
    let redacted_detail = if rules.is_empty() {
        env.data.clone()
    } else {
        tenant_audit_common::redaction::redact_payload(&env.data, &rules)
    };
    let actor = redacted_detail.get("actorUserId").and_then(|v| v.as_i64());
    let title = format!("{} (tenant={}, {})", alert_type, tenant_id, env.id);
    // P1-02：AUDIT_PROTECTION（StopLogging 类）固定 CRITICAL，不可被规则降级（V11 触发器兜底）。
    let is_protection = alert_type == "AUDIT_PROTECTION";
    let severity = if is_protection { "CRITICAL" } else { "WARN" };
    sqlx::query(
        "INSERT INTO sta_security_alert \
         (alert_id, tenant_id, alert_type, severity, title, detail, actor_user_id, status) \
         VALUES (?, ?, ?, ?, ?, ?, ?, 'OPEN')",
    )
    .bind(&alert_id)
    .bind(tenant_id)
    .bind(alert_type)
    .bind(severity)
    .bind(&title)
    .bind(&redacted_detail)
    .bind(actor)
    .execute(&state.db)
    .await
    .map_err(db_err)?;

    // ADR-ALERT-001：工程化增强（规则评估 + SIEM 标准化出口 + 通知 payload 清单）。
    // fire-and-forget：失败只记日志，不阻断主告警落库（告警骨架行为不变）。
    // P1-02：审计防护类初始等级 CRITICAL（规则引擎只能升级，V11 触发器禁止降级）。
    let alert_event = tenant_audit_common::alerting::AlertEvent {
        alert_id: alert_id.clone(),
        tenant_id,
        alert_type: alert_type.to_owned(),
        severity: if is_protection {
            tenant_audit_common::alerting::AlertSeverity::Critical
        } else {
            tenant_audit_common::alerting::AlertSeverity::Warn
        },
        title: title.clone(),
        detail: redacted_detail.to_string(),
        occurred_at: env.time.clone(),
    };
    match crate::alerting_api::evaluate_and_emit(state, &alert_event, 1).await {
        Ok(outcome) => {
            tracing::debug!(alert_id = %alert_id, outcome = %outcome, "告警工程化增强完成");
        }
        Err(e) => {
            tracing::warn!(alert_id = %alert_id, error = %e, "告警工程化增强失败（主告警已落库）");
        }
    }
    Ok(true)
}

/// GET /api/v1/audit/alerts
pub async fn list_alerts(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AlertQuery>,
) -> ApiResult<ApiEnvelope<Value>> {
    let scope = resolve_scope(
        &headers,
        q.tenant_id,
        state.config.platform_scope_token.as_deref(),
    )?;
    if let Some(t) = q.status.as_deref() {
        if !["OPEN", "ACK", "RESOLVED", "IGNORED"].contains(&t) {
            return Err(ApiError::bad_request("非法 status"));
        }
    }
    if let Some(t) = q.alert_type.as_deref() {
        if !VALID_ALERT_TYPES.contains(&t) {
            return Err(ApiError::bad_request("非法 alertType"));
        }
    }
    let size = q.size.unwrap_or(20).clamp(1, 200);

    let mut qb: QueryBuilder<sqlx::MySql> = QueryBuilder::new(
        "SELECT alert_id, tenant_id, alert_type, severity, title, status, actor_user_id, created_at \
         FROM sta_security_alert WHERE 1=1",
    );
    if let TenantScope::Tenant(t) = scope {
        qb.push(" AND tenant_id = ").push_bind(t);
    }
    if let Some(s) = q.status {
        qb.push(" AND status = ").push_bind(s);
    }
    if let Some(t) = q.alert_type {
        qb.push(" AND alert_type = ").push_bind(t);
    }
    qb.push(" ORDER BY created_at DESC LIMIT ").push_bind(size);
    let rows = qb.build().fetch_all(&state.db).await.map_err(db_err)?;
    let items: Vec<AlertVo> = rows
        .iter()
        .map(|r| AlertVo {
            alert_id: r.try_get("alert_id").unwrap_or_default(),
            tenant_id: r.try_get("tenant_id").unwrap_or_default(),
            alert_type: r.try_get("alert_type").unwrap_or_default(),
            severity: r.try_get("severity").unwrap_or_default(),
            title: r.try_get("title").unwrap_or_default(),
            status: r.try_get("status").unwrap_or_default(),
            actor_user_id: r.try_get("actor_user_id").ok(),
            created_at: r
                .try_get::<chrono::NaiveDateTime, _>("created_at")
                .map(fmt_dt)
                .unwrap_or_default(),
        })
        .collect();
    Ok(ApiEnvelope::success(
        json!({ "items": items, "size": items.len(), "limit": size }),
    ))
}

/// GET /api/v1/audit/alerts/{alert_id}
pub async fn get_alert(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(alert_id): Path<String>,
    Query(q): Query<AlertQuery>,
) -> ApiResult<ApiEnvelope<Value>> {
    let scope = resolve_scope(
        &headers,
        q.tenant_id,
        state.config.platform_scope_token.as_deref(),
    )?;
    let mut qb: QueryBuilder<sqlx::MySql> = QueryBuilder::new(
        "SELECT alert_id, tenant_id, alert_type, severity, title, detail, status, actor_user_id, created_at \
         FROM sta_security_alert WHERE alert_id = ",
    );
    qb.push_bind(&alert_id);
    if let TenantScope::Tenant(t) = scope {
        qb.push(" AND tenant_id = ").push_bind(t);
    }
    let row = qb
        .build()
        .fetch_optional(&state.db)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ApiError::not_found("告警不存在"))?;
    let handles = sqlx::query(
        "SELECT handle_id, action, note, operator_user_id, created_at \
         FROM sta_alert_handle WHERE tenant_id = ? AND alert_id = ? ORDER BY created_at",
    )
    .bind(row.try_get::<i64, _>("tenant_id").unwrap_or_default())
    .bind(&alert_id)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    let handle_items: Vec<Value> = handles
        .iter()
        .map(|h| {
            json!({
                "handleId": h.try_get::<String, _>("handle_id").unwrap_or_default(),
                "action": h.try_get::<String, _>("action").unwrap_or_default(),
                "note": h.try_get::<Option<String>, _>("note").ok().flatten(),
                "operatorUserId": h.try_get::<i64, _>("operator_user_id").unwrap_or_default(),
                "createdAt": h.try_get::<chrono::NaiveDateTime, _>("created_at")
                    .map(fmt_dt).unwrap_or_default(),
            })
        })
        .collect();
    Ok(ApiEnvelope::success(json!({
        "alertId": row.try_get::<String, _>("alert_id").unwrap_or_default(),
        "tenantId": row.try_get::<i64, _>("tenant_id").unwrap_or_default(),
        "alertType": row.try_get::<String, _>("alert_type").unwrap_or_default(),
        "severity": row.try_get::<String, _>("severity").unwrap_or_default(),
        "title": row.try_get::<String, _>("title").unwrap_or_default(),
        "status": row.try_get::<String, _>("status").unwrap_or_default(),
        "detail": row.try_get::<Value, _>("detail").ok(),
        "actorUserId": row.try_get::<i64, _>("actor_user_id").ok(),
        "createdAt": row.try_get::<chrono::NaiveDateTime, _>("created_at")
            .map(fmt_dt).unwrap_or_default(),
        "handles": handle_items,
    })))
}

/// POST /api/v1/audit/alerts/{alert_id}/handle
pub async fn handle_alert(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(alert_id): Path<String>,
    Json(req): Json<HandleRequest>,
) -> ApiResult<ApiEnvelope<Value>> {
    // 用请求体 tenantId 走与查询同一套 scope 校验（平台令牌仍需独立授权）。
    let _scope = resolve_scope(
        &headers,
        Some(req.tenant_id),
        state.config.platform_scope_token.as_deref(),
    )?;
    if !VALID_ACTIONS.contains(&req.action.as_str()) {
        return Err(ApiError::bad_request("非法处置动作"));
    }
    let mut tx = state.db.begin().await.map_err(db_err)?;
    let _: i64 =
        sqlx::query_scalar("SELECT tenant_id FROM sta_security_alert WHERE alert_id = ? AND tenant_id = ?")
            .bind(&alert_id)
            .bind(req.tenant_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            .ok_or_else(|| ApiError::not_found("告警不存在或不属于该租户"))?;
    let new_status = match req.action.as_str() {
        "ACK" => "ACK",
        "RESOLVE" => "RESOLVED",
        "IGNORE" => "IGNORED",
        _ => unreachable!(),
    };
    let handle_id = format!("hdl_{}", uuid::Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO sta_alert_handle (handle_id, tenant_id, alert_id, action, note, operator_user_id) \
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&handle_id)
    .bind(req.tenant_id)
    .bind(&alert_id)
    .bind(&req.action)
    .bind(&req.note)
    .bind(req.operator_user_id)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    sqlx::query("UPDATE sta_security_alert SET status = ? WHERE alert_id = ? AND tenant_id = ?")
        .bind(new_status)
        .bind(&alert_id)
        .bind(req.tenant_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;

    // 处置动作本身产生审计事件。
    let mut env = EventEnvelope::new(
        "security.alert_handled.v1",
        "saas-tenant-audit/audit-service",
        Some(req.tenant_id),
        json!({
            "action": "security:alert_handle",
            "resourceType": "security_alert",
            "resourceId": alert_id,
            "result": "SUCCESS",
            "handleAction": req.action,
            "operatorUserId": req.operator_user_id
        }),
    );
    env.subject = Some(format!("security_alert/{}", alert_id));
    if let Err(e) = ingest(&state, &env, &state.config.consumer_group).await {
        tracing::warn!(error = %e, "告警处置审计写入失败，不影响处置结果");
    }
    Ok(ApiEnvelope::success(json!({
        "alertId": alert_id,
        "tenantId": req.tenant_id,
        "status": new_status,
        "handleId": handle_id
    })))
}

#[cfg(test)]
mod tests {
    use super::{VALID_ACTIONS, VALID_ALERT_TYPES, alert_type_of};

    #[test]
    fn critical_events_map_to_alerts() {
        assert_eq!(alert_type_of("security.admin.created.v1"), Some("ADMIN_CREATED"));
        assert_eq!(
            alert_type_of("security.permission.changed.v1"),
            Some("PERMISSION_CHANGED")
        );
        assert_eq!(
            alert_type_of("security.audit_config.changed.v1"),
            Some("AUDIT_CONFIG_CHANGED")
        );
        assert_eq!(alert_type_of("audit.export.requested.v1"), Some("AUDIT_EXPORTED"));
    }

    #[test]
    fn ordinary_events_do_not_raise_alerts() {
        assert_eq!(alert_type_of("document.downloaded.v1"), None);
        assert_eq!(alert_type_of("user.created.v1"), None);
        assert_eq!(alert_type_of(""), None);
    }

    #[test]
    fn alert_type_and_action_whitelists_are_consistent() {
        for t in VALID_ALERT_TYPES {
            assert!(!t.is_empty());
        }
        assert!(VALID_ACTIONS.contains(&"ACK"));
        assert!(VALID_ACTIONS.contains(&"RESOLVE"));
        assert!(VALID_ACTIONS.contains(&"IGNORE"));
        assert!(!VALID_ACTIONS.contains(&"DELETE"));
    }
}
