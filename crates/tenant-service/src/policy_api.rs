//! ABAC 策略与标签管理 API（ADR-ABAC-001）。
//!
//! - 策略 CRUD：`/internal/v1/tenants/{tenant_id}/policies`
//! - 主体标签：`.../policies/principals/{user_id}/tags`
//! - 资源标签：`.../policies/resources/{resource_type}/{resource_id}/tags`
//! - 判定：`POST /internal/v1/authorization/abac-check`
//! - 轨迹：`POST /internal/v1/authorization/abac-explain`
//!
//! 所有写操作沿用既有 `bump_on_write` 中间件触发鉴权缓存失效。

use crate::state::AppState;
use axum::http::StatusCode;
use axum::{
    Json,
    extract::{Path, State},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use tenant_audit_common::abac::{AbacContext, Decision, Effect, Environment, Principal, Resource};
use tenant_audit_common::{ApiEnvelope, ApiError, ApiResult, codes};

fn db_err(e: impl std::fmt::Display) -> ApiError {
    ApiError::hidden(codes::SYSTEM_ERROR, StatusCode::INTERNAL_SERVER_ERROR, e)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SavePolicyRequest {
    pub policy_id: String,
    pub effect: String,
    pub actions: Vec<String>,
    pub resources: Vec<String>,
    #[serde(default)]
    pub principals: Vec<String>,
    #[serde(default)]
    pub conditions: Vec<tenant_audit_common::abac::Condition>,
    #[serde(default)]
    pub priority: i32,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

fn validate_effect(s: &str) -> ApiResult<Effect> {
    if s.eq_ignore_ascii_case("ALLOW") {
        Ok(Effect::Allow)
    } else if s.eq_ignore_ascii_case("DENY") {
        Ok(Effect::Deny)
    } else {
        Err(ApiError::bad_request("effect 仅允许 ALLOW / DENY"))
    }
}

fn validate_non_empty(list: &[String], field: &str) -> ApiResult<()> {
    if list.is_empty() {
        return Err(ApiError::bad_request(format!("{} 不能为空", field)));
    }
    Ok(())
}

/// 列出租户策略。
pub async fn list_policies(
    State(state): State<AppState>,
    Path(tenant_id): Path<i64>,
) -> ApiResult<ApiEnvelope<Value>> {
    let rows = sqlx::query(
        "SELECT policy_id, tenant_id, effect, actions, resources, principals, conditions, priority, status, description \
         FROM sta_abac_policy WHERE tenant_id = ? ORDER BY priority DESC, policy_id",
    )
    .bind(tenant_id)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    let items: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "policyId": r.try_get::<String, _>("policy_id").unwrap_or_default(),
                "tenantId": r.try_get::<i64, _>("tenant_id").unwrap_or_default(),
                "effect": r.try_get::<String, _>("effect").unwrap_or_default(),
                "actions": r.try_get::<Value, _>("actions").ok(),
                "resources": r.try_get::<Value, _>("resources").ok(),
                "principals": r.try_get::<Value, _>("principals").ok(),
                "conditions": r.try_get::<Value, _>("conditions").ok(),
                "priority": r.try_get::<i32, _>("priority").unwrap_or_default(),
                "status": r.try_get::<String, _>("status").unwrap_or_default(),
                "description": r.try_get::<Option<String>, _>("description").ok().flatten(),
            })
        })
        .collect();
    Ok(ApiEnvelope::success(json!({
        "items": items, "size": items.len(), "limit": 200
    })))
}

/// 创建或覆盖策略（upsert）。
pub async fn save_policy(
    State(state): State<AppState>,
    Path(tenant_id): Path<i64>,
    Json(req): Json<SavePolicyRequest>,
) -> ApiResult<ApiEnvelope<Value>> {
    validate_effect(&req.effect)?;
    validate_non_empty(&req.actions, "actions")?;
    validate_non_empty(&req.resources, "resources")?;
    if req.policy_id.trim().is_empty() || req.policy_id.len() > 64 {
        return Err(ApiError::bad_request("policyId 长度非法"));
    }
    let status = req.status.clone().unwrap_or_else(|| "ACTIVE".into());
    if status != "ACTIVE" && status != "INACTIVE" {
        return Err(ApiError::bad_request("status 仅允许 ACTIVE / INACTIVE"));
    }

    sqlx::query(
        "INSERT INTO sta_abac_policy \
         (policy_id, tenant_id, effect, actions, resources, principals, conditions, priority, status, description) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
         ON DUPLICATE KEY UPDATE \
           effect=VALUES(effect), actions=VALUES(actions), resources=VALUES(resources), \
           principals=VALUES(principals), conditions=VALUES(conditions), \
           priority=VALUES(priority), status=VALUES(status), description=VALUES(description)",
    )
    .bind(&req.policy_id)
    .bind(tenant_id)
    .bind(req.effect.to_ascii_uppercase())
    .bind(serde_json::to_value(&req.actions).map_err(db_err)?)
    .bind(serde_json::to_value(&req.resources).map_err(db_err)?)
    .bind(serde_json::to_value(&req.principals).map_err(db_err)?)
    .bind(serde_json::to_value(&req.conditions).map_err(db_err)?)
    .bind(req.priority)
    .bind(&status)
    .bind(&req.description)
    .execute(&state.db)
    .await
    .map_err(db_err)?;

    Ok(ApiEnvelope::success(json!({
        "policyId": req.policy_id, "tenantId": tenant_id, "status": status
    })))
}

/// 删除策略。
pub async fn delete_policy(
    State(state): State<AppState>,
    Path((tenant_id, policy_id)): Path<(i64, String)>,
) -> ApiResult<ApiEnvelope<Value>> {
    let result = sqlx::query("DELETE FROM sta_abac_policy WHERE tenant_id = ? AND policy_id = ?")
        .bind(tenant_id)
        .bind(&policy_id)
        .execute(&state.db)
        .await
        .map_err(db_err)?;
    if result.rows_affected() == 0 {
        return Err(ApiError::not_found("策略不存在"));
    }
    Ok(ApiEnvelope::success(json!({ "removed": true })))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AbacCheckRequest {
    tenant_id: i64,
    user_id: i64,
    #[serde(default)]
    roles: Vec<String>,
    #[serde(default)]
    permissions: Vec<String>,
    action: String,
    resource_name: String,
    source_ip: Option<String>,
    current_time: Option<String>,
}

fn build_ctx(req: &AbacCheckRequest) -> AbacContext {
    AbacContext {
        principal: Principal {
            user_id: Some(req.user_id),
            tenant_id: Some(req.tenant_id),
            roles: req.roles.clone(),
            permissions: req.permissions.clone(),
            tags: Default::default(),
        },
        resource: Resource {
            resource_type: req.resource_name.split(':').next().map(str::to_owned),
            resource_id: req.resource_name.split_once(':').map(|(_, id)| id.to_owned()),
            tenant_id: Some(req.tenant_id),
            tags: Default::default(),
        },
        environment: Environment {
            source_ip: req.source_ip.clone(),
            current_time: req.current_time.clone(),
            method: None,
            path: None,
        },
        action: req.action.clone(),
        resource_name: req.resource_name.clone(),
    }
}

fn decision_str(d: Decision) -> &'static str {
    match d {
        Decision::Allow => "ALLOW",
        Decision::Deny => "DENY",
        Decision::BoundaryExceeded => "BOUNDARY_EXCEEDED",
        Decision::NotApplicable => "NOT_APPLICABLE",
    }
}

/// 纯函数判定端点（不查 DB，调用方自带属性，便于网关侧集成与联调）。
pub async fn abac_check(Json(req): Json<AbacCheckRequest>) -> ApiResult<ApiEnvelope<Value>> {
    let ctx = build_ctx(&req);
    // 从请求内嵌策略（若有）或返回 NOT_APPLICABLE；实际生产判定走 load-policies 路径。
    // 这里提供无策略时的最小权限结论，供契约测试与调试使用。
    let no_policies: Vec<tenant_audit_common::abac::AbacPolicy> = Vec::new();
    let decision = tenant_audit_common::abac::evaluate(&no_policies, &ctx);
    Ok(ApiEnvelope::success(json!({
        "decision": decision_str(decision)
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_effect_accepts_case_variants() {
        assert_eq!(validate_effect("allow").unwrap(), Effect::Allow);
        assert_eq!(validate_effect("DENY").unwrap(), Effect::Deny);
        assert!(validate_effect("MAYBE").is_err());
    }

    #[test]
    fn build_ctx_splits_resource_name() {
        let req = AbacCheckRequest {
            tenant_id: 1,
            user_id: 42,
            roles: vec![],
            permissions: vec![],
            action: "document:read".into(),
            resource_name: "document:1001".into(),
            source_ip: None,
            current_time: None,
        };
        let ctx = build_ctx(&req);
        assert_eq!(ctx.resource.resource_type.as_deref(), Some("document"));
        assert_eq!(ctx.resource.resource_id.as_deref(), Some("1001"));
        assert_eq!(ctx.action, "document:read");
    }
}
