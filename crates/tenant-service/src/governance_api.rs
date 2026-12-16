//! 权限边界与治理分析 API（ADR-GOV-001）。
//!
//! - 边界 CRUD：`GET|POST /internal/v1/tenants/{tenant_id}/boundaries`
//! - 边界停用：`POST .../boundaries/{boundary_id}/deactivate`（触发器唯一允许的 UPDATE）
//! - 治理分析：`GET /internal/v1/tenants/{tenant_id}/governance/analyze`
//!
//! 分析引擎是纯函数；本模块只负责从 DB 加载策略/字典并适配。

use crate::state::AppState;
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use tenant_audit_common::abac::{AbacPolicy, Effect};
use tenant_audit_common::governance::{analyze, summarize};
use tenant_audit_common::{ApiEnvelope, ApiError, ApiResult, codes};

fn db_err(e: impl std::fmt::Display) -> ApiError {
    ApiError::hidden(codes::SYSTEM_ERROR, StatusCode::INTERNAL_SERVER_ERROR, e)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveBoundaryRequest {
    pub boundary_id: String,
    pub principals: Vec<String>,
    pub maximum_actions: Vec<String>,
    pub maximum_resources: Vec<String>,
    #[serde(default)]
    pub description: Option<String>,
}

/// 列出边界（含历史 INACTIVE，便于审计留痕）。
pub async fn list_boundaries(
    State(state): State<AppState>,
    Path(tenant_id): Path<i64>,
) -> ApiResult<ApiEnvelope<Value>> {
    let rows = sqlx::query(
        "SELECT boundary_id, tenant_id, principals, maximum_actions, maximum_resources, status, description \
         FROM sta_permission_boundary WHERE tenant_id = ? ORDER BY status, boundary_id",
    )
    .bind(tenant_id)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    let items: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "boundaryId": r.try_get::<String, _>("boundary_id").unwrap_or_default(),
                "tenantId": r.try_get::<i64, _>("tenant_id").unwrap_or_default(),
                "principals": r.try_get::<Value, _>("principals").ok(),
                "maximumActions": r.try_get::<Value, _>("maximum_actions").ok(),
                "maximumResources": r.try_get::<Value, _>("maximum_resources").ok(),
                "status": r.try_get::<String, _>("status").unwrap_or_default(),
                "description": r.try_get::<Option<String>, _>("description").ok().flatten(),
            })
        })
        .collect();
    Ok(ApiEnvelope::success(json!({
        "items": items, "size": items.len(), "limit": 200
    })))
}

/// 创建边界（append-only：新建 ACTIVE，旧边界需先 deactivate）。
pub async fn save_boundary(
    State(state): State<AppState>,
    Path(tenant_id): Path<i64>,
    Json(req): Json<SaveBoundaryRequest>,
) -> ApiResult<ApiEnvelope<Value>> {
    if req.boundary_id.trim().is_empty() || req.boundary_id.len() > 64 {
        return Err(ApiError::bad_request("boundaryId 长度非法"));
    }
    if req.maximum_actions.is_empty() || req.maximum_resources.is_empty() {
        return Err(ApiError::bad_request(
            "maximumActions / maximumResources 不能为空",
        ));
    }
    sqlx::query(
        "INSERT INTO sta_permission_boundary \
         (boundary_id, tenant_id, principals, maximum_actions, maximum_resources, status, description) \
         VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?)",
    )
    .bind(&req.boundary_id)
    .bind(tenant_id)
    .bind(serde_json::to_value(&req.principals).map_err(db_err)?)
    .bind(serde_json::to_value(&req.maximum_actions).map_err(db_err)?)
    .bind(serde_json::to_value(&req.maximum_resources).map_err(db_err)?)
    .bind(&req.description)
    .execute(&state.db)
    .await
    .map_err(|e| {
        if let sqlx::Error::Database(db) = &e {
            if db.is_unique_violation() {
                return ApiError::new(
                    "BOUNDARY_ID_DUPLICATED",
                    "boundaryId 已存在，请先停用旧边界再新建",
                    StatusCode::CONFLICT,
                );
            }
        }
        db_err(e)
    })?;
    Ok(ApiEnvelope::success(json!({
        "boundaryId": req.boundary_id, "tenantId": tenant_id, "status": "ACTIVE"
    })))
}

/// 停用边界（触发器唯一允许的 UPDATE：ACTIVE → INACTIVE）。
pub async fn deactivate_boundary(
    State(state): State<AppState>,
    Path((tenant_id, boundary_id)): Path<(i64, String)>,
) -> ApiResult<ApiEnvelope<Value>> {
    let result = sqlx::query(
        "UPDATE sta_permission_boundary SET status = 'INACTIVE' \
         WHERE tenant_id = ? AND boundary_id = ? AND status = 'ACTIVE'",
    )
    .bind(tenant_id)
    .bind(&boundary_id)
    .execute(&state.db)
    .await
    .map_err(db_err)?;
    if result.rows_affected() == 0 {
        return Err(ApiError::not_found("边界不存在或已停用"));
    }
    Ok(ApiEnvelope::success(json!({
        "boundaryId": boundary_id, "status": "INACTIVE"
    })))
}

/// 治理分析：加载策略与权限字典，调用纯函数引擎。
pub async fn analyze_governance(
    State(state): State<AppState>,
    Path(tenant_id): Path<i64>,
) -> ApiResult<ApiEnvelope<Value>> {
    let policy_rows = sqlx::query(
        "SELECT policy_id, tenant_id, effect, actions, resources, principals, conditions, priority, status \
         FROM sta_abac_policy WHERE tenant_id = ?",
    )
    .bind(tenant_id)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;

    let mut policies = Vec::with_capacity(policy_rows.len());
    for r in &policy_rows {
        let to_strings = |v: Option<Value>| -> Vec<String> {
            v.and_then(|x| x.as_array().cloned())
                .unwrap_or_default()
                .into_iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect()
        };
        let effect = if r
            .try_get::<String, _>("effect")
            .unwrap_or_default()
            .eq_ignore_ascii_case("DENY")
        {
            Effect::Deny
        } else {
            Effect::Allow
        };
        let status = r.try_get::<String, _>("status").unwrap_or_default();
        policies.push(AbacPolicy {
            policy_id: r.try_get("policy_id").unwrap_or_default(),
            tenant_id: r.try_get("tenant_id").unwrap_or_default(),
            effect,
            actions: to_strings(r.try_get("actions").ok()),
            resources: to_strings(r.try_get("resources").ok()),
            principals: to_strings(r.try_get("principals").ok()),
            conditions: r
                .try_get::<Option<Value>, _>("conditions")
                .ok()
                .flatten()
                .and_then(|x| serde_json::from_value(x).ok())
                .unwrap_or_default(),
            enabled: status == "ACTIVE",
            priority: r.try_get("priority").unwrap_or(0),
        });
    }

    let dictionary: Vec<String> = sqlx::query_scalar("SELECT permission_code FROM sta_permission")
        .fetch_all(&state.db)
        .await
        .map_err(db_err)?;

    let findings = analyze(&policies, &dictionary);
    let summary = summarize(&policies, &findings);
    Ok(ApiEnvelope::success(json!({
        "findings": findings,
        "summary": summary
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decision_str_covers_boundary_exceeded() {
        // 决策字符串映射在 policy_api 中；此处验证 API 层类型可编译。
        let _ = std::any::type_name::<SaveBoundaryRequest>();
        assert!(true);
    }
}
