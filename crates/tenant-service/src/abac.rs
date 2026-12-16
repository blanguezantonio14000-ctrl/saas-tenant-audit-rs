//! Tenant Service 的 ABAC 接入层（ADR-ABAC-001）。
//!
//! 负责：从 DB 加载五要素策略与主体/资源标签 → 构造 `AbacContext` →
//! 调用 `tenant_audit_common::abac` 纯函数引擎 → 返回判定。
//! 引擎本身无 IO；本模块是唯一与数据库交互的适配层。

use crate::state::AppState;
use axum::http::StatusCode;
use serde_json::Value;
use sqlx::Row;
use std::collections::BTreeMap;
use tenant_audit_common::abac::{
    AbacContext, AbacPolicy, Decision, Effect, Environment, PermissionBoundary, Principal, Resource,
    evaluate_with_boundary, explain,
};
use tenant_audit_common::{ApiError, ApiResult, codes};

fn db_err(e: impl std::fmt::Display) -> ApiError {
    ApiError::hidden(codes::SYSTEM_ERROR, StatusCode::INTERNAL_SERVER_ERROR, e)
}

/// 加载某租户的启用策略。
async fn load_policies(state: &AppState, tenant_id: i64) -> ApiResult<Vec<AbacPolicy>> {
    let rows = sqlx::query(
        "SELECT policy_id, tenant_id, effect, actions, resources, principals, conditions, priority, status \
         FROM sta_abac_policy WHERE tenant_id = ? AND status = 'ACTIVE' ORDER BY priority DESC, policy_id",
    )
    .bind(tenant_id)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let effect_str: String = row.try_get("effect").unwrap_or_default();
        let effect = if effect_str.eq_ignore_ascii_case("DENY") {
            Effect::Deny
        } else {
            Effect::Allow
        };
        let to_strings = |v: Option<Value>| -> Vec<String> {
            v.and_then(|x| x.as_array().cloned())
                .unwrap_or_default()
                .into_iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect()
        };
        out.push(AbacPolicy {
            policy_id: row.try_get("policy_id").unwrap_or_default(),
            tenant_id: row.try_get("tenant_id").unwrap_or_default(),
            effect,
            actions: to_strings(row.try_get("actions").ok()),
            resources: to_strings(row.try_get("resources").ok()),
            principals: to_strings(row.try_get("principals").ok()),
            conditions: row
                .try_get::<Option<Value>, _>("conditions")
                .ok()
                .flatten()
                .and_then(|x| serde_json::from_value(x).ok())
                .unwrap_or_default(),
            enabled: row
                .try_get::<String, _>("status")
                .map(|s| s == "ACTIVE")
                .unwrap_or(false),
            priority: row.try_get("priority").unwrap_or(0),
        });
    }
    Ok(out)
}

/// 加载某租户启用的权限边界（ADR-GOV-001）。
async fn load_boundaries(state: &AppState, tenant_id: i64) -> ApiResult<Vec<PermissionBoundary>> {
    let rows = sqlx::query(
        "SELECT boundary_id, tenant_id, principals, maximum_actions, maximum_resources, status \
         FROM sta_permission_boundary WHERE tenant_id = ? AND status = 'ACTIVE'",
    )
    .bind(tenant_id)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;

    let to_strings = |v: Option<Value>| -> Vec<String> {
        v.and_then(|x| x.as_array().cloned())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|x| x.as_str().map(str::to_owned))
            .collect()
    };
    Ok(rows
        .iter()
        .map(|r| PermissionBoundary {
            boundary_id: r.try_get("boundary_id").unwrap_or_default(),
            tenant_id: r.try_get("tenant_id").unwrap_or_default(),
            principals: to_strings(r.try_get("principals").ok()),
            maximum_actions: to_strings(r.try_get("maximum_actions").ok()),
            maximum_resources: to_strings(r.try_get("maximum_resources").ok()),
            enabled: r
                .try_get::<String, _>("status")
                .map(|s| s == "ACTIVE")
                .unwrap_or(false),
        })
        .collect())
}

/// 加载主体标签。
async fn load_principal_tags(
    state: &AppState,
    tenant_id: i64,
    user_id: i64,
) -> ApiResult<BTreeMap<String, String>> {
    let rows =
        sqlx::query("SELECT tag_key, tag_value FROM sta_principal_tag WHERE tenant_id = ? AND user_id = ?")
            .bind(tenant_id)
            .bind(user_id)
            .fetch_all(&state.db)
            .await
            .map_err(db_err)?;
    Ok(rows
        .iter()
        .map(|r| {
            (
                r.try_get::<String, _>("tag_key").unwrap_or_default(),
                r.try_get::<String, _>("tag_value").unwrap_or_default(),
            )
        })
        .collect())
}

/// 加载资源标签。
async fn load_resource_tags(
    state: &AppState,
    tenant_id: i64,
    resource_type: &str,
    resource_id: &str,
) -> ApiResult<BTreeMap<String, String>> {
    let rows = sqlx::query(
        "SELECT tag_key, tag_value FROM sta_resource_tag \
         WHERE tenant_id = ? AND resource_type = ? AND resource_id = ?",
    )
    .bind(tenant_id)
    .bind(resource_type)
    .bind(resource_id)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    Ok(rows
        .iter()
        .map(|r| {
            (
                r.try_get::<String, _>("tag_key").unwrap_or_default(),
                r.try_get::<String, _>("tag_value").unwrap_or_default(),
            )
        })
        .collect())
}

/// ABAC 判定请求参数。
#[derive(Debug, Clone)]
pub struct AbacCheck {
    pub tenant_id: i64,
    pub user_id: i64,
    pub roles: Vec<String>,
    pub permissions: Vec<String>,
    pub action: String,
    /// 资源名义标识，如 `document:1001`；冒号前为 resourceType。
    pub resource_name: String,
    pub source_ip: Option<String>,
    pub current_time: Option<String>,
}

/// 执行 ABAC 判定。
///
/// 返回 `Decision::NotApplicable` 表示无适用策略，调用方应回退到 RBAC 结论。
pub async fn check(state: &AppState, input: AbacCheck) -> ApiResult<Decision> {
    let policies = load_policies(state, input.tenant_id).await?;
    if policies.is_empty() {
        // 边界只限制不授予：无 Allow 策略时边界不能放权，直接 NotApplicable。
        return Ok(Decision::NotApplicable);
    }
    let boundaries = load_boundaries(state, input.tenant_id).await?;

    let (resource_type, resource_id) = match input.resource_name.split_once(':') {
        Some((t, id)) => (t.to_owned(), id.to_owned()),
        None => (input.resource_name.clone(), String::new()),
    };

    let principal_tags = load_principal_tags(state, input.tenant_id, input.user_id).await?;
    let resource_tags = load_resource_tags(state, input.tenant_id, &resource_type, &resource_id).await?;

    let ctx = AbacContext {
        principal: Principal {
            user_id: Some(input.user_id),
            tenant_id: Some(input.tenant_id),
            roles: input.roles,
            permissions: input.permissions,
            tags: principal_tags,
        },
        resource: Resource {
            resource_type: Some(resource_type),
            resource_id: Some(resource_id),
            tenant_id: Some(input.tenant_id),
            tags: resource_tags,
        },
        environment: Environment {
            source_ip: input.source_ip,
            current_time: input.current_time,
            method: None,
            path: None,
        },
        action: input.action,
        resource_name: input.resource_name,
    };

    Ok(evaluate_with_boundary(&policies, &boundaries, &ctx))
}

/// 生成策略判定轨迹（调试接口用）。
#[allow(dead_code)]
pub fn explain_policies(policies: &[AbacPolicy], ctx: &AbacContext) -> Vec<Value> {
    explain(policies, ctx)
        .into_iter()
        .map(|e| serde_json::to_value(e).unwrap_or(Value::Null))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_decision_is_deny_over_allow() {
        let allow = AbacPolicy {
            policy_id: "allow".into(),
            tenant_id: 1,
            effect: Effect::Allow,
            actions: vec!["*".into()],
            resources: vec!["*".into()],
            principals: vec![],
            conditions: vec![],
            enabled: true,
            priority: 0,
        };
        let deny = AbacPolicy {
            policy_id: "deny".into(),
            effect: Effect::Deny,
            ..allow.clone()
        };
        let ctx = AbacContext {
            principal: Principal {
                tenant_id: Some(1),
                ..Default::default()
            },
            action: "document:download".into(),
            resource_name: "document:1".into(),
            ..Default::default()
        };
        assert_eq!(
            tenant_audit_common::abac::evaluate(&[allow, deny], &ctx),
            Decision::Deny
        );
    }
}
