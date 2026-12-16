//! 组织层级与治理 API（ADR-ORG-001）。
//!
//! - `GET|POST /org/{organization_id}/nodes` — 组织树节点（含环检测）
//! - `POST /org/account-factory/{template_id}/create` — 账号工厂
//! - `POST /org/delegation/check` — 委派管理员判定
//!
//! 树操作与委派判定调用 `tenant_audit_common::org` 纯函数引擎；本模块负责 DB 适配。

use crate::state::AppState;
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::Row;
use std::collections::BTreeMap;
use tenant_audit_common::org::{
    AccountCreateParams, AccountFactoryTemplate, CycleCheck, Delegation, OrgNode, OrgNodeType,
    PlannedAccount, TreeIndex, build_index, detect_cycle, expand_account, is_delegated, materialize_path,
};
use tenant_audit_common::{ApiEnvelope, ApiError, ApiResult, codes};

fn db_err(e: impl std::fmt::Display) -> ApiError {
    ApiError::hidden(codes::SYSTEM_ERROR, StatusCode::INTERNAL_SERVER_ERROR, e)
}

/// SQL 行 → OrgNode 适配。
fn row_to_node(r: &sqlx::mysql::MySqlRow) -> OrgNode {
    let node_type = match r.try_get::<String, _>("node_type").unwrap_or_default().as_str() {
        "ROOT" => OrgNodeType::Root,
        "ACCOUNT" => OrgNodeType::Account,
        _ => OrgNodeType::Ou,
    };
    OrgNode {
        org_id: r.try_get::<i64, _>("org_id").unwrap_or_default().to_string(),
        organization_id: r
            .try_get::<i64, _>("organization_id")
            .unwrap_or_default()
            .to_string(),
        parent_org_id: r
            .try_get::<Option<i64>, _>("parent_org_id")
            .ok()
            .flatten()
            .map(|v| v.to_string()),
        node_type,
        name: r.try_get("name").unwrap_or_default(),
        path: r.try_get("path").unwrap_or_default(),
        depth: r.try_get("depth").unwrap_or_default(),
    }
}

/// 加载组织树索引。
async fn load_tree(state: &AppState, organization_id: i64) -> ApiResult<TreeIndex> {
    let rows = sqlx::query(
        "SELECT org_id, organization_id, parent_org_id, node_type, name, path, depth \
         FROM sta_org_node WHERE organization_id = ? AND status = 'ACTIVE'",
    )
    .bind(organization_id)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    Ok(build_index(&rows.iter().map(row_to_node).collect::<Vec<_>>()))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateOrgNodeRequest {
    pub org_id: i64,
    pub parent_org_id: Option<i64>,
    pub node_type: String,
    pub name: String,
}

fn parse_node_type(s: &str) -> ApiResult<OrgNodeType> {
    match s.to_ascii_uppercase().as_str() {
        "ROOT" => Ok(OrgNodeType::Root),
        "OU" => Ok(OrgNodeType::Ou),
        "ACCOUNT" => Ok(OrgNodeType::Account),
        _ => Err(ApiError::bad_request("nodeType 仅允许 ROOT / OU / ACCOUNT")),
    }
}

fn node_type_str(t: OrgNodeType) -> &'static str {
    match t {
        OrgNodeType::Root => "ROOT",
        OrgNodeType::Ou => "OU",
        OrgNodeType::Account => "ACCOUNT",
    }
}

/// 列出组织树节点。
pub async fn list_org_nodes(
    State(state): State<AppState>,
    Path(organization_id): Path<i64>,
) -> ApiResult<ApiEnvelope<Value>> {
    let index = load_tree(&state, organization_id).await?;
    let mut items: Vec<Value> = index
        .nodes
        .values()
        .map(|n| {
            json!({
                "orgId": n.org_id,
                "organizationId": n.organization_id,
                "parentOrgId": n.parent_org_id,
                "nodeType": node_type_str(n.node_type),
                "name": n.name,
                "path": n.path,
                "depth": n.depth,
            })
        })
        .collect();
    items.sort_by(|a, b| {
        a["path"]
            .as_str()
            .unwrap_or("")
            .cmp(b["path"].as_str().unwrap_or(""))
    });
    Ok(ApiEnvelope::success(
        json!({ "items": items, "size": items.len() }),
    ))
}

/// 创建组织节点（含环检测 / 断链 / 跨组织校验）。
pub async fn create_org_node(
    State(state): State<AppState>,
    Path(organization_id): Path<i64>,
    Json(req): Json<CreateOrgNodeRequest>,
) -> ApiResult<ApiEnvelope<Value>> {
    let node_type = parse_node_type(&req.node_type)?;
    if req.name.trim().is_empty() {
        return Err(ApiError::bad_request("name 不能为空"));
    }

    // 构造候选节点集，用纯函数校验环路与引用完整性。
    let tree = load_tree(&state, organization_id).await?;
    let mut nodes: Vec<OrgNode> = tree.nodes.values().cloned().collect();
    nodes.push(OrgNode {
        org_id: req.org_id.to_string(),
        organization_id: organization_id.to_string(),
        parent_org_id: req.parent_org_id.map(|v| v.to_string()),
        node_type,
        name: req.name.clone(),
        path: String::new(),
        depth: 0,
    });
    let idx = build_index(&nodes);
    match detect_cycle(&idx) {
        CycleCheck::Acyclic => {}
        other => {
            return Err(ApiError::new(
                "ORG_INVALID_TREE",
                format!("组织树校验失败: {:?}", other),
                StatusCode::CONFLICT,
            ));
        }
    }
    let (path, depth) = materialize_path(&idx, &req.org_id.to_string()).unwrap_or_default();

    sqlx::query(
        "INSERT INTO sta_org_node (org_id, organization_id, parent_org_id, node_type, name, path, depth) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(req.org_id)
    .bind(organization_id)
    .bind(req.parent_org_id)
    .bind(req.node_type.to_ascii_uppercase())
    .bind(&req.name)
    .bind(&path)
    .bind(depth)
    .execute(&state.db)
    .await
    .map_err(|e| {
        if let sqlx::Error::Database(db) = &e {
            if db.is_unique_violation() {
                return ApiError::new("ORG_NODE_DUPLICATED", "组织节点 ID 已存在", StatusCode::CONFLICT);
            }
        }
        db_err(e)
    })?;

    Ok(ApiEnvelope::success(json!({
        "orgId": req.org_id, "path": path, "depth": depth
    })))
}

// ---------------------------------------------------------------- 账号工厂

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateAccountRequest {
    pub account_code_suffix: String,
    pub account_name: String,
    pub org_id: i64,
    pub parent_tenant_id: Option<i64>,
    #[serde(default)]
    pub tags_override: BTreeMap<String, String>,
}

/// 从模板创建一个组织账号（幂等键 template:code）。
pub async fn create_account_from_template(
    State(state): State<AppState>,
    Path(template_id): Path<String>,
    Json(req): Json<CreateAccountRequest>,
) -> ApiResult<ApiEnvelope<Value>> {
    let tpl_row = sqlx::query(
        "SELECT template_id, account_code_prefix, default_roles, default_boundary_id, default_tags, account_type \
         FROM sta_account_factory_template WHERE template_id = ? AND status = 'ACTIVE'",
    )
    .bind(&template_id)
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?
    .ok_or_else(|| ApiError::not_found("账号工厂模板不存在或已停用"))?;

    let to_strings = |v: Option<Value>| -> Vec<String> {
        v.and_then(|x| x.as_array().cloned())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|x| x.as_str().map(str::to_owned))
            .collect()
    };
    let default_tags: BTreeMap<String, String> = tpl_row
        .try_get::<Option<Value>, _>("default_tags")
        .ok()
        .flatten()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    let template = AccountFactoryTemplate {
        template_id: tpl_row.try_get("template_id").unwrap_or_default(),
        account_code_prefix: tpl_row.try_get("account_code_prefix").unwrap_or_default(),
        default_roles: to_strings(tpl_row.try_get("default_roles").ok()),
        default_boundary_id: tpl_row.try_get("default_boundary_id").ok().flatten(),
        default_tags,
        account_type: tpl_row
            .try_get("account_type")
            .unwrap_or_else(|_| "ENTERPRISE".into()),
    };
    let params = AccountCreateParams {
        account_code_suffix: req.account_code_suffix,
        account_name: req.account_name,
        org_id: req.org_id.to_string(),
        parent_tenant_id: req.parent_tenant_id,
        tags_override: req.tags_override,
    };
    let planned: PlannedAccount = expand_account(&template, &params)
        .map_err(|e| ApiError::bad_request(format!("账号展开失败: {}", e)))?;

    // 幂等：以 idempotency_key 作为 tenant_code 保证唯一。
    let result = sqlx::query(
        "INSERT IGNORE INTO sta_tenant (tenant_code, tenant_name, tenant_type, org_id, parent_tenant_id) \
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(&planned.account_code)
    .bind(&planned.account_name)
    .bind(&planned.account_type)
    .bind(req.org_id)
    .bind(req.parent_tenant_id)
    .execute(&state.db)
    .await
    .map_err(db_err)?;

    let created = result.rows_affected() > 0;
    Ok(ApiEnvelope::success(json!({
        "accountCode": planned.account_code,
        "idempotencyKey": planned.idempotency_key,
        "roles": planned.roles,
        "boundaryId": planned.boundary_id,
        "created": created,
    })))
}

// ---------------------------------------------------------------- 委派判定

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DelegationCheckRequest {
    pub organization_id: i64,
    pub user_id: i64,
    pub action: String,
    pub target_org_id: i64,
}

/// 委派管理员判定。
pub async fn check_delegation(
    State(state): State<AppState>,
    Json(req): Json<DelegationCheckRequest>,
) -> ApiResult<ApiEnvelope<Value>> {
    let rows = sqlx::query(
        "SELECT delegation_id, delegator_org_id, delegatee_user_id, scope_org_id, actions \
         FROM sta_org_delegation WHERE status = 'ACTIVE' AND delegatee_user_id = ?",
    )
    .bind(req.user_id)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    let delegations: Vec<Delegation> = rows
        .iter()
        .map(|r| Delegation {
            delegation_id: r.try_get("delegation_id").unwrap_or_default(),
            delegator_org_id: r
                .try_get::<i64, _>("delegator_org_id")
                .unwrap_or_default()
                .to_string(),
            delegatee_user_id: r.try_get("delegatee_user_id").unwrap_or_default(),
            scope_org_id: r
                .try_get::<i64, _>("scope_org_id")
                .unwrap_or_default()
                .to_string(),
            actions: r
                .try_get::<Option<Value>, _>("actions")
                .ok()
                .flatten()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default(),
            enabled: true,
        })
        .collect();
    let tree = load_tree(&state, req.organization_id).await?;
    let granted = is_delegated(
        &delegations,
        &tree,
        req.user_id,
        &req.action,
        &req.target_org_id.to_string(),
    );
    Ok(ApiEnvelope::success(json!({
        "granted": granted,
        "userId": req.user_id,
        "action": req.action,
        "targetOrgId": req.target_org_id,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_node_type_valid_and_invalid() {
        assert_eq!(parse_node_type("root").unwrap(), OrgNodeType::Root);
        assert_eq!(parse_node_type("OU").unwrap(), OrgNodeType::Ou);
        assert!(parse_node_type("WEIRD").is_err());
    }

    #[test]
    fn node_type_str_roundtrips() {
        assert_eq!(node_type_str(OrgNodeType::Root), "ROOT");
        assert_eq!(node_type_str(OrgNodeType::Account), "ACCOUNT");
    }
}
