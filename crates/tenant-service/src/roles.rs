//! P0-6：租户内角色 CRUD、角色-权限绑定、成员-角色绑定、权限矩阵导出。
//!
//! 设计红线：
//! - 所有写操作以事务完成，且 tenant_id 恒来自路径，不采信请求体身份声明。
//! - 系统内置角色（is_system=1）禁止删除与改权限，避免产生无管理员孤儿租户。
//! - 权限码必须存在于 sta_permission 字典；未知权限码直接 400。
//! - 所有跨租户 ID 一律 404（不泄露他租户资源是否存在）。
//! - 路由由 api.rs 统一挂载，本模块只提供 handler。

use crate::state::AppState;
use axum::{
    Json,
    extract::{Path, Query, State},
};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use tenant_audit_common::{ApiEnvelope, ApiError, ApiResult, codes};

// ---------------------------------------------------------------- DTO

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateRoleRequest {
    pub role_code: String,
    pub role_name: String,
    #[serde(default)]
    pub permission_codes: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateRoleRequest {
    #[serde(default)]
    pub role_name: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BindPermissionsRequest {
    pub permission_codes: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BindRoleRequest {
    pub role_code: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RoleVo {
    pub role_id: String,
    pub tenant_id: i64,
    pub role_code: String,
    pub role_name: String,
    pub is_system: bool,
    pub status: String,
    pub permissions: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MatrixQuery {
    #[serde(default)]
    pub format: Option<String>,
}

fn db_err(e: impl std::fmt::Display) -> ApiError {
    ApiError::hidden(
        codes::SYSTEM_ERROR,
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        e,
    )
}

fn validate_role_code(v: &str) -> ApiResult<()> {
    let t = v.trim();
    if t.is_empty() || t.len() > 64 {
        return Err(ApiError::bad_request("roleCode 长度非法"));
    }
    if !t
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(ApiError::bad_request(
            "roleCode 只能包含字母、数字、下划线和连字符",
        ));
    }
    Ok(())
}

async fn resolve_permission_ids(
    state: &AppState,
    exec: &mut sqlx::Transaction<'_, sqlx::MySql>,
    permission_codes: &[String],
) -> ApiResult<Vec<i64>> {
    let _ = state;
    let mut out = Vec::with_capacity(permission_codes.len());
    for code in permission_codes {
        let row: Option<(i64,)> = sqlx::query_as("SELECT id FROM sta_permission WHERE permission_code = ?")
            .bind(code)
            .fetch_optional(&mut **exec)
            .await
            .map_err(db_err)?;
        out.push(
            row.ok_or_else(|| ApiError::bad_request(format!("权限码不存在于字典: {}", code)))?
                .0,
        );
    }
    Ok(out)
}

async fn role_permissions(state: &AppState, tenant_id: i64, role_id: i64) -> ApiResult<Vec<String>> {
    let rows = sqlx::query(
        "SELECT p.permission_code FROM sta_role_permission rp \
         JOIN sta_permission p ON p.id = rp.permission_id \
         WHERE rp.tenant_id = ? AND rp.role_id = ? ORDER BY p.permission_code",
    )
    .bind(tenant_id)
    .bind(role_id)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    Ok(rows
        .iter()
        .map(|r| r.try_get::<String, _>("permission_code").unwrap_or_default())
        .collect())
}

fn row_to_role_vo(row: &sqlx::mysql::MySqlRow) -> RoleVo {
    RoleVo {
        role_id: row.try_get::<i64, _>("id").unwrap_or_default().to_string(),
        tenant_id: row.try_get("tenant_id").unwrap_or_default(),
        role_code: row.try_get("role_code").unwrap_or_default(),
        role_name: row.try_get("role_name").unwrap_or_default(),
        is_system: row.try_get::<i8, _>("is_system").unwrap_or_default() != 0,
        status: row.try_get("status").unwrap_or_default(),
        permissions: Vec::new(),
    }
}

// ---------------------------------------------------------------- Handler

pub async fn list_roles(
    State(state): State<AppState>,
    Path(tenant_id): Path<i64>,
) -> ApiResult<ApiEnvelope<Vec<RoleVo>>> {
    let rows = sqlx::query(
        "SELECT id, tenant_id, role_code, role_name, is_system, status \
         FROM sta_role WHERE tenant_id = ? ORDER BY is_system DESC, id",
    )
    .bind(tenant_id)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    let mut items = Vec::with_capacity(rows.len());
    for row in &rows {
        let mut vo = row_to_role_vo(row);
        vo.permissions = role_permissions(&state, tenant_id, vo.role_id.parse().unwrap_or(0)).await?;
        items.push(vo);
    }
    Ok(ApiEnvelope::success(items))
}

pub async fn create_role(
    State(state): State<AppState>,
    Path(tenant_id): Path<i64>,
    Json(req): Json<CreateRoleRequest>,
) -> ApiResult<ApiEnvelope<RoleVo>> {
    validate_role_code(&req.role_code)?;
    if req.role_name.trim().is_empty() || req.role_name.len() > 128 {
        return Err(ApiError::bad_request("roleName 长度非法"));
    }
    let mut tx = state.db.begin().await.map_err(db_err)?;
    let result =
        sqlx::query("INSERT INTO sta_role (tenant_id, role_code, role_name, is_system) VALUES (?, ?, ?, 0)")
            .bind(tenant_id)
            .bind(req.role_code.trim())
            .bind(req.role_name.trim())
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                if let sqlx::Error::Database(db) = &e {
                    if db.is_unique_violation() {
                        return ApiError::new(
                            "ROLE_CODE_DUPLICATED",
                            "角色编码已存在",
                            axum::http::StatusCode::CONFLICT,
                        );
                    }
                }
                db_err(e)
            })?;
    let role_id = result.last_insert_id() as i64;
    let perms = resolve_permission_ids(&state, &mut tx, &req.permission_codes).await?;
    for pid in &perms {
        sqlx::query("INSERT INTO sta_role_permission (tenant_id, role_id, permission_id) VALUES (?, ?, ?)")
            .bind(tenant_id)
            .bind(role_id)
            .bind(pid)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
    }
    tx.commit().await.map_err(db_err)?;
    Ok(ApiEnvelope::success(RoleVo {
        role_id: role_id.to_string(),
        tenant_id,
        role_code: req.role_code.trim().to_owned(),
        role_name: req.role_name.trim().to_owned(),
        is_system: false,
        status: "ACTIVE".to_owned(),
        permissions: req.permission_codes,
    }))
}

pub async fn update_role(
    State(state): State<AppState>,
    Path((tenant_id, role_id)): Path<(i64, i64)>,
    Json(req): Json<UpdateRoleRequest>,
) -> ApiResult<ApiEnvelope<RoleVo>> {
    if let Some(s) = &req.status {
        if s != "ACTIVE" && s != "SUSPENDED" {
            return Err(ApiError::bad_request("非法角色状态"));
        }
    }
    let is_system: i8 = sqlx::query_scalar("SELECT is_system FROM sta_role WHERE id = ? AND tenant_id = ?")
        .bind(role_id)
        .bind(tenant_id)
        .fetch_optional(&state.db)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ApiError::not_found("角色不存在"))?;
    if is_system != 0 {
        return Err(ApiError::forbidden("系统内置角色禁止修改"));
    }
    sqlx::query("UPDATE sta_role SET role_name = COALESCE(?, role_name), status = COALESCE(?, status) WHERE id = ? AND tenant_id = ?")
        .bind(&req.role_name).bind(&req.status).bind(role_id).bind(tenant_id)
        .execute(&state.db).await.map_err(db_err)?;
    let row = sqlx::query("SELECT id, tenant_id, role_code, role_name, is_system, status FROM sta_role WHERE id = ? AND tenant_id = ?")
        .bind(role_id).bind(tenant_id).fetch_one(&state.db).await.map_err(db_err)?;
    let mut vo = row_to_role_vo(&row);
    vo.permissions = role_permissions(&state, tenant_id, role_id).await?;
    Ok(ApiEnvelope::success(vo))
}

pub async fn delete_role(
    State(state): State<AppState>,
    Path((tenant_id, role_id)): Path<(i64, i64)>,
) -> ApiResult<ApiEnvelope<serde_json::Value>> {
    let mut tx = state.db.begin().await.map_err(db_err)?;
    let is_system: i8 = sqlx::query_scalar("SELECT is_system FROM sta_role WHERE id = ? AND tenant_id = ?")
        .bind(role_id)
        .bind(tenant_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ApiError::not_found("角色不存在"))?;
    if is_system != 0 {
        return Err(ApiError::forbidden("系统内置角色禁止删除"));
    }
    sqlx::query("DELETE FROM sta_member_role WHERE tenant_id = ? AND role_id = ?")
        .bind(tenant_id)
        .bind(role_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    sqlx::query("DELETE FROM sta_role_permission WHERE tenant_id = ? AND role_id = ?")
        .bind(tenant_id)
        .bind(role_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    sqlx::query("DELETE FROM sta_role WHERE id = ? AND tenant_id = ?")
        .bind(role_id)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    Ok(ApiEnvelope::success(serde_json::json!({ "removed": true })))
}

pub async fn bind_permissions(
    State(state): State<AppState>,
    Path((tenant_id, role_id)): Path<(i64, i64)>,
    Json(req): Json<BindPermissionsRequest>,
) -> ApiResult<ApiEnvelope<RoleVo>> {
    let mut tx = state.db.begin().await.map_err(db_err)?;
    let is_system: i8 = sqlx::query_scalar("SELECT is_system FROM sta_role WHERE id = ? AND tenant_id = ?")
        .bind(role_id)
        .bind(tenant_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ApiError::not_found("角色不存在"))?;
    if is_system != 0 {
        return Err(ApiError::forbidden("系统内置角色权限由平台维护，禁止覆盖"));
    }
    let perms = resolve_permission_ids(&state, &mut tx, &req.permission_codes).await?;
    sqlx::query("DELETE FROM sta_role_permission WHERE tenant_id = ? AND role_id = ?")
        .bind(tenant_id)
        .bind(role_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    for pid in &perms {
        sqlx::query("INSERT INTO sta_role_permission (tenant_id, role_id, permission_id) VALUES (?, ?, ?)")
            .bind(tenant_id)
            .bind(role_id)
            .bind(pid)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
    }
    tx.commit().await.map_err(db_err)?;
    let mut vo = RoleVo {
        role_id: role_id.to_string(),
        tenant_id,
        role_code: String::new(),
        role_name: String::new(),
        is_system: false,
        status: "ACTIVE".to_owned(),
        permissions: Vec::new(),
    };
    vo.permissions = role_permissions(&state, tenant_id, role_id).await?;
    Ok(ApiEnvelope::success(vo))
}

pub async fn bind_member_role(
    State(state): State<AppState>,
    Path((tenant_id, user_id)): Path<(i64, i64)>,
    Json(req): Json<BindRoleRequest>,
) -> ApiResult<ApiEnvelope<serde_json::Value>> {
    let mut tx = state.db.begin().await.map_err(db_err)?;
    let member_id: i64 =
        sqlx::query_scalar("SELECT id FROM sta_tenant_member WHERE tenant_id = ? AND user_id = ?")
            .bind(tenant_id)
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            .ok_or_else(|| ApiError::not_found("租户成员不存在"))?;
    let role_id: i64 = sqlx::query_scalar(
        "SELECT id FROM sta_role WHERE tenant_id = ? AND role_code = ? AND status = 'ACTIVE'",
    )
    .bind(tenant_id)
    .bind(&req.role_code)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?
    .ok_or_else(|| ApiError::not_found("角色不存在"))?;
    sqlx::query("INSERT IGNORE INTO sta_member_role (tenant_id, member_id, role_id) VALUES (?, ?, ?)")
        .bind(tenant_id)
        .bind(member_id)
        .bind(role_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    Ok(ApiEnvelope::success(serde_json::json!({
        "tenantId": tenant_id, "userId": user_id, "roleCode": req.role_code, "bound": true
    })))
}

pub async fn list_permissions(
    State(state): State<AppState>,
    Path(tenant_id): Path<i64>,
) -> ApiResult<ApiEnvelope<Vec<serde_json::Value>>> {
    sqlx::query_scalar::<_, i32>("SELECT 1 FROM sta_tenant WHERE id = ?")
        .bind(tenant_id)
        .fetch_optional(&state.db)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ApiError::not_found("租户不存在"))?;
    let rows = sqlx::query("SELECT id, permission_code, permission_name, resource_type, action FROM sta_permission ORDER BY permission_code")
        .fetch_all(&state.db).await.map_err(db_err)?;
    let items: Vec<serde_json::Value> = rows
        .iter()
        .map(|r| {
            serde_json::json!({
                "permissionId": r.try_get::<i64, _>("id").unwrap_or_default().to_string(),
                "permissionCode": r.try_get::<String, _>("permission_code").unwrap_or_default(),
                "permissionName": r.try_get::<String, _>("permission_name").unwrap_or_default(),
                "resourceType": r.try_get::<String, _>("resource_type").unwrap_or_default(),
                "action": r.try_get::<String, _>("action").unwrap_or_default(),
            })
        })
        .collect();
    Ok(ApiEnvelope::success(items))
}

/// GET /api/v1/tenants/{tenant_id}/permissions/matrix?format=csv
/// 一次查询取出成员、角色、授权并集，避免 N+1。单元格 Y/N。
pub async fn export_matrix(
    State(state): State<AppState>,
    Path(tenant_id): Path<i64>,
    Query(q): Query<MatrixQuery>,
) -> ApiResult<ApiEnvelope<serde_json::Value>> {
    if q.format.as_deref().unwrap_or("csv") != "csv" {
        return Err(ApiError::bad_request("仅支持 format=csv"));
    }
    sqlx::query_scalar::<_, i32>("SELECT 1 FROM sta_tenant WHERE id = ?")
        .bind(tenant_id)
        .fetch_optional(&state.db)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ApiError::not_found("租户不存在"))?;

    let perms: Vec<String> =
        sqlx::query_scalar("SELECT permission_code FROM sta_permission ORDER BY permission_code")
            .fetch_all(&state.db)
            .await
            .map_err(db_err)?;

    // 成员 -> 该成员所有角色的并集权限
    let rows = sqlx::query(
        "SELECT m.user_id, GROUP_CONCAT(DISTINCT r.role_code ORDER BY r.role_code SEPARATOR '|') AS roles, \
         GROUP_CONCAT(DISTINCT p.permission_code ORDER BY p.permission_code SEPARATOR '|') AS perms \
         FROM sta_tenant_member m \
         LEFT JOIN sta_member_role mr ON mr.tenant_id = m.tenant_id AND mr.member_id = m.id \
         LEFT JOIN sta_role r ON r.id = mr.role_id AND r.tenant_id = m.tenant_id \
         LEFT JOIN sta_role_permission rp ON rp.tenant_id = m.tenant_id AND rp.role_id = r.id \
         LEFT JOIN sta_permission p ON p.id = rp.permission_id \
         WHERE m.tenant_id = ? AND m.member_status = 'ACTIVE' \
         GROUP BY m.user_id ORDER BY m.user_id",
    )
    .bind(tenant_id)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;

    let mut csv = String::new();
    csv.push_str("userId,roles");
    for code in &perms {
        csv.push(',');
        csv.push_str(code);
    }
    csv.push('\n');
    for row in &rows {
        let user_id: i64 = row.try_get("user_id").unwrap_or_default();
        let roles: String = row
            .try_get::<Option<String>, _>("roles")
            .ok()
            .flatten()
            .unwrap_or_default();
        let granted: String = row
            .try_get::<Option<String>, _>("perms")
            .ok()
            .flatten()
            .unwrap_or_default();
        let set: std::collections::HashSet<&str> = granted.split('|').filter(|s| !s.is_empty()).collect();
        csv.push_str(&user_id.to_string());
        csv.push(',');
        csv.push_str(&roles);
        for code in &perms {
            csv.push(',');
            csv.push_str(if set.contains(code.as_str()) { "Y" } else { "N" });
        }
        csv.push('\n');
    }
    Ok(ApiEnvelope::success(serde_json::json!({
        "tenantId": tenant_id, "format": "csv",
        "filename": format!("permission-matrix-tenant-{}.csv", tenant_id),
        "content": csv,
    })))
}

#[cfg(test)]
mod tests {
    use super::validate_role_code;

    #[test]
    fn role_code_rejects_invalid_chars() {
        assert!(validate_role_code("ROLE_OK-1").is_ok());
        assert!(validate_role_code("").is_err());
        assert!(validate_role_code("bad code").is_err());
        assert!(validate_role_code("super.long.").is_err());
        assert!(validate_role_code(&"a".repeat(65)).is_err());
    }
}
