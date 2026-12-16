//! Tenant Service HTTP API（需求文档 §7.1）。
//!
//! 所有 `/internal/v1` 接口经过 auth_middleware（服务认证 + JWT 校验），
//! 且租户/成员/权限判定全部在服务端完成，不接受客户端提交的身份头或权限声明。

use crate::auth::{AuthPrincipal, auth_middleware};
use crate::state::AppState;
use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    middleware,
    routing::{get, post},
};
use chrono::{NaiveDateTime, SecondsFormat};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use tenant_audit_common::{
    ApiEnvelope, ApiError, ApiResult, TenantContext, codes, request_context_middleware,
};

// ---------------------------------------------------------------- DTO

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateTenantRequest {
    pub tenant_code: String,
    pub tenant_name: String,
    #[serde(default)]
    pub tenant_type: Option<String>,
    #[serde(default)]
    pub plan_code: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateTenantRequest {
    #[serde(default)]
    pub tenant_name: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub plan_code: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddMemberRequest {
    pub user_id: i64,
    #[serde(default)]
    pub role_codes: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateDepartmentRequest {
    pub department_code: String,
    pub department_name: String,
    #[serde(default)]
    pub parent_id: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TenantContextRequest {
    pub tenant_id: i64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionCheckQuery {
    pub tenant_id: i64,
    pub permission: String,
}

#[derive(Debug, Serialize)]
pub struct TenantVo {
    #[serde(rename = "tenantId")]
    pub tenant_id: String,
    pub tenant_code: String,
    pub tenant_name: String,
    pub tenant_type: String,
    pub status: String,
    pub plan_code: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Serialize)]
pub struct MemberVo {
    #[serde(rename = "memberId")]
    pub member_id: String,
    #[serde(rename = "userId")]
    pub user_id: String,
    pub member_status: String,
    pub joined_at: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DepartmentVo {
    #[serde(rename = "departmentId")]
    pub department_id: String,
    pub department_code: String,
    pub department_name: String,
    pub parent_id: Option<String>,
    pub status: String,
}

#[derive(Debug, Serialize)]
pub struct PermissionCheckVo {
    pub allowed: bool,
    pub permission: String,
    #[serde(rename = "tenantId")]
    pub tenant_id: String,
}

/// 企业契约（contracts/API-CONTRACT.md v1.1）的列表包装：
/// 所有列表端点统一返回 { items, size, limit }，字段名一律 camelCase。
/// Java TenantClient 只调用 tenant-context / check / permissions-me / revision，
/// 不消费列表响应，因此对齐列表形状不会影响任何服务间调用。
#[derive(Debug, Serialize)]
pub struct QueryResult<T> {
    pub items: Vec<T>,
    pub size: usize,
    pub limit: usize,
}

impl<T> QueryResult<T> {
    fn of(items: Vec<T>, limit: usize) -> Self {
        let size = items.len();
        Self { items, size, limit }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TenantListItem {
    pub id: i64,
    pub tenant_code: String,
    pub tenant_name: String,
    pub status: String,
    pub created_at: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemberListItem {
    pub tenant_id: i64,
    pub user_id: String,
    pub member_status: String,
    pub joined_at: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DepartmentListItem {
    pub id: String,
    pub tenant_id: i64,
    pub parent_id: Option<String>,
    pub department_code: String,
    pub department_name: String,
    pub status: String,
}

fn fmt_dt(v: NaiveDateTime) -> String {
    v.and_utc().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn validate_code(value: &str, field: &str) -> ApiResult<()> {
    let v = value.trim();
    if v.is_empty() || v.len() > 64 {
        return Err(ApiError::bad_request(format!("{} 长度非法", field)));
    }
    if !v
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(ApiError::bad_request(format!(
            "{} 只能包含字母、数字、下划线和连字符",
            field
        )));
    }
    Ok(())
}

fn unique_violation(e: &sqlx::Error, code: &'static str, message: &str) -> ApiError {
    if let sqlx::Error::Database(db) = e {
        if db.is_unique_violation() {
            return ApiError::new(code, message, axum::http::StatusCode::CONFLICT);
        }
    }
    ApiError::hidden(
        codes::SYSTEM_ERROR,
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        e,
    )
}

// ---------------------------------------------------------------- 公共

async fn health() -> &'static str {
    "tenant-service OK"
}

async fn ready(State(state): State<AppState>) -> ApiResult<ApiEnvelope<serde_json::Value>> {
    sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(&state.db)
        .await
        .map_err(|e| {
            ApiError::hidden(
                codes::SYSTEM_ERROR,
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                e,
            )
        })?;
    Ok(ApiEnvelope::success(serde_json::json!({ "ready": true })))
}

// ---------------------------------------------------------------- 租户

/// 创建租户，并把创建者初始化为 TENANT_OWNER（绑定全部平台权限字典）。
/// 整段在同一事务内完成，避免创建出没有管理员的孤儿租户。
async fn create_tenant(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Json(req): Json<CreateTenantRequest>,
) -> ApiResult<ApiEnvelope<TenantVo>> {
    validate_code(&req.tenant_code, "tenant_code")?;
    if req.tenant_name.trim().is_empty() || req.tenant_name.len() > 128 {
        return Err(ApiError::bad_request("tenant_name 长度非法"));
    }

    let mut tx = state.db.begin().await.map_err(|e| {
        ApiError::hidden(
            codes::SYSTEM_ERROR,
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            e,
        )
    })?;

    let tenant_type = req.tenant_type.unwrap_or_else(|| "ENTERPRISE".to_owned());
    let result = sqlx::query(
        "INSERT INTO sta_tenant (tenant_code, tenant_name, tenant_type, plan_code) VALUES (?, ?, ?, ?)",
    )
    .bind(&req.tenant_code)
    .bind(&req.tenant_name)
    .bind(&tenant_type)
    .bind(&req.plan_code)
    .execute(&mut *tx)
    .await
    .map_err(|e| unique_violation(&e, codes::TENANT_CODE_DUPLICATED, "租户编码已存在"))?;
    let tenant_id = result.last_insert_id() as i64;

    let member = sqlx::query(
        "INSERT INTO sta_tenant_member (tenant_id, user_id, member_status, joined_at) VALUES (?, ?, 'ACTIVE', NOW(3))",
    )
    .bind(tenant_id)
    .bind(principal.user_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| ApiError::hidden(codes::SYSTEM_ERROR, axum::http::StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let member_id = member.last_insert_id() as i64;

    let role = sqlx::query(
        "INSERT INTO sta_role (tenant_id, role_code, role_name, is_system) VALUES (?, 'TENANT_OWNER', '租户所有者', 1)",
    )
    .bind(tenant_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| ApiError::hidden(codes::SYSTEM_ERROR, axum::http::StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let role_id = role.last_insert_id() as i64;

    sqlx::query(
        "INSERT INTO sta_role_permission (tenant_id, role_id, permission_id) \
         SELECT ?, ?, id FROM sta_permission",
    )
    .bind(tenant_id)
    .bind(role_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        ApiError::hidden(
            codes::SYSTEM_ERROR,
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            e,
        )
    })?;

    sqlx::query("INSERT INTO sta_member_role (tenant_id, member_id, role_id) VALUES (?, ?, ?)")
        .bind(tenant_id)
        .bind(member_id)
        .bind(role_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            ApiError::hidden(
                codes::SYSTEM_ERROR,
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                e,
            )
        })?;

    tx.commit().await.map_err(|e| {
        ApiError::hidden(
            codes::SYSTEM_ERROR,
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            e,
        )
    })?;

    Ok(ApiEnvelope::success(TenantVo {
        tenant_id: tenant_id.to_string(),
        tenant_code: req.tenant_code,
        tenant_name: req.tenant_name,
        tenant_type,
        status: "ACTIVE".to_owned(),
        plan_code: req.plan_code,
        created_at: tenant_audit_common::response::utc_now(),
    }))
}

/// 租户列表（企业契约 GET /api/v1/tenants）。
/// 此前 /api/v1/tenants 只注册了 POST(create)，前端 TenantsPage 的 listTenants()
/// 必然 405；这里补齐列表读取，并直接返回契约要求的 QueryResult + camelCase。
async fn list_tenants(State(state): State<AppState>) -> ApiResult<ApiEnvelope<QueryResult<TenantListItem>>> {
    const LIMIT: usize = 200;
    let rows = sqlx::query(
        "SELECT id, tenant_code, tenant_name, status, created_at \
         FROM sta_tenant ORDER BY id LIMIT 200",
    )
    .fetch_all(&state.db)
    .await
    .map_err(|e| {
        ApiError::hidden(
            codes::SYSTEM_ERROR,
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            e,
        )
    })?;
    let items = rows
        .iter()
        .map(|r| TenantListItem {
            id: r.try_get::<i64, _>("id").unwrap_or_default(),
            tenant_code: r.try_get("tenant_code").unwrap_or_default(),
            tenant_name: r.try_get("tenant_name").unwrap_or_default(),
            status: r.try_get("status").unwrap_or_default(),
            created_at: r
                .try_get::<NaiveDateTime, _>("created_at")
                .map(fmt_dt)
                .unwrap_or_default(),
        })
        .collect();
    Ok(ApiEnvelope::success(QueryResult::of(items, LIMIT)))
}

async fn get_tenant(
    State(state): State<AppState>,
    Path(tenant_id): Path<i64>,
) -> ApiResult<ApiEnvelope<TenantVo>> {
    let row = sqlx::query(
        "SELECT id, tenant_code, tenant_name, tenant_type, status, plan_code, created_at \
         FROM sta_tenant WHERE id = ?",
    )
    .bind(tenant_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| {
        ApiError::hidden(
            codes::SYSTEM_ERROR,
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            e,
        )
    })?
    .ok_or_else(|| {
        ApiError::new(
            codes::TENANT_NOT_FOUND,
            "租户不存在",
            axum::http::StatusCode::NOT_FOUND,
        )
    })?;

    Ok(ApiEnvelope::success(TenantVo {
        tenant_id: row.try_get::<i64, _>("id").unwrap_or_default().to_string(),
        tenant_code: row.try_get("tenant_code").unwrap_or_default(),
        tenant_name: row.try_get("tenant_name").unwrap_or_default(),
        tenant_type: row.try_get("tenant_type").unwrap_or_default(),
        status: row.try_get("status").unwrap_or_default(),
        plan_code: row.try_get("plan_code").ok().flatten(),
        created_at: row
            .try_get::<NaiveDateTime, _>("created_at")
            .map(fmt_dt)
            .unwrap_or_default(),
    }))
}

async fn update_tenant(
    State(state): State<AppState>,
    Path(tenant_id): Path<i64>,
    Json(req): Json<UpdateTenantRequest>,
) -> ApiResult<ApiEnvelope<TenantVo>> {
    if let Some(s) = &req.status {
        if !["ACTIVE", "SUSPENDED", "EXPIRED", "DELETED"].contains(&s.as_str()) {
            return Err(ApiError::bad_request("非法租户状态"));
        }
    }
    sqlx::query(
        "UPDATE sta_tenant SET tenant_name = COALESCE(?, tenant_name), \
         status = COALESCE(?, status), plan_code = COALESCE(?, plan_code) WHERE id = ?",
    )
    .bind(&req.tenant_name)
    .bind(&req.status)
    .bind(&req.plan_code)
    .bind(tenant_id)
    .execute(&state.db)
    .await
    .map_err(|e| {
        ApiError::hidden(
            codes::SYSTEM_ERROR,
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            e,
        )
    })?;
    get_tenant(State(state), Path(tenant_id)).await
}

async fn set_tenant_status(
    State(state): State<AppState>,
    Path(tenant_id): Path<i64>,
    status: &str,
) -> ApiResult<ApiEnvelope<TenantVo>> {
    sqlx::query("UPDATE sta_tenant SET status = ? WHERE id = ?")
        .bind(status)
        .bind(tenant_id)
        .execute(&state.db)
        .await
        .map_err(|e| {
            ApiError::hidden(
                codes::SYSTEM_ERROR,
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                e,
            )
        })?;
    get_tenant(State(state), Path(tenant_id)).await
}

async fn suspend_tenant(
    State(state): State<AppState>,
    Path(tenant_id): Path<i64>,
) -> ApiResult<ApiEnvelope<TenantVo>> {
    set_tenant_status(State(state), Path(tenant_id), "SUSPENDED").await
}

async fn activate_tenant(
    State(state): State<AppState>,
    Path(tenant_id): Path<i64>,
) -> ApiResult<ApiEnvelope<TenantVo>> {
    set_tenant_status(State(state), Path(tenant_id), "ACTIVE").await
}

// ---------------------------------------------------------------- 成员

async fn list_members(
    State(state): State<AppState>,
    Path(tenant_id): Path<i64>,
) -> ApiResult<ApiEnvelope<QueryResult<MemberListItem>>> {
    let rows = sqlx::query(
        "SELECT id, user_id, member_status, joined_at FROM sta_tenant_member \
         WHERE tenant_id = ? ORDER BY id",
    )
    .bind(tenant_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| {
        ApiError::hidden(
            codes::SYSTEM_ERROR,
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            e,
        )
    })?;

    let items = rows
        .iter()
        .map(|r| MemberListItem {
            tenant_id,
            user_id: r.try_get::<i64, _>("user_id").unwrap_or_default().to_string(),
            member_status: r.try_get("member_status").unwrap_or_default(),
            joined_at: r
                .try_get::<Option<NaiveDateTime>, _>("joined_at")
                .ok()
                .flatten()
                .map(fmt_dt),
        })
        .collect();
    Ok(ApiEnvelope::success(QueryResult::of(items, 200)))
}

async fn add_member(
    State(state): State<AppState>,
    Path(tenant_id): Path<i64>,
    Json(req): Json<AddMemberRequest>,
) -> ApiResult<ApiEnvelope<MemberVo>> {
    let mut tx = state.db.begin().await.map_err(|e| {
        ApiError::hidden(
            codes::SYSTEM_ERROR,
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            e,
        )
    })?;

    let result = sqlx::query(
        "INSERT INTO sta_tenant_member (tenant_id, user_id, member_status, joined_at) VALUES (?, ?, 'ACTIVE', NOW(3))",
    )
    .bind(tenant_id)
    .bind(req.user_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| unique_violation(&e, codes::TENANT_MEMBER_NOT_FOUND, "该用户已是租户成员"))?;
    let member_id = result.last_insert_id() as i64;

    // 绑定角色时必须验证 role 属于同一租户（设计文档 §5.2）。
    for code in &req.role_codes {
        let role: Option<(i64,)> = sqlx::query_as(
            "SELECT id FROM sta_role WHERE tenant_id = ? AND role_code = ? AND status = 'ACTIVE'",
        )
        .bind(tenant_id)
        .bind(code)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| {
            ApiError::hidden(
                codes::SYSTEM_ERROR,
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                e,
            )
        })?;
        let role_id = role
            .ok_or_else(|| {
                ApiError::new(
                    codes::ROLE_NOT_FOUND,
                    format!("角色不存在: {}", code),
                    axum::http::StatusCode::NOT_FOUND,
                )
            })?
            .0;
        sqlx::query("INSERT INTO sta_member_role (tenant_id, member_id, role_id) VALUES (?, ?, ?)")
            .bind(tenant_id)
            .bind(member_id)
            .bind(role_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                ApiError::hidden(
                    codes::SYSTEM_ERROR,
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    e,
                )
            })?;
    }
    tx.commit().await.map_err(|e| {
        ApiError::hidden(
            codes::SYSTEM_ERROR,
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            e,
        )
    })?;

    Ok(ApiEnvelope::success(MemberVo {
        member_id: member_id.to_string(),
        user_id: req.user_id.to_string(),
        member_status: "ACTIVE".to_owned(),
        joined_at: None,
    }))
}

async fn remove_member(
    State(state): State<AppState>,
    Path((tenant_id, user_id)): Path<(i64, i64)>,
) -> ApiResult<ApiEnvelope<serde_json::Value>> {
    let mut tx = state.db.begin().await.map_err(|e| {
        ApiError::hidden(
            codes::SYSTEM_ERROR,
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            e,
        )
    })?;
    let member: Option<(i64,)> =
        sqlx::query_as("SELECT id FROM sta_tenant_member WHERE tenant_id = ? AND user_id = ?")
            .bind(tenant_id)
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| {
                ApiError::hidden(
                    codes::SYSTEM_ERROR,
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    e,
                )
            })?;
    let member_id = member
        .ok_or_else(|| {
            ApiError::new(
                codes::TENANT_MEMBER_NOT_FOUND,
                "成员不存在",
                axum::http::StatusCode::NOT_FOUND,
            )
        })?
        .0;
    sqlx::query("DELETE FROM sta_member_role WHERE tenant_id = ? AND member_id = ?")
        .bind(tenant_id)
        .bind(member_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            ApiError::hidden(
                codes::SYSTEM_ERROR,
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                e,
            )
        })?;
    sqlx::query("DELETE FROM sta_tenant_member WHERE tenant_id = ? AND id = ?")
        .bind(tenant_id)
        .bind(member_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            ApiError::hidden(
                codes::SYSTEM_ERROR,
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                e,
            )
        })?;
    tx.commit().await.map_err(|e| {
        ApiError::hidden(
            codes::SYSTEM_ERROR,
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            e,
        )
    })?;
    Ok(ApiEnvelope::success(serde_json::json!({ "removed": true })))
}

// ---------------------------------------------------------------- 部门

async fn list_departments(
    State(state): State<AppState>,
    Path(tenant_id): Path<i64>,
) -> ApiResult<ApiEnvelope<QueryResult<DepartmentListItem>>> {
    let rows = sqlx::query(
        "SELECT id, department_code, department_name, parent_id, status \
         FROM sta_tenant_department WHERE tenant_id = ? ORDER BY id",
    )
    .bind(tenant_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| {
        ApiError::hidden(
            codes::SYSTEM_ERROR,
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            e,
        )
    })?;
    let items = rows
        .iter()
        .map(|r| DepartmentListItem {
            id: r.try_get::<i64, _>("id").unwrap_or_default().to_string(),
            tenant_id,
            department_code: r.try_get("department_code").unwrap_or_default(),
            department_name: r.try_get("department_name").unwrap_or_default(),
            parent_id: r
                .try_get::<Option<i64>, _>("parent_id")
                .ok()
                .flatten()
                .map(|v| v.to_string()),
            status: r.try_get("status").unwrap_or_default(),
        })
        .collect();
    Ok(ApiEnvelope::success(QueryResult::of(items, 200)))
}

async fn create_department(
    State(state): State<AppState>,
    Path(tenant_id): Path<i64>,
    Json(req): Json<CreateDepartmentRequest>,
) -> ApiResult<ApiEnvelope<DepartmentVo>> {
    validate_code(&req.department_code, "department_code")?;
    if req.department_name.trim().is_empty() {
        return Err(ApiError::bad_request("department_name 不能为空"));
    }
    // 父部门必须属于同一租户；当前 API 不提供「移动部门」，因此不会形成环。
    // 后续若增加 move 接口，必须补祖先链环检测（TEN-007）。
    if let Some(parent_id) = req.parent_id {
        let exists: Option<(i64,)> =
            sqlx::query_as("SELECT id FROM sta_tenant_department WHERE id = ? AND tenant_id = ?")
                .bind(parent_id)
                .bind(tenant_id)
                .fetch_optional(&state.db)
                .await
                .map_err(|e| {
                    ApiError::hidden(
                        codes::SYSTEM_ERROR,
                        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                        e,
                    )
                })?;
        if exists.is_none() {
            return Err(ApiError::new(
                codes::TENANT_DEPARTMENT_NOT_FOUND,
                "父部门不存在或不属于当前租户",
                axum::http::StatusCode::NOT_FOUND,
            ));
        }
    }
    let result = sqlx::query(
        "INSERT INTO sta_tenant_department (tenant_id, parent_id, department_code, department_name) VALUES (?, ?, ?, ?)",
    )
    .bind(tenant_id)
    .bind(req.parent_id)
    .bind(&req.department_code)
    .bind(&req.department_name)
    .execute(&state.db)
    .await
    .map_err(|e| unique_violation(&e, codes::TENANT_DEPARTMENT_NOT_FOUND, "部门编码已存在"))?;

    Ok(ApiEnvelope::success(DepartmentVo {
        department_id: (result.last_insert_id() as i64).to_string(),
        department_code: req.department_code,
        department_name: req.department_name,
        parent_id: req.parent_id.map(|v| v.to_string()),
        status: "ACTIVE".to_owned(),
    }))
}

// ---------------------------------------------------------------- 授权

/// 上游服务 TenantClient 调用此接口获取授权上下文（TEN-010）。
/// user_id 取自已验证的 JWT，绝不采信请求体传入的身份。
async fn tenant_context(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Json(req): Json<TenantContextRequest>,
) -> ApiResult<ApiEnvelope<TenantContext>> {
    let ctx = state.build_context(&principal, req.tenant_id).await?;
    Ok(ApiEnvelope::success(ctx))
}

async fn check_permission(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Query(q): Query<PermissionCheckQuery>,
) -> ApiResult<ApiEnvelope<PermissionCheckVo>> {
    let ctx = state.build_context(&principal, q.tenant_id).await?;
    let allowed = ctx.has_permission(&q.permission);
    if !allowed {
        tracing::info!(tenant_id = q.tenant_id, user_id = principal.user_id, permission = %q.permission, "permission denied");
    }
    Ok(ApiEnvelope::success(PermissionCheckVo {
        allowed,
        permission: q.permission,
        tenant_id: q.tenant_id.to_string(),
    }))
}

async fn my_permissions(
    State(state): State<AppState>,
    Extension(principal): Extension<AuthPrincipal>,
    Query(q): Query<TenantContextRequest>,
) -> ApiResult<ApiEnvelope<TenantContext>> {
    tenant_context(State(state), Extension(principal), Json(q)).await
}

// ---------------------------------------------------------------- Router

pub fn router(state: AppState) -> Router {
    let public = Router::new()
        .route("/health", get(health))
        .route("/ready", get(ready));

    let protected = Router::new()
        .route("/internal/v1/tenants", get(list_tenants).post(create_tenant))
        .route(
            "/internal/v1/tenants/{tenant_id}",
            get(get_tenant).patch(update_tenant),
        )
        .route("/internal/v1/tenants/{tenant_id}/suspend", post(suspend_tenant))
        .route("/internal/v1/tenants/{tenant_id}/activate", post(activate_tenant))
        .route(
            "/internal/v1/tenants/{tenant_id}/members",
            get(list_members).post(add_member),
        )
        .route(
            "/internal/v1/tenants/{tenant_id}/members/{user_id}",
            axum::routing::delete(remove_member),
        )
        .route(
            "/internal/v1/tenants/{tenant_id}/departments",
            get(list_departments).post(create_department),
        )
        .route("/internal/v1/authorization/tenant-context", post(tenant_context))
        .route("/internal/v1/authorization/check", get(check_permission))
        .route("/internal/v1/permissions/me", get(my_permissions))
        // P0-6：角色 CRUD / 权限字典 / 权限矩阵（内部服务路由）
        .route(
            "/internal/v1/tenants/{tenant_id}/roles",
            get(crate::roles::list_roles).post(crate::roles::create_role),
        )
        .route(
            "/internal/v1/tenants/{tenant_id}/roles/{role_id}",
            axum::routing::patch(crate::roles::update_role).delete(crate::roles::delete_role),
        )
        .route(
            "/internal/v1/tenants/{tenant_id}/roles/{role_id}/permissions",
            axum::routing::put(crate::roles::bind_permissions),
        )
        .route(
            "/internal/v1/tenants/{tenant_id}/members/{user_id}/role",
            axum::routing::put(crate::roles::bind_member_role),
        )
        .route(
            "/internal/v1/tenants/{tenant_id}/permissions",
            get(crate::roles::list_permissions),
        )
        .route(
            "/internal/v1/tenants/{tenant_id}/permissions/matrix",
            get(crate::roles::export_matrix),
        )
        // ABAC：五要素策略管理
        .route(
            "/internal/v1/tenants/{tenant_id}/policies",
            get(crate::policy_api::list_policies).post(crate::policy_api::save_policy),
        )
        .route(
            "/internal/v1/tenants/{tenant_id}/policies/{policy_id}",
            axum::routing::delete(crate::policy_api::delete_policy),
        )
        .route(
            "/internal/v1/authorization/abac-check",
            post(crate::policy_api::abac_check),
        )
        // ADR-GOV-001：权限边界 + 治理分析
        .route(
            "/internal/v1/tenants/{tenant_id}/boundaries",
            get(crate::governance_api::list_boundaries).post(crate::governance_api::save_boundary),
        )
        .route(
            "/internal/v1/tenants/{tenant_id}/boundaries/{boundary_id}/deactivate",
            post(crate::governance_api::deactivate_boundary),
        )
        .route(
            "/internal/v1/tenants/{tenant_id}/governance/analyze",
            get(crate::governance_api::analyze_governance),
        )
        // ADR-P1-001 §2.4：策略可达性分析
        .route(
            "/internal/v1/authorization/policies/reachability",
            get(crate::sla_api::policy_reachability),
        )
        // ADR-WEB-001：治理端点 /api/v1 镜像（网关注入 internal token，浏览器不持有）
        .route(
            "/api/v1/authorization/policies/reachability",
            get(crate::sla_api::policy_reachability),
        )
        .route(
            "/api/v1/authorization/propagation/ack",
            post(crate::sla_api::report_ack),
        )
        .route(
            "/api/v1/authorization/propagation/sla",
            get(crate::sla_api::sla_status),
        )
        // ADR-ORG-001：组织层级与多租户治理
        .route(
            "/internal/v1/org/{organization_id}/nodes",
            get(crate::org_api::list_org_nodes).post(crate::org_api::create_org_node),
        )
        .route(
            "/internal/v1/org/account-factory/{template_id}/create",
            post(crate::org_api::create_account_from_template),
        )
        .route(
            "/internal/v1/org/delegation/check",
            post(crate::org_api::check_delegation),
        )
        .layer(middleware::from_fn_with_state(state.clone(), auth_middleware))
        .layer(middleware::from_fn(request_context_middleware))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::invalidate::bump_on_write,
        ));

    // 服务级端点：Java 鉴权缓存轮询 revision，只校验内部服务 Token，不需要用户 JWT。
    // 与用户 API 分离，避免把服务间调用伪装成终端用户请求。
    let service = Router::new()
        .route(
            "/internal/v1/authorization/revision",
            get(crate::invalidate::get_revision),
        )
        // ADR-P1-001 §2.3：权限生效 SLA（节点 ACK + 延迟报告）
        .route(
            "/internal/v1/authorization/propagation/ack",
            post(crate::sla_api::report_ack),
        )
        .route(
            "/internal/v1/authorization/propagation/sla",
            get(crate::sla_api::sla_status),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::invalidate::service_auth,
        ))
        .layer(middleware::from_fn(request_context_middleware));

    // /api/v1 为网关转发的外部路由；/internal/v1 仅供受信任服务直连调用。
    // 两组复用同一批 handler 与同一套服务端授权逻辑。
    let external = Router::new()
        .route("/api/v1/tenants", get(list_tenants).post(create_tenant))
        .route(
            "/api/v1/tenants/{tenant_id}",
            get(get_tenant).patch(update_tenant),
        )
        .route("/api/v1/tenants/{tenant_id}/suspend", post(suspend_tenant))
        .route("/api/v1/tenants/{tenant_id}/activate", post(activate_tenant))
        .route(
            "/api/v1/tenants/{tenant_id}/members",
            get(list_members).post(add_member),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/members/{user_id}",
            axum::routing::delete(remove_member),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/departments",
            get(list_departments).post(create_department),
        )
        .route("/api/v1/authorization/tenant-context", post(tenant_context))
        .route("/api/v1/authorization/check", get(check_permission))
        .route("/api/v1/permissions/me", get(my_permissions))
        // P0-6：角色 CRUD / 权限字典 / 权限矩阵（对外路由）
        .route(
            "/api/v1/tenants/{tenant_id}/roles",
            get(crate::roles::list_roles).post(crate::roles::create_role),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/roles/{role_id}",
            axum::routing::patch(crate::roles::update_role).delete(crate::roles::delete_role),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/roles/{role_id}/permissions",
            axum::routing::put(crate::roles::bind_permissions),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/members/{user_id}/role",
            axum::routing::put(crate::roles::bind_member_role),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/permissions",
            get(crate::roles::list_permissions),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/permissions/matrix",
            get(crate::roles::export_matrix),
        )
        // ABAC：五要素策略管理
        .route(
            "/api/v1/tenants/{tenant_id}/policies",
            get(crate::policy_api::list_policies).post(crate::policy_api::save_policy),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/policies/{policy_id}",
            axum::routing::delete(crate::policy_api::delete_policy),
        )
        .route(
            "/api/v1/authorization/abac-check",
            post(crate::policy_api::abac_check),
        )
        // ADR-GOV-001：权限边界 + 治理分析
        .route(
            "/api/v1/tenants/{tenant_id}/boundaries",
            get(crate::governance_api::list_boundaries).post(crate::governance_api::save_boundary),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/boundaries/{boundary_id}/deactivate",
            post(crate::governance_api::deactivate_boundary),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/governance/analyze",
            get(crate::governance_api::analyze_governance),
        )
        // ADR-ORG-001：组织层级与多租户治理
        .route(
            "/api/v1/org/{organization_id}/nodes",
            get(crate::org_api::list_org_nodes).post(crate::org_api::create_org_node),
        )
        .route(
            "/api/v1/org/account-factory/{template_id}/create",
            post(crate::org_api::create_account_from_template),
        )
        .route(
            "/api/v1/org/delegation/check",
            post(crate::org_api::check_delegation),
        )
        .layer(middleware::from_fn_with_state(state.clone(), auth_middleware))
        .layer(middleware::from_fn(request_context_middleware))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::invalidate::bump_on_write,
        ));

    Router::new()
        .merge(public)
        .merge(protected)
        .merge(external)
        .merge(service)
        .with_state(state)
}
