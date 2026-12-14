//! P0-4：跨租户归属校验（tenant-service / audit-service 共享）。
//!
//! 背景：切到 trusted-header 真实身份后，`build_context` 类接口已按成员关系拒绝，
//! 但按路径 / 查询参数直接带 `tenant_id` 的接口仍能把别的租户数据读出来。
//! 本模块提供统一的「请求目标租户 → 真实 user_id 是否为该租户有效成员」判定，
//! 由两个服务在中间件层调用，避免逐个 handler 埋点遗漏或两端实现漂移。
//!
//! 判定原则：
//! - 身份只来自网关服务端注入的 X-Auth-Login-Id，经 sta_login_identity 映射 user_id；
//! - PLATFORM_ADMIN（任一租户下有效角色）允许跨租户，其余必须命中 sta_tenant_member ACTIVE；
//! - 查不到映射 / 归属不成立 → 403 CROSS_TENANT_ACCESS_DENIED，绝不 fail-open。

use crate::{ApiError, ApiResult, codes};
use axum::http::{HeaderMap, StatusCode};
use sqlx::mysql::MySqlPool;

/// 可信身份头（与 tenant-service/auth.rs 的 TRUSTED_LOGIN_HEADER 一致）。
pub const TRUSTED_LOGIN_HEADER: &str = "x-auth-login-id";

/// 从请求路径 / 查询串提取目标租户 ID。
///
/// 覆盖两类形态：
/// - 路径段 `/api/v1/tenants/{tenant_id}/...`、`/internal/v1/tenants/{tenant_id}/...`
/// - 查询参数 `tenantId=...`（含 `tenant_id=...` 兼容写法）
///
/// 纯函数，便于单测；解析失败一律返回 None（交由调用方按「无租户目标」处理，不放行越权）。
pub fn requested_tenant_id(path: &str, query: Option<&str>) -> Option<i64> {
    if let Some(t) = tenant_id_from_path(path) {
        return Some(t);
    }
    query.and_then(tenant_id_from_query)
}

/// 路径里 `tenants/{数字}` 之后的段。只认紧跟 `tenants` 的第一个数字段。
pub fn tenant_id_from_path(path: &str) -> Option<i64> {
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    for (i, seg) in segs.iter().enumerate() {
        if *seg == "tenants" {
            if let Some(next) = segs.get(i + 1) {
                if let Ok(v) = next.parse::<i64>() {
                    if v > 0 {
                        return Some(v);
                    }
                }
            }
            return None;
        }
    }
    None
}

/// 查询串里的 tenantId（camelCase）或 tenant_id（snake_case）。
pub fn tenant_id_from_query(query: &str) -> Option<i64> {
    for pair in query.split('&') {
        let mut kv = pair.splitn(2, '=');
        let k = kv.next().unwrap_or("");
        let v = kv.next().unwrap_or("");
        if k == "tenantId" || k == "tenant_id" {
            if let Ok(t) = v.parse::<i64>() {
                if t > 0 {
                    return Some(t);
                }
            }
            return None;
        }
    }
    None
}

/// 由可信身份头解析真实 user_id；映射缺失/停用一律拒绝。
pub async fn resolve_actor_user_id(db: &MySqlPool, headers: &HeaderMap) -> ApiResult<i64> {
    let login_id = headers
        .get(TRUSTED_LOGIN_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| ApiError::unauthorized("缺少可信身份头 X-Auth-Login-Id"))?;
    let mapped: Option<(i64,)> = sqlx::query_as(
        "SELECT user_id FROM sta_login_identity WHERE login_id = ? AND status = 'ACTIVE' LIMIT 1",
    )
    .bind(login_id)
    .fetch_optional(db)
    .await
    .map_err(|e| ApiError::hidden(codes::SYSTEM_ERROR, StatusCode::INTERNAL_SERVER_ERROR, e))?;
    mapped.map(|r| r.0).ok_or_else(|| {
        tracing::warn!(login_id = %login_id, "loginId 无有效身份映射，拒绝请求");
        ApiError::unauthorized("登录身份未绑定有效用户")
    })
}

/// 校验 user_id 是否有权访问目标租户：PLATFORM_ADMIN 放行，其余须为该租户 ACTIVE 成员。
pub async fn enforce_tenant_membership(db: &MySqlPool, user_id: i64, tenant_id: i64) -> ApiResult<()> {
    let platform_admin: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM sta_member_role mr \
         JOIN sta_role r ON r.id = mr.role_id \
         JOIN sta_tenant_member tm ON tm.id = mr.member_id AND tm.tenant_id = mr.tenant_id \
         WHERE tm.user_id = ? AND tm.member_status = 'ACTIVE' \
           AND r.role_code = 'PLATFORM_ADMIN' AND r.status = 'ACTIVE' LIMIT 1",
    )
    .bind(user_id)
    .fetch_optional(db)
    .await
    .map_err(|e| ApiError::hidden(codes::SYSTEM_ERROR, StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if platform_admin.is_some() {
        return Ok(());
    }

    let member: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM sta_tenant_member \
         WHERE tenant_id = ? AND user_id = ? AND member_status = 'ACTIVE' LIMIT 1",
    )
    .bind(tenant_id)
    .bind(user_id)
    .fetch_optional(db)
    .await
    .map_err(|e| ApiError::hidden(codes::SYSTEM_ERROR, StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if member.is_none() {
        tracing::warn!(user_id, tenant_id, "cross-tenant access denied by boundary guard");
        return Err(ApiError::new(
            codes::CROSS_TENANT_ACCESS_DENIED,
            "无权访问该租户数据",
            StatusCode::FORBIDDEN,
        ));
    }
    Ok(())
}

/// 供已持有 AuthPrincipal 的服务使用：跳过身份解析，只按目标租户校验归属。
pub async fn enforce_for_principal(
    db: &MySqlPool,
    user_id: i64,
    path: &str,
    query: Option<&str>,
) -> ApiResult<()> {
    if let Some(tenant_id) = requested_tenant_id(path, query) {
        enforce_tenant_membership(db, user_id, tenant_id).await?;
    }
    Ok(())
}

/// 中间件层统一入口：解析身份 + 校验目标租户归属。无明确租户目标时只需校验身份有效。
pub async fn guard_request(
    db: &MySqlPool,
    headers: &HeaderMap,
    path: &str,
    query: Option<&str>,
) -> ApiResult<i64> {
    let user_id = resolve_actor_user_id(db, headers).await?;
    if let Some(tenant_id) = requested_tenant_id(path, query) {
        enforce_tenant_membership(db, user_id, tenant_id).await?;
    }
    Ok(user_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_tenant_extraction() {
        assert_eq!(tenant_id_from_path("/api/v1/tenants/4/roles"), Some(4));
        assert_eq!(
            tenant_id_from_path("/internal/v1/tenants/1/permissions/matrix"),
            Some(1)
        );
        assert_eq!(tenant_id_from_path("/api/v1/tenants/4"), Some(4));
        assert_eq!(tenant_id_from_path("/api/v1/audit/events"), None);
        assert_eq!(tenant_id_from_path("/api/v1/tenants/not-a-number/roles"), None);
        assert_eq!(tenant_id_from_path("/api/v1/tenants/0/roles"), None);
    }

    #[test]
    fn query_tenant_extraction() {
        assert_eq!(tenant_id_from_query("tenantId=4&size=20"), Some(4));
        assert_eq!(tenant_id_from_query("size=20&tenantId=7"), Some(7));
        assert_eq!(tenant_id_from_query("tenant_id=9"), Some(9));
        assert_eq!(tenant_id_from_query("size=20"), None);
        assert_eq!(tenant_id_from_query("tenantId=abc"), None);
        assert_eq!(tenant_id_from_query("tenantId=0"), None);
    }

    #[test]
    fn path_takes_precedence_over_query() {
        assert_eq!(
            requested_tenant_id("/api/v1/tenants/4/roles", Some("tenantId=1")),
            Some(4)
        );
        assert_eq!(
            requested_tenant_id("/api/v1/audit/alerts", Some("tenantId=4&size=20")),
            Some(4)
        );
        assert_eq!(requested_tenant_id("/api/v1/audit/events", None), None);
    }
}
