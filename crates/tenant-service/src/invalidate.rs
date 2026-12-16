//! 鉴权缓存失效广播（配合 上游服务 Caffeine 短 TTL 缓存）。
//!
//! 任何成员 / 角色 / 部门 / 租户状态的成功写操作都会递增全局 revision；
//! Java 各节点轮询 `/internal/v1/authorization/revision`，发现变化即清空本地缓存。
//! 这样既削掉每次业务请求的跨服务 RTT，又保证权限变更在轮询周期内及时生效
//! （技术设计文档 §5.4 / §10：缓存键含 tenant_id+user_id+resource/action，变更须失效）。

use crate::auth::verify_service_signature;
use crate::state::AppState;
use axum::{
    extract::{Request, State},
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};
use sqlx::mysql::MySqlPool;
use tenant_audit_common::{ApiEnvelope, ApiError, ApiResult, codes};

/// 包裹所有受保护路由：成功写请求后递增 revision。
/// 一处中间件覆盖全部写操作，避免逐个 handler 埋点遗漏。
pub async fn bump_on_write(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let is_write = !matches!(req.method().as_str(), "GET" | "HEAD" | "OPTIONS");
    let response = next.run(req).await;
    if is_write && response.status().is_success() {
        if let Err(e) = bump(&state.db).await {
            // 不阻断业务：缓存会在 TTL 内自然过期，但必须告警。
            tracing::warn!(error = %e, "鉴权 revision 递增失败，缓存将在 TTL 内自然过期");
        }
    }
    response
}

async fn bump(db: &MySqlPool) -> anyhow::Result<()> {
    let mut tx = db.begin().await?;
    sqlx::query("UPDATE sta_auth_revision SET revision = revision + 1 WHERE tenant_id = 0")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO sta_auth_invalidate (tenant_id, user_id, reason, revision) \
         SELECT 0, 0, 'AUTH_CHANGED', revision FROM sta_auth_revision WHERE tenant_id = 0",
    )
    .execute(&mut *tx)
    .await?;
    // P1-03：记录 bump 时间，供 SLA 延迟统计（幂等：同 revision 仅一条）。
    let now_ms = chrono::Utc::now().timestamp_millis();
    sqlx::query(
        "INSERT IGNORE INTO sta_auth_revision_event (revision, bumped_at_ms) \
         SELECT revision, ? FROM sta_auth_revision WHERE tenant_id = 0",
    )
    .bind(now_ms)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// 服务级认证：Java 轮询 revision 时没有终端用户 JWT，只校验内部服务 Token。
/// 与 `auth_middleware` 分离，避免把服务间调用伪装成用户请求。
pub async fn service_auth(State(state): State<AppState>, req: Request, next: Next) -> Response {
    if let Some(expected) = &state.config.internal_service_token {
        let provided = req
            .headers()
            .get("x-internal-token")
            .and_then(|v| v.to_str().ok());
        if provided != Some(expected.as_str()) {
            return ApiError::unauthorized("内部服务身份认证失败").into_response();
        }
    }
    if let Err(e) = verify_service_signature(&state, &req) {
        return e.into_response();
    }
    next.run(req).await
}

/// Java 轮询端点：返回当前全局 revision（GET，不会触发自增）。
pub async fn get_revision(State(state): State<AppState>) -> ApiResult<ApiEnvelope<Value>> {
    let revision: i64 = sqlx::query_scalar("SELECT revision FROM sta_auth_revision WHERE tenant_id = 0")
        .fetch_one(&state.db)
        .await
        .map_err(|e| ApiError::hidden(codes::SYSTEM_ERROR, StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(ApiEnvelope::success(json!({ "revision": revision })))
}
