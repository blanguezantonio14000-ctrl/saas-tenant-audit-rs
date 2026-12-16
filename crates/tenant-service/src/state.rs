//! 应用状态：MySQL 连接池、配置、JWT 验证器、TenantContext 构建。

use crate::auth::{AuthPrincipal, JwtVerifier};
use crate::config::Config;
use sqlx::mysql::{MySqlPool, MySqlPoolOptions};
use std::sync::Arc;
use tenant_audit_common::{ApiError, ApiResult, NonceGuard, TenantContext, codes};

#[derive(Clone)]
pub struct AppState {
    pub db: MySqlPool,
    pub config: Arc<Config>,
    pub jwt: Arc<JwtVerifier>,
    /// P0-2 服务间签名 nonce 去重（进程内 TTL 缓存）。
    pub sig_guard: Arc<NonceGuard>,
}

/// 本服务运行必需的表。DDL 由 Flyway 统一管理，此处只做存在性校验。
const REQUIRED_TABLES: &[&str] = &[
    "sta_tenant",
    "sta_tenant_member",
    "sta_tenant_department",
    "sta_role",
    "sta_permission",
    "sta_role_permission",
    "sta_member_role",
    "sta_auth_revision",
    // V5：ABAC 策略与标签表
    "sta_abac_policy",
    "sta_principal_tag",
    "sta_resource_tag",
    // V7：权限边界
    "sta_permission_boundary",
    // V8：组织层级与治理
    "sta_org_node",
    "sta_account_factory_template",
    "sta_org_delegation",
    // V11：权限生效 SLA（ADR-P1-001）
    "sta_auth_revision_event",
    "sta_auth_propagation",
    "sta_auth_sla_policy",
];

/// 启动门禁：连到未执行迁移的库时给出明确错误，而不是等到业务 SQL 才失败。
async fn verify_schema(db: &MySqlPool, tables: &[&str]) -> anyhow::Result<()> {
    for table in tables {
        let exists: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM information_schema.TABLES \
             WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? LIMIT 1",
        )
        .bind(*table)
        .fetch_optional(db)
        .await?;
        if exists.is_none() {
            anyhow::bail!(
                "缺少表 `{}`：DDL 唯一入口是 Flyway（db/migration/V*.sql）。\
                 请先执行迁移再启动本服务；Rust 不执行任何建表语句。",
                table
            );
        }
    }
    tracing::info!(tables = tables.len(), "schema verified (Flyway owns DDL)");
    Ok(())
}

impl AppState {
    pub async fn connect(config: Config) -> anyhow::Result<Self> {
        let db = MySqlPoolOptions::new()
            .max_connections(10)
            .acquire_timeout(std::time::Duration::from_secs(10))
            .connect(&config.database_url)
            .await?;
        // 统一用 Flyway：废弃 sqlx::migrate!，避免与 Audit Service / Java 抢
        // 同一张迁移历史表，也避免生产出现「两套 DDL」。
        verify_schema(&db, REQUIRED_TABLES).await?;
        let config = Arc::new(config);
        let jwt = Arc::new(JwtVerifier::new(config.clone()));
        let sig_guard = Arc::new(NonceGuard::new());
        Ok(Self {
            db,
            config,
            jwt,
            sig_guard,
        })
    }

    /// 服务端构建 TenantContext：校验租户状态 + 成员关系，并从 DB 读取角色/权限。
    /// 绝不采用请求体或客户端头里的 roles / permissions / tenant 声明。
    pub async fn build_context(&self, principal: &AuthPrincipal, tenant_id: i64) -> ApiResult<TenantContext> {
        if principal.dev && self.config.dev_allow_unauthenticated {
            tracing::warn!(tenant_id, "dev 模式合成 TenantContext，生产严禁开启");
            return Ok(TenantContext {
                tenant_id,
                user_id: 0,
                member_id: 0,
                roles: vec!["PLATFORM_ADMIN".to_owned()],
                permissions: vec!["*".to_owned()],
                data_scope: "PLATFORM".to_owned(),
            });
        }

        let tenant_status: Option<(String,)> = sqlx::query_as("SELECT status FROM sta_tenant WHERE id = ?")
            .bind(tenant_id)
            .fetch_optional(&self.db)
            .await
            .map_err(|e| {
                ApiError::hidden(
                    codes::SYSTEM_ERROR,
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    e,
                )
            })?;
        let status = tenant_status
            .ok_or_else(|| {
                ApiError::new(
                    codes::TENANT_NOT_FOUND,
                    "租户不存在",
                    axum::http::StatusCode::NOT_FOUND,
                )
            })?
            .0;
        match status.as_str() {
            "ACTIVE" => {}
            "SUSPENDED" => {
                return Err(ApiError::new(
                    codes::TENANT_SUSPENDED,
                    "租户已暂停",
                    axum::http::StatusCode::FORBIDDEN,
                ));
            }
            "EXPIRED" => {
                return Err(ApiError::new(
                    codes::TENANT_EXPIRED,
                    "租户已到期",
                    axum::http::StatusCode::FORBIDDEN,
                ));
            }
            _ => {
                return Err(ApiError::new(
                    codes::TENANT_NOT_FOUND,
                    "租户不可用",
                    axum::http::StatusCode::NOT_FOUND,
                ));
            }
        }

        let member: Option<(i64, String)> = sqlx::query_as(
            "SELECT id, member_status FROM sta_tenant_member WHERE tenant_id = ? AND user_id = ?",
        )
        .bind(tenant_id)
        .bind(principal.user_id)
        .fetch_optional(&self.db)
        .await
        .map_err(|e| {
            ApiError::hidden(
                codes::SYSTEM_ERROR,
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                e,
            )
        })?;
        let (member_id, member_status) = member.ok_or_else(|| {
            ApiError::new(
                codes::TENANT_MEMBER_NOT_FOUND,
                "用户不是该租户的有效成员",
                axum::http::StatusCode::FORBIDDEN,
            )
        })?;
        if member_status != "ACTIVE" {
            return Err(ApiError::new(
                codes::TENANT_MEMBER_SUSPENDED,
                "成员已被停用或移除",
                axum::http::StatusCode::FORBIDDEN,
            ));
        }

        let roles: Vec<String> = sqlx::query_scalar(
            "SELECT r.role_code FROM sta_member_role mr \
             JOIN sta_role r ON r.id = mr.role_id \
             WHERE mr.tenant_id = ? AND mr.member_id = ? AND r.status = 'ACTIVE'",
        )
        .bind(tenant_id)
        .bind(member_id)
        .fetch_all(&self.db)
        .await
        .map_err(|e| {
            ApiError::hidden(
                codes::SYSTEM_ERROR,
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                e,
            )
        })?;

        let permissions: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT p.permission_code FROM sta_member_role mr \
             JOIN sta_role_permission rp ON rp.role_id = mr.role_id AND rp.tenant_id = mr.tenant_id \
             JOIN sta_permission p ON p.id = rp.permission_id \
             WHERE mr.tenant_id = ? AND mr.member_id = ?",
        )
        .bind(tenant_id)
        .bind(member_id)
        .fetch_all(&self.db)
        .await
        .map_err(|e| {
            ApiError::hidden(
                codes::SYSTEM_ERROR,
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                e,
            )
        })?;

        let data_scope = if roles.iter().any(|r| r == "PLATFORM_ADMIN") {
            "PLATFORM"
        } else if roles
            .iter()
            .any(|r| r == "TENANT_OWNER" || r == "TENANT_ADMIN" || r == "AUDITOR")
        {
            "TENANT"
        } else if roles.iter().any(|r| r == "DEPARTMENT_MANAGER") {
            "DEPARTMENT"
        } else {
            "SELF"
        }
        .to_owned();

        Ok(TenantContext {
            tenant_id,
            user_id: principal.user_id,
            member_id,
            roles,
            permissions,
            data_scope,
        })
    }
}
