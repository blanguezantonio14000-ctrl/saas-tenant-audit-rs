//! 跨 多语言客户端 / Rust 统一错误码。
//!
//! 注册表来源：`docs/error-codes.yaml`（v1.0）。
//! 对外 HTTP 响应一律使用字符串 `code`；上游服务数字码由映射层转换。
//! 新增错误码必须先改注册表，再改本文件。

use crate::response::ApiEnvelope;
use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};

pub mod codes {
    pub const OK: &str = "OK";
    pub const BAD_REQUEST: &str = "BAD_REQUEST";
    pub const UNAUTHORIZED: &str = "UNAUTHORIZED";
    pub const FORBIDDEN: &str = "FORBIDDEN";
    pub const NOT_FOUND: &str = "NOT_FOUND";
    pub const METHOD_NOT_ALLOWED: &str = "METHOD_NOT_ALLOWED";
    pub const SYSTEM_ERROR: &str = "SYSTEM_ERROR";

    // 租户与 RBAC（Rust Tenant Service 拥有）
    pub const TENANT_NOT_FOUND: &str = "TENANT_NOT_FOUND";
    pub const TENANT_CODE_DUPLICATED: &str = "TENANT_CODE_DUPLICATED";
    pub const TENANT_SUSPENDED: &str = "TENANT_SUSPENDED";
    pub const TENANT_EXPIRED: &str = "TENANT_EXPIRED";
    pub const TENANT_MEMBER_NOT_FOUND: &str = "TENANT_MEMBER_NOT_FOUND";
    pub const TENANT_MEMBER_SUSPENDED: &str = "TENANT_MEMBER_SUSPENDED";
    pub const TENANT_DEPARTMENT_NOT_FOUND: &str = "TENANT_DEPARTMENT_NOT_FOUND";
    pub const ROLE_NOT_FOUND: &str = "ROLE_NOT_FOUND";
    pub const PERMISSION_DENIED: &str = "PERMISSION_DENIED";
    pub const CROSS_TENANT_ACCESS_DENIED: &str = "CROSS_TENANT_ACCESS_DENIED";
    pub const INVALID_TENANT_CONTEXT: &str = "INVALID_TENANT_CONTEXT";
    pub const JWT_INVALID: &str = "JWT_INVALID";
    pub const JWT_ISSUER_MISMATCH: &str = "JWT_ISSUER_MISMATCH";
    pub const PLATFORM_ROLE_FORBIDDEN: &str = "PLATFORM_ROLE_FORBIDDEN";

    // 审计与事件（Rust Audit Service 拥有）
    pub const AUDIT_EVENT_INVALID: &str = "AUDIT_EVENT_INVALID";
    pub const AUDIT_QUERY_FORBIDDEN: &str = "AUDIT_QUERY_FORBIDDEN";
    pub const AUDIT_EXPORT_FAILED: &str = "AUDIT_EXPORT_FAILED";
    pub const OUTBOX_PUBLISH_FAILED: &str = "OUTBOX_PUBLISH_FAILED";
    pub const EVENT_SCHEMA_INVALID: &str = "EVENT_SCHEMA_INVALID";
    pub const ES_UNAVAILABLE: &str = "ES_UNAVAILABLE";
    // 审计完整性 / WORM（ADR-WORM-001）
    pub const INTEGRITY_BROKEN: &str = "INTEGRITY_BROKEN";
    pub const AUDIT_DIGEST_FAILED: &str = "AUDIT_DIGEST_FAILED";
}

/// 可跨 handler 传播的业务错误，最终转成统一响应结构。
#[derive(Debug, Clone)]
pub struct ApiError {
    pub code: &'static str,
    pub message: String,
    pub status: StatusCode,
}

impl ApiError {
    pub fn new(code: &'static str, message: impl Into<String>, status: StatusCode) -> Self {
        Self {
            code,
            message: message.into(),
            status,
        }
    }
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(codes::BAD_REQUEST, message, StatusCode::BAD_REQUEST)
    }
    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(codes::UNAUTHORIZED, message, StatusCode::UNAUTHORIZED)
    }
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(codes::FORBIDDEN, message, StatusCode::FORBIDDEN)
    }
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(codes::NOT_FOUND, message, StatusCode::NOT_FOUND)
    }
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(codes::TENANT_CODE_DUPLICATED, message, StatusCode::CONFLICT)
    }
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(codes::SYSTEM_ERROR, message, StatusCode::INTERNAL_SERVER_ERROR)
    }
    /// 数据库/内部异常统一转换：对外隐藏细节，细节只进日志。
    pub fn hidden(code: &'static str, status: StatusCode, err: impl std::fmt::Display) -> Self {
        tracing::error!(error = %err, code = code, "internal error");
        Self::new(code, "系统繁忙，请稍后重试", status)
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ApiError {}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let env = ApiEnvelope::<()>::error(self.code, self.message.clone());
        (self.status, Json(env)).into_response()
    }
}

/// service 内部统一 Result 别名。
pub type ApiResult<T> = Result<T, ApiError>;
