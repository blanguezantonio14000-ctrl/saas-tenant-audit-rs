//! SaaS Tenant Audit - shared contracts —— 跨服务稳定契约。
//!
//! 只放跨 Tenant Service / Audit Service 共享的类型：统一响应、错误码、
//! 链路上下文、事件 Envelope、TenantContext。
//! **不要**把业务逻辑堆进这个 crate（见技术设计文档 §3.3）。

pub mod abac;
pub mod alerting;
pub mod context;
pub mod envelope;
pub mod error;
pub mod governance;
pub mod ids;
pub mod integrity;
pub mod org;
pub mod propagation;
pub mod reachability;
pub mod redaction;
pub mod response;
pub mod retention;
pub mod service_sig;
pub mod tenant_boundary;

pub use context::TenantContext;
pub use envelope::EventEnvelope;
pub use error::{ApiError, ApiResult, codes};
pub use ids::{
    RequestContext, new_request_id, new_trace_id, request_context_middleware, request_id, trace_id,
};
pub use response::ApiEnvelope;
pub use service_sig::NonceGuard;
