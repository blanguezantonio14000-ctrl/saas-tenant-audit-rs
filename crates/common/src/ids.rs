//! request_id / trace_id 生成与请求链路上下文。
//!
//! 规则（见 `contracts/API-CONTRACT.md` §5）：
//! - `X-Request-Id` / `X-Trace-Id` 可透传（仅链路标识，非身份）。
//! - `X-User-Id` / `X-Tenant-Id` **一律丢弃**，身份只能来自已验证 Principal（TEN-011）。
//! - 上下文用 tokio task_local 保存，随请求生命周期释放，不跨异步任务泄漏。

use axum::{extract::Request, http::HeaderMap, middleware::Next, response::Response};
use tracing::Instrument;
use uuid::Uuid;

pub fn new_request_id() -> String {
    format!("req_{}", Uuid::new_v4().simple())
}

pub fn new_trace_id() -> String {
    format!("trace_{}", Uuid::new_v4().simple())
}

#[derive(Debug, Clone)]
pub struct RequestContext {
    pub request_id: String,
    pub trace_id: String,
}

impl RequestContext {
    pub fn from_headers(headers: &HeaderMap) -> Self {
        fn pick(headers: &HeaderMap, name: &str) -> Option<String> {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty() && s.len() <= 128)
                .map(ToOwned::to_owned)
        }
        Self {
            request_id: pick(headers, "x-request-id").unwrap_or_else(new_request_id),
            trace_id: pick(headers, "x-trace-id").unwrap_or_else(new_trace_id),
        }
    }
}

tokio::task_local! {
    static REQUEST_CTX: RequestContext;
}

pub fn request_id() -> String {
    REQUEST_CTX
        .try_with(|c| c.request_id.clone())
        .unwrap_or_else(|_| new_request_id())
}

pub fn trace_id() -> String {
    REQUEST_CTX
        .try_with(|c| c.trace_id.clone())
        .unwrap_or_else(|_| new_trace_id())
}

/// 入口中间件：生成/透传链路 ID、剥离不可信身份头、建立 tracing span。
pub async fn request_context_middleware(mut req: Request, next: Next) -> Response {
    let ctx = RequestContext::from_headers(req.headers());

    // 身份头不可信，显式移除，避免下游 handler 误用。
    req.headers_mut().remove("x-user-id");
    req.headers_mut().remove("x-tenant-id");

    let span = tracing::info_span!(
        "request",
        request_id = %ctx.request_id,
        trace_id = %ctx.trace_id,
    );

    let mut response = REQUEST_CTX.scope(ctx, next.run(req)).instrument(span).await;

    // 回写链路 ID，方便前端与网关排障。
    let rid = request_id();
    let tid = trace_id();
    if let Ok(v) = rid.parse() {
        response.headers_mut().insert("x-request-id", v);
    }
    if let Ok(v) = tid.parse() {
        response.headers_mut().insert("x-trace-id", v);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::{RequestContext, new_request_id, new_trace_id};
    use axum::http::HeaderMap;

    #[test]
    fn propagates_chain_ids_and_generates_missing_trace() {
        let mut headers = HeaderMap::new();
        headers.insert("x-request-id", "req_fixed_123".parse().unwrap());
        headers.insert("x-user-id", "999".parse().unwrap());
        headers.insert("x-tenant-id", "888".parse().unwrap());

        let ctx = RequestContext::from_headers(&headers);
        assert_eq!(ctx.request_id, "req_fixed_123");
        assert!(ctx.trace_id.starts_with("trace_"));
    }

    #[test]
    fn generated_ids_have_expected_prefix() {
        assert!(new_request_id().starts_with("req_"));
        assert!(new_trace_id().starts_with("trace_"));
    }
}
