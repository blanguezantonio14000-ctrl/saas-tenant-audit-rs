//! 统一响应结构（`contracts/API-CONTRACT.md` §2）。
//!
//! 时间强制 UTC ISO 8601（带毫秒与 Z），避免 上游服务 GMT+8 无时区字符串
//! 被浏览器误解析导致的 8 小时偏差。

use crate::{error::codes, ids};
use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use chrono::{SecondsFormat, Utc};
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct ApiEnvelope<T: Serialize> {
    pub code: String,
    pub message: String,
    pub data: Option<T>,
    #[serde(rename = "requestId")]
    pub request_id: String,
    #[serde(rename = "traceId")]
    pub trace_id: String,
    pub timestamp: String,
}

pub fn utc_now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

impl<T: Serialize> ApiEnvelope<T> {
    pub fn success(data: T) -> Self {
        Self {
            code: codes::OK.to_owned(),
            message: "操作成功".to_owned(),
            data: Some(data),
            request_id: ids::request_id(),
            trace_id: ids::trace_id(),
            timestamp: utc_now(),
        }
    }
}

impl ApiEnvelope<()> {
    pub fn error(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_owned(),
            message: message.into(),
            data: None,
            request_id: ids::request_id(),
            trace_id: ids::trace_id(),
            timestamp: utc_now(),
        }
    }
}

impl<T: Serialize> IntoResponse for ApiEnvelope<T> {
    fn into_response(self) -> Response {
        (StatusCode::OK, Json(self)).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::ApiEnvelope;

    #[test]
    fn envelope_uses_string_code_camel_case_ids_and_utc_timestamp() {
        let env = ApiEnvelope::success(serde_json::json!({ "ok": true }));
        let v = serde_json::to_value(&env).unwrap();
        assert_eq!(v["code"], "OK");
        assert!(v.get("requestId").is_some(), "缺少 requestId");
        assert!(v.get("traceId").is_some(), "缺少 traceId");
        let ts = v["timestamp"].as_str().unwrap();
        assert!(
            ts.contains('T') && ts.ends_with('Z'),
            "时间不是 UTC ISO 8601: {}",
            ts
        );
    }

    #[test]
    fn error_envelope_has_null_data() {
        let v = serde_json::to_value(ApiEnvelope::<()>::error("NOT_FOUND", "无")).unwrap();
        assert_eq!(v["code"], "NOT_FOUND");
        assert!(v["data"].is_null());
    }
}
