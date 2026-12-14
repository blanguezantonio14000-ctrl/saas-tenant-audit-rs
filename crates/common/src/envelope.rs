//! Kafka 事件 Envelope（技术设计文档 §6.7 / 需求文档 §6.3）。
//!
//! - `id` 是稳定事件 ID：重试与重放时保持不变，消费端据此幂等。
//! - Schema 版本化：specversion 当前为 1.0。
//! - 敏感原文（完整文档、身份证、手机号、Token、密钥）**禁止**放入 data。

use crate::error::{ApiError, codes};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventEnvelope {
    pub specversion: String,
    pub id: String,
    pub source: String,
    #[serde(rename = "type")]
    pub event_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub time: String,
    pub datacontenttype: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenantid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requestid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traceid: Option<String>,
    pub data: Value,
}

impl EventEnvelope {
    pub fn new(
        event_type: impl Into<String>,
        source: impl Into<String>,
        tenant_id: Option<i64>,
        data: Value,
    ) -> Self {
        Self {
            specversion: "1.0".to_owned(),
            id: format!("evt_{}", uuid::Uuid::new_v4().simple()),
            source: source.into(),
            event_type: event_type.into(),
            subject: None,
            time: crate::response::utc_now(),
            datacontenttype: "application/json".to_owned(),
            tenantid: tenant_id.map(|v| v.to_string()),
            userid: None,
            requestid: Some(crate::ids::request_id()),
            traceid: Some(crate::ids::trace_id()),
            data,
        }
    }

    /// 消费端入口校验：Schema、必要元数据、时间格式。
    pub fn validate(&self) -> Result<(), ApiError> {
        if self.specversion != "1.0" {
            return Err(ApiError::bad_request(format!(
                "不支持的事件版本: {}",
                self.specversion
            )));
        }
        if self.id.trim().is_empty() || self.id.len() > 64 {
            return Err(ApiError::new(
                codes::EVENT_SCHEMA_INVALID,
                "event id 缺失或超长",
                axum::http::StatusCode::BAD_REQUEST,
            ));
        }
        if self.event_type.trim().is_empty() || self.source.trim().is_empty() {
            return Err(ApiError::new(
                codes::EVENT_SCHEMA_INVALID,
                "event type / source 不能为空",
                axum::http::StatusCode::BAD_REQUEST,
            ));
        }
        if chrono::DateTime::parse_from_rfc3339(&self.time).is_err() {
            return Err(ApiError::new(
                codes::EVENT_SCHEMA_INVALID,
                "time 必须是 UTC ISO 8601",
                axum::http::StatusCode::BAD_REQUEST,
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::EventEnvelope;
    use serde_json::json;

    #[test]
    fn envelope_roundtrip_keeps_stable_id() {
        let e = EventEnvelope::new(
            "document.downloaded.v1",
            "saas-tenant-audit/admin",
            Some(100),
            json!({"result": "SUCCESS"}),
        );
        let s = serde_json::to_string(&e).unwrap();
        let back: EventEnvelope = serde_json::from_str(&s).unwrap();
        assert_eq!(back.id, e.id);
        assert_eq!(back.tenantid.as_deref(), Some("100"));
        assert!(back.validate().is_ok());
    }

    #[test]
    fn invalid_time_is_rejected() {
        let mut e = EventEnvelope::new("x.v1", "test", None, json!({}));
        e.time = "2026-12-06 10:00:00".into();
        assert!(e.validate().is_err());
    }
}
