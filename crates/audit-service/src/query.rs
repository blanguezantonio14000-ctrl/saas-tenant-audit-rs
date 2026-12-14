//! 日志查询的严格参数校验与受控 ES DSL 构造。
//!
//! 安全约束（对应技术设计文档 §7.3、需求文档 §6.6）：
//! 1. **不接受任意 ES DSL**：客户端只能提交白名单字段，所有值经正则/枚举校验；
//!    ES 查询体由本模块 `build_es_dsl()` 生成，调用方无法注入原始 JSON。
//! 2. **租户过滤不可绕过**：`tenantId` 一旦存在就强制按租户过滤，即使同时伪造
//!    `X-Platform-Scope` 也无效；平台级查询必须持有独立的 `PLATFORM_SCOPE_TOKEN`
//!    并产生审计事件，未配置该令牌时一律拒绝（fail-closed）。
//! 3. **硬上限**：分页 1..=200、时间跨度 ≤ 90 天、ID/类型字段长度与字符集受限。

use axum::http::{HeaderMap, StatusCode};
use chrono::{DateTime, NaiveDateTime};
use serde_json::{Value, json};
use sqlx::{MySql, QueryBuilder};
use tenant_audit_common::{ApiError, ApiResult, codes};

use crate::api::AuditQuery;

pub const MAX_PAGE_SIZE: i64 = 200;
pub const DEFAULT_PAGE_SIZE: i64 = 20;
pub const MAX_RANGE_DAYS: i64 = 90;

/// 查询结果的数据范围。平台级只能由 `resolve_scope` 在校验独立令牌后构造。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TenantScope {
    Tenant(i64),
    Platform,
}

/// 校验后的强类型查询。字段全部为已确认安全的值，可直接用于 SQL 绑定或 ES DSL。
#[derive(Debug, Clone)]
pub struct ValidatedAuditQuery {
    pub scope: TenantScope,
    pub event_type: Option<String>,
    pub type_prefix: Option<String>,
    pub actor_user_id: Option<i64>,
    pub resource_type: Option<String>,
    pub resource_id: Option<String>,
    pub result: Option<String>,
    pub request_id: Option<String>,
    pub trace_id: Option<String>,
    pub from: Option<NaiveDateTime>,
    pub to: Option<NaiveDateTime>,
    pub size: i64,
}

/// 平台级查询授权：不能只靠一个客户端可任意添加的请求头。
/// - 有 tenantId → 一律按租户过滤（平台头被忽略），杜绝「加个头就绕开 tenant_id」。
/// - 无 tenantId 且声明平台级 → 必须同时给出与服务端 `PLATFORM_SCOPE_TOKEN` 一致的独立令牌。
pub fn resolve_scope(
    headers: &HeaderMap,
    tenant_id: Option<i64>,
    platform_token: Option<&str>,
) -> ApiResult<TenantScope> {
    if let Some(t) = tenant_id {
        if t <= 0 {
            return Err(ApiError::bad_request("tenantId 必须为正整数"));
        }
        return Ok(TenantScope::Tenant(t));
    }

    let requested = headers.get("x-platform-scope").and_then(|v| v.to_str().ok()) == Some("true");
    if !requested {
        return Err(ApiError::new(
            codes::AUDIT_QUERY_FORBIDDEN,
            "必须指定 tenantId；平台级查询需 X-Platform-Scope: true 与独立授权令牌",
            StatusCode::FORBIDDEN,
        ));
    }

    let expected = platform_token.ok_or_else(|| {
        ApiError::new(
            codes::AUDIT_QUERY_FORBIDDEN,
            "平台级查询未启用：服务端未配置 PLATFORM_SCOPE_TOKEN",
            StatusCode::FORBIDDEN,
        )
    })?;
    let provided = headers.get("x-platform-token").and_then(|v| v.to_str().ok());
    if provided != Some(expected) {
        return Err(ApiError::new(
            codes::AUDIT_QUERY_FORBIDDEN,
            "平台级查询授权失败：X-Platform-Token 无效",
            StatusCode::FORBIDDEN,
        ));
    }
    tracing::warn!("平台级日志查询已授权（独立令牌），必须配套独立授权分支与审计留痕");
    Ok(TenantScope::Platform)
}

/// 通用 token 校验：拒绝空、超长、以及所有可能改变查询语义的字符。
/// 显式排除 ES DSL / JSON / SQL LIKE 的元字符：`* ? " ' { } [ ] \ % ( ) | & < >` 等。
fn safe_token(value: &str, field: &str, max_len: usize) -> ApiResult<String> {
    if value.is_empty() || value.len() > max_len {
        return Err(ApiError::bad_request(format!(
            "{} 长度非法（1..={}）",
            field, max_len
        )));
    }
    let forbidden = [
        '*', '?', '"', '\'', '\\', '{', '}', '[', ']', '(', ')', '|', '&', '<', '>', '%', ';', '\n', '\r',
        '\t', ' ', '$', '`', '#',
    ];
    if value.chars().any(|c| forbidden.contains(&c) || c.is_control()) {
        return Err(ApiError::bad_request(format!(
            "{} 含非法字符，拒绝构造查询条件",
            field
        )));
    }
    Ok(value.to_owned())
}

fn safe_event_type(value: &str) -> ApiResult<String> {
    let v = safe_token(value, "eventType", 128)?;
    if !v
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
    {
        return Err(ApiError::bad_request("eventType 只允许字母数字与 . _ -"));
    }
    Ok(v)
}

fn safe_result(value: &str) -> ApiResult<String> {
    let v = safe_token(value, "result", 24)?;
    if !v
        .chars()
        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
    {
        return Err(ApiError::bad_request("result 只允许大写字母、数字与下划线"));
    }
    Ok(v)
}

fn parse_ts(s: &str) -> ApiResult<NaiveDateTime> {
    DateTime::parse_from_rfc3339(s)
        .map(|d| d.naive_utc())
        .map_err(|e| ApiError::bad_request(format!("时间参数非法: {}", e)))
}

/// 把不可信的 HTTP 查询参数收敛成 `ValidatedAuditQuery`。
pub fn validate(
    q: AuditQuery,
    headers: &HeaderMap,
    platform_token: Option<&str>,
    type_prefix: Option<&str>,
) -> ApiResult<ValidatedAuditQuery> {
    let scope = resolve_scope(headers, q.tenant_id, platform_token)?;

    let size = q.size.unwrap_or(DEFAULT_PAGE_SIZE);
    if size < 1 || size > MAX_PAGE_SIZE {
        return Err(ApiError::bad_request(format!(
            "size 必须在 1..={} 之间",
            MAX_PAGE_SIZE
        )));
    }

    let from = q.from.as_deref().map(parse_ts).transpose()?;
    let to = q.to.as_deref().map(parse_ts).transpose()?;
    if let (Some(f), Some(t)) = (from, to) {
        if t <= f {
            return Err(ApiError::bad_request("to 必须晚于 from"));
        }
        if (t - f).num_days() > MAX_RANGE_DAYS {
            return Err(ApiError::bad_request(format!(
                "查询时间跨度不得超过 {} 天",
                MAX_RANGE_DAYS
            )));
        }
    }

    if let Some(id) = q.actor_user_id {
        if id <= 0 {
            return Err(ApiError::bad_request("actorUserId 必须为正整数"));
        }
    }

    Ok(ValidatedAuditQuery {
        scope,
        event_type: q.event_type.as_deref().map(safe_event_type).transpose()?,
        type_prefix: type_prefix.map(str::to_owned),
        actor_user_id: q.actor_user_id,
        resource_type: q
            .resource_type
            .as_deref()
            .map(|v| safe_token(v, "resourceType", 64))
            .transpose()?,
        resource_id: q
            .resource_id
            .as_deref()
            .map(|v| safe_token(v, "resourceId", 128))
            .transpose()?,
        result: q.result.as_deref().map(safe_result).transpose()?,
        request_id: q
            .request_id
            .as_deref()
            .map(|v| safe_token(v, "requestId", 64))
            .transpose()?,
        trace_id: q
            .trace_id
            .as_deref()
            .map(|v| safe_token(v, "traceId", 64))
            .transpose()?,
        from,
        to,
        size,
    })
}

impl ValidatedAuditQuery {
    /// 生成 MySQL 参数化查询。所有值走 `push_bind`，租户过滤由 scope 强制注入。
    pub fn apply_sql(&self, qb: &mut QueryBuilder<'_, MySql>) {
        if let TenantScope::Tenant(t) = self.scope {
            qb.push(" AND tenant_id = ").push_bind(t);
        }
        if let Some(v) = &self.event_type {
            qb.push(" AND event_type = ").push_bind(v.clone());
        }
        if let Some(v) = &self.type_prefix {
            qb.push(" AND event_type LIKE ").push_bind(format!("{}%", v));
        }
        if let Some(v) = self.actor_user_id {
            qb.push(" AND actor_user_id = ").push_bind(v);
        }
        if let Some(v) = &self.resource_type {
            qb.push(" AND resource_type = ").push_bind(v.clone());
        }
        if let Some(v) = &self.resource_id {
            qb.push(" AND resource_id = ").push_bind(v.clone());
        }
        if let Some(v) = &self.result {
            qb.push(" AND result = ").push_bind(v.clone());
        }
        if let Some(v) = &self.request_id {
            qb.push(" AND request_id = ").push_bind(v.clone());
        }
        if let Some(v) = &self.trace_id {
            qb.push(" AND trace_id = ").push_bind(v.clone());
        }
        if let Some(v) = self.from {
            qb.push(" AND occurred_at >= ").push_bind(v);
        }
        if let Some(v) = self.to {
            qb.push(" AND occurred_at <= ").push_bind(v);
        }
    }

    /// 构造 ES DSL：只由已校验字段生成 term/range filter，**不拼接任何客户端原始 JSON**。
    /// 平台级（已持独立令牌）才允许不带 tenant filter。
    pub fn build_es_dsl(&self) -> Value {
        let mut filters: Vec<Value> = Vec::new();
        if let TenantScope::Tenant(t) = self.scope {
            filters.push(json!({ "term": { "tenant_id": t } }));
        }
        if let Some(v) = &self.event_type {
            filters.push(json!({ "term": { "event_type.keyword": v } }));
        }
        if let Some(v) = &self.type_prefix {
            filters.push(json!({ "prefix": { "event_type.keyword": v } }));
        }
        if let Some(v) = self.actor_user_id {
            filters.push(json!({ "term": { "actor_user_id": v } }));
        }
        if let Some(v) = &self.resource_type {
            filters.push(json!({ "term": { "resource_type.keyword": v } }));
        }
        if let Some(v) = &self.resource_id {
            filters.push(json!({ "term": { "resource_id.keyword": v } }));
        }
        if let Some(v) = &self.result {
            filters.push(json!({ "term": { "result.keyword": v } }));
        }
        if let Some(v) = &self.request_id {
            filters.push(json!({ "term": { "request_id.keyword": v } }));
        }
        if let Some(v) = &self.trace_id {
            filters.push(json!({ "term": { "trace_id.keyword": v } }));
        }
        let mut range = serde_json::Map::new();
        if let Some(v) = self.from {
            range.insert(
                "gte".into(),
                json!(v.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()),
            );
        }
        if let Some(v) = self.to {
            range.insert(
                "lte".into(),
                json!(v.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()),
            );
        }
        if !range.is_empty() {
            filters.push(json!({ "range": { "occurred_at": range } }));
        }

        json!({
            "size": self.size,
            "track_total_hits": false,
            "sort": [{ "occurred_at": { "order": "desc" } }],
            "query": { "bool": { "filter": filters } }
        })
    }
}

/// 路径参数（eventId / exportId / resourceId）复用同一套安全字符集校验。
pub fn safe_id(value: &str, field: &str) -> ApiResult<String> {
    safe_token(value, field, 128)
}

/// 导出任务的时间范围校验（与查询共用上限）。
pub fn validate_time_range(from: Option<&str>, to: Option<&str>) -> ApiResult<()> {
    let f = from.map(parse_ts).transpose()?;
    let t = to.map(parse_ts).transpose()?;
    if let (Some(a), Some(b)) = (f, t) {
        if b <= a {
            return Err(ApiError::bad_request("to 必须晚于 from"));
        }
        if (b - a).num_days() > MAX_RANGE_DAYS {
            return Err(ApiError::bad_request(format!(
                "导出时间跨度不得超过 {} 天",
                MAX_RANGE_DAYS
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn q(size: Option<i64>) -> AuditQuery {
        AuditQuery {
            tenant_id: None,
            event_type: None,
            actor_user_id: None,
            resource_type: None,
            resource_id: None,
            result: None,
            request_id: None,
            trace_id: None,
            from: None,
            to: None,
            size,
        }
    }

    #[test]
    fn forged_platform_header_cannot_bypass_tenant_filter() {
        let mut h = HeaderMap::new();
        h.insert("x-platform-scope", HeaderValue::from_static("true"));
        let mut input = q(None);
        input.tenant_id = Some(7);
        // 即使伪造平台头，有 tenantId 也强制按租户过滤
        let v = validate(input, &h, Some("secret"), None).unwrap();
        assert_eq!(v.scope, TenantScope::Tenant(7));
        let dsl = v.build_es_dsl();
        assert!(dsl.to_string().contains("\"tenant_id\":7"));
    }

    #[test]
    fn platform_scope_requires_independent_token() {
        let mut h = HeaderMap::new();
        h.insert("x-platform-scope", HeaderValue::from_static("true"));
        assert!(validate(q(None), &h, None, None).is_err());
        assert!(validate(q(None), &h, Some("secret"), None).is_err());

        h.insert("x-platform-token", HeaderValue::from_static("secret"));
        let v = validate(q(None), &h, Some("secret"), None).unwrap();
        assert_eq!(v.scope, TenantScope::Platform);
    }

    #[test]
    fn dsl_injection_characters_are_rejected() {
        let h = HeaderMap::new();
        let mut input = q(None);
        input.tenant_id = Some(1);
        input.event_type = Some("{\"query\":{\"match_all\":{}}}".into());
        assert!(validate(input, &h, None, None).is_err());

        let mut input2 = q(None);
        input2.tenant_id = Some(1);
        input2.resource_id = Some("*".into());
        assert!(validate(input2, &h, None, None).is_err());
    }

    #[test]
    fn limits_are_enforced() {
        let h = HeaderMap::new();
        assert!(validate(q(Some(201)), &h, None, None).is_err());
        let mut input = q(None);
        input.tenant_id = Some(1);
        input.from = Some("2026-01-01T00:00:00Z".into());
        input.to = Some("2026-10-01T00:00:00Z".into());
        assert!(validate(input, &h, None, None).is_err());
    }

    #[test]
    fn es_dsl_always_carries_tenant_filter_for_tenant_scope() {
        let h = HeaderMap::new();
        let mut input = q(Some(20));
        input.tenant_id = Some(42);
        input.result = Some("SUCCESS".into());
        let v = validate(input, &h, None, None).unwrap();
        let dsl = v.build_es_dsl();
        let filters = dsl["query"]["bool"]["filter"].as_array().unwrap();
        assert!(filters.iter().any(|f| f["term"]["tenant_id"] == json!(42)));
        assert_eq!(dsl["size"], json!(20));
    }
}
