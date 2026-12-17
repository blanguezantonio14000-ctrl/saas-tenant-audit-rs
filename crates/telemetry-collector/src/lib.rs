//! 遥测采集契约（SRS V1.0 §6.1 FR-OBS-001~006）。
//!
//! 设计原则：
//! - 纯函数/内存逻辑，不绑定任何具体后端（Prometheus/OTel 由部署层导出）；
//! - 遥测不可用不得阻塞核心业务：采集使用有界缓冲 + 容量丢弃；
//! - TraceID/RequestID/TenantID 关联，租户级遥测受访问控制；
//! - 敏感值（密码/令牌/密钥）在记录前被剥离，不进普通日志。
//!
//! 本 crate 不依赖任何 Agent，也不依赖 tenant-audit-common（避免循环）。

use std::collections::VecDeque;

/// 遥测记录类型（FR-LOG-001 区分业务/运行/安全/审计）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TelemetryKind {
    Metric,
    Log,
    Trace,
    Security,
}

impl TelemetryKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            TelemetryKind::Metric => "metric",
            TelemetryKind::Log => "log",
            TelemetryKind::Trace => "trace",
            TelemetryKind::Security => "security",
        }
    }
}

/// 一条关联遥测记录（FR-OBS-002）。
#[derive(Debug, Clone, PartialEq)]
pub struct TelemetryRecord {
    pub kind: TelemetryKind,
    pub trace_id: String,
    pub request_id: String,
    /// None = 平台作用域；Some = 租户作用域（不允许空串语义模糊，SRS §9.1）。
    pub tenant_id: Option<i64>,
    pub service: String,
    pub name: String,
    pub fields: serde_json::Map<String, serde_json::Value>,
    pub occurred_at: String,
}

/// 敏感键识别：命中即不写入普通遥测（FR-OBS-003）。
/// 大小写不敏感，覆盖 password/token/secret/key/凭据 常见命名。
pub fn is_sensitive_key(key: &str) -> bool {
    // 归一化分隔符：X-Api-Key / x_api_key / X API KEY 视为同一敏感键。
    let k = key.to_ascii_lowercase().replace(['-', ' '], "_");
    const SENSITIVE: &[&str] = &[
        "password",
        "passwd",
        "pwd",
        "token",
        "secret",
        "apikey",
        "api_key",
        "access_key",
        "private_key",
        "authorization",
        "credential",
        "cookie",
        "密钥",
        "密码",
        "口令",
    ];
    SENSITIVE.iter().any(|s| k.contains(s))
}

/// 剥离敏感字段：递归处理嵌套对象/数组，敏感键替换为 "[REDACTED]"（纯函数）。
pub fn sanitize_fields(fields: &serde_json::Map<String, serde_json::Value>) -> serde_json::Map<String, serde_json::Value> {
    fn clean(v: &serde_json::Value) -> serde_json::Value {
        match v {
            serde_json::Value::Object(m) => {
                let mut out = serde_json::Map::new();
                for (k, val) in m {
                    if is_sensitive_key(k) {
                        out.insert(k.clone(), serde_json::Value::String("[REDACTED]".to_owned()));
                    } else {
                        out.insert(k.clone(), clean(val));
                    }
                }
                serde_json::Value::Object(out)
            }
            serde_json::Value::Array(arr) => serde_json::Value::Array(arr.iter().map(clean).collect()),
            other => other.clone(),
        }
    }
    match clean(&serde_json::Value::Object(fields.clone())) {
        serde_json::Value::Object(m) => m,
        _ => serde_json::Map::new(),
    }
}

/// 租户范围校验（FR-OBS-006）：请求方 scope 必须匹配记录 scope。
/// 平台级记录（None）只有平台作用域（None）可读；租户不能读平台或其他租户。
pub fn tenant_can_read(requester: Option<i64>, record: Option<i64>) -> bool {
    match (requester, record) {
        (None, _) => true,            // 平台作用域可读全部
        (Some(r), Some(v)) => r == v, // 租户仅读自己
        (Some(_), None) => false,     // 租户不可读平台级遥测
    }
}

/// 有界遥测缓冲：容量满时丢弃最旧记录并计数（FR-OBS-004/005）。
/// 遥测后端不可用时，写入方只需丢弃，不阻塞业务。
#[derive(Debug, Clone)]
pub struct BoundedBuffer<T> {
    capacity: usize,
    items: VecDeque<T>,
    dropped: u64,
}

impl<T> BoundedBuffer<T> {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            items: VecDeque::new(),
            dropped: 0,
        }
    }

    /// 写入；缓冲满时丢弃最旧，返回是否被丢弃（用于指标）。
    pub fn push(&mut self, item: T) -> bool {
        let mut evicted = false;
        if self.items.len() >= self.capacity {
            self.items.pop_front();
            self.dropped += 1;
            evicted = true;
        }
        self.items.push_back(item);
        evicted
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// 丢弃计数（FR-OBS-005 必须记录丢弃数量）。
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// 批量排空（供导出器批量发送，FR-OBS-004）。
    pub fn drain(&mut self) -> Vec<T> {
        self.items.drain(..).collect()
    }
}

/// 丢弃策略（FR-OBS-004）：容量满时选择丢最旧/丢最新/拒绝。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverflowPolicy {
    DropOldest,
    DropNewest,
    Reject,
}

/// 按策略写入的返回值，供调用方记录指标。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngestOutcome {
    Accepted,
    DroppedOldest,
    DroppedNewest,
    Rejected,
}

/// 带显式丢弃策略的有界缓冲（遥测后端不可用时的降级路径）。
#[derive(Debug, Clone)]
pub struct PolicyBuffer<T> {
    inner: BoundedBuffer<T>,
    policy: OverflowPolicy,
}

impl<T> PolicyBuffer<T> {
    pub fn new(capacity: usize, policy: OverflowPolicy) -> Self {
        Self {
            inner: BoundedBuffer::new(capacity),
            policy,
        }
    }

    pub fn push(&mut self, item: T) -> IngestOutcome {
        match self.policy {
            OverflowPolicy::DropNewest => {
                if self.inner.len() >= self.inner.capacity {
                    self.inner.dropped += 1;
                    return IngestOutcome::DroppedNewest;
                }
                self.inner.push(item);
                IngestOutcome::Accepted
            }
            OverflowPolicy::Reject => {
                if self.inner.len() >= self.inner.capacity {
                    self.inner.dropped += 1;
                    return IngestOutcome::Rejected;
                }
                self.inner.push(item);
                IngestOutcome::Accepted
            }
            OverflowPolicy::DropOldest => {
                if self.inner.push(item) {
                    IngestOutcome::DroppedOldest
                } else {
                    IngestOutcome::Accepted
                }
            }
        }
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn dropped(&self) -> u64 {
        self.inner.dropped
    }

    pub fn drain(&mut self) -> Vec<T> {
        self.inner.drain()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(tenant: Option<i64>, fields: &[(&str, &str)]) -> TelemetryRecord {
        let mut m = serde_json::Map::new();
        for (k, v) in fields {
            m.insert((*k).to_owned(), serde_json::Value::String((*v).to_owned()));
        }
        TelemetryRecord {
            kind: TelemetryKind::Log,
            trace_id: "trace_1".to_owned(),
            request_id: "req_1".to_owned(),
            tenant_id: tenant,
            service: "tenant-service".to_owned(),
            name: "test".to_owned(),
            fields: m,
            occurred_at: "2026-12-17T00:00:00Z".to_owned(),
        }
    }

    #[test]
    fn sensitive_keys_are_detected_case_insensitively() {
        assert!(is_sensitive_key("Password"));
        assert!(is_sensitive_key("X-Api-Key"));
        assert!(is_sensitive_key("用户密码"));
        assert!(!is_sensitive_key("user_name"));
        assert!(!is_sensitive_key("trace_id"));
    }

    #[test]
    fn sanitize_removes_nested_sensitive_values() {
        let r = record(Some(1), &[("password", "hunter2"), ("user", "alice")]);
        let clean = sanitize_fields(&r.fields);
        assert_eq!(clean["password"], "[REDACTED]");
        assert_eq!(clean["user"], "alice");
    }

    #[test]
    fn sanitize_handles_nested_objects_and_arrays() {
        let mut m = serde_json::Map::new();
        m.insert(
            "outer".to_owned(),
            serde_json::json!({ "token": "abc", "items": [{"secret": "x"}, {"ok": "y"}] }),
        );
        let clean = sanitize_fields(&m);
        assert_eq!(clean["outer"]["token"], "[REDACTED]");
        assert_eq!(clean["outer"]["items"][0]["secret"], "[REDACTED]");
        assert_eq!(clean["outer"]["items"][1]["ok"], "y");
    }

    #[test]
    fn tenant_scope_is_enforced() {
        assert!(tenant_can_read(None, None));
        assert!(tenant_can_read(None, Some(1)));
        assert!(tenant_can_read(Some(1), Some(1)));
        assert!(!tenant_can_read(Some(1), Some(2)));
        assert!(!tenant_can_read(Some(1), None));
    }

    #[test]
    fn bounded_buffer_drops_oldest_and_counts() {
        let mut b = BoundedBuffer::new(2);
        assert!(!b.push(1));
        assert!(!b.push(2));
        assert!(b.push(3)); // 丢弃 1
        assert_eq!(b.dropped(), 1);
        assert_eq!(b.drain(), vec![2, 3]);
    }

    #[test]
    fn policy_buffer_reject_and_drop_newest() {
        let mut r = PolicyBuffer::new(1, OverflowPolicy::Reject);
        assert_eq!(r.push("a"), IngestOutcome::Accepted);
        assert_eq!(r.push("b"), IngestOutcome::Rejected);
        assert_eq!(r.dropped(), 1);

        let mut d = PolicyBuffer::new(1, OverflowPolicy::DropNewest);
        assert_eq!(d.push("a"), IngestOutcome::Accepted);
        assert_eq!(d.push("b"), IngestOutcome::DroppedNewest);
        assert_eq!(d.drain(), vec!["a"]);
    }

    #[test]
    fn empty_tenant_means_platform_scope_no_ambiguity() {
        let r = record(None, &[]);
        assert_eq!(r.tenant_id, None);
        assert!(tenant_can_read(None, r.tenant_id));
        assert!(!tenant_can_read(Some(99), r.tenant_id));
    }
}
