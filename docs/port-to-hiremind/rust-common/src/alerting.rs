//! 实时告警工程化引擎（ADR-ALERT-001）。
//!
//! 对标腾讯云 CLS 定时 SQL / 动态阈值 / 多通道，Azure Sentinel / GCP Pub-Sub /
//! AWS EventBridge 的标准化事件出口。核心为**无 IO 纯函数**。
//!
//! - 规则：静态阈值（窗口计数）+ 动态阈值（滑动基线 mean + k×stddev）
//! - 通知：Webhook/Slack/Email 结构化 payload（不含凭证，不实际发送）
//! - SIEM：标准化事件 schema + SHA256 内容哈希

use serde::{Deserialize, Serialize};

/// 告警等级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum AlertSeverity {
    Info,
    Warn,
    Critical,
}

impl AlertSeverity {
    pub fn as_str(&self) -> &'static str {
        match self {
            AlertSeverity::Info => "INFO",
            AlertSeverity::Warn => "WARN",
            AlertSeverity::Critical => "CRITICAL",
        }
    }
}

/// 阈值模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ThresholdMode {
    /// 窗口内事件数 ≥ 阈值。
    StaticCount,
    /// 当前值 > mean + k×stddev（样本不足用 minBaseline 兜底）。
    DynamicBaseline,
}

/// 告警规则。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertRule {
    pub rule_id: String,
    pub tenant_id: i64,
    /// 作用的告警类型（白名单四类之一）。
    pub alert_type: String,
    pub mode: ThresholdMode,
    /// 静态阈值：窗口内事件数 ≥ 该值触发。
    #[serde(default)]
    pub threshold_count: i64,
    /// 窗口分钟数（定时聚合语义）。
    #[serde(default = "default_window")]
    pub window_minutes: i64,
    /// 动态阈值：标准差倍数 k。
    #[serde(default = "default_multiplier")]
    pub baseline_multiplier: f64,
    /// 动态阈值：基线过小或样本不足时的最小阈值（防误报）。
    #[serde(default)]
    pub min_baseline: f64,
    /// 命中后告警等级。
    #[serde(default = "default_severity")]
    pub severity: AlertSeverity,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

fn default_window() -> i64 {
    5
}
fn default_multiplier() -> f64 {
    2.0
}
fn default_severity() -> AlertSeverity {
    AlertSeverity::Warn
}
fn default_enabled() -> bool {
    true
}

/// 规则校验。
pub fn validate_rule(rule: &AlertRule) -> Result<(), String> {
    if rule.rule_id.trim().is_empty() {
        return Err("ruleId 不能为空".to_owned());
    }
    if rule.window_minutes <= 0 {
        return Err("windowMinutes 必须为正".to_owned());
    }
    match rule.mode {
        ThresholdMode::StaticCount if rule.threshold_count <= 0 => {
            Err("静态阈值 thresholdCount 必须为正".to_owned())
        }
        ThresholdMode::DynamicBaseline if rule.baseline_multiplier < 0.0 => {
            Err("baselineMultiplier 不能为负".to_owned())
        }
        _ => Ok(()),
    }
}

/// 算术均值。
pub fn mean(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    values.iter().sum::<f64>() / values.len() as f64
}

/// 总体标准差（population stddev，除以 n）。
pub fn stddev(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let m = mean(values);
    let variance = values.iter().map(|v| (v - m).powi(2)).sum::<f64>() / values.len() as f64;
    variance.sqrt()
}

/// 动态阈值计算：`max(min_baseline, mean + k×stddev)`。
pub fn dynamic_threshold(history: &[f64], rule: &AlertRule) -> f64 {
    let computed = mean(history) + rule.baseline_multiplier * stddev(history);
    computed.max(rule.min_baseline)
}

/// 规则评估结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleEvaluation {
    pub triggered: bool,
    pub severity: AlertSeverity,
    /// 计算出的阈值（静态为 thresholdCount，动态为 dynamic_threshold）。
    pub threshold: i64,
    /// 当前窗口计数。
    pub observed: i64,
}

/// 评估规则。
///
/// - `observed`：当前窗口内同类事件计数
/// - `history`：动态阈值用的历史窗口计数序列（静态模式忽略）
pub fn evaluate_rule(rule: &AlertRule, observed: i64, history: &[f64]) -> RuleEvaluation {
    if !rule.enabled {
        return RuleEvaluation {
            triggered: false,
            severity: rule.severity,
            threshold: 0,
            observed,
        };
    }
    let (threshold, triggered) = match rule.mode {
        ThresholdMode::StaticCount => (rule.threshold_count, observed >= rule.threshold_count),
        ThresholdMode::DynamicBaseline => {
            let t = dynamic_threshold(history, rule) as i64;
            // 严格大于，且当前值需超过 min_baseline 才触发（防样本不足误报）
            let triggered = observed > t && observed as f64 > rule.min_baseline;
            (t, triggered)
        }
    };
    RuleEvaluation {
        triggered,
        severity: if triggered {
            rule.severity
        } else {
            AlertSeverity::Info
        },
        threshold,
        observed,
    }
}

/// 告警输入（供通知/SIEM 构造）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertEvent {
    pub alert_id: String,
    pub tenant_id: i64,
    pub alert_type: String,
    pub severity: AlertSeverity,
    pub title: String,
    pub detail: String,
    pub occurred_at: String,
}

/// 通知通道类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ChannelType {
    Webhook,
    Slack,
    Email,
}

/// 通知通道配置（endpoint 不含凭证；凭证由部署层注入）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationChannel {
    pub channel_id: String,
    pub tenant_id: i64,
    pub channel_type: ChannelType,
    /// 目标地址（URL / 邮箱）；不含密钥。
    pub endpoint: String,
    /// 订阅的告警类型；空 = 全部。
    #[serde(default)]
    pub alert_types: Vec<String>,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

/// 通道是否订阅该告警类型（空列表 = 订阅全部）。
fn channel_subscribes(channel: &NotificationChannel, alert: &AlertEvent) -> bool {
    channel.enabled
        && (channel.alert_types.is_empty()
            || channel
                .alert_types
                .iter()
                .any(|t| t == &alert.alert_type || t == "*"))
}

/// 构造通知 payload（纯函数，不发送）。
pub fn build_notification(
    channel: &NotificationChannel,
    alert: &AlertEvent,
) -> Result<serde_json::Value, String> {
    if !channel_subscribes(channel, alert) {
        return Err("通道未订阅该告警类型或已停用".to_owned());
    }
    let payload = match channel.channel_type {
        ChannelType::Webhook => serde_json::json!({
            "type": "alert",
            "alertId": alert.alert_id,
            "tenantId": alert.tenant_id,
            "alertType": alert.alert_type,
            "severity": alert.severity.as_str(),
            "title": alert.title,
            "detail": alert.detail,
            "occurredAt": alert.occurred_at,
        }),
        ChannelType::Slack => serde_json::json!({
            "text": format!("[{}] {} — {}", alert.severity.as_str(), alert.alert_type, alert.title),
            "blocks": [{
                "type": "section",
                "text": { "type": "mrkdwn", "text": format!("*{}*\n{}", alert.title, alert.detail) }
            }]
        }),
        ChannelType::Email => serde_json::json!({
            "to": channel.endpoint,
            "subject": format!("[{}] {}", alert.severity.as_str(), alert.title),
            "body": alert.detail,
        }),
    };
    Ok(payload)
}

/// 标准化 SIEM 事件。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SiemEvent {
    pub schema_version: String,
    pub event_id: String,
    pub tenant_id: i64,
    pub alert_type: String,
    pub severity: String,
    pub title: String,
    pub occurred_at: String,
    /// 内容确定性哈希。
    pub content_sha256: String,
}

/// 构造 SIEM 标准化事件（含 SHA-256 内容哈希）。
pub fn build_siem_event(alert: &AlertEvent, schema_version: &str) -> SiemEvent {
    let canonical = format!(
        "{}|{}|{}|{}|{}|{}|{}",
        schema_version,
        alert.alert_id,
        alert.tenant_id,
        alert.alert_type,
        alert.severity.as_str(),
        alert.title,
        alert.occurred_at
    );
    SiemEvent {
        schema_version: schema_version.to_owned(),
        event_id: alert.alert_id.clone(),
        tenant_id: alert.tenant_id,
        alert_type: alert.alert_type.clone(),
        severity: alert.severity.as_str().to_owned(),
        title: alert.title.clone(),
        occurred_at: alert.occurred_at.clone(),
        content_sha256: sha256_hex(canonical.as_bytes()),
    }
}

/// 最小 SHA-256（与 retention.rs 同构，零依赖）。
fn sha256_hex(data: &[u8]) -> String {
    use std::convert::TryInto;
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d) = (h[0], h[1], h[2], h[3]);
        let (mut e, mut f, mut g, mut hh) = (h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{:08x}", word));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(mode: ThresholdMode) -> AlertRule {
        AlertRule {
            rule_id: "r1".into(),
            tenant_id: 1,
            alert_type: "ADMIN_CREATED".into(),
            mode,
            threshold_count: 3,
            window_minutes: 5,
            baseline_multiplier: 2.0,
            min_baseline: 2.0,
            severity: AlertSeverity::Critical,
            enabled: true,
        }
    }

    fn alert() -> AlertEvent {
        AlertEvent {
            alert_id: "alt_1".into(),
            tenant_id: 1,
            alert_type: "ADMIN_CREATED".into(),
            severity: AlertSeverity::Warn,
            title: "管理员新增".into(),
            detail: "user 42 created admin".into(),
            occurred_at: "2026-12-16T10:00:00.000Z".into(),
        }
    }

    #[test]
    fn static_threshold_hit_and_miss() {
        let r = rule(ThresholdMode::StaticCount);
        let miss = evaluate_rule(&r, 2, &[]);
        assert!(!miss.triggered);
        let hit = evaluate_rule(&r, 3, &[]);
        assert!(hit.triggered);
        assert_eq!(hit.severity, AlertSeverity::Critical);
        assert_eq!(hit.threshold, 3);
    }

    #[test]
    fn mean_and_stddev() {
        assert_eq!(mean(&[1.0, 2.0, 3.0]), 2.0);
        assert!((stddev(&[1.0, 2.0, 3.0]) - 0.81649658).abs() < 1e-6);
        assert_eq!(stddev(&[]), 0.0);
    }

    #[test]
    fn dynamic_threshold_uses_mean_plus_k_stddev() {
        let r = rule(ThresholdMode::DynamicBaseline);
        let history = [1.0, 1.0, 2.0, 2.0, 4.0];
        let t = dynamic_threshold(&history, &r);
        // mean=2, stddev≈1.1, k=2 → ≈4.2
        assert!(t > 4.0 && t < 5.0);
        assert_eq!(evaluate_rule(&r, 5, &history).threshold, t as i64);
    }

    #[test]
    fn dynamic_threshold_min_baseline_guard() {
        let r = rule(ThresholdMode::DynamicBaseline);
        let t = dynamic_threshold(&[], &r);
        assert_eq!(t, 2.0); // 空历史 → minBaseline 兜底
        // 观测值等于 minBaseline 不触发（严格大于）
        assert!(!evaluate_rule(&r, 2, &[]).triggered);
        assert!(evaluate_rule(&r, 3, &[]).triggered);
    }

    #[test]
    fn disabled_rule_never_triggers() {
        let mut r = rule(ThresholdMode::StaticCount);
        r.enabled = false;
        assert!(!evaluate_rule(&r, 999, &[]).triggered);
    }

    #[test]
    fn validate_rule_catches_invalid() {
        let mut r = rule(ThresholdMode::StaticCount);
        r.window_minutes = 0;
        assert!(validate_rule(&r).is_err());
        r.window_minutes = 5;
        r.threshold_count = 0;
        assert!(validate_rule(&r).is_err());
        r.threshold_count = 3;
        assert!(validate_rule(&r).is_ok());
    }

    #[test]
    fn notification_payloads_by_channel() {
        let a = alert();
        let webhook = NotificationChannel {
            channel_id: "c1".into(),
            tenant_id: 1,
            channel_type: ChannelType::Webhook,
            endpoint: "https://example/hook".into(),
            alert_types: vec![],
            enabled: true,
        };
        let p = build_notification(&webhook, &a).unwrap();
        assert_eq!(p["type"], "alert");
        assert_eq!(p["severity"], "WARN");

        let slack = NotificationChannel {
            channel_type: ChannelType::Slack,
            ..webhook.clone()
        };
        let p2 = build_notification(&slack, &a).unwrap();
        assert!(p2["text"].as_str().unwrap().contains("ADMIN_CREATED"));

        let email = NotificationChannel {
            channel_type: ChannelType::Email,
            endpoint: "ops@example.com".into(),
            ..webhook.clone()
        };
        let p3 = build_notification(&email, &a).unwrap();
        assert_eq!(p3["to"], "ops@example.com");
    }

    #[test]
    fn notification_respects_subscription() {
        let a = alert();
        let ch = NotificationChannel {
            channel_id: "c1".into(),
            tenant_id: 1,
            channel_type: ChannelType::Webhook,
            endpoint: "https://x".into(),
            alert_types: vec!["AUDIT_EXPORTED".into()],
            enabled: true,
        };
        assert!(build_notification(&ch, &a).is_err());
        let ch2 = NotificationChannel {
            alert_types: vec!["*".into()],
            ..ch
        };
        assert!(build_notification(&ch2, &a).is_ok());
    }

    #[test]
    fn siem_event_is_deterministic_with_sha256() {
        let a = alert();
        let e1 = build_siem_event(&a, "1.0");
        let e2 = build_siem_event(&a, "1.0");
        assert_eq!(e1, e2);
        assert_eq!(e1.content_sha256.len(), 64);
        assert_eq!(e1.severity, "WARN");
        assert_eq!(e1.schema_version, "1.0");
        // SHA256 标准向量自校验（同构实现）
        assert_eq!(
            super::sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
