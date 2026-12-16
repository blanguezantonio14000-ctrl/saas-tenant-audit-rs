//! 告警工程化 API 与集成（ADR-ALERT-001）。
//!
//! - 规则 CRUD：`GET|POST /internal/v1/alerts/rules`
//! - 通道 CRUD：`GET|POST /internal/v1/alerts/channels`
//! - SIEM 清单：`GET /internal/v1/alerts/siem/exports`、`POST .../publish`
//! - 集成：`evaluate_and_emit()` 供 alert.rs 在告警命中后调用（评估规则 + 生成 SIEM 出口）

use crate::state::AppState;
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::Row;
use tenant_audit_common::alerting::{
    AlertEvent, AlertRule, AlertSeverity, ChannelType, NotificationChannel, SiemEvent, ThresholdMode,
    build_notification, build_siem_event, evaluate_rule, validate_rule,
};
use tenant_audit_common::{ApiEnvelope, ApiError, ApiResult, codes};

fn db_err(e: impl std::fmt::Display) -> ApiError {
    ApiError::hidden(codes::SYSTEM_ERROR, StatusCode::INTERNAL_SERVER_ERROR, e)
}

// ---------------------------------------------------------------- 规则

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveRuleRequest {
    pub rule_id: String,
    pub tenant_id: i64,
    pub alert_type: String,
    pub mode: String,
    #[serde(default)]
    pub threshold_count: i64,
    #[serde(default = "default_window")]
    pub window_minutes: i64,
    #[serde(default = "default_multiplier")]
    pub baseline_multiplier: f64,
    #[serde(default)]
    pub min_baseline: f64,
    #[serde(default = "default_severity")]
    pub severity: String,
}

fn default_window() -> i64 {
    5
}
fn default_multiplier() -> f64 {
    2.0
}
fn default_severity() -> String {
    "WARN".into()
}

fn parse_mode(s: &str) -> ApiResult<ThresholdMode> {
    match s.to_ascii_uppercase().as_str() {
        "STATIC_COUNT" => Ok(ThresholdMode::StaticCount),
        "DYNAMIC_BASELINE" => Ok(ThresholdMode::DynamicBaseline),
        _ => Err(ApiError::bad_request(
            "mode 仅允许 STATIC_COUNT / DYNAMIC_BASELINE",
        )),
    }
}

fn parse_severity(s: &str) -> ApiResult<AlertSeverity> {
    match s.to_ascii_uppercase().as_str() {
        "INFO" => Ok(AlertSeverity::Info),
        "WARN" => Ok(AlertSeverity::Warn),
        "CRITICAL" => Ok(AlertSeverity::Critical),
        _ => Err(ApiError::bad_request("severity 仅允许 INFO / WARN / CRITICAL")),
    }
}

pub async fn list_rules(
    State(state): State<AppState>,
    Path(tenant_id): Path<i64>,
) -> ApiResult<ApiEnvelope<Value>> {
    let rows = sqlx::query(
        "SELECT rule_id, tenant_id, alert_type, mode, threshold_count, window_minutes, \
         baseline_multiplier, min_baseline, severity, status \
         FROM sta_alert_rule WHERE tenant_id = ? ORDER BY alert_type, rule_id",
    )
    .bind(tenant_id)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    let items: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "ruleId": r.try_get::<String,_>("rule_id").unwrap_or_default(),
                "tenantId": r.try_get::<i64,_>("tenant_id").unwrap_or_default(),
                "alertType": r.try_get::<String,_>("alert_type").unwrap_or_default(),
                "mode": r.try_get::<String,_>("mode").unwrap_or_default(),
                "thresholdCount": r.try_get::<i64,_>("threshold_count").unwrap_or_default(),
                "windowMinutes": r.try_get::<i64,_>("window_minutes").unwrap_or_default(),
                "baselineMultiplier": r.try_get::<f64,_>("baseline_multiplier").unwrap_or_default(),
                "minBaseline": r.try_get::<f64,_>("min_baseline").unwrap_or_default(),
                "severity": r.try_get::<String,_>("severity").unwrap_or_default(),
                "status": r.try_get::<String,_>("status").unwrap_or_default(),
            })
        })
        .collect();
    Ok(ApiEnvelope::success(
        json!({ "items": items, "size": items.len() }),
    ))
}

pub async fn save_rule(
    State(state): State<AppState>,
    Json(req): Json<SaveRuleRequest>,
) -> ApiResult<ApiEnvelope<Value>> {
    let rule = AlertRule {
        rule_id: req.rule_id,
        tenant_id: req.tenant_id,
        alert_type: req.alert_type,
        mode: parse_mode(&req.mode)?,
        threshold_count: req.threshold_count,
        window_minutes: req.window_minutes,
        baseline_multiplier: req.baseline_multiplier,
        min_baseline: req.min_baseline,
        severity: parse_severity(&req.severity)?,
        enabled: true,
    };
    validate_rule(&rule).map_err(|e| ApiError::bad_request(format!("规则不合法: {}", e)))?;
    let mode_str = match rule.mode {
        ThresholdMode::StaticCount => "STATIC_COUNT",
        ThresholdMode::DynamicBaseline => "DYNAMIC_BASELINE",
    };
    sqlx::query(
        "INSERT INTO sta_alert_rule \
         (rule_id, tenant_id, alert_type, mode, threshold_count, window_minutes, \
          baseline_multiplier, min_baseline, severity, status) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE') \
         ON DUPLICATE KEY UPDATE mode=VALUES(mode), threshold_count=VALUES(threshold_count), \
         window_minutes=VALUES(window_minutes), baseline_multiplier=VALUES(baseline_multiplier), \
         min_baseline=VALUES(min_baseline), severity=VALUES(severity), status='ACTIVE'",
    )
    .bind(&rule.rule_id)
    .bind(rule.tenant_id)
    .bind(&rule.alert_type)
    .bind(mode_str)
    .bind(rule.threshold_count)
    .bind(rule.window_minutes)
    .bind(rule.baseline_multiplier)
    .bind(rule.min_baseline)
    .bind(rule.severity.as_str())
    .execute(&state.db)
    .await
    .map_err(db_err)?;
    Ok(ApiEnvelope::success(
        json!({ "ruleId": rule.rule_id, "status": "ACTIVE" }),
    ))
}

// ---------------------------------------------------------------- 通知通道

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveChannelRequest {
    pub channel_id: String,
    pub tenant_id: i64,
    pub channel_type: String,
    pub endpoint: String,
    #[serde(default)]
    pub alert_types: Vec<String>,
}

fn parse_channel_type(s: &str) -> ApiResult<ChannelType> {
    match s.to_ascii_uppercase().as_str() {
        "WEBHOOK" => Ok(ChannelType::Webhook),
        "SLACK" => Ok(ChannelType::Slack),
        "EMAIL" => Ok(ChannelType::Email),
        _ => Err(ApiError::bad_request(
            "channelType 仅允许 WEBHOOK / SLACK / EMAIL",
        )),
    }
}

pub async fn list_channels(
    State(state): State<AppState>,
    Path(tenant_id): Path<i64>,
) -> ApiResult<ApiEnvelope<Value>> {
    let rows = sqlx::query(
        "SELECT channel_id, tenant_id, channel_type, endpoint, alert_types, status \
         FROM sta_alert_channel WHERE tenant_id = ? ORDER BY channel_id",
    )
    .bind(tenant_id)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    let items: Vec<Value> = rows
        .iter()
        .map(|r| {
            // endpoint 可能含敏感路径，列表只回显掩码后的主机部分（安全红线：不展开凭证）
            let endpoint: String = r.try_get("endpoint").unwrap_or_default();
            let masked = mask_endpoint(&endpoint);
            json!({
                "channelId": r.try_get::<String,_>("channel_id").unwrap_or_default(),
                "tenantId": r.try_get::<i64,_>("tenant_id").unwrap_or_default(),
                "channelType": r.try_get::<String,_>("channel_type").unwrap_or_default(),
                "endpointMasked": masked,
                "alertTypes": r.try_get::<Value,_>("alert_types").ok(),
                "status": r.try_get::<String,_>("status").unwrap_or_default(),
            })
        })
        .collect();
    Ok(ApiEnvelope::success(
        json!({ "items": items, "size": items.len() }),
    ))
}

/// 掩码 endpoint：保留 scheme + host，去掉 path/query 与用户信息。
fn mask_endpoint(endpoint: &str) -> String {
    if let Some(rest) = endpoint.split("://").nth(1) {
        let host = rest.split('/').next().unwrap_or(rest);
        let host = host.rsplit('@').next().unwrap_or(host);
        format!("{}://{}", endpoint.split("://").next().unwrap_or(""), host)
    } else if endpoint.contains('@') {
        // 邮箱：保留域名
        format!("***@{}", endpoint.rsplit('@').next().unwrap_or(""))
    } else {
        "***".to_owned()
    }
}

pub async fn save_channel(
    State(state): State<AppState>,
    Json(req): Json<SaveChannelRequest>,
) -> ApiResult<ApiEnvelope<Value>> {
    parse_channel_type(&req.channel_type)?;
    if req.endpoint.trim().is_empty() {
        return Err(ApiError::bad_request("endpoint 不能为空"));
    }
    sqlx::query(
        "INSERT INTO sta_alert_channel \
         (channel_id, tenant_id, channel_type, endpoint, alert_types, status) \
         VALUES (?, ?, ?, ?, ?, 'ACTIVE') \
         ON DUPLICATE KEY UPDATE channel_type=VALUES(channel_type), endpoint=VALUES(endpoint), \
         alert_types=VALUES(alert_types), status='ACTIVE'",
    )
    .bind(&req.channel_id)
    .bind(req.tenant_id)
    .bind(req.channel_type.to_ascii_uppercase())
    .bind(&req.endpoint)
    .bind(serde_json::to_value(&req.alert_types).map_err(db_err)?)
    .execute(&state.db)
    .await
    .map_err(db_err)?;
    Ok(ApiEnvelope::success(json!({
        "channelId": req.channel_id,
        "status": "ACTIVE"
    })))
}

// ---------------------------------------------------------------- SIEM 出口

pub async fn list_siem_exports(
    State(state): State<AppState>,
    Path(tenant_id): Path<i64>,
) -> ApiResult<ApiEnvelope<Value>> {
    let rows = sqlx::query(
        "SELECT siem_event_id, alert_id, alert_type, severity, schema_version, \
         publish_status, retry_count, published_at \
         FROM sta_siem_export WHERE tenant_id = ? ORDER BY id",
    )
    .bind(tenant_id)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    let items: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "siemEventId": r.try_get::<String,_>("siem_event_id").unwrap_or_default(),
                "alertId": r.try_get::<String,_>("alert_id").unwrap_or_default(),
                "alertType": r.try_get::<String,_>("alert_type").unwrap_or_default(),
                "severity": r.try_get::<String,_>("severity").unwrap_or_default(),
                "schemaVersion": r.try_get::<String,_>("schema_version").unwrap_or_default(),
                "status": r.try_get::<String,_>("publish_status").unwrap_or_default(),
                "retryCount": r.try_get::<i32,_>("retry_count").unwrap_or_default(),
                "publishedAt": r.try_get::<Option<chrono::NaiveDateTime>,_>("published_at").ok().flatten(),
            })
        })
        .collect();
    Ok(ApiEnvelope::success(
        json!({ "items": items, "size": items.len() }),
    ))
}

pub async fn publish_siem_export(
    State(state): State<AppState>,
    Path((tenant_id, siem_event_id)): Path<(i64, String)>,
) -> ApiResult<ApiEnvelope<Value>> {
    let result = sqlx::query(
        "UPDATE sta_siem_export SET publish_status='PUBLISHED', published_at=NOW(3), last_error=NULL \
         WHERE tenant_id = ? AND siem_event_id = ? AND publish_status = 'PENDING'",
    )
    .bind(tenant_id)
    .bind(&siem_event_id)
    .execute(&state.db)
    .await
    .map_err(db_err)?;
    if result.rows_affected() == 0 {
        return Err(ApiError::not_found("SIEM 出口不存在或已发布"));
    }
    Ok(ApiEnvelope::success(
        json!({ "siemEventId": siem_event_id, "status": "PUBLISHED" }),
    ))
}

// ---------------------------------------------------------------- 集成入口

/// 告警命中后的工程化处理（由 alert.rs 调用，失败只记录不阻断主告警写入）。
///
/// 1) 加载该租户+alertType 的启用规则，逐条评估（计数由参数提供）
/// 2) 任一规则触发 → 生成 SIEM 标准化事件写 sta_siem_export（PENDING）
/// 3) 构造通知 payload 清单（记录到告警 detail，实际发送由部署层 sink 承接）
pub async fn evaluate_and_emit(state: &AppState, alert: &AlertEvent, observed: i64) -> Result<Value, String> {
    let rule_rows = sqlx::query(
        "SELECT rule_id, mode, threshold_count, window_minutes, baseline_multiplier, \
         min_baseline, severity FROM sta_alert_rule \
         WHERE tenant_id = ? AND alert_type = ? AND status = 'ACTIVE'",
    )
    .bind(alert.tenant_id)
    .bind(&alert.alert_type)
    .fetch_all(&state.db)
    .await
    .map_err(|e| format!("加载告警规则失败: {}", e))?;

    let mut triggered = None;
    for r in &rule_rows {
        let mode = match r.try_get::<String, _>("mode").unwrap_or_default().as_str() {
            "DYNAMIC_BASELINE" => ThresholdMode::DynamicBaseline,
            _ => ThresholdMode::StaticCount,
        };
        let rule = AlertRule {
            rule_id: r.try_get("rule_id").unwrap_or_default(),
            tenant_id: alert.tenant_id,
            alert_type: alert.alert_type.clone(),
            mode,
            threshold_count: r.try_get("threshold_count").unwrap_or_default(),
            window_minutes: r.try_get("window_minutes").unwrap_or_default(),
            baseline_multiplier: r.try_get("baseline_multiplier").unwrap_or_default(),
            min_baseline: r.try_get("min_baseline").unwrap_or_default(),
            severity: match r.try_get::<String, _>("severity").unwrap_or_default().as_str() {
                "CRITICAL" => AlertSeverity::Critical,
                "INFO" => AlertSeverity::Info,
                _ => AlertSeverity::Warn,
            },
            enabled: true,
        };
        // 动态阈值历史：用最近 N 个窗口的告警计数（简化为按 alert_type 的历史小时桶计数）
        let history: Vec<f64> = if rule.mode == ThresholdMode::DynamicBaseline {
            load_history_counts(state, alert.tenant_id, &alert.alert_type, rule.window_minutes)
                .await
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let eval = evaluate_rule(&rule, observed, &history);
        if eval.triggered {
            triggered = Some((rule, eval));
            break;
        }
    }

    let Some((rule, eval)) = triggered else {
        return Ok(json!({ "ruleMatched": false, "observed": observed }));
    };

    // 生成 SIEM 标准化事件（severity 用规则提升后的等级）
    let mut siem_alert = alert.clone();
    siem_alert.severity = eval.severity;
    let siem: SiemEvent = build_siem_event(&siem_alert, "1.0");
    sqlx::query(
        "INSERT IGNORE INTO sta_siem_export \
         (siem_event_id, tenant_id, alert_id, alert_type, severity, schema_version, payload, content_sha256) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&siem.event_id)
    .bind(siem.tenant_id)
    .bind(&siem.event_id)
    .bind(&siem.alert_type)
    .bind(&siem.severity)
    .bind(&siem.schema_version)
    .bind(serde_json::to_value(&siem).map_err(|e| e.to_string())?)
    .bind(&siem.content_sha256)
    .execute(&state.db)
    .await
    .map_err(|e| format!("写 SIEM 出口失败: {}", e))?;

    // 构造通知 payload 清单（不实际发送；部署层 sink 消费）
    let channels = load_channels(state, alert.tenant_id).await.unwrap_or_default();
    let notifications: Vec<Value> = channels
        .iter()
        .filter_map(|c| build_notification(c, alert).ok())
        .collect();

    Ok(json!({
        "ruleMatched": true,
        "ruleId": rule.rule_id,
        "severity": eval.severity.as_str(),
        "observed": observed,
        "threshold": eval.threshold,
        "siemEventId": siem.event_id,
        "siemContentSha256": siem.content_sha256,
        "notificationCount": notifications.len(),
    }))
}

/// 加载通知通道（明细含 endpoint，仅内部使用，不外回）。
async fn load_channels(state: &AppState, tenant_id: i64) -> Result<Vec<NotificationChannel>, String> {
    let rows = sqlx::query(
        "SELECT channel_id, channel_type, endpoint, alert_types \
         FROM sta_alert_channel WHERE tenant_id = ? AND status = 'ACTIVE'",
    )
    .bind(tenant_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| e.to_string())?;
    Ok(rows
        .iter()
        .map(|r| NotificationChannel {
            channel_id: r.try_get("channel_id").unwrap_or_default(),
            tenant_id,
            channel_type: match r
                .try_get::<String, _>("channel_type")
                .unwrap_or_default()
                .as_str()
            {
                "SLACK" => ChannelType::Slack,
                "EMAIL" => ChannelType::Email,
                _ => ChannelType::Webhook,
            },
            endpoint: r.try_get("endpoint").unwrap_or_default(),
            alert_types: r
                .try_get::<Option<Value>, _>("alert_types")
                .ok()
                .flatten()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default(),
            enabled: true,
        })
        .collect())
}

/// 动态阈值历史：最近 window_minutes 个 1 分钟桶的告警计数（简化历史序列）。
async fn load_history_counts(
    state: &AppState,
    tenant_id: i64,
    alert_type: &str,
    window_minutes: i64,
) -> Result<Vec<f64>, String> {
    let rows = sqlx::query(
        "SELECT COUNT(*) AS c FROM sta_security_alert \
         WHERE tenant_id = ? AND alert_type = ? \
           AND created_at >= DATE_SUB(NOW(3), INTERVAL ? MINUTE) \
         GROUP BY MINUTE(created_at)",
    )
    .bind(tenant_id)
    .bind(alert_type)
    .bind(window_minutes)
    .fetch_all(&state.db)
    .await
    .map_err(|e| e.to_string())?;
    Ok(rows
        .iter()
        .map(|r| r.try_get::<i64, _>("c").unwrap_or_default() as f64)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_endpoint_hides_path_and_credentials() {
        assert_eq!(
            mask_endpoint("https://user:pass@hooks.example.com/secret/abc"),
            "https://hooks.example.com"
        );
        assert_eq!(mask_endpoint("ops@example.com"), "***@example.com");
        assert_eq!(mask_endpoint("weird"), "***");
    }

    #[test]
    fn parsers_accept_valid_values() {
        assert_eq!(parse_mode("static_count").unwrap(), ThresholdMode::StaticCount);
        assert_eq!(parse_severity("critical").unwrap(), AlertSeverity::Critical);
        assert_eq!(parse_channel_type("slack").unwrap(), ChannelType::Slack);
        assert!(parse_mode("bogus").is_err());
    }
}
