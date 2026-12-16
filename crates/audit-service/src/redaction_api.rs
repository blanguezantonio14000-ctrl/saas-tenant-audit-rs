//! 写入前脱敏接入（ADR-P1-001 §2.1）。
//!
//! ingest 写库前加载租户脱敏规则，对 payload 递归脱敏；原始敏感值不落库。
//! 规则 CRUD API 供配置；加载函数是 ingest 的适配点。

use crate::state::AppState;
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use tenant_audit_common::redaction::{RedactAction, RedactionRule, validate_rule};
use tenant_audit_common::{ApiEnvelope, ApiError, ApiResult, codes};

fn db_err(e: impl std::fmt::Display) -> ApiError {
    ApiError::hidden(codes::SYSTEM_ERROR, StatusCode::INTERNAL_SERVER_ERROR, e)
}

/// 加载租户启用的脱敏规则（fail-open：无规则时不脱敏，保持向后兼容）。
pub async fn load_rules(state: &AppState, tenant_id: i64) -> Vec<RedactionRule> {
    let rows = match sqlx::query(
        "SELECT field_path, action, keep_prefix, keep_suffix \
         FROM sta_redaction_rule WHERE tenant_id = ? AND status = 'ACTIVE' \
         ORDER BY rule_id",
    )
    .bind(tenant_id)
    .fetch_all(&state.db)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "脱敏规则加载失败，本次不脱敏（fail-open，需监控）");
            return Vec::new();
        }
    };
    rows.iter()
        .filter_map(|r| {
            let action = match r.try_get::<String, _>("action").unwrap_or_default().as_str() {
                "MASK" => RedactAction::Mask,
                "DELETE" => RedactAction::Delete,
                "HASH" => RedactAction::Hash,
                "PARTIAL" => RedactAction::Partial,
                _ => return None,
            };
            Some(RedactionRule {
                field_path: r.try_get("field_path").unwrap_or_default(),
                action,
                keep_prefix: r.try_get::<i32, _>("keep_prefix").unwrap_or_default() as usize,
                keep_suffix: r.try_get::<i32, _>("keep_suffix").unwrap_or_default() as usize,
            })
        })
        .collect()
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveRuleRequest {
    pub rule_id: String,
    pub tenant_id: i64,
    pub field_path: String,
    pub action: String,
    #[serde(default)]
    pub keep_prefix: usize,
    #[serde(default)]
    pub keep_suffix: usize,
}

fn parse_action(s: &str) -> ApiResult<RedactAction> {
    match s.to_ascii_uppercase().as_str() {
        "MASK" => Ok(RedactAction::Mask),
        "DELETE" => Ok(RedactAction::Delete),
        "HASH" => Ok(RedactAction::Hash),
        "PARTIAL" => Ok(RedactAction::Partial),
        _ => Err(ApiError::bad_request("action 仅允许 MASK/DELETE/HASH/PARTIAL")),
    }
}

pub async fn list_rules(
    State(state): State<AppState>,
    Path(tenant_id): Path<i64>,
) -> ApiResult<ApiEnvelope<Value>> {
    let rows = sqlx::query(
        "SELECT rule_id, field_path, action, keep_prefix, keep_suffix, status \
         FROM sta_redaction_rule WHERE tenant_id = ? ORDER BY rule_id",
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
                "fieldPath": r.try_get::<String,_>("field_path").unwrap_or_default(),
                "action": r.try_get::<String,_>("action").unwrap_or_default(),
                "keepPrefix": r.try_get::<i32,_>("keep_prefix").unwrap_or_default(),
                "keepSuffix": r.try_get::<i32,_>("keep_suffix").unwrap_or_default(),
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
    let action = parse_action(&req.action)?;
    let rule = RedactionRule {
        field_path: req.field_path,
        action,
        keep_prefix: req.keep_prefix,
        keep_suffix: req.keep_suffix,
    };
    validate_rule(&rule).map_err(|e| ApiError::bad_request(format!("脱敏规则不合法: {}", e)))?;
    let action_str = match rule.action {
        RedactAction::Mask => "MASK",
        RedactAction::Delete => "DELETE",
        RedactAction::Hash => "HASH",
        RedactAction::Partial => "PARTIAL",
    };
    sqlx::query(
        "INSERT INTO sta_redaction_rule \
         (rule_id, tenant_id, field_path, action, keep_prefix, keep_suffix, status) \
         VALUES (?, ?, ?, ?, ?, ?, 'ACTIVE') \
         ON DUPLICATE KEY UPDATE field_path=VALUES(field_path), action=VALUES(action), \
         keep_prefix=VALUES(keep_prefix), keep_suffix=VALUES(keep_suffix), status='ACTIVE'",
    )
    .bind(&req.rule_id)
    .bind(req.tenant_id)
    .bind(&rule.field_path)
    .bind(action_str)
    .bind(rule.keep_prefix as i32)
    .bind(rule.keep_suffix as i32)
    .execute(&state.db)
    .await
    .map_err(db_err)?;
    Ok(ApiEnvelope::success(
        json!({ "ruleId": req.rule_id, "status": "ACTIVE" }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_action_valid_and_invalid() {
        assert_eq!(parse_action("mask").unwrap(), RedactAction::Mask);
        assert_eq!(parse_action("HASH").unwrap(), RedactAction::Hash);
        assert!(parse_action("bogus").is_err());
    }
}
