//! 留存分层与归档投递 API（ADR-RET-001）。
//!
//! - `GET|POST /internal/v1/retention/policies` — 留存策略
//! - `GET /internal/v1/retention/policies/{tenant_id}/compliance` — 合规报告
//! - `POST /internal/v1/retention/archive/manifest` — 生成归档清单（PENDING）
//! - `GET /internal/v1/retention/archive/manifests` — 清单列表
//! - `POST /internal/v1/retention/archive/manifest/{batch_id}/publish` — worker 回标 PUBLISHED
//!
//! 归档是逻辑分层 + 外投清单，不删除审计行（与 WORM 共存）。对象存储写入由部署层 worker 承接。

use crate::state::AppState;
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::Row;
use tenant_audit_common::retention::{
    COMPLIANCE_MIN_DAYS, ComplianceReport, ManifestEvent, RetentionPolicy, StorageTier, build_manifest,
    classify_tier, compliance_report, validate_policy,
};
use tenant_audit_common::{ApiEnvelope, ApiError, ApiResult, codes};

fn db_err(e: impl std::fmt::Display) -> ApiError {
    ApiError::hidden(codes::SYSTEM_ERROR, StatusCode::INTERNAL_SERVER_ERROR, e)
}

/// 加载租户有效策略（租户级优先，回退全局默认 tenant_id=0）。
async fn effective_policy(state: &AppState, tenant_id: i64) -> ApiResult<RetentionPolicy> {
    let row = sqlx::query(
        "SELECT policy_id, tenant_id, online_days, analyze_days, archive_days, status \
         FROM sta_retention_policy \
         WHERE (tenant_id = ? OR tenant_id = 0) AND status = 'ACTIVE' \
         ORDER BY tenant_id DESC LIMIT 1",
    )
    .bind(tenant_id)
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?;
    let Some(r) = row else {
        return Ok(RetentionPolicy::default());
    };
    Ok(RetentionPolicy {
        policy_id: r.try_get("policy_id").unwrap_or_default(),
        tenant_id: r.try_get("tenant_id").unwrap_or_default(),
        online_days: r.try_get("online_days").unwrap_or_default(),
        analyze_days: r.try_get("analyze_days").unwrap_or_default(),
        archive_days: r.try_get("archive_days").unwrap_or_default(),
        enabled: true,
    })
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SavePolicyRequest {
    pub policy_id: String,
    pub tenant_id: i64,
    pub online_days: i64,
    pub analyze_days: i64,
    pub archive_days: i64,
}

/// 列出留存策略。
pub async fn list_policies(State(state): State<AppState>) -> ApiResult<ApiEnvelope<Value>> {
    let rows = sqlx::query(
        "SELECT policy_id, tenant_id, online_days, analyze_days, archive_days, status \
         FROM sta_retention_policy ORDER BY tenant_id, policy_id",
    )
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    let items: Vec<Value> = rows
        .iter()
        .map(|r| {
            let p = RetentionPolicy {
                policy_id: r.try_get("policy_id").unwrap_or_default(),
                tenant_id: r.try_get("tenant_id").unwrap_or_default(),
                online_days: r.try_get("online_days").unwrap_or_default(),
                analyze_days: r.try_get("analyze_days").unwrap_or_default(),
                archive_days: r.try_get("archive_days").unwrap_or_default(),
                enabled: r.try_get::<String, _>("status").unwrap_or_default() == "ACTIVE",
            };
            json!({ "policy": p, "compliance": compliance_report(&p) })
        })
        .collect();
    Ok(ApiEnvelope::success(
        json!({ "items": items, "size": items.len() }),
    ))
}

/// 保存留存策略（先合规校验）。
pub async fn save_policy(
    State(state): State<AppState>,
    Json(req): Json<SavePolicyRequest>,
) -> ApiResult<ApiEnvelope<Value>> {
    let policy = RetentionPolicy {
        policy_id: req.policy_id,
        tenant_id: req.tenant_id,
        online_days: req.online_days,
        analyze_days: req.analyze_days,
        archive_days: req.archive_days,
        enabled: true,
    };
    validate_policy(&policy).map_err(|e| ApiError::bad_request(format!("留存策略不合规: {}", e)))?;
    sqlx::query(
        "INSERT INTO sta_retention_policy \
         (policy_id, tenant_id, online_days, analyze_days, archive_days, status) \
         VALUES (?, ?, ?, ?, ?, 'ACTIVE') \
         ON DUPLICATE KEY UPDATE online_days = VALUES(online_days), \
         analyze_days = VALUES(analyze_days), archive_days = VALUES(archive_days), status = 'ACTIVE'",
    )
    .bind(&policy.policy_id)
    .bind(policy.tenant_id)
    .bind(policy.online_days)
    .bind(policy.analyze_days)
    .bind(policy.archive_days)
    .execute(&state.db)
    .await
    .map_err(db_err)?;
    Ok(ApiEnvelope::success(json!({
        "policyId": policy.policy_id,
        "compliance": compliance_report(&policy)
    })))
}

/// 合规报告。
pub async fn compliance(
    State(state): State<AppState>,
    Path(tenant_id): Path<i64>,
) -> ApiResult<ApiEnvelope<ComplianceReport>> {
    let policy = effective_policy(&state, tenant_id).await?;
    Ok(ApiEnvelope::success(compliance_report(&policy)))
}

/// 分层评估摘要（按 age 桶计数，纯函数 classify_tier）。
pub async fn tier_summary(
    State(state): State<AppState>,
    Path(tenant_id): Path<i64>,
) -> ApiResult<ApiEnvelope<Value>> {
    let policy = effective_policy(&state, tenant_id).await?;
    // 只统计近 archive_days 的事件（更早的按 EXPIRED 处理，不逐条扫）
    let rows = sqlx::query(
        "SELECT event_id, DATEDIFF(NOW(3), occurred_at) AS age_days \
         FROM sta_audit_event \
         WHERE tenant_id = ? AND occurred_at >= DATE_SUB(NOW(3), INTERVAL ? DAY)",
    )
    .bind(tenant_id)
    .bind(policy.archive_days)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    let (mut hot, mut warm, mut cold) = (0usize, 0usize, 0usize);
    for r in &rows {
        let age: i64 = r.try_get("age_days").unwrap_or_default();
        match classify_tier(age, &policy) {
            StorageTier::Hot => hot += 1,
            StorageTier::Warm => warm += 1,
            StorageTier::Cold => cold += 1,
            StorageTier::Expired => {}
        }
    }
    Ok(ApiEnvelope::success(json!({
        "tenantId": tenant_id,
        "policy": policy,
        "hot": hot, "warm": warm, "cold": cold,
        "complianceMinDays": COMPLIANCE_MIN_DAYS
    })))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GenerateManifestRequest {
    pub tenant_id: i64,
    pub batch_id: String,
    #[serde(default = "default_limit")]
    pub limit: i64,
}

fn default_limit() -> i64 {
    1000
}

/// 生成归档清单（PENDING，等部署层 worker 外投）。
pub async fn generate_manifest(
    State(state): State<AppState>,
    Json(req): Json<GenerateManifestRequest>,
) -> ApiResult<ApiEnvelope<Value>> {
    let policy = effective_policy(&state, req.tenant_id).await?;
    let limit = req.limit.clamp(1, 5000);
    // 捞取在线期之前、归档期之内的事件（WARM + COLD），按 event_id 排序保证清单确定性。
    let rows = sqlx::query(
        "SELECT event_id, DATEDIFF(NOW(3), occurred_at) AS age_days \
         FROM sta_audit_event \
         WHERE tenant_id = ? \
           AND occurred_at < DATE_SUB(NOW(3), INTERVAL ? DAY) \
           AND occurred_at >= DATE_SUB(NOW(3), INTERVAL ? DAY) \
         ORDER BY event_id LIMIT ?",
    )
    .bind(req.tenant_id)
    .bind(policy.online_days)
    .bind(policy.archive_days)
    .bind(limit)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    let events: Vec<ManifestEvent> = rows
        .iter()
        .map(|r| ManifestEvent {
            event_id: r.try_get("event_id").unwrap_or_default(),
            age_days: r.try_get("age_days").unwrap_or_default(),
        })
        .collect();
    let batch = build_manifest(&events, &policy, req.tenant_id, &req.batch_id)
        .map_err(|e| ApiError::bad_request(format!("生成清单失败: {}", e)))?;

    sqlx::query(
        "INSERT IGNORE INTO sta_audit_archive_manifest \
         (batch_id, tenant_id, event_count, from_event_id, to_event_id, \
          content_sha256, tier, object_key, publish_status) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PENDING')",
    )
    .bind(&batch.batch_id)
    .bind(batch.tenant_id)
    .bind(batch.event_count as i64)
    .bind(&batch.from_event_id)
    .bind(&batch.to_event_id)
    .bind(&batch.content_sha256)
    .bind(match batch.tier {
        StorageTier::Cold => "COLD",
        _ => "WARM",
    })
    .bind(&batch.object_key)
    .execute(&state.db)
    .await
    .map_err(db_err)?;

    Ok(ApiEnvelope::success(json!({
        "batchId": batch.batch_id,
        "idempotencyKey": batch.idempotency_key,
        "eventCount": batch.event_count,
        "tier": batch.tier,
        "objectKey": batch.object_key,
        "contentSha256": batch.content_sha256,
        "status": "PENDING"
    })))
}

/// 列出归档清单。
pub async fn list_manifests(
    State(state): State<AppState>,
    Path(tenant_id): Path<i64>,
) -> ApiResult<ApiEnvelope<Value>> {
    let rows = sqlx::query(
        "SELECT batch_id, event_count, tier, object_key, publish_status, retry_count, published_at \
         FROM sta_audit_archive_manifest WHERE tenant_id = ? ORDER BY id",
    )
    .bind(tenant_id)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    let items: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "batchId": r.try_get::<String, _>("batch_id").unwrap_or_default(),
                "eventCount": r.try_get::<i64, _>("event_count").unwrap_or_default(),
                "tier": r.try_get::<String, _>("tier").unwrap_or_default(),
                "objectKey": r.try_get::<String, _>("object_key").unwrap_or_default(),
                "status": r.try_get::<String, _>("publish_status").unwrap_or_default(),
                "retryCount": r.try_get::<i32, _>("retry_count").unwrap_or_default(),
                "publishedAt": r.try_get::<Option<chrono::NaiveDateTime>, _>("published_at").ok().flatten(),
            })
        })
        .collect();
    Ok(ApiEnvelope::success(
        json!({ "items": items, "size": items.len() }),
    ))
}

/// worker 回标 PUBLISHED。
pub async fn publish_manifest(
    State(state): State<AppState>,
    Path((tenant_id, batch_id)): Path<(i64, String)>,
) -> ApiResult<ApiEnvelope<Value>> {
    let result = sqlx::query(
        "UPDATE sta_audit_archive_manifest \
         SET publish_status = 'PUBLISHED', published_at = NOW(3), last_error = NULL \
         WHERE tenant_id = ? AND batch_id = ? AND publish_status = 'PENDING'",
    )
    .bind(tenant_id)
    .bind(&batch_id)
    .execute(&state.db)
    .await
    .map_err(db_err)?;
    if result.rows_affected() == 0 {
        return Err(ApiError::not_found("清单不存在或已发布"));
    }
    Ok(ApiEnvelope::success(json!({
        "batchId": batch_id, "status": "PUBLISHED"
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_limit_is_bounded() {
        assert_eq!(default_limit(), 1000);
    }
}
