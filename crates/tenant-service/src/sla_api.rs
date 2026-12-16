//! P1-03 权限生效 SLA + P1-04 策略可达性 API（ADR-P1-001）。
//!
//! - `POST /internal/v1/authorization/propagation/ack` — 节点上报 revision ACK
//! - `GET /internal/v1/authorization/propagation/sla?revision=` — SLA 报告（分位数/达标率）
//! - `GET /internal/v1/authorization/policies/reachability` — 策略可达性分析

use crate::state::AppState;
use axum::{Json, extract::State, http::StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use tenant_audit_common::abac::{AbacPolicy, Effect};
use tenant_audit_common::propagation::{
    DEFAULT_SLA_MS, NodeAck, PropagationRecord, aggregate_compliance, sla_report,
};
use tenant_audit_common::reachability::analyze_reachability;
use tenant_audit_common::{ApiEnvelope, ApiError, ApiResult, codes};

fn db_err(e: impl std::fmt::Display) -> ApiError {
    ApiError::hidden(codes::SYSTEM_ERROR, StatusCode::INTERNAL_SERVER_ERROR, e)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AckRequest {
    pub node_id: String,
    pub revision: i64,
    /// 可选：节点 ACK 时间（epoch ms）；缺省用服务端当前时间。
    pub ack_ms: Option<i64>,
}

/// 节点上报 ACK。
pub async fn report_ack(
    State(state): State<AppState>,
    Json(req): Json<AckRequest>,
) -> ApiResult<ApiEnvelope<Value>> {
    if req.node_id.trim().is_empty() {
        return Err(ApiError::bad_request("nodeId 不能为空"));
    }
    let ack_ms = req
        .ack_ms
        .unwrap_or_else(|| chrono::Utc::now().timestamp_millis());
    let bumped: Option<i64> =
        sqlx::query_scalar("SELECT bumped_at_ms FROM sta_auth_revision_event WHERE revision = ?")
            .bind(req.revision)
            .fetch_optional(&state.db)
            .await
            .map_err(db_err)?;
    if bumped.is_none() {
        return Err(ApiError::not_found("revision 不存在（未记录 bump 事件）"));
    }
    sqlx::query(
        "INSERT INTO sta_auth_propagation (revision, bumped_at_ms, node_id, ack_revision, ack_ms) \
         VALUES (?, ?, ?, ?, ?) \
         ON DUPLICATE KEY UPDATE ack_revision = VALUES(ack_revision), ack_ms = VALUES(ack_ms)",
    )
    .bind(req.revision)
    .bind(bumped.unwrap_or_default())
    .bind(&req.node_id)
    .bind(req.revision)
    .bind(ack_ms)
    .execute(&state.db)
    .await
    .map_err(db_err)?;
    Ok(ApiEnvelope::success(json!({
        "nodeId": req.node_id, "revision": req.revision, "ackMs": ack_ms
    })))
}

/// SLA 报告（默认最近 revision；可指定）。
pub async fn sla_status(
    State(state): State<AppState>,
    axum::extract::Query(q): axum::extract::Query<SlaQuery>,
) -> ApiResult<ApiEnvelope<Value>> {
    let revision = match q.revision {
        Some(r) => r,
        None => sqlx::query_scalar::<_, Option<i64>>("SELECT MAX(revision) FROM sta_auth_revision_event")
            .fetch_one(&state.db)
            .await
            .map_err(db_err)?
            .ok_or_else(|| ApiError::not_found("尚无 revision bump 事件"))?,
    };
    let bumped: Option<i64> =
        sqlx::query_scalar("SELECT bumped_at_ms FROM sta_auth_revision_event WHERE revision = ?")
            .bind(revision)
            .fetch_optional(&state.db)
            .await
            .map_err(db_err)?
            .ok_or_else(|| ApiError::not_found("revision 不存在"))?;
    let sla_ms: i64 =
        sqlx::query_scalar("SELECT sla_ms FROM sta_auth_sla_policy WHERE tenant_id = 0 AND status='ACTIVE'")
            .fetch_optional(&state.db)
            .await
            .map_err(db_err)?
            .unwrap_or(DEFAULT_SLA_MS);
    let rows =
        sqlx::query("SELECT node_id, ack_revision, ack_ms FROM sta_auth_propagation WHERE revision = ?")
            .bind(revision)
            .fetch_all(&state.db)
            .await
            .map_err(db_err)?;
    let acks: Vec<NodeAck> = rows
        .iter()
        .map(|r| NodeAck {
            node_id: r.try_get("node_id").unwrap_or_default(),
            revision: r.try_get("ack_revision").unwrap_or_default(),
            ack_ms: r.try_get("ack_ms").unwrap_or_default(),
        })
        .collect();
    let record = PropagationRecord {
        revision,
        bumped_at_ms: bumped.unwrap_or_default(),
        acks,
    };
    let report = sla_report(&record, sla_ms);

    // 另取最近 10 个 revision 的汇总达标率。
    let recent = sqlx::query(
        "SELECT revision, bumped_at_ms FROM sta_auth_revision_event ORDER BY revision DESC LIMIT 10",
    )
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    let mut recent_reports = Vec::new();
    for rr in &recent {
        let rev: i64 = rr.try_get("revision").unwrap_or_default();
        let bms: i64 = rr.try_get("bumped_at_ms").unwrap_or_default();
        let ack_rows =
            sqlx::query("SELECT node_id, ack_revision, ack_ms FROM sta_auth_propagation WHERE revision = ?")
                .bind(rev)
                .fetch_all(&state.db)
                .await
                .map_err(db_err)?;
        recent_reports.push(sla_report(
            &PropagationRecord {
                revision: rev,
                bumped_at_ms: bms,
                acks: ack_rows
                    .iter()
                    .map(|r| NodeAck {
                        node_id: r.try_get("node_id").unwrap_or_default(),
                        revision: r.try_get("ack_revision").unwrap_or_default(),
                        ack_ms: r.try_get("ack_ms").unwrap_or_default(),
                    })
                    .collect(),
            },
            sla_ms,
        ));
    }
    Ok(ApiEnvelope::success(json!({
        "report": report,
        "recentAggregateCompliance": aggregate_compliance(&recent_reports),
        "slaMs": sla_ms
    })))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlaQuery {
    pub revision: Option<i64>,
}

/// P1-04：策略可达性分析（加载该租户全部策略）。
pub async fn policy_reachability(
    State(state): State<AppState>,
    axum::extract::Query(q): axum::extract::Query<ReachabilityQuery>,
) -> ApiResult<ApiEnvelope<Value>> {
    let tenant_id = q
        .tenant_id
        .ok_or_else(|| ApiError::bad_request("必须提供 tenantId"))?;
    let rows = sqlx::query(
        "SELECT policy_id, tenant_id, effect, actions, resources, principals, conditions, priority, status \
         FROM sta_abac_policy WHERE tenant_id = ?",
    )
    .bind(tenant_id)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    let to_strings = |v: Option<Value>| -> Vec<String> {
        v.and_then(|x| x.as_array().cloned())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|x| x.as_str().map(str::to_owned))
            .collect()
    };
    let mut policies = Vec::new();
    for r in &rows {
        let status = r.try_get::<String, _>("status").unwrap_or_default();
        policies.push(AbacPolicy {
            policy_id: r.try_get("policy_id").unwrap_or_default(),
            tenant_id: r.try_get("tenant_id").unwrap_or_default(),
            effect: if r.try_get::<String, _>("effect").unwrap_or_default() == "DENY" {
                Effect::Deny
            } else {
                Effect::Allow
            },
            actions: to_strings(r.try_get("actions").ok()),
            resources: to_strings(r.try_get("resources").ok()),
            principals: to_strings(r.try_get("principals").ok()),
            conditions: r
                .try_get::<Option<Value>, _>("conditions")
                .ok()
                .flatten()
                .and_then(|x| serde_json::from_value(x).ok())
                .unwrap_or_default(),
            enabled: status == "ACTIVE",
            priority: r.try_get("priority").unwrap_or_default(),
        });
    }
    let findings = analyze_reachability(&policies);
    Ok(ApiEnvelope::success(json!({
        "tenantId": tenant_id,
        "policyCount": policies.len(),
        "unreachableCount": findings.len(),
        "findings": findings
    })))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReachabilityQuery {
    pub tenant_id: Option<i64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ack_request_deserializes() {
        let v: AckRequest = serde_json::from_value(json!({ "nodeId": "n1", "revision": 5 })).unwrap();
        assert_eq!(v.node_id, "n1");
        assert!(v.ack_ms.is_none());
    }
}
