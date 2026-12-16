//! 事件消费核心：校验 → MySQL 权威落库 → ES 索引 → 幂等标记。
//!
//! HTTP ingest 与 Kafka Consumer 共用本函数，保证两条入口语义一致。
//! MySQL 成功但 ES 失败时返回 Deferred 且**不写幂等标记**，允许安全重放；
//! ES 用 `_id = event_id` 覆盖写，重复消费不会重复生效（设计文档 §6.8）。

use crate::state::AppState;
use axum::http::StatusCode;
use chrono::{DateTime, SecondsFormat};
use serde_json::{Value, json};
use sqlx::Row;
use tenant_audit_common::{ApiError, EventEnvelope, codes};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngestOutcome {
    Indexed,
    Duplicate,
    Deferred,
}

impl IngestOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            IngestOutcome::Indexed => "INDEXED",
            IngestOutcome::Duplicate => "DUPLICATE",
            IngestOutcome::Deferred => "DEFERRED",
        }
    }
}

fn field<'a>(data: &'a Value, key: &str) -> Option<&'a str> {
    data.get(key).and_then(Value::as_str)
}

fn parse_i64(v: Option<&str>) -> Option<i64> {
    v.and_then(|s| s.parse().ok())
}

pub async fn ingest(
    state: &AppState,
    env: &EventEnvelope,
    consumer_group: &str,
) -> Result<IngestOutcome, ApiError> {
    env.validate()?;

    let tenant_id = parse_i64(env.tenantid.as_deref());

    // ADR-P1-001 §2.1：写入前脱敏——原始敏感值不落库（MySQL/ES/哈希链全部基于脱敏结果）。
    let rules = crate::redaction_api::load_rules(state, tenant_id.unwrap_or(0)).await;
    let redacted = if rules.is_empty() {
        std::borrow::Cow::Borrowed(&env.data)
    } else {
        std::borrow::Cow::Owned(tenant_audit_common::redaction::redact_payload(&env.data, &rules))
    };
    let data = redacted.as_ref();
    let actor_user_id = parse_i64(env.userid.as_deref());
    let actor_type = field(data, "actorType").unwrap_or("USER");
    let action = field(data, "action").unwrap_or(&env.event_type);
    let resource_type = field(data, "resourceType");
    let resource_id = field(data, "resourceId");
    let result = field(data, "result").unwrap_or("SUCCESS");
    let reason = field(data, "reason");
    let source_ip = field(data, "sourceIp");
    let occurred_at = DateTime::parse_from_rfc3339(&env.time)
        .map(|dt| dt.naive_utc())
        .map_err(|e| ApiError::bad_request(format!("time 非法: {}", e)))?;

    // 1) MySQL 权威记录，event_id 唯一键保证幂等。
    // ADR-WORM-001：在同一事务内分配链序号并计算 event_hash（防篡改哈希链）。
    // 注：现有架构的 ES 副本与消费标记仍在事务外（见 TRANSACTION_BOUNDARY.md），此处只保证
    // "链序号 + 哈希 + 事件行" 三者原子落库。
    let canonical = tenant_audit_common::integrity::AuditEventCanonical {
        event_id: env.id.clone(),
        tenant_id: tenant_id.map(|v| v.to_string()),
        actor_user_id: actor_user_id.map(|v| v.to_string()),
        actor_type: actor_type.to_owned(),
        event_type: env.event_type.clone(),
        action: action.to_owned(),
        resource_type: resource_type.map(str::to_owned),
        resource_id: resource_id.map(str::to_owned),
        result: result.to_owned(),
        occurred_at: crate::ingest::fmt_dt(occurred_at),
    };
    let canonical_value = canonical.to_value();

    // 幂等短路：已存在的 event_id 不重复分配序号（避免链断裂）。
    let exists: Option<i32> = sqlx::query_scalar("SELECT 1 FROM sta_audit_event WHERE event_id = ? LIMIT 1")
        .bind(&env.id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| ApiError::hidden(codes::SYSTEM_ERROR, StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if exists.is_some() {
        // 幂等：event_id 已落库，直接返回 DUPLICATE，不重复分配链序号。
        tracing::debug!(event_id = %env.id, "duplicate event skipped (chain unchanged)");
        return Ok(IngestOutcome::Duplicate);
    }

    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|e| ApiError::hidden(codes::SYSTEM_ERROR, StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let chain = crate::integrity::assign_chain_fields(&mut tx, &canonical_value).await?;

    sqlx::query(
        "INSERT IGNORE INTO sta_audit_event \
         (event_id, tenant_id, actor_user_id, actor_type, event_type, action, \
          resource_type, resource_id, result, reason, request_id, trace_id, \
          source_ip, before_data, after_data, occurred_at, seq_no, prev_hash, event_hash) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&env.id)
    .bind(tenant_id)
    .bind(actor_user_id)
    .bind(actor_type)
    .bind(&env.event_type)
    .bind(action)
    .bind(resource_type)
    .bind(resource_id)
    .bind(result)
    .bind(reason)
    .bind(&env.requestid)
    .bind(&env.traceid)
    .bind(source_ip)
    .bind(data.get("beforeData").cloned())
    .bind(data.get("afterData").cloned())
    .bind(occurred_at)
    .bind(chain.seq_no)
    .bind(&chain.prev_hash)
    .bind(&chain.event_hash)
    .execute(&mut *tx)
    .await
    .map_err(|e| ApiError::hidden(codes::SYSTEM_ERROR, StatusCode::INTERNAL_SERVER_ERROR, e))?;
    tx.commit()
        .await
        .map_err(|e| ApiError::hidden(codes::SYSTEM_ERROR, StatusCode::INTERNAL_SERVER_ERROR, e))?;

    // 2) ES 检索副本。失败不丢数据、不写幂等标记，允许重放补写。
    if let Some(es) = &state.es {
        let doc = json!({
            "event_id": env.id,
            "tenant_id": tenant_id.map(|v| v.to_string()),
            "actor_user_id": actor_user_id.map(|v| v.to_string()),
            "actor_type": actor_type,
            "event_type": env.event_type,
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "result": result,
            "reason": reason,
            "request_id": env.requestid,
            "trace_id": env.traceid,
            "source_ip": source_ip,
            "occurred_at": env.time,
            "metadata": data,
        });
        if let Err(e) = es.index_event(&state.config.es_index_audit, &env.id, &doc).await {
            tracing::warn!(event_id = %env.id, error = %e, "ES 索引失败，事件保留待重放");
            return Ok(IngestOutcome::Deferred);
        }
    } else {
        tracing::debug!(event_id = %env.id, "未配置 ES，仅写 MySQL 权威表");
    }

    // 3) 消费幂等标记（consumer_group + event_id）。
    let marker = sqlx::query("INSERT IGNORE INTO sta_event_consume (consumer_group, event_id) VALUES (?, ?)")
        .bind(consumer_group)
        .bind(&env.id)
        .execute(&state.db)
        .await
        .map_err(|e| ApiError::hidden(codes::SYSTEM_ERROR, StatusCode::INTERNAL_SERVER_ERROR, e))?;

    if marker.rows_affected() == 0 {
        return Ok(IngestOutcome::Duplicate);
    }
    Ok(IngestOutcome::Indexed)
}

pub fn fmt_dt(v: chrono::NaiveDateTime) -> String {
    v.and_utc().to_rfc3339_opts(SecondsFormat::Millis, true)
}

pub fn row_to_json(row: &sqlx::mysql::MySqlRow) -> Value {
    let occurred = row
        .try_get::<chrono::NaiveDateTime, _>("occurred_at")
        .map(fmt_dt)
        .unwrap_or_default();
    json!({
        "eventId": row.try_get::<String, _>("event_id").unwrap_or_default(),
        "tenantId": row.try_get::<Option<i64>, _>("tenant_id").ok().flatten().map(|v| v.to_string()),
        "actorUserId": row.try_get::<Option<i64>, _>("actor_user_id").ok().flatten().map(|v| v.to_string()),
        "actorType": row.try_get::<String, _>("actor_type").unwrap_or_default(),
        "eventType": row.try_get::<String, _>("event_type").unwrap_or_default(),
        "action": row.try_get::<String, _>("action").unwrap_or_default(),
        "resourceType": row.try_get::<Option<String>, _>("resource_type").ok().flatten(),
        "resourceId": row.try_get::<Option<String>, _>("resource_id").ok().flatten(),
        "result": row.try_get::<String, _>("result").unwrap_or_default(),
        "reason": row.try_get::<Option<String>, _>("reason").ok().flatten(),
        "requestId": row.try_get::<Option<String>, _>("request_id").ok().flatten(),
        "traceId": row.try_get::<Option<String>, _>("trace_id").ok().flatten(),
        "sourceIp": row.try_get::<Option<String>, _>("source_ip").ok().flatten(),
        "occurredAt": occurred,
    })
}
