//! 多目的地投递（ADR-P1-001 §2.5）。
//!
//! 一个事件 fan-out 到多个目的地，每目的地独立 outbox 状态/重试；
//! 某目的地失败不影响其他目的地。真实外投由部署层 worker 承接（与 kafka relay 同构）。

use crate::state::AppState;
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use tenant_audit_common::{ApiEnvelope, ApiError, ApiResult, codes};

fn db_err(e: impl std::fmt::Display) -> ApiError {
    ApiError::hidden(codes::SYSTEM_ERROR, StatusCode::INTERNAL_SERVER_ERROR, e)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveDestinationRequest {
    pub destination_id: String,
    pub tenant_id: i64,
    pub destination_type: String,
    #[serde(default)]
    pub config: Value,
}

pub async fn list_destinations(
    State(state): State<AppState>,
    Path(tenant_id): Path<i64>,
) -> ApiResult<ApiEnvelope<Value>> {
    let rows = sqlx::query(
        "SELECT destination_id, destination_type, status FROM sta_delivery_destination \
         WHERE tenant_id = ? OR tenant_id = 0 ORDER BY tenant_id, destination_id",
    )
    .bind(tenant_id)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    let items: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "destinationId": r.try_get::<String,_>("destination_id").unwrap_or_default(),
                "destinationType": r.try_get::<String,_>("destination_type").unwrap_or_default(),
                "status": r.try_get::<String,_>("status").unwrap_or_default(),
            })
        })
        .collect();
    Ok(ApiEnvelope::success(
        json!({ "items": items, "size": items.len() }),
    ))
}

pub async fn save_destination(
    State(state): State<AppState>,
    Json(req): Json<SaveDestinationRequest>,
) -> ApiResult<ApiEnvelope<Value>> {
    if req.destination_id.trim().is_empty() || req.destination_type.trim().is_empty() {
        return Err(ApiError::bad_request("destinationId / destinationType 不能为空"));
    }
    sqlx::query(
        "INSERT INTO sta_delivery_destination \
         (destination_id, tenant_id, destination_type, config, status) \
         VALUES (?, ?, ?, ?, 'ACTIVE') \
         ON DUPLICATE KEY UPDATE destination_type=VALUES(destination_type), config=VALUES(config), status='ACTIVE'",
    )
    .bind(&req.destination_id)
    .bind(req.tenant_id)
    .bind(&req.destination_type)
    .bind(&req.config)
    .execute(&state.db)
    .await
    .map_err(db_err)?;
    Ok(ApiEnvelope::success(json!({
        "destinationId": req.destination_id, "status": "ACTIVE"
    })))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FanoutRequest {
    pub delivery_id: String,
    pub tenant_id: i64,
    pub topic: String,
    pub payload: Value,
    /// 指定目的地；空 = 该租户 + 全局全部启用目的地。
    #[serde(default)]
    pub destination_ids: Vec<String>,
}

/// fan-out 投递：为每个目的地生成独立 outbox 行（PENDING）。
pub async fn fanout(
    State(state): State<AppState>,
    Json(req): Json<FanoutRequest>,
) -> ApiResult<ApiEnvelope<Value>> {
    if req.delivery_id.trim().is_empty() || req.topic.trim().is_empty() {
        return Err(ApiError::bad_request("deliveryId / topic 不能为空"));
    }
    let rows = if req.destination_ids.is_empty() {
        sqlx::query(
            "SELECT destination_id FROM sta_delivery_destination \
             WHERE status = 'ACTIVE' AND (tenant_id = ? OR tenant_id = 0)",
        )
        .bind(req.tenant_id)
        .fetch_all(&state.db)
        .await
        .map_err(db_err)?
    } else {
        let mut qb = sqlx::QueryBuilder::new(
            "SELECT destination_id FROM sta_delivery_destination WHERE status = 'ACTIVE' AND destination_id IN (",
        );
        let mut separated = qb.separated(", ");
        for id in &req.destination_ids {
            separated.push_bind(id);
        }
        separated.push_unseparated(")");
        qb.build().fetch_all(&state.db).await.map_err(db_err)?
    };

    let mut created = Vec::new();
    for r in &rows {
        let destination_id: String = r.try_get("destination_id").unwrap_or_default();
        let result = sqlx::query(
            "INSERT IGNORE INTO sta_delivery_outbox \
             (delivery_id, destination_id, tenant_id, topic, payload, publish_status) \
             VALUES (?, ?, ?, ?, ?, 'PENDING')",
        )
        .bind(&req.delivery_id)
        .bind(&destination_id)
        .bind(req.tenant_id)
        .bind(&req.topic)
        .bind(&req.payload)
        .execute(&state.db)
        .await
        .map_err(db_err)?;
        created.push(json!({
            "destinationId": destination_id,
            "created": result.rows_affected() > 0
        }));
    }
    Ok(ApiEnvelope::success(json!({
        "deliveryId": req.delivery_id,
        "destinationCount": created.len(),
        "destinations": created
    })))
}

pub async fn list_outbox(
    State(state): State<AppState>,
    Path(tenant_id): Path<i64>,
) -> ApiResult<ApiEnvelope<Value>> {
    let rows = sqlx::query(
        "SELECT delivery_id, destination_id, topic, publish_status, retry_count, published_at \
         FROM sta_delivery_outbox WHERE tenant_id = ? ORDER BY id",
    )
    .bind(tenant_id)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    let items: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "deliveryId": r.try_get::<String,_>("delivery_id").unwrap_or_default(),
                "destinationId": r.try_get::<String,_>("destination_id").unwrap_or_default(),
                "topic": r.try_get::<String,_>("topic").unwrap_or_default(),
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

/// worker 回标某目的地已投递。
pub async fn publish_outbox(
    State(state): State<AppState>,
    Path((tenant_id, destination_id, delivery_id)): Path<(i64, String, String)>,
) -> ApiResult<ApiEnvelope<Value>> {
    let result = sqlx::query(
        "UPDATE sta_delivery_outbox SET publish_status='PUBLISHED', published_at=NOW(3), last_error=NULL \
         WHERE tenant_id = ? AND destination_id = ? AND delivery_id = ? AND publish_status='PENDING'",
    )
    .bind(tenant_id)
    .bind(&destination_id)
    .bind(&delivery_id)
    .execute(&state.db)
    .await
    .map_err(db_err)?;
    if result.rows_affected() == 0 {
        return Err(ApiError::not_found("投递项不存在或已发布"));
    }
    Ok(ApiEnvelope::success(json!({
        "deliveryId": delivery_id, "destinationId": destination_id, "status": "PUBLISHED"
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_deserializes_camel_case() {
        let v: FanoutRequest = serde_json::from_value(json!({
            "deliveryId": "d1", "tenantId": 1, "topic": "t", "payload": { "a": 1 }
        }))
        .unwrap();
        assert_eq!(v.delivery_id, "d1");
        assert!(v.destination_ids.is_empty());
    }
}
