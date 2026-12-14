//! Outbox Relay：从 MySQL Outbox 可靠发布事件。
//!
//! - `SELECT ... FOR UPDATE SKIP LOCKED` 行锁领取（设计文档 §6.5）。
//! - 稳定 event_id + partition_key 保证重试/重放消息 ID 不变。
//! - 指数退避 + 最大重试后进入 DEAD_LETTER。
//! - **Kafka 已确认但 Relay 崩溃**会重复发送，消费端按 event_id 幂等。

use crate::state::AppState;
use sqlx::Row;
use std::time::Duration;

#[derive(Debug, Default)]
pub struct RelayStats {
    pub claimed: usize,
    pub published: usize,
    pub retried: usize,
    pub dead: usize,
}

pub async fn relay_once(state: &AppState) -> anyhow::Result<RelayStats> {
    let mut tx = state.db.begin().await?;

    let rows = sqlx::query(
        "SELECT id, event_id, topic, partition_key, payload, retry_count \
         FROM sta_event_outbox \
         WHERE publish_status = 'PENDING' \
           AND (next_retry_at IS NULL OR next_retry_at <= NOW(3)) \
         ORDER BY id LIMIT ? FOR UPDATE SKIP LOCKED",
    )
    .bind(state.config.relay_batch_size)
    .fetch_all(&mut *tx)
    .await?;

    let mut stats = RelayStats::default();
    stats.claimed = rows.len();
    if rows.is_empty() {
        tx.commit().await?;
        return Ok(stats);
    }

    for row in rows {
        let id: i64 = row.try_get("id")?;
        let topic: String = row.try_get("topic")?;
        let key: String = row.try_get("partition_key")?;
        let payload: serde_json::Value = row.try_get("payload")?;
        let retry_count: i32 = row.try_get("retry_count")?;
        let bytes = payload.to_string();

        match state.publisher.publish(&topic, &key, bytes.as_bytes()).await {
            Ok(()) => {
                sqlx::query(
                    "UPDATE sta_event_outbox \
                     SET publish_status='PUBLISHED', published_at=NOW(3), last_error=NULL \
                     WHERE id = ?",
                )
                .bind(id)
                .execute(&mut *tx)
                .await?;
                stats.published += 1;
            }
            Err(e) => {
                let next = retry_count + 1;
                let status = if next >= state.config.relay_max_retry {
                    "DEAD_LETTER"
                } else {
                    "PENDING"
                };
                let backoff = 2_i64.pow(next.min(6) as u32).min(60);
                let err_text: String = e.to_string().chars().take(900).collect();
                sqlx::query(
                    "UPDATE sta_event_outbox \
                     SET retry_count = ?, \
                         next_retry_at = DATE_ADD(NOW(3), INTERVAL ? SECOND), \
                         publish_status = ?, last_error = ? \
                     WHERE id = ?",
                )
                .bind(next)
                .bind(backoff)
                .bind(status)
                .bind(err_text)
                .bind(id)
                .execute(&mut *tx)
                .await?;
                if status == "DEAD_LETTER" {
                    stats.dead += 1;
                    tracing::error!(outbox_id = id, "事件进入死信，需要人工重放");
                } else {
                    stats.retried += 1;
                }
            }
        }
    }

    tx.commit().await?;
    Ok(stats)
}

pub async fn run_relay_loop(state: AppState) {
    let mut ticker = tokio::time::interval(Duration::from_secs(state.config.relay_interval_secs.max(1)));
    loop {
        ticker.tick().await;
        match relay_once(&state).await {
            Ok(s) if s.claimed > 0 => tracing::info!(
                claimed = s.claimed,
                published = s.published,
                retried = s.retried,
                dead = s.dead,
                "outbox relay tick"
            ),
            Ok(_) => {}
            Err(e) => tracing::error!(error = %e, "outbox relay failed"),
        }
    }
}
