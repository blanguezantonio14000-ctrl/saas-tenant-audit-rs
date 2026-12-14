//! ⚠️ V1+ 未启用（2026-12-06「无 Kafka」决策）—— 源码保留
//!
//! 当前部署**不启用 kafka feature**：两份 deploy compose 已把 FEATURES 改为空串，
//! relay / consumer 进程已移除，审计只走 HTTP 接入；.env 模板不再注入
//! KAFKA_* / ES_* / RELAY_* 变量。本文件及 relay.rs / publisher.rs 保留供 V1+ 参考。
//! 详见 docs/architecture/S2-未完成项台账.md U2。
//!
//! ---- 以下为原设计 ----
//! Kafka Consumer（仅 `kafka` feature，Linux 生产镜像启用）。
//!
//! 消费步骤：反序列化 Envelope → Schema 校验 → event_id 幂等 → ES 索引
//! → 成功后提交 offset。不可恢复消息记录并应进入 `sta.dead-letter`。

#[cfg(feature = "kafka")]
pub async fn run_kafka_consumer(
    state: crate::state::AppState,
    brokers: String,
    group: String,
) -> anyhow::Result<()> {
    use rdkafka::config::ClientConfig;
    use rdkafka::consumer::{CommitMode, Consumer, StreamConsumer};
    use rdkafka::message::Message;
    use tenant_audit_common::EventEnvelope;

    let topics = ["sta.audit.events", "sta.operation.events", "sta.security.events"];
    let consumer: StreamConsumer = ClientConfig::new()
        .set("bootstrap.servers", &brokers)
        .set("group.id", &group)
        .set("enable.auto.commit", "false")
        .set("auto.offset.reset", "earliest")
        .create()?;
    consumer.subscribe(&topics)?;
    tracing::info!(group = %group, topics = ?topics, "Kafka consumer started");

    loop {
        match consumer.recv().await {
            Ok(message) => {
                let payload = message.payload().unwrap_or(&[]);
                match serde_json::from_slice::<EventEnvelope>(payload) {
                    Ok(envelope) => {
                        match crate::ingest::ingest(&state, &envelope, &group).await {
                            Ok(outcome) => {
                                tracing::debug!(event_id = %envelope.id, outcome = outcome.as_str(), "consumed");
                                if let Err(e) = consumer.commit_message(&message, CommitMode::Async) {
                                    tracing::error!(error = %e, "offset commit failed");
                                }
                            }
                            Err(e) => {
                                // 不提交 offset，Kafka 会重新投递；消费端按 event_id 幂等。
                                tracing::error!(event_id = %envelope.id, error = %e, "消费失败，等待重投");
                            }
                        }
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "不可恢复消息，应投递 sta.dead-letter 并告警");
                    }
                }
            }
            Err(e) => tracing::error!(error = %e, "Kafka recv error"),
        }
    }
}
