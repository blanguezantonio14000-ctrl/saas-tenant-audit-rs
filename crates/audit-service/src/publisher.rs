//! 事件发布抽象。
//!
//! 核心状态机（Outbox 领取、重试、DLT、幂等）与具体 Kafka I/O 解耦，
//! 因此默认 feature 下可在 Windows 本地完整编译与测试；
//! 生产 Linux 镜像启用 `kafka` feature 接入 rdkafka。

use async_trait::async_trait;
use std::sync::Arc;

#[async_trait]
pub trait EventPublisher: Send + Sync {
    fn name(&self) -> &'static str;
    async fn publish(&self, topic: &str, key: &str, payload: &[u8]) -> anyhow::Result<()>;
}

/// 默认实现：**不丢事件**。未启用 Kafka 时 Outbox 保持 PENDING，
/// 等待 Kafka Publisher 就绪后自动续发，绝不静默标记为已发布。
///
/// 仅在未启用 `kafka` feature 时编译：启用后 `build_publisher` 只会构造
/// `KafkaPublisher`，保留此类型会产生 dead_code 警告。
#[cfg(not(feature = "kafka"))]
pub struct PendingPublisher;

#[cfg(not(feature = "kafka"))]
#[async_trait]
impl EventPublisher for PendingPublisher {
    fn name(&self) -> &'static str {
        "pending"
    }

    async fn publish(&self, _topic: &str, _key: &str, _payload: &[u8]) -> anyhow::Result<()> {
        anyhow::bail!("未启用 kafka feature：Outbox 事件保留为 PENDING")
    }
}

#[cfg(feature = "kafka")]
pub struct KafkaPublisher {
    producer: rdkafka::producer::FutureProducer,
}

#[cfg(feature = "kafka")]
impl KafkaPublisher {
    pub fn new(brokers: &str) -> anyhow::Result<Self> {
        let producer = rdkafka::config::ClientConfig::new()
            .set("bootstrap.servers", brokers)
            .set("message.timeout.ms", "5000")
            .create()?;
        Ok(Self { producer })
    }
}

#[cfg(feature = "kafka")]
#[async_trait]
impl EventPublisher for KafkaPublisher {
    fn name(&self) -> &'static str {
        "kafka"
    }

    async fn publish(&self, topic: &str, key: &str, payload: &[u8]) -> anyhow::Result<()> {
        use rdkafka::producer::FutureRecord;
        let record = FutureRecord::to(topic).key(key).payload(payload);
        self.producer
            .send(record, std::time::Duration::from_secs(5))
            .await
            .map_err(|(err, _msg)| anyhow::anyhow!("Kafka 投递失败: {}", err))?;
        Ok(())
    }
}

#[cfg(feature = "kafka")]
pub fn build_publisher(brokers: Option<&str>) -> anyhow::Result<Arc<dyn EventPublisher>> {
    let b = brokers.ok_or_else(|| anyhow::anyhow!("启用 kafka feature 时必须配置 KAFKA_BROKERS"))?;
    tracing::info!(publisher = "kafka", "Outbox Relay 使用 Kafka Producer");
    Ok(Arc::new(KafkaPublisher::new(b)?))
}

#[cfg(not(feature = "kafka"))]
pub fn build_publisher(_brokers: Option<&str>) -> anyhow::Result<Arc<dyn EventPublisher>> {
    tracing::warn!(
        publisher = "pending",
        "未启用 kafka feature：Outbox 事件保留 PENDING，HTTP 接入链路仍可用"
    );
    Ok(Arc::new(PendingPublisher))
}
