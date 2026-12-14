//! Audit Service 应用状态。

use crate::config::Config;
use crate::es::EsClient;
use crate::publisher::{EventPublisher, build_publisher};
use sqlx::mysql::{MySqlPool, MySqlPoolOptions};
use std::sync::Arc;
use tenant_audit_common::NonceGuard;

#[derive(Clone)]
pub struct AppState {
    pub db: MySqlPool,
    pub es: Option<Arc<EsClient>>,
    pub config: Arc<Config>,
    pub publisher: Arc<dyn EventPublisher>,
    /// P0-2 服务间签名 nonce 去重（进程内 TTL 缓存）。
    pub sig_guard: Arc<NonceGuard>,
}

impl AppState {
    pub async fn connect(config: Config) -> anyhow::Result<Self> {
        let db = MySqlPoolOptions::new()
            .max_connections(10)
            .acquire_timeout(std::time::Duration::from_secs(10))
            .connect(&config.database_url)
            .await?;

        // 统一 Flyway：不再执行 CREATE TABLE，只校验表已由迁移创建。
        crate::schema::verify_schema(&db, crate::schema::REQUIRED_TABLES).await?;

        let es = config.es_url.as_ref().map(|url| {
            Arc::new(EsClient::new(
                url.clone(),
                config.es_username.clone(),
                config.es_password.clone(),
            ))
        });
        if let Some(client) = &es {
            if !client.ping().await {
                tracing::warn!("Elasticsearch 不可达，查询降级到 MySQL，事件仍写 MySQL 权威表");
            }
        }

        let publisher = build_publisher(config.kafka_brokers.as_deref())?;
        Ok(Self {
            db,
            es,
            config: Arc::new(config),
            publisher,
            sig_guard: Arc::new(NonceGuard::new()),
        })
    }
}
