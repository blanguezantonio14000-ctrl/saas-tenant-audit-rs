//! Audit Service 应用状态。

use crate::config::Config;
use crate::es::EsClient;
use crate::publisher::{EventPublisher, build_publisher};
use sqlx::mysql::{MySqlPool, MySqlPoolOptions};
use std::sync::Arc;
use tenant_audit_common::NonceGuard;
use tenant_audit_common::integrity::{SigningKeyMaterial, parse_private_key_pem};

#[derive(Clone)]
pub struct AppState {
    pub db: MySqlPool,
    pub es: Option<Arc<EsClient>>,
    pub config: Arc<Config>,
    pub publisher: Arc<dyn EventPublisher>,
    /// P0-2 服务间签名 nonce 去重（进程内 TTL 缓存）。
    pub sig_guard: Arc<NonceGuard>,
    /// ADR-WORM-001：RSA 签名密钥（摘要签名用）。缺失时哈希链仍工作，仅摘要生成跳过。
    pub signing_key: Option<Arc<SigningKeyMaterial>>,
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

        // ADR-WORM-001：私钥解析失败不阻断启动（哈希链仍可用），但必须告警。
        let signing_key =
            config
                .audit_signing_key_pem
                .as_deref()
                .and_then(|pem| match parse_private_key_pem(pem) {
                    Ok(k) => Some(Arc::new(k)),
                    Err(e) => {
                        tracing::error!(error = %e, "AUDIT_SIGNING_KEY_PEM 解析失败，摘要签名将不可用");
                        None
                    }
                });
        if signing_key.is_none() {
            tracing::warn!("未配置有效 AUDIT_SIGNING_KEY_PEM：哈希链仍工作，但无法生成 RSA 签名摘要");
        }

        Ok(Self {
            db,
            es,
            config: Arc::new(config),
            publisher,
            sig_guard: Arc::new(NonceGuard::new()),
            signing_key,
        })
    }
}
