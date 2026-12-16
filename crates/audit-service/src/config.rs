//! Audit Service 配置。

use anyhow::Result;

#[derive(Debug, Clone)]
pub struct Config {
    pub addr: String,
    pub database_url: String,
    /// Elasticsearch 地址；为空则只落 MySQL，查询降级走 MySQL。
    pub es_url: Option<String>,
    pub es_username: Option<String>,
    pub es_password: Option<String>,
    pub es_index_audit: String,
    pub kafka_brokers: Option<String>,
    #[allow(dead_code)] // 启用 kafka feature 后由 Consumer 订阅使用
    pub kafka_topic_audit: String,
    pub consumer_group: String,
    pub internal_service_token: Option<String>,
    /// P0-2：是否强制要求服务间请求签名（X-Sig-*）。默认 false 灰度兼容。
    pub internal_sig_required: bool,
    /// P0-4：/api/v1/** 是否启用跨租户归属校验；默认 true，异常时可显式置 false 回退。
    pub tenant_boundary_enabled: bool,
    /// 平台级日志查询的独立授权令牌。与 INTERNAL_SERVICE_TOKEN 分离，
    /// 未配置时平台级查询一律拒绝（fail-closed），防止普通租户伪造头绕过 tenant_id。
    pub platform_scope_token: Option<String>,
    pub relay_interval_secs: u64,
    pub relay_batch_size: i64,
    pub relay_max_retry: i32,
    /// ADR-WORM-001：RSA 私钥 PEM（签名摘要用），从 Secret 注入，不落盘。
    pub audit_signing_key_pem: Option<String>,
    /// 对应公钥 PEM（供 /integrity/public-key 分发与 sha256 指纹计算）。
    pub audit_public_key_pem: Option<String>,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let internal_service_token = std::env::var("INTERNAL_SERVICE_TOKEN")
            .ok()
            .filter(|s| !s.is_empty());
        if internal_service_token.is_none() {
            anyhow::bail!(
                "INTERNAL_SERVICE_TOKEN 必填：internal_auth 在 token 缺省时会跳过内部服务认证，\
                 属静默降级。请生成随机 Token 并通过环境变量 / Secret 注入。"
            );
        }

        let platform_scope_token = std::env::var("PLATFORM_SCOPE_TOKEN")
            .ok()
            .filter(|s| !s.is_empty());
        if platform_scope_token.is_none() {
            tracing::warn!("PLATFORM_SCOPE_TOKEN 未配置：平台级日志查询将一律拒绝（fail-closed）");
        }

        Ok(Self {
            addr: std::env::var("AUDIT_SERVICE_ADDR").unwrap_or_else(|_| "0.0.0.0:8082".to_owned()),
            database_url: std::env::var("DATABASE_URL")
                .map_err(|_| anyhow::anyhow!("DATABASE_URL 必填（凭据由 Secret 注入）"))?,
            es_url: std::env::var("ELASTICSEARCH_URL").ok().filter(|s| !s.is_empty()),
            es_username: std::env::var("ES_USERNAME").ok().filter(|s| !s.is_empty()),
            es_password: std::env::var("ES_PASSWORD").ok().filter(|s| !s.is_empty()),
            es_index_audit: std::env::var("ES_INDEX_AUDIT").unwrap_or_else(|_| "sta-audit-v1".to_owned()),
            kafka_brokers: std::env::var("KAFKA_BROKERS").ok().filter(|s| !s.is_empty()),
            kafka_topic_audit: std::env::var("KAFKA_TOPIC_AUDIT")
                .unwrap_or_else(|_| "sta.audit.events".to_owned()),
            consumer_group: std::env::var("KAFKA_CONSUMER_GROUP")
                .unwrap_or_else(|_| "saas-tenant-audit-consumer".to_owned()),
            internal_service_token,
            internal_sig_required: std::env::var("INTERNAL_SIG_REQUIRED")
                .map(|v| v == "true" || v == "1")
                .unwrap_or(false),
            tenant_boundary_enabled: std::env::var("TENANT_BOUNDARY_ENABLED")
                .map(|v| v != "false" && v != "0")
                .unwrap_or(true),
            platform_scope_token,
            relay_interval_secs: std::env::var("RELAY_INTERVAL_SECONDS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(5),
            relay_batch_size: std::env::var("RELAY_BATCH_SIZE")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(100),
            relay_max_retry: std::env::var("RELAY_MAX_RETRY")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(5),
            audit_signing_key_pem: std::env::var("AUDIT_SIGNING_KEY_PEM")
                .ok()
                .filter(|s| !s.is_empty()),
            audit_public_key_pem: std::env::var("AUDIT_PUBLIC_KEY_PEM")
                .ok()
                .filter(|s| !s.is_empty()),
        })
    }
}
