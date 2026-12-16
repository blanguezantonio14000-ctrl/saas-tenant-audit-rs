//! SaaS Tenant Audit - Audit Service
//!
//! 生产按角色拆分为三个独立进程，实现故障隔离（http / relay / consumer）：
//!   - `http`      只提供 HTTP API（审计接入、日志查询、导出任务）
//!   - `relay`     只跑 Outbox Relay（MySQL -> Kafka）
//!   - `consumer`  只跑 Kafka Consumer（需 `kafka` feature）
//!
//! 本地开发可用 `SERVICE_MODE=all` 单进程运行全部角色。
//! 三个进程共用同一二进制与同一套配置，各自暴露 /health 与 /ready，
//! 便于容器健康检查与独立扩缩容。

mod alert;
mod alerting_api;
mod api;
mod config;
mod delivery_api;
mod es;
mod ingest;
mod integrity;
mod publisher;
mod query;
mod redaction_api;
mod relay;
mod retention_api;
mod schema;
mod state;

#[cfg(feature = "kafka")]
mod kafka;

use config::Config;
use state::AppState;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServiceMode {
    Http,
    Relay,
    Consumer,
    All,
}

impl ServiceMode {
    fn from_env() -> anyhow::Result<Self> {
        let raw = std::env::var("SERVICE_MODE").unwrap_or_else(|_| "all".to_owned());
        match raw.to_ascii_lowercase().as_str() {
            "http" => Ok(Self::Http),
            "relay" => Ok(Self::Relay),
            "consumer" => Ok(Self::Consumer),
            "all" => Ok(Self::All),
            other => anyhow::bail!("未知 SERVICE_MODE={}，可选 http / relay / consumer / all", other),
        }
    }

    fn as_str(&self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Relay => "relay",
            Self::Consumer => "consumer",
            Self::All => "all",
        }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,tower_http=info".into()),
        )
        .json()
        .init();

    let config = Config::from_env()?;
    let mode = ServiceMode::from_env()?;
    let addr = config.addr.clone();
    let state = AppState::connect(config).await?;
    tracing::info!(mode = mode.as_str(), %addr, "audit-service starting");

    match mode {
        ServiceMode::Http => {
            let app = api::router(state);
            serve(&addr, app).await?;
        }
        ServiceMode::Relay => {
            spawn_relay(&state);
            let app = api::health_router(state);
            serve(&addr, app).await?;
        }
        ServiceMode::Consumer => {
            #[cfg(feature = "kafka")]
            {
                spawn_consumer(&state)?;
                let app = api::health_router(state);
                serve(&addr, app).await?;
            }
            #[cfg(not(feature = "kafka"))]
            anyhow::bail!("consumer 进程需要以 --features kafka 构建本二进制");
        }
        ServiceMode::All => {
            // 本地 dev：单进程跑全部角色，Kafka 仅在 feature 开启时启动消费者。
            spawn_relay(&state);
            #[cfg(feature = "kafka")]
            spawn_consumer(&state)?;
            let app = api::router(state);
            serve(&addr, app).await?;
        }
    }
    Ok(())
}

fn spawn_relay(state: &AppState) {
    let relay_state = state.clone();
    tokio::spawn(async move {
        relay::run_relay_loop(relay_state).await;
    });
    tracing::info!("outbox relay started");
}

#[cfg(feature = "kafka")]
fn spawn_consumer(state: &AppState) -> anyhow::Result<()> {
    let Some(brokers) = state.config.kafka_brokers.clone() else {
        // consumer 进程缺 broker 配置必须显式失败，不能静默变成「空跑」。
        anyhow::bail!("consumer 进程必须配置 KAFKA_BROKERS");
    };
    let consumer_state = state.clone();
    let group = state.config.consumer_group.clone();
    tokio::spawn(async move {
        if let Err(e) = kafka::run_kafka_consumer(consumer_state, brokers, group).await {
            tracing::error!(error = %e, "Kafka consumer stopped");
        }
    });
    tracing::info!("kafka consumer started");
    Ok(())
}

async fn serve(addr: &str, app: axum::Router) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, "audit-service listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    if let Err(e) = tokio::signal::ctrl_c().await {
        tracing::warn!(error = %e, "ctrl_c handler failed");
    }
    tracing::info!("audit-service shutdown requested");
}
