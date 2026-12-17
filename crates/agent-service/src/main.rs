//! Agent Service（SRS V1.0 §11.1 / V1.1 持久化闭环）。
//!
//! 独立进程，不成为核心 tenant/audit 的同步依赖（§2.3 故障隔离）。
//! 暴露：任务创建/查询/取消、发现查询、策略评估、审批提交、动作执行/查询/回滚。
//!
//! 存储后端由 `AGENT_STORE_DSN` 决定：
//! - 未设置：InMemoryStore（本地开发/离线演示）
//! - 已设置：MySqlStore，写入 V12/V14 `sta_*` 表。
//! DSN 只从环境变量读取，禁止写入源码与仓库文件。

use agent_service::{api, state};
use agent_store::{AgentStore, InMemoryStore, MySqlStore};
use sqlx::mysql::MySqlPoolOptions;
use state::AppState;
use std::sync::Arc;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,tower_http=info".into()),
        )
        .json()
        .init();

    let addr = std::env::var("AGENT_SERVICE_ADDR").unwrap_or_else(|_| "0.0.0.0:18093".to_owned());
    let internal_token = std::env::var("INTERNAL_SERVICE_TOKEN")
        .ok()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("INTERNAL_SERVICE_TOKEN 必填"))?;

    let store: Arc<dyn AgentStore> = match std::env::var("AGENT_STORE_DSN") {
        Ok(dsn) if !dsn.is_empty() => {
            let pool = MySqlPoolOptions::new()
                .max_connections(8)
                .connect(&dsn)
                .await
                .map_err(|e| anyhow::anyhow!("Agent 存储库连接失败: {e}"))?;
            tracing::info!("agent-store backend = mysql");
            Arc::new(MySqlStore::new(pool))
        }
        _ => {
            tracing::warn!("AGENT_STORE_DSN 未设置，使用内存存储；重启后闭环状态将丢失");
            Arc::new(InMemoryStore::new())
        }
    };

    let app_state = AppState::with_store(internal_token, store);
    let app = api::router(app_state);

    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!(%addr, "agent-service listening");
    axum::serve(listener, app).await?;
    Ok(())
}
