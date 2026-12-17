//! Agent Service（SRS V1.0 §11.1 内部 API）。
//!
//! 独立进程，不成为核心 tenant/audit 的同步依赖（§2.3 故障隔离）。
//! 暴露：任务创建/查询/取消、发现查询、策略评估、审批提交、动作执行/查询/回滚。
//! 纯函数引擎（policy/executor/runtime）真实参与；任务存储为内存实现，生产可换 DB 适配。

mod api;
mod state;

use state::AppState;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,tower_http=info".into()),
        )
        .json()
        .init();

    let addr = std::env::var("AGENT_SERVICE_ADDR")
        .unwrap_or_else(|_| "0.0.0.0:18093".to_owned());
    let internal_token = std::env::var("INTERNAL_SERVICE_TOKEN")
        .ok()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("INTERNAL_SERVICE_TOKEN 必填"))?;

    let app_state = AppState::new(internal_token);
    let app = api::router(app_state);

    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!(%addr, "agent-service listening");
    axum::serve(listener, app).await?;
    Ok(())
}
