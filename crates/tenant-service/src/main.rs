//! SaaS Tenant Audit - Tenant Service
//!
//! 租户、成员、部门、RBAC 与授权上下文的**唯一写入方**。
//! Upstream callers integrate over HTTP and must not write the sta_* tables directly.
//! 认证只做 JWT 验证，不签发身份令牌（需求文档 §2.3）。

mod abac;
mod api;
mod auth;
mod config;
mod governance_api;
mod invalidate;
mod org_api;
mod policy_api;
mod roles;
mod sla_api;
mod state;

use config::Config;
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

    let config = Config::from_env()?;
    let addr = config.addr.clone();

    let state = AppState::connect(config).await?;
    let app = api::router(state);

    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!(%addr, "tenant-service listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    if let Err(e) = tokio::signal::ctrl_c().await {
        tracing::warn!(error = %e, "ctrl_c handler failed");
    }
    tracing::info!("tenant-service shutdown requested");
}
