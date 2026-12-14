//! ⚠️ V1+ 未启用（2026-12-06 认证方向变更）
//!
//! 本文件中的 oidc_issuer / oidc_jwks_url / oidc_audience / jwks_cache_ttl_secs
//! 属 OIDC Provider 时代的配置，当前部署不注入这些变量（见 deploy/*.env.example）。
//! 认证已统一为 上游认证服务会话；当前阶段以
//! DEV_ALLOW_UNAUTHENTICATED=true 显式降级启动（S2 台账 U16 安全欠账）。
//! 源码保留供 V1+ 定版参考，勿按当前链路理解。
//!
//! ---- 以下为原设计 ----
//! Tenant Service 配置：全部来自环境变量，无硬编码凭据。

use anyhow::{Context, Result};

/// 用户身份来源模式（P0-1）。
/// - Dev：匿名合成 PLATFORM_ADMIN，仅本地开发；
/// - Oidc：校验 Bearer JWT（V1+ 目标形态，当前未部署 OIDC Provider）；
/// - TrustedHeader：只信任网关服务端注入的 X-Auth-Login-Id，查 sta_login_identity 映射真实 user_id，
///   是关闭 dev 匿名后的当前生产链路。前提是网络隔离 + X-Internal-Token 校验同时成立。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMode {
    Dev,
    Oidc,
    TrustedHeader,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub addr: String,
    pub database_url: String,
    /// 用户身份来源模式，默认按 dev/OIDC 历史语义推导；显式 AUTH_MODE=trusted-header 才切真实链路。
    pub auth_mode: AuthMode,
    /// 现有 OIDC Provider 的 issuer；当前 Java 工程尚未部署，允许缺省进入 dev 模式。
    pub oidc_issuer: Option<String>,
    /// 也可直接给 JWKS 地址，跳过 Discovery。
    pub oidc_jwks_url: Option<String>,
    pub oidc_audience: String,
    pub jwks_cache_ttl_secs: u64,
    /// /internal/v1 接口的服务身份认证 token（生产必填）。
    pub internal_service_token: Option<String>,
    /// P0-2：是否强制要求服务间请求签名（X-Sig-*）。默认 false 灰度兼容，
    /// 待所有 Java 调用方都升级签发后再置 true。
    pub internal_sig_required: bool,
    /// P0-4：真实身份模式下是否启用跨租户归属校验；默认 true，异常时可显式置 false 回退。
    pub tenant_boundary_enabled: bool,
    /// 仅本地开发：无 OIDC Provider 时放行匿名请求。生产必须为 false。
    pub dev_allow_unauthenticated: bool,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let database_url =
            std::env::var("DATABASE_URL").context("DATABASE_URL 必填（MySQL 连接串，凭据由 Secret 注入）")?;
        let dev = std::env::var("DEV_ALLOW_UNAUTHENTICATED")
            .map(|v| v == "true" || v == "1")
            .unwrap_or(false);
        let oidc_issuer = std::env::var("OIDC_ISSUER_URL").ok().filter(|s| !s.is_empty());
        let oidc_jwks_url = std::env::var("OIDC_JWKS_URL").ok().filter(|s| !s.is_empty());

        if dev {
            tracing::warn!("DEV_ALLOW_UNAUTHENTICATED=true —— 仅用于本地开发，生产必须关闭");
        }

        // AUTH_MODE 显式指定优先；未指定时保持历史语义：dev=true → Dev，否则 → Oidc。
        // 这样存量部署不注入新变量也不会改变启动行为，切换真实链路是显式动作。
        let auth_mode = parse_auth_mode(
            std::env::var("AUTH_MODE")
                .ok()
                .filter(|s| !s.is_empty())
                .as_deref(),
            dev,
        )
        .map_err(|e| anyhow::anyhow!(e))?;

        match auth_mode {
            AuthMode::Oidc if oidc_issuer.is_none() && oidc_jwks_url.is_none() => {
                anyhow::bail!(
                    "AUTH_MODE=oidc 但未配置 OIDC_ISSUER_URL / OIDC_JWKS_URL。\
                     若要启用网关可信身份链路请设 AUTH_MODE=trusted-header；\
                     若要本地开发请设 AUTH_MODE=dev 并显式开启 DEV_ALLOW_UNAUTHENTICATED=true。"
                );
            }
            AuthMode::TrustedHeader if dev => {
                anyhow::bail!(
                    "AUTH_MODE=trusted-header 与 DEV_ALLOW_UNAUTHENTICATED=true 冲突：\
                     真实身份模式严禁匿名兜底，请把 DEV_ALLOW_UNAUTHENTICATED 设为 false。"
                );
            }
            _ => {}
        }
        tracing::info!(?auth_mode, "user auth mode resolved");

        let internal_service_token = std::env::var("INTERNAL_SERVICE_TOKEN")
            .ok()
            .filter(|s| !s.is_empty());
        if internal_service_token.is_none() {
            anyhow::bail!(
                "INTERNAL_SERVICE_TOKEN 必填：auth_middleware 在 token 缺省时会跳过内部服务认证，\
                 属静默降级。dev 模式仅放宽 JWT 匿名，不放宽服务间认证。\
                 请生成随机 Token 并通过环境变量 / Secret 注入。"
            );
        }

        Ok(Self {
            addr: std::env::var("TENANT_SERVICE_ADDR").unwrap_or_else(|_| "0.0.0.0:8081".to_owned()),
            auth_mode,
            database_url,
            oidc_issuer,
            oidc_jwks_url,
            oidc_audience: std::env::var("OIDC_AUDIENCE")
                .unwrap_or_else(|_| "saas-tenant-audit-api".to_owned()),
            jwks_cache_ttl_secs: std::env::var("OIDC_JWKS_CACHE_TTL_SECONDS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(300),
            internal_service_token,
            internal_sig_required: std::env::var("INTERNAL_SIG_REQUIRED")
                .map(|v| v == "true" || v == "1")
                .unwrap_or(false),
            tenant_boundary_enabled: std::env::var("TENANT_BOUNDARY_ENABLED")
                .map(|v| v != "false" && v != "0")
                .unwrap_or(true),
            dev_allow_unauthenticated: dev,
        })
    }
}

/// 纯解析函数：显式 AUTH_MODE 优先，缺省继承 dev/OIDC 历史语义。
/// 抽出来便于单测，无需污染进程环境变量。
fn parse_auth_mode(raw: Option<&str>, dev: bool) -> std::result::Result<AuthMode, String> {
    match raw.filter(|s| !s.trim().is_empty()) {
        Some(v) => match v.trim().to_ascii_lowercase().as_str() {
            "dev" => Ok(AuthMode::Dev),
            "oidc" | "jwt" => Ok(AuthMode::Oidc),
            "trusted-header" | "trusted_header" | "trustedheader" => Ok(AuthMode::TrustedHeader),
            other => Err(format!(
                "AUTH_MODE={} 非法，可选：dev / oidc / trusted-header",
                other
            )),
        },
        None => Ok(if dev { AuthMode::Dev } else { AuthMode::Oidc }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_mode_inherits_dev_flag() {
        assert_eq!(parse_auth_mode(None, true).unwrap(), AuthMode::Dev);
        assert_eq!(parse_auth_mode(None, false).unwrap(), AuthMode::Oidc);
        assert_eq!(parse_auth_mode(Some(""), false).unwrap(), AuthMode::Oidc);
    }

    #[test]
    fn explicit_mode_overrides_dev_flag() {
        assert_eq!(
            parse_auth_mode(Some("trusted-header"), true).unwrap(),
            AuthMode::TrustedHeader
        );
        assert_eq!(
            parse_auth_mode(Some(" TrUsTeD_Header "), false).unwrap(),
            AuthMode::TrustedHeader
        );
        assert_eq!(parse_auth_mode(Some("jwt"), false).unwrap(), AuthMode::Oidc);
        assert_eq!(parse_auth_mode(Some("DEV"), false).unwrap(), AuthMode::Dev);
    }

    #[test]
    fn invalid_mode_is_rejected() {
        assert!(parse_auth_mode(Some("magic"), false).is_err());
    }
}
