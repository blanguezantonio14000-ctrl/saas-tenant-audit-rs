//! ⚠️ V1+ 未启用（2026-12-06 认证方向变更）—— 源码保留，勿按当前链路理解
//!
//! 认证已统一为「上游认证服务会话」，当前**不部署 OIDC Provider**，
//! 本文件的 JWT / JWKS 校验逻辑不在当前部署链路中：
//!  - 两份 deploy compose 已移除 OIDC_* 变量与 外部认证服务 服务；
//!  - 网关已删除 /oauth2/** 路由；外部认证服务 模块已下线归档；
//!  - tenant-service 当前以 DEV_ALLOW_UNAUTHENTICATED=true + INTERNAL_SERVICE_TOKEN + 内网隔离为信任边界，
//!    该显式降级已登记为 S2 台账 U16 安全欠账，生产前必须收敛。
//!  - 详见 docs/architecture/S2-未完成项台账.md。
//!
//! ---- 以下为原设计（V1+ 目标形态）----
//! OIDC / JWT 验证与授权上下文入口。
//!
//! Rust 服务是 **Resource Server**，只验证由现有身份提供方签发的 JWT，
//! 不签发身份令牌、不实现完整授权服务器（需求文档 §2.3）。
//! 禁止仅 Base64 解码 payload 后信任内容（设计文档 §5.3）。

use crate::config::{AuthMode, Config};
use crate::state::AppState;
use axum::{
    extract::{Request, State},
    http::{HeaderMap, StatusCode, header::AUTHORIZATION},
    middleware::Next,
    response::{IntoResponse, Response},
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, jwk::JwkSet};
use serde::Deserialize;
use sqlx::mysql::MySqlPool;
use std::{
    sync::{Arc, OnceLock, RwLock},
    time::{Duration, Instant},
};
use tenant_audit_common::{ApiError, codes, service_sig};

/// 网关服务端注入的可信身份头。浏览器只持 外部认证 Cookie，
/// 客户端传入同名头会被网关覆盖/移除，因此本服务只接受来自内网网关的该头。
pub const TRUSTED_LOGIN_HEADER: &str = "x-auth-login-id";

/// roles / tenant_id 为 OIDC 声明预留字段，供后续租户切换与审计使用。
#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize)]
pub struct AccessClaims {
    pub sub: String,
    #[serde(default)]
    pub tenant_id: Option<i64>,
    #[serde(default)]
    pub roles: Vec<String>,
}

/// 已验证的请求主体。只能由本模块创建。
/// subject / tenant_hint 为审计与租户切换预留，当前授权判定只使用已验证 user_id。
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct AuthPrincipal {
    pub user_id: i64,
    pub subject: String,
    pub tenant_hint: Option<i64>,
    /// 仅 dev 模式为 true；build_context 会据此合成受控上下文。
    pub dev: bool,
}

struct CachedJwks {
    value: serde_json::Value,
    fetched_at: Instant,
}

pub struct JwtVerifier {
    cfg: Arc<Config>,
    http: reqwest::Client,
    jwks_cache: RwLock<Option<CachedJwks>>,
    discovered_jwks_url: OnceLock<String>,
}

impl JwtVerifier {
    pub fn new(cfg: Arc<Config>) -> Self {
        Self {
            cfg,
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .expect("reqwest client"),
            jwks_cache: RwLock::new(None),
            discovered_jwks_url: OnceLock::new(),
        }
    }

    async fn jwks_url(&self) -> anyhow::Result<String> {
        if let Some(url) = &self.cfg.oidc_jwks_url {
            return Ok(url.clone());
        }
        if let Some(cached) = self.discovered_jwks_url.get() {
            return Ok(cached.clone());
        }
        let issuer = self
            .cfg
            .oidc_issuer
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("未配置 OIDC_ISSUER_URL / OIDC_JWKS_URL"))?;
        let url = format!(
            "{}/.well-known/openid-configuration",
            issuer.trim_end_matches('/')
        );
        let doc: serde_json::Value = self
            .http
            .get(&url)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let jwks_uri = doc
            .get("jwks_uri")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("OIDC Discovery 缺少 jwks_uri"))?
            .to_owned();
        let _ = self.discovered_jwks_url.set(jwks_uri.clone());
        Ok(jwks_uri)
    }

    async fn fetch_jwks(&self) -> anyhow::Result<serde_json::Value> {
        let url = self.jwks_url().await?;
        Ok(self
            .http
            .get(&url)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?)
    }

    /// JWKS 缓存 + 密钥轮换：TTL 过期后重新拉取，按 kid 匹配。
    async fn current_jwks(&self) -> anyhow::Result<serde_json::Value> {
        {
            let guard = self.jwks_cache.read().unwrap_or_else(|e| e.into_inner());
            if let Some(c) = guard.as_ref() {
                if c.fetched_at.elapsed() < Duration::from_secs(self.cfg.jwks_cache_ttl_secs) {
                    return Ok(c.value.clone());
                }
            }
        }
        let value = self.fetch_jwks().await?;
        {
            let mut guard = self.jwks_cache.write().unwrap_or_else(|e| e.into_inner());
            *guard = Some(CachedJwks {
                value: value.clone(),
                fetched_at: Instant::now(),
            });
        }
        Ok(value)
    }

    /// 验签 + 校验 iss / aud / exp / nbf + 算法白名单。
    pub async fn verify(&self, token: &str) -> anyhow::Result<AccessClaims> {
        let header = decode_header(token)?;
        let kid = header
            .kid
            .ok_or_else(|| anyhow::anyhow!("JWT 缺少 kid，无法匹配 JWKS"))?;
        let alg = match header.alg {
            Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512 | Algorithm::ES256 => header.alg,
            other => anyhow::bail!("不接受 JWT 算法: {:?}", other),
        };

        let value = self.current_jwks().await?;
        let jwks: JwkSet = serde_json::from_value(value)?;
        let jwk = jwks
            .find(&kid)
            .ok_or_else(|| anyhow::anyhow!("JWKS 中无匹配 kid: {}", kid))?;
        let key = DecodingKey::from_jwk(jwk)?;

        let mut validation = Validation::new(alg);
        validation.set_audience(&[self.cfg.oidc_audience.as_str()]);
        if let Some(issuer) = &self.cfg.oidc_issuer {
            validation.set_issuer(&[issuer.as_str()]);
        }
        validation.validate_exp = true;
        validation.validate_nbf = true;

        Ok(decode::<AccessClaims>(token, &key, &validation)?.claims)
    }

    pub async fn authenticate(&self, headers: &HeaderMap) -> Result<AuthPrincipal, ApiError> {
        let raw = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok());
        let token = match raw {
            Some(v) => v.strip_prefix("Bearer ").unwrap_or(v).trim(),
            None => {
                if self.cfg.dev_allow_unauthenticated {
                    return Ok(AuthPrincipal {
                        user_id: 0,
                        subject: "dev-anonymous".to_owned(),
                        tenant_hint: None,
                        dev: true,
                    });
                }
                return Err(ApiError::unauthorized("缺少 Bearer Token"));
            }
        };
        if token.is_empty() {
            return Err(ApiError::unauthorized("Bearer Token 为空"));
        }

        let claims = self
            .verify(token)
            .await
            .map_err(|e| ApiError::unauthorized(format!("令牌校验失败: {}", e)))?;
        let user_id: i64 = claims
            .sub
            .parse()
            .map_err(|_| ApiError::unauthorized("sub 不是合法的用户 ID"))?;

        Ok(AuthPrincipal {
            user_id,
            subject: claims.sub,
            tenant_hint: claims.tenant_id,
            dev: false,
        })
    }
}

/// P0-2：服务间请求签名校验。签名头齐全时严格校验，缺失时按开关灰度放行。
/// 密钥复用 internal_service_token，签名绑定 method + path（不含 query）。
pub fn verify_service_signature(state: &AppState, req: &Request) -> Result<(), ApiError> {
    let secret = match &state.config.internal_service_token {
        Some(s) if !s.is_empty() => s.as_str(),
        _ => return Ok(()), // 未配置内部 token：沿用既有信任边界，不额外校验
    };
    let method = req.method().as_str();
    let path = req.uri().path();
    service_sig::check_signature(
        secret,
        method,
        path,
        req.headers(),
        &state.sig_guard,
        state.config.internal_sig_required,
        service_sig::DEFAULT_SKEW_SECS,
    )
    .map_err(|_| ApiError::unauthorized("服务间请求签名校验失败"))
}

/// P0-1：trusted-header 模式的身份解析。
/// loginId 来自网关服务端注入的 X-Auth-Login-Id（客户端无法伪造），
/// 查 sta_login_identity 映射为 sta_tenant_member.user_id 使用的真实 BIGINT user_id。
/// 映射表不存在 / 未激活 / 未配置一律 fail closed，绝不退化成 uid=0 匿名。
pub async fn resolve_trusted_principal(
    db: &MySqlPool,
    headers: &HeaderMap,
) -> Result<AuthPrincipal, ApiError> {
    let login_id = headers
        .get(TRUSTED_LOGIN_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| ApiError::unauthorized("缺少可信身份头 X-Auth-Login-Id"))?
        .to_owned();

    let mapped: Option<(i64,)> = sqlx::query_as(
        "SELECT user_id FROM sta_login_identity \
         WHERE login_id = ? AND status = 'ACTIVE' LIMIT 1",
    )
    .bind(&login_id)
    .fetch_optional(db)
    .await
    .map_err(|e| ApiError::hidden(codes::SYSTEM_ERROR, StatusCode::INTERNAL_SERVER_ERROR, e))?;

    match mapped {
        Some((user_id,)) => Ok(AuthPrincipal {
            user_id,
            subject: login_id,
            tenant_hint: None,
            dev: false,
        }),
        None => {
            tracing::warn!(login_id = %login_id, "loginId 无有效身份映射，拒绝请求");
            Err(ApiError::unauthorized("登录身份未绑定有效用户"))
        }
    }
}

/// 受保护路由中间件：内部服务认证 + 身份解析 + 注入 AuthPrincipal。
/// 身份只来自这里，Handler 不得从请求体或身份头构造（TEN-011）。
///
/// 三种模式由 AUTH_MODE 显式决定：
/// - Dev：匿名合成（存量本地开发行为，生产禁用）；
/// - Oidc：校验 Bearer JWT（V1+ 目标形态）；
/// - TrustedHeader：信任网关注入的 X-Auth-Login-Id 并查映射表（当前生产真实链路）。
pub async fn auth_middleware(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    if let Some(expected) = &state.config.internal_service_token {
        let provided = req
            .headers()
            .get("x-internal-token")
            .and_then(|v| v.to_str().ok());
        if provided != Some(expected.as_str()) {
            return ApiError::unauthorized("内部服务身份认证失败").into_response();
        }
    }
    if let Err(e) = verify_service_signature(&state, &req) {
        return e.into_response();
    }

    let principal = match state.config.auth_mode {
        AuthMode::TrustedHeader => resolve_trusted_principal(&state.db, req.headers()).await,
        // Oidc / Dev 沿用 JwtVerifier.authenticate：无 Bearer 且 dev=true 时合成匿名。
        _ => state.jwt.authenticate(req.headers()).await,
    };

    let principal = match principal {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };

    // P0-4：真实身份模式下，按请求目标租户校验归属，防止带 tenant_id 就读出别租户数据。
    // dev 模式保持原有合成上下文行为，不改动其语义。
    if state.config.auth_mode == AuthMode::TrustedHeader && state.config.tenant_boundary_enabled {
        let path = req.uri().path().to_owned();
        let query = req.uri().query().map(str::to_owned);
        if let Err(e) = tenant_audit_common::tenant_boundary::enforce_for_principal(
            &state.db,
            principal.user_id,
            &path,
            query.as_deref(),
        )
        .await
        {
            return e.into_response();
        }
    }

    req.extensions_mut().insert(principal);
    next.run(req).await
}
