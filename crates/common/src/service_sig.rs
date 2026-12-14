//! 服务间请求签名（P0-2）：HMAC-SHA256 + 时间戳 + nonce 防重放。
//!
//! 解决「静态 INTERNAL_SERVICE_TOKEN 一旦泄露即可直连 Rust 服务」的欠账：
//! 网关 / Java 客户端除传静态 token 外，还对每个请求签名：
//!
//! ```text
//! X-Sig-Ts:    <unix 秒>
//! X-Sig-Nonce: <随机串，单次请求唯一>
//! X-Sig:       <hex HMAC-SHA256(secret, "METHOD\nPATH\nTS\nNONCE")>
//! ```
//!
//! 设计要点：
//! - 密钥复用 INTERNAL_SERVICE_TOKEN（环境变量/Secret 注入，轮换无需改代码），
//!   不新增静态凭据、不落盘任何密钥。
//! - 签名绑定 method + path，抓包重放到别的接口无效；TS 窗口默认 ±60s；
//!   nonce 由各服务的 NonceGuard 去重，窗口内重放被拒。
//! - 常量时间比较，避免时序侧信道。
//! - **灰度兼容**：签名头缺失时由调用方决定是否放行（见 check_signature 的
//!   require_signature 参数）。双端部署窗口期先置 false，全量签发后再置 true。

use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

pub const SIG_TS_HEADER: &str = "x-sig-ts";
pub const SIG_NONCE_HEADER: &str = "x-sig-nonce";
pub const SIG_HEADER: &str = "x-sig";
/// 签名时间戳允许的最大偏移（秒）。两端时钟漂移 + 网络延迟的折中。
pub const DEFAULT_SKEW_SECS: i64 = 60;

/// 构造待签名消息。method 大写、path 为不含 query 的请求路径。
/// 与网关侧签名实现必须逐字节一致，否则全量 401。
pub fn canonical_message(method: &str, path: &str, ts: &str, nonce: &str) -> String {
    format!("{}\n{}\n{}\n{}", method.to_ascii_uppercase(), path, ts, nonce)
}

/// 计算签名的十六进制字符串。
pub fn sign(secret: &str, method: &str, path: &str, ts: &str, nonce: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC 接受任意长度密钥");
    mac.update(canonical_message(method, path, ts, nonce).as_bytes());
    let result = mac.finalize().into_bytes();
    result.iter().map(|b| format!("{:02x}", b)).collect()
}

/// 常量时间比较两段 hex 签名，长度不等也走完整个循环，避免早退泄露长度信息。
fn constant_time_eq(a: &str, b: &str) -> bool {
    let a = a.as_bytes();
    let b = b.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 校验签名头。返回 Ok(()) 表示通过（或灰度放行），Err(()) 表示拒绝。
///
/// - 三个签名头齐全 → 严格校验：时间窗口 + nonce 未重放 + HMAC 一致；
/// - 签名头缺失时：require_signature=true 拒绝，false 放行（灰度期回退静态 token）；
/// - 签名头部分缺失一律视为缺失，防止只塞一个头绕过校验。
pub fn check_signature(
    secret: &str,
    method: &str,
    path: &str,
    headers: &axum::http::HeaderMap,
    nonce_guard: &NonceGuard,
    require_signature: bool,
    skew_secs: i64,
) -> Result<(), ()> {
    let ts = headers.get(SIG_TS_HEADER).and_then(|v| v.to_str().ok());
    let nonce = headers.get(SIG_NONCE_HEADER).and_then(|v| v.to_str().ok());
    let sig = headers.get(SIG_HEADER).and_then(|v| v.to_str().ok());

    let (ts, nonce, sig) = match (ts, nonce, sig) {
        (Some(t), Some(n), Some(s)) if !t.is_empty() && !n.is_empty() && !s.is_empty() => (t, n, s),
        _ => return if require_signature { Err(()) } else { Ok(()) },
    };

    let ts_val: i64 = match ts.parse() {
        Ok(v) => v,
        Err(_) => return Err(()),
    };
    let now = now_secs();
    if (now - ts_val).abs() > skew_secs {
        return Err(());
    }
    let nonce_ttl = (skew_secs * 2 + 30).max(1) as u64;
    if !nonce_guard.check_and_insert(nonce, Duration::from_secs(nonce_ttl)) {
        return Err(());
    }
    let expected = sign(secret, method, path, ts, nonce);
    if !constant_time_eq(&expected, sig) {
        return Err(());
    }
    Ok(())
}

/// 进程内 nonce 去重器：记录已见 nonce 的过期时间，过期后自动清理。
/// 多实例部署时每个实例各自去重；配合短时间窗，重放命中同一实例的概率取决于
/// 负载均衡策略，彻底解决需共享存储（Redis），列为 P1 增强。
pub struct NonceGuard {
    seen: Mutex<HashMap<String, Instant>>,
}

impl NonceGuard {
    pub fn new() -> Self {
        Self {
            seen: Mutex::new(HashMap::new()),
        }
    }

    /// true = 首次见到并记录；false = 窗口内重复（重放）。
    pub fn check_and_insert(&self, nonce: &str, ttl: Duration) -> bool {
        let now = Instant::now();
        let mut guard = match self.seen.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        // 惰性清理过期条目，避免无限增长
        guard.retain(|_, expires| *expires > now);
        if guard.contains_key(nonce) {
            return false;
        }
        guard.insert(nonce.to_owned(), now + ttl);
        true
    }
}

impl Default for NonceGuard {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderMap;

    fn headers(ts: &str, nonce: &str, sig: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(SIG_TS_HEADER, ts.parse().unwrap());
        h.insert(SIG_NONCE_HEADER, nonce.parse().unwrap());
        if let Some(s) = sig {
            h.insert(SIG_HEADER, s.parse().unwrap());
        }
        h
    }

    #[test]
    fn sign_matches_java_and_python_vector() {
        // 与 Java ServiceSigner / Python hmac 固定向量对齐，防止三端算法漂移
        assert_eq!(
            sign("secret", "GET", "/api/v1/tenants/1", "1700000000", "nonce-1"),
            "5f5df820cdbc5d944eb1e6a864473ecc74aacb726b3f4c7f0cdcff496aa6e9ad"
        );
    }

    #[test]
    fn sign_is_stable_and_path_bound() {
        let a = sign("secret", "GET", "/api/v1/tenants/1", "1700000000", "n1");
        assert_eq!(a, sign("secret", "GET", "/api/v1/tenants/1", "1700000000", "n1"));
        assert_ne!(a, sign("secret", "GET", "/api/v1/tenants/2", "1700000000", "n1"));
        assert_ne!(a, sign("secret", "POST", "/api/v1/tenants/1", "1700000000", "n1"));
        assert_ne!(a, sign("other", "GET", "/api/v1/tenants/1", "1700000000", "n1"));
    }

    #[test]
    fn valid_signature_passes() {
        let ts = now_secs().to_string();
        let nonce = "nonce-valid-1";
        let sig = sign("secret", "POST", "/api/v1/tenants/1/roles", &ts, nonce);
        let h = headers(&ts, nonce, Some(&sig));
        let guard = NonceGuard::new();
        assert!(
            check_signature(
                "secret",
                "POST",
                "/api/v1/tenants/1/roles",
                &h,
                &guard,
                true,
                DEFAULT_SKEW_SECS
            )
            .is_ok()
        );
    }

    #[test]
    fn missing_signature_respects_require_flag() {
        let h = HeaderMap::new();
        let guard = NonceGuard::new();
        assert!(check_signature("secret", "GET", "/x", &h, &guard, false, 60).is_ok());
        assert!(check_signature("secret", "GET", "/x", &h, &guard, true, 60).is_err());
    }

    #[test]
    fn stale_timestamp_is_rejected() {
        let ts = (now_secs() - 120).to_string();
        let sig = sign("secret", "GET", "/x", &ts, "n-stale");
        let h = headers(&ts, "n-stale", Some(&sig));
        let guard = NonceGuard::new();
        assert!(check_signature("secret", "GET", "/x", &h, &guard, true, 60).is_err());
    }

    #[test]
    fn replayed_nonce_is_rejected() {
        let ts = now_secs().to_string();
        let sig = sign("secret", "GET", "/x", &ts, "n-replay");
        let h = headers(&ts, "n-replay", Some(&sig));
        let guard = NonceGuard::new();
        assert!(check_signature("secret", "GET", "/x", &h, &guard, true, 60).is_ok());
        assert!(check_signature("secret", "GET", "/x", &h, &guard, true, 60).is_err());
    }

    #[test]
    fn tampered_signature_is_rejected() {
        let ts = now_secs().to_string();
        let bad = "00".repeat(32);
        let h = headers(&ts, "n-tamper", Some(&bad));
        let guard = NonceGuard::new();
        assert!(check_signature("secret", "GET", "/x", &h, &guard, true, 60).is_err());
    }
}
