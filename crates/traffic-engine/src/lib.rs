//! 流量安全引擎（SRS V1.0 §6.2 FR-TRA-001~009）。
//!
//! 纯函数/内存逻辑，零 LLM、零远程依赖（FR-TRA-006）。
//! - TokenBucket / GCRA 两种算法；
//! - 多维度限流（全局/租户/用户/API/接口）由调用方用不同 key 实例化独立状态；
//! - 并发闸门 + 有界队列；
//! - Redis 不可用时的保守降级（FR-TRA-008：不默认无限放行）；
//! - 每次决策记录策略 ID/维度/结果/原因，不含请求正文（FR-TRA-009）。

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

/// 限流维度。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum LimitScope {
    Global,
    Tenant(i64),
    User(i64),
    Api(String),
    Endpoint(String),
}

/// 限流算法。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    TokenBucket,
    Gcra,
}

/// 限流策略（FR-TRA-005：版本/灰度/过期/回滚）。
#[derive(Debug, Clone)]
pub struct LimitPolicy {
    pub id: String,
    pub version: u32,
    pub algorithm: Algorithm,
    /// 每秒补充/发射速率。
    pub rate_per_sec: f64,
    /// 突发容量（TokenBucket 桶容量 / GCRA burst tolerance）。
    pub burst: u32,
    /// 过期时间（Unix 秒），None = 永不过期。
    pub expires_at: Option<i64>,
    /// Redis 不可用时的保守系数（0.0~1.0）；0 = 完全拒绝，1 = 按本地满额放行。
    pub degraded_capacity_ratio: f64,
}

impl LimitPolicy {
    pub fn validate(&self) -> Result<(), String> {
        if self.rate_per_sec <= 0.0 || !self.rate_per_sec.is_finite() {
            return Err("rate_per_sec 必须为正有限数".to_owned());
        }
        if self.burst == 0 {
            return Err("burst 必须 >= 1".to_owned());
        }
        if !(0.0..=1.0).contains(&self.degraded_capacity_ratio) {
            return Err("degraded_capacity_ratio 必须在 [0,1]".to_owned());
        }
        Ok(())
    }

    pub fn is_expired(&self, now_sec: i64) -> bool {
        self.expires_at.map(|e| now_sec >= e).unwrap_or(false)
    }
}

/// 决策结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny(DenyReason),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DenyReason {
    RateLimited,
    PolicyExpired,
    DegradedReject,
    QueueFull,
    ConcurrencyLimit,
}

/// 决策审计记录（FR-TRA-009，不含请求正文）。
#[derive(Debug, Clone)]
pub struct DecisionLog {
    pub policy_id: String,
    pub policy_version: u32,
    pub scope: String,
    pub decision: Decision,
    pub reason_detail: String,
}

/// TokenBucket 状态（纯逻辑，可序列化为 Redis 值）。
#[derive(Debug, Clone)]
pub struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
    capacity: f64,
    rate: f64,
}

impl TokenBucket {
    pub fn new(capacity: u32, rate_per_sec: f64) -> Self {
        Self {
            tokens: capacity as f64,
            last_refill: Instant::now(),
            capacity: capacity as f64,
            rate: rate_per_sec,
        }
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.rate).min(self.capacity);
            self.last_refill = now;
        }
    }

    /// 尝试取 1 个 token；n>1 用于批量。
    pub fn try_acquire(&mut self, n: u32) -> bool {
        self.try_acquire_at(n, Instant::now())
    }

    fn try_acquire_at(&mut self, n: u32, now: Instant) -> bool {
        self.refill(now);
        let need = n as f64;
        if self.tokens >= need {
            self.tokens -= need;
            true
        } else {
            false
        }
    }

    pub fn available(&self) -> f64 {
        self.tokens
    }
}

/// GCRA（Generic Cell Rate Algorithm，FR-TRA-002）状态。
/// 单速单桶：TAT（Theoretical Arrival Time）= 上次到达 + emission_interval。
#[derive(Debug, Clone)]
pub struct Gcra {
    /// 发射间隔 = 1 / rate。
    emission_interval: Duration,
    /// 突发容忍 = (burst-1) * emission_interval。
    burst_tolerance: Duration,
    tat: Option<Instant>,
}

impl Gcra {
    pub fn new(rate_per_sec: f64, burst: u32) -> Self {
        let interval_secs = 1.0 / rate_per_sec.max(f64::EPSILON);
        let interval = Duration::from_secs_f64(interval_secs);
        Self {
            emission_interval: interval,
            burst_tolerance: interval.saturating_mul(burst.saturating_sub(1) as u32),
            tat: None,
        }
    }

    /// GCRA 判定：now >= TAT - burst_tolerance 则允许，并推后 TAT。
    pub fn try_acquire(&mut self) -> bool {
        self.try_acquire_at(Instant::now())
    }

    fn try_acquire_at(&mut self, now: Instant) -> bool {
        let tat = self.tat.unwrap_or(now);
        let threshold = tat.checked_sub(self.burst_tolerance).unwrap_or(tat);
        if now >= threshold {
            let base = if tat > now { tat } else { now };
            self.tat = Some(base + self.emission_interval);
            true
        } else {
            false
        }
    }
}

/// 多维度限流器：按 scope 持有独立状态（租户间互不影响，SRS §14.1）。
#[derive(Debug, Clone)]
pub struct RateLimiter {
    policy: LimitPolicy,
    buckets: HashMap<LimitScope, TokenBucket>,
    gcra: HashMap<LimitScope, Gcra>,
    degraded: bool,
}

impl RateLimiter {
    pub fn new(policy: LimitPolicy) -> Result<Self, String> {
        policy.validate()?;
        Ok(Self {
            policy,
            buckets: HashMap::new(),
            gcra: HashMap::new(),
            degraded: false,
        })
    }

    /// 设置降级状态（Redis 不可用）。降级时容量按 ratio 收缩，不无限放行（FR-TRA-008）。
    pub fn set_degraded(&mut self, degraded: bool) {
        self.degraded = degraded;
    }

    pub fn policy(&self) -> &LimitPolicy {
        &self.policy
    }

    /// 对某维度判定，返回决策与审计记录。
    pub fn check(&mut self, scope: LimitScope, now_sec: i64) -> (Decision, DecisionLog) {
        let scope_key = format!("{:?}", scope);
        if self.policy.is_expired(now_sec) {
            let d = Decision::Deny(DenyReason::PolicyExpired);
            let log = DecisionLog {
                policy_id: self.policy.id.clone(),
                policy_version: self.policy.version,
                scope: scope_key,
                decision: d.clone(),
                reason_detail: "policy expired".to_owned(),
            };
            return (d, log);
        }
        // 降级：保守系数 <= 0 直接拒绝；否则允许但由调用方按 ratio 缩小容量。
        if self.degraded && self.policy.degraded_capacity_ratio <= 0.0 {
            let d = Decision::Deny(DenyReason::DegradedReject);
            let log = DecisionLog {
                policy_id: self.policy.id.clone(),
                policy_version: self.policy.version,
                scope: scope_key,
                decision: d.clone(),
                reason_detail: "degraded conservative reject".to_owned(),
            };
            return (d, log);
        }

        let allowed = match self.policy.algorithm {
            Algorithm::TokenBucket => {
                let capacity = if self.degraded {
                    ((self.policy.burst as f64) * self.policy.degraded_capacity_ratio).max(1.0) as u32
                } else {
                    self.policy.burst
                };
                let bucket = self.buckets.entry(scope.clone()).or_insert_with(|| {
                    TokenBucket::new(capacity, self.policy.rate_per_sec)
                });
                bucket.try_acquire(1)
            }
            Algorithm::Gcra => {
                let g = self.gcra.entry(scope).or_insert_with(|| {
                    Gcra::new(self.policy.rate_per_sec, self.policy.burst)
                });
                g.try_acquire()
            }
        };
        let decision = if allowed {
            Decision::Allow
        } else {
            Decision::Deny(DenyReason::RateLimited)
        };
        let log = DecisionLog {
            policy_id: self.policy.id.clone(),
            policy_version: self.policy.version,
            scope: scope_key,
            decision: decision.clone(),
            reason_detail: if allowed { "ok".to_owned() } else { "rate limit exceeded".to_owned() },
        };
        (decision, log)
    }
}

/// 并发闸门：限制同时进行的请求数（FR-TRA-003）。
#[derive(Debug, Clone)]
pub struct ConcurrencyGate {
    max: usize,
    current: usize,
}

impl ConcurrencyGate {
    pub fn new(max: usize) -> Self {
        Self { max: max.max(1), current: 0 }
    }

    pub fn try_enter(&mut self) -> Decision {
        if self.current < self.max {
            self.current += 1;
            Decision::Allow
        } else {
            Decision::Deny(DenyReason::ConcurrencyLimit)
        }
    }

    pub fn leave(&mut self) {
        self.current = self.current.saturating_sub(1);
    }

    pub fn current(&self) -> usize {
        self.current
    }
}

/// 有界请求队列（FR-TRA-003/RES-001）：容量满则拒绝，不无限排队。
#[derive(Debug, Clone)]
pub struct BoundedQueue<T> {
    capacity: usize,
    items: VecDeque<T>,
}

impl<T> BoundedQueue<T> {
    pub fn new(capacity: usize) -> Self {
        Self { capacity, items: VecDeque::new() }
    }

    pub fn push(&mut self, item: T) -> Decision {
        if self.items.len() >= self.capacity {
            Decision::Deny(DenyReason::QueueFull)
        } else {
            self.items.push_back(item);
            Decision::Allow
        }
    }

    pub fn pop(&mut self) -> Option<T> {
        self.items.pop_front()
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

/// 策略版本回滚：保留上一有效版本（FR-TRA-005 / §14.1）。
#[derive(Debug, Clone)]
pub struct PolicyRegistry {
    current: LimitPolicy,
    previous: Option<LimitPolicy>,
}

impl PolicyRegistry {
    pub fn new(current: LimitPolicy) -> Self {
        Self { current, previous: None }
    }

    pub fn update(&mut self, next: LimitPolicy) -> Result<(), String> {
        next.validate()?;
        self.previous = Some(self.current.clone());
        self.current = next;
        Ok(())
    }

    pub fn rollback(&mut self) -> Result<(), String> {
        let prev = self.previous.take().ok_or_else(|| "无可回滚的上一版本".to_owned())?;
        self.current = prev;
        Ok(())
    }

    pub fn current(&self) -> &LimitPolicy {
        &self.current
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(alg: Algorithm) -> LimitPolicy {
        LimitPolicy {
            id: "p1".to_owned(),
            version: 1,
            algorithm: alg,
            rate_per_sec: 10.0,
            burst: 3,
            expires_at: None,
            degraded_capacity_ratio: 0.5,
        }
    }

    #[test]
    fn token_bucket_allows_up_to_burst_then_denies() {
        let mut limiter = RateLimiter::new(policy(Algorithm::TokenBucket)).unwrap();
        let s = LimitScope::Tenant(1);
        assert_eq!(limiter.check(s.clone(), 0).0, Decision::Allow);
        assert_eq!(limiter.check(s.clone(), 0).0, Decision::Allow);
        assert_eq!(limiter.check(s.clone(), 0).0, Decision::Allow);
        assert_eq!(limiter.check(s, 0).0, Decision::Deny(DenyReason::RateLimited));
    }

    #[test]
    fn tenants_are_isolated() {
        let mut limiter = RateLimiter::new(policy(Algorithm::TokenBucket)).unwrap();
        // 租户1耗尽
        for _ in 0..3 { assert_eq!(limiter.check(LimitScope::Tenant(1), 0).0, Decision::Allow); }
        assert_eq!(limiter.check(LimitScope::Tenant(1), 0).0, Decision::Deny(DenyReason::RateLimited));
        // 租户2独立，仍可放行
        assert_eq!(limiter.check(LimitScope::Tenant(2), 0).0, Decision::Allow);
    }

    #[test]
    fn different_dimensions_are_isolated() {
        let mut limiter = RateLimiter::new(policy(Algorithm::TokenBucket)).unwrap();
        for _ in 0..3 { limiter.check(LimitScope::User(7), 0); }
        assert_eq!(limiter.check(LimitScope::User(7), 0).0, Decision::Deny(DenyReason::RateLimited));
        assert_eq!(limiter.check(LimitScope::Api("orders".into()), 0).0, Decision::Allow);
    }

    #[test]
    fn gcra_allows_burst_then_throttles() {
        let mut limiter = RateLimiter::new(policy(Algorithm::Gcra)).unwrap();
        let s = LimitScope::Global;
        // GCRA burst=3 → 连续3次允许
        assert_eq!(limiter.check(s.clone(), 0).0, Decision::Allow);
        assert_eq!(limiter.check(s.clone(), 0).0, Decision::Allow);
        assert_eq!(limiter.check(s.clone(), 0).0, Decision::Allow);
        // 第4次在同一瞬间被限
        assert_eq!(limiter.check(s, 0).0, Decision::Deny(DenyReason::RateLimited));
    }

    #[test]
    fn expired_policy_denies() {
        let mut p = policy(Algorithm::TokenBucket);
        p.expires_at = Some(100);
        let mut limiter = RateLimiter::new(p).unwrap();
        assert_eq!(limiter.check(LimitScope::Global, 100).0, Decision::Deny(DenyReason::PolicyExpired));
    }

    #[test]
    fn degraded_zero_capacity_rejects_not_unlimited() {
        let mut p = policy(Algorithm::TokenBucket);
        p.degraded_capacity_ratio = 0.0;
        let mut limiter = RateLimiter::new(p).unwrap();
        limiter.set_degraded(true);
        assert_eq!(limiter.check(LimitScope::Global, 0).0, Decision::Deny(DenyReason::DegradedReject));
    }

    #[test]
    fn decision_log_has_no_request_body() {
        let mut limiter = RateLimiter::new(policy(Algorithm::TokenBucket)).unwrap();
        let (_, log) = limiter.check(LimitScope::Tenant(42), 0);
        assert_eq!(log.policy_id, "p1");
        assert_eq!(log.policy_version, 1);
        assert!(log.scope.contains("42"));
        // DecisionLog 无 body 字段，天然不泄露正文
    }

    #[test]
    fn concurrency_gate_limits_and_releases() {
        let mut gate = ConcurrencyGate::new(2);
        assert_eq!(gate.try_enter(), Decision::Allow);
        assert_eq!(gate.try_enter(), Decision::Allow);
        assert_eq!(gate.try_enter(), Decision::Deny(DenyReason::ConcurrencyLimit));
        gate.leave();
        assert_eq!(gate.try_enter(), Decision::Allow);
    }

    #[test]
    fn bounded_queue_rejects_when_full() {
        let mut q = BoundedQueue::new(2);
        assert_eq!(q.push(1), Decision::Allow);
        assert_eq!(q.push(2), Decision::Allow);
        assert_eq!(q.push(3), Decision::Deny(DenyReason::QueueFull));
        assert_eq!(q.pop(), Some(1));
    }

    #[test]
    fn policy_update_and_rollback() {
        let mut reg = PolicyRegistry::new(policy(Algorithm::TokenBucket));
        let mut next = policy(Algorithm::Gcra);
        next.version = 2;
        reg.update(next).unwrap();
        assert_eq!(reg.current().version, 2);
        reg.rollback().unwrap();
        assert_eq!(reg.current().version, 1);
        assert_eq!(reg.current().algorithm, Algorithm::TokenBucket);
    }

    #[test]
    fn invalid_policy_rejected() {
        let mut p = policy(Algorithm::TokenBucket);
        p.rate_per_sec = -1.0;
        assert!(p.validate().is_err());
        p.rate_per_sec = 1.0;
        p.burst = 0;
        assert!(p.validate().is_err());
    }
}
