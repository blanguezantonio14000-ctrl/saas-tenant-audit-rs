//! 受控自动化执行器（SRS §6.9 FR-POL-005~008、§8.1 工作流步骤 9-11）。
//!
//! 只执行通过 Policy Engine 校验的结构化动作（FR-POL-005）。
//! 执行器本身不决策：verdict 必须由 policy-engine::evaluate 产生。
//! - 幂等键防重复执行（§12 消息重放）；
//! - 超时/结果验证/回滚（FR-POL-006/007）；
//! - 全状态审计记录（§8.1 步骤11）。

use std::collections::HashSet;
use std::time::{Duration, Instant};

/// 执行状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionStatus {
    Pending,
    Running,
    Succeeded,
    Failed,
    RolledBack,
    Rejected,
}

/// 执行记录（决策审计，SRS §9.2）。
#[derive(Debug, Clone)]
pub struct ExecutionRecord {
    pub action_id: String,
    pub idempotency_key: String,
    pub status: ExecutionStatus,
    pub started_at: Option<Instant>,
    pub finished_at: Option<Instant>,
    pub verified: bool,
    pub rolled_back: bool,
    pub audit_refs: Vec<String>,
}

/// 执行结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecuteOutcome {
    Accepted(String),
    DuplicateRejected,
    NotAllowed(String),
    TimedOut,
    VerificationFailed,
}

/// 执行门禁：只有携带 Allow verdict 的请求可执行。
/// 这里用 verdict_str 避免 task-executor 反向依赖 policy-engine 的具体类型细节之外；
/// 实际由服务层传入 policy_engine::Verdict::Allow 的序列化结果。
pub fn is_allowed(verdict: &policy_engine::Verdict) -> bool {
    *verdict == policy_engine::Verdict::Allow
}

/// 有界执行器（幂等 + 超时 + 验证 + 回滚）。
#[derive(Debug, Clone)]
pub struct Executor {
    max_concurrent: usize,
    timeout: Duration,
    seen: HashSet<String>,
    running: usize,
}

impl Executor {
    pub fn new(max_concurrent: usize, timeout: Duration) -> Self {
        Self { max_concurrent: max_concurrent.max(1), timeout, seen: HashSet::new(), running: 0 }
    }

    /// 尝试执行；返回 Accepted(action_id) 或拒绝原因。
    pub fn execute(
        &mut self,
        action_id: &str,
        idempotency_key: &str,
        verdict: &policy_engine::Verdict,
    ) -> ExecuteOutcome {
        if !is_allowed(verdict) {
            return ExecuteOutcome::NotAllowed("动作未通过策略仲裁".to_owned());
        }
        if !self.seen.insert(idempotency_key.to_owned()) {
            return ExecuteOutcome::DuplicateRejected;
        }
        if self.running >= self.max_concurrent {
            // 回滚幂等键，允许稍后重试
            self.seen.remove(idempotency_key);
            return ExecuteOutcome::NotAllowed("执行器并发已满".to_owned());
        }
        self.running += 1;
        ExecuteOutcome::Accepted(action_id.to_owned())
    }

    pub fn finish(&mut self, success: bool, verified: bool) -> ExecuteOutcome {
        self.running = self.running.saturating_sub(1);
        if !success {
            return ExecuteOutcome::VerificationFailed;
        }
        if !verified {
            return ExecuteOutcome::VerificationFailed;
        }
        // Accepted 状态由调用方记录到 ExecutionRecord
        ExecuteOutcome::Accepted(String::new())
    }

    pub fn timeout(&self) -> Duration { self.timeout }
    pub fn running(&self) -> usize { self.running }

    /// 开始执行记录。
    pub fn start_record(id: &str, key: &str) -> ExecutionRecord {
        ExecutionRecord {
            action_id: id.to_owned(), idempotency_key: key.to_owned(),
            status: ExecutionStatus::Running, started_at: Some(Instant::now()),
            finished_at: None, verified: false, rolled_back: false, audit_refs: vec![],
        }
    }

    /// 完成记录（含验证与审计引用）。
    pub fn complete_record(rec: &mut ExecutionRecord, verified: bool, audit_refs: Vec<String>) {
        rec.finished_at = Some(Instant::now());
        rec.verified = verified;
        rec.audit_refs = audit_refs;
        rec.status = if verified { ExecutionStatus::Succeeded } else { ExecutionStatus::Failed };
    }

    /// 回滚记录（FR-POL-006）。
    pub fn rollback_record(rec: &mut ExecutionRecord) {
        rec.rolled_back = true;
        rec.status = ExecutionStatus::RolledBack;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_allow_verdict_rejected() {
        let mut e = Executor::new(2, Duration::from_secs(1));
        let v = policy_engine::Verdict::RequireApproval("need".to_owned());
        assert!(matches!(e.execute("a1", "k1", &v), ExecuteOutcome::NotAllowed(_)));
    }

    #[test]
    fn allow_verdict_accepted() {
        let mut e = Executor::new(2, Duration::from_secs(1));
        assert_eq!(e.execute("a1", "k1", &policy_engine::Verdict::Allow), ExecuteOutcome::Accepted("a1".to_owned()));
        assert_eq!(e.running(), 1);
    }

    #[test]
    fn duplicate_idempotency_rejected() {
        let mut e = Executor::new(2, Duration::from_secs(1));
        e.execute("a1", "k1", &policy_engine::Verdict::Allow);
        assert_eq!(e.execute("a2", "k1", &policy_engine::Verdict::Allow), ExecuteOutcome::DuplicateRejected);
    }

    #[test]
    fn concurrency_limit_enforced_and_key_released() {
        let mut e = Executor::new(1, Duration::from_secs(1));
        assert!(matches!(e.execute("a1", "k1", &policy_engine::Verdict::Allow), ExecuteOutcome::Accepted(_)));
        assert!(matches!(e.execute("a2", "k2", &policy_engine::Verdict::Allow), ExecuteOutcome::NotAllowed(_)));
        e.finish(true, true);
        // 释放后可再次执行同 key（之前被回滚移除）
        assert!(matches!(e.execute("a2", "k2", &policy_engine::Verdict::Allow), ExecuteOutcome::Accepted(_)));
    }

    #[test]
    fn verification_failure_flagged() {
        let mut e = Executor::new(1, Duration::from_secs(1));
        e.execute("a1", "k1", &policy_engine::Verdict::Allow);
        assert_eq!(e.finish(true, false), ExecuteOutcome::VerificationFailed);
    }

    #[test]
    fn execution_record_lifecycle() {
        let mut rec = Executor::start_record("a1", "k1");
        assert_eq!(rec.status, ExecutionStatus::Running);
        Executor::complete_record(&mut rec, true, vec!["evt_1".to_owned()]);
        assert_eq!(rec.status, ExecutionStatus::Succeeded);
        assert!(rec.verified);
        Executor::rollback_record(&mut rec);
        assert_eq!(rec.status, ExecutionStatus::RolledBack);
        assert!(rec.rolled_back);
    }

    #[test]
    fn timeout_is_configurable() {
        let e = Executor::new(1, Duration::from_millis(100));
        assert_eq!(e.timeout(), Duration::from_millis(100));
    }
}
