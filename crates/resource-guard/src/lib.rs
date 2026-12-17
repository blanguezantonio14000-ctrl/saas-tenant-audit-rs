//! 内存与运行时资源保护（SRS V1.0 §6.5 FR-RES-001~008）。
//!
//! 纯函数/内存逻辑，不依赖外部模型（§10.1）。
//! - 有界队列、输入大小限制；
//! - 任务超时/取消/最大并发；
//! - 连接池/模型调用/后台任务分别预算；
//! - 高负载下按优先级拒绝低级任务，保护核心请求（FR-RES-007）。

use std::time::{Duration, Instant};

/// 任务优先级（数值越大越优先）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Priority(pub u8);

impl Priority {
    pub const CORE: Priority = Priority(255);
    pub const HIGH: Priority = Priority(200);
    pub const NORMAL: Priority = Priority(100);
    pub const LOW: Priority = Priority(20);
    pub const BACKGROUND: Priority = Priority(1);
}

/// 资源预算：三类并发分别设限（FR-RES-004）。
#[derive(Debug, Clone)]
pub struct ResourceBudget {
    pub max_db_connections: usize,
    pub max_model_concurrency: usize,
    pub max_background_tasks: usize,
    /// 单个外部输入最大字节数（FR-RES-002）。
    pub max_input_bytes: usize,
    /// 任务默认超时。
    pub task_timeout: Duration,
    /// 保护阈值：活跃后台任务超过此值时拒绝低优先级（FR-RES-007）。
    pub protect_threshold: usize,
}

impl ResourceBudget {
    pub fn validate(&self) -> Result<(), String> {
        if self.max_db_connections == 0 || self.max_model_concurrency == 0 || self.max_background_tasks == 0 {
            return Err("预算上限必须 > 0".to_owned());
        }
        if self.max_input_bytes == 0 {
            return Err("max_input_bytes 必须 > 0".to_owned());
        }
        Ok(())
    }

    /// 输入大小校验（FR-RES-002）。
    pub fn accepts_input(&self, bytes: usize) -> bool {
        bytes <= self.max_input_bytes
    }
}

/// 并发预算追踪器（FR-RES-003/004）。
#[derive(Debug, Clone)]
pub struct BudgetTracker {
    budget: ResourceBudget,
    db: usize,
    model: usize,
    background: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetKind {
    Db,
    Model,
    Background,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetDecision {
    Acquired,
    DeniedBudget,
    /// 高负载下低优先级任务被拒（保护核心）。
    DeniedProtected,
}

impl BudgetTracker {
    pub fn new(budget: ResourceBudget) -> Result<Self, String> {
        budget.validate()?;
        Ok(Self { budget, db: 0, model: 0, background: 0 })
    }

    pub fn try_acquire(&mut self, kind: BudgetKind, priority: Priority) -> BudgetDecision {
        // FR-RES-007：后台任务过多时保护核心请求，拒绝低优先级。
        if kind == BudgetKind::Background
            && self.background >= self.budget.protect_threshold
            && priority < Priority::HIGH
        {
            return BudgetDecision::DeniedProtected;
        }
        match kind {
            BudgetKind::Db if self.db < self.budget.max_db_connections => { self.db += 1; BudgetDecision::Acquired }
            BudgetKind::Model if self.model < self.budget.max_model_concurrency => { self.model += 1; BudgetDecision::Acquired }
            BudgetKind::Background if self.background < self.budget.max_background_tasks => { self.background += 1; BudgetDecision::Acquired }
            _ => BudgetDecision::DeniedBudget,
        }
    }

    pub fn release(&mut self, kind: BudgetKind) {
        match kind {
            BudgetKind::Db => self.db = self.db.saturating_sub(1),
            BudgetKind::Model => self.model = self.model.saturating_sub(1),
            BudgetKind::Background => self.background = self.background.saturating_sub(1),
        }
    }

    pub fn usage(&self, kind: BudgetKind) -> usize {
        match kind { BudgetKind::Db => self.db, BudgetKind::Model => self.model, BudgetKind::Background => self.background }
    }
}

/// 有界优先队列（FR-RES-001/007）：满时按优先级淘汰最低者。
/// 用 Vec 而非 BinaryHeap：队容量有上限（通常很小），线性淘汰最低项语义清晰且正确；
/// BinaryHeap 只能高效弹最高，淘汰最低需额外结构，违反简洁优先。
#[derive(Debug, Clone)]
struct QueueItem<T> {
    priority: Priority,
    seq: u64,
    item: T,
}

#[derive(Debug, Clone)]
pub struct PriorityQueue<T> {
    capacity: usize,
    items: Vec<QueueItem<T>>,
    seq: u64,
    evicted_low: u64,
    rejected: u64,
}

impl<T> PriorityQueue<T> {
    pub fn new(capacity: usize) -> Self {
        Self { capacity: capacity.max(1), items: Vec::new(), seq: 0, evicted_low: 0, rejected: 0 }
    }

    /// 入队；满时若新任务优先级高于队内最低，淘汰最低者，否则拒绝。
    pub fn push(&mut self, priority: Priority, item: T) -> bool {
        if self.items.len() >= self.capacity {
            // 找优先级最低（同优先级淘汰最早入队者）的下标。
            let lowest_idx = self.items.iter().enumerate().min_by(|(ia, a), (ib, b)| {
                a.priority.cmp(&b.priority).then_with(|| a.seq.cmp(&b.seq)).then_with(|| ia.cmp(ib))
            }).map(|(i, _)| i);
            match lowest_idx {
                Some(idx) if priority > self.items[idx].priority => {
                    self.items.remove(idx);
                    self.evicted_low += 1;
                }
                _ => {
                    self.rejected += 1;
                    return false;
                }
            }
        }
        self.items.push(QueueItem { priority, seq: self.seq, item });
        self.seq += 1;
        true
    }

    /// 按优先级出队（最高优先；同优先级先入先出）。
    pub fn pop(&mut self) -> Option<T> {
        let idx = self.items.iter().enumerate().max_by(|(ia, a), (ib, b)| {
            a.priority.cmp(&b.priority).then_with(|| b.seq.cmp(&a.seq)).then_with(|| ib.cmp(ia))
        }).map(|(i, _)| i)?;
        Some(self.items.remove(idx).item)
    }

    pub fn len(&self) -> usize { self.items.len() }
    pub fn is_empty(&self) -> bool { self.items.is_empty() }
    pub fn evicted_low(&self) -> u64 { self.evicted_low }
    pub fn rejected(&self) -> u64 { self.rejected }
}

/// 任务超时判定（FR-RES-003）。
#[derive(Debug, Clone)]
pub struct Deadline {
    started: Instant,
    timeout: Duration,
}

impl Deadline {
    pub fn new(timeout: Duration) -> Self { Self { started: Instant::now(), timeout } }
    pub fn expired(&self) -> bool { self.started.elapsed() >= self.timeout }
    pub fn remaining(&self) -> Duration { self.timeout.saturating_sub(self.started.elapsed()) }
}

/// 取消令牌（FR-RES-003）：协作式取消。
#[derive(Debug, Clone, Default)]
pub struct CancelToken {
    cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl CancelToken {
    pub fn new() -> Self { Self::default() }
    pub fn cancel(&self) { self.cancelled.store(true, std::sync::atomic::Ordering::SeqCst); }
    pub fn is_cancelled(&self) -> bool { self.cancelled.load(std::sync::atomic::Ordering::SeqCst) }
}

/// 租户资源配额（FR-RES-006）。
#[derive(Debug, Clone)]
pub struct TenantQuota {
    pub tenant_id: i64,
    pub max_concurrent_tasks: usize,
    pub max_queue_depth: usize,
}

impl TenantQuota {
    pub fn validate(&self) -> Result<(), String> {
        if self.tenant_id <= 0 { return Err("tenant_id 必须为正".to_owned()); }
        if self.max_concurrent_tasks == 0 || self.max_queue_depth == 0 {
            return Err("配额上限必须 > 0".to_owned());
        }
        Ok(())
    }
}

/// 租户配额追踪（租户间隔离）。
#[derive(Debug, Clone, Default)]
pub struct QuotaTracker {
    counters: std::collections::HashMap<i64, usize>,
}

impl QuotaTracker {
    pub fn new() -> Self { Self::default() }
    pub fn try_acquire(&mut self, quota: &TenantQuota) -> bool {
        let used = self.counters.entry(quota.tenant_id).or_insert(0);
        if *used < quota.max_concurrent_tasks { *used += 1; true } else { false }
    }
    pub fn release(&mut self, tenant_id: i64) {
        if let Some(v) = self.counters.get_mut(&tenant_id) { *v = v.saturating_sub(1); }
    }
    pub fn used(&self, tenant_id: i64) -> usize { self.counters.get(&tenant_id).copied().unwrap_or(0) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn budget() -> ResourceBudget {
        ResourceBudget {
            max_db_connections: 2, max_model_concurrency: 1, max_background_tasks: 3,
            max_input_bytes: 1024, task_timeout: Duration::from_millis(50), protect_threshold: 2,
        }
    }

    #[test]
    fn input_size_is_limited() {
        let b = budget();
        assert!(b.accepts_input(1024));
        assert!(!b.accepts_input(1025));
    }

    #[test]
    fn separate_budgets_are_independent() {
        let mut t = BudgetTracker::new(budget()).unwrap();
        assert_eq!(t.try_acquire(BudgetKind::Model, Priority::NORMAL), BudgetDecision::Acquired);
        assert_eq!(t.try_acquire(BudgetKind::Model, Priority::NORMAL), BudgetDecision::DeniedBudget);
        // DB 预算独立
        assert_eq!(t.try_acquire(BudgetKind::Db, Priority::NORMAL), BudgetDecision::Acquired);
    }

    #[test]
    fn high_load_protects_core_tasks() {
        let mut t = BudgetTracker::new(budget()).unwrap();
        for _ in 0..2 { assert_eq!(t.try_acquire(BudgetKind::Background, Priority::NORMAL), BudgetDecision::Acquired); }
        // 超过保护阈值后，低优先级被拒
        assert_eq!(t.try_acquire(BudgetKind::Background, Priority::LOW), BudgetDecision::DeniedProtected);
        // 核心任务放行
        assert_eq!(t.try_acquire(BudgetKind::Background, Priority::CORE), BudgetDecision::Acquired);
    }

    #[test]
    fn priority_queue_evicts_lowest() {
        let mut q = PriorityQueue::new(2);
        assert!(q.push(Priority::LOW, "low"));
        assert!(q.push(Priority::NORMAL, "normal"));
        // 满：CORE 进来淘汰 LOW
        assert!(q.push(Priority::CORE, "core"));
        assert_eq!(q.evicted_low(), 1);
        assert_eq!(q.pop(), Some("core"));
        assert_eq!(q.pop(), Some("normal"));
    }

    #[test]
    fn priority_queue_rejects_lower_priority_when_full() {
        let mut q = PriorityQueue::new(1);
        assert!(q.push(Priority::HIGH, "high"));
        assert!(!q.push(Priority::LOW, "low"));
        assert_eq!(q.rejected(), 1);
        assert_eq!(q.len(), 1);
    }

    #[test]
    fn deadline_expires() {
        let d = Deadline::new(Duration::from_millis(5));
        assert!(!d.expired());
        std::thread::sleep(Duration::from_millis(10));
        assert!(d.expired());
    }

    #[test]
    fn cancel_token_is_clonable_and_shared() {
        let t = CancelToken::new();
        let t2 = t.clone();
        assert!(!t.is_cancelled());
        t2.cancel();
        assert!(t.is_cancelled());
    }

    #[test]
    fn tenant_quotas_are_isolated() {
        let q1 = TenantQuota { tenant_id: 1, max_concurrent_tasks: 1, max_queue_depth: 10 };
        let q2 = TenantQuota { tenant_id: 2, max_concurrent_tasks: 1, max_queue_depth: 10 };
        let mut t = QuotaTracker::new();
        assert!(t.try_acquire(&q1));
        assert!(!t.try_acquire(&q1));
        assert!(t.try_acquire(&q2));
        t.release(1);
        assert!(t.try_acquire(&q1));
    }

    #[test]
    fn invalid_budget_rejected() {
        let mut b = budget();
        b.max_db_connections = 0;
        assert!(b.validate().is_err());
    }
}
