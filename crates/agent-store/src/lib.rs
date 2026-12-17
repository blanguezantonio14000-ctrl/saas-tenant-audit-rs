//! Agent 持久化适配层（SRS V1.0 §9 / V1.1 迭代）。
//!
//! V1.0 的 agent-service 把任务/决策/仲裁/审批/动作全部放在内存 HashMap，
//! V12 的 `sta_*` 表没有任何写入方。本 crate 提供统一 `AgentStore` 契约：
//! - `InMemoryStore`：零依赖默认实现，供单测与离线演示使用；
//! - `MySqlStore`：sqlx 运行期查询实现（无编译期宏，不需要活库），写入 V12/V14 表。
//!
//! 依赖方向：本 crate 只依赖 `agent-runtime` / `policy-engine` 的类型契约，
//! 不被纯函数引擎反向依赖（§10.1）。

pub mod memory;
pub mod mysql;

pub use memory::InMemoryStore;
pub use mysql::MySqlStore;

use agent_runtime::{AgentTask, TaskState};
use async_trait::async_trait;
use policy_engine::{AgentDecision, Verdict};
use serde::{Deserialize, Serialize};
use std::time::Instant;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("存储后端不可用: {0}")]
    Backend(String),
    #[error("非法状态转移: {0}")]
    InvalidTransition(String),
    #[error("数据不存在: {0}")]
    NotFound(String),
}

/// Verdict 的可序列化快照。policy_engine::Verdict 本身不实现 serde，
/// 落库时统一转成此类型，读回时还原，避免丢 reason。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerdictSnapshot {
    Allow,
    RequireApproval(String),
    Deny(String),
}

impl VerdictSnapshot {
    pub fn from_verdict(v: &Verdict) -> Self {
        match v {
            Verdict::Allow => Self::Allow,
            Verdict::RequireApproval(r) => Self::RequireApproval(r.clone()),
            Verdict::Deny(r) => Self::Deny(r.clone()),
        }
    }

    pub fn to_verdict(&self) -> Verdict {
        match self {
            Self::Allow => Verdict::Allow,
            Self::RequireApproval(r) => Verdict::RequireApproval(r.clone()),
            Self::Deny(r) => Verdict::Deny(r.clone()),
        }
    }
}

/// 动作状态机（对应 sta_agent_action_log.execution_status / rollback_status）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActionState {
    Accepted,
    Rejected,
    Succeeded,
    Failed,
    RolledBack,
}

impl ActionState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Accepted => "ACCEPTED",
            Self::Rejected => "REJECTED",
            Self::Succeeded => "SUCCEEDED",
            Self::Failed => "FAILED",
            Self::RolledBack => "ROLLED_BACK",
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Rejected | Self::Failed | Self::RolledBack)
    }

    /// 合法转移：ACCEPTED → SUCCEEDED/FAILED/ROLLED_BACK；SUCCEEDED → ROLLED_BACK。
    pub fn can_transition_to(&self, next: Self) -> bool {
        match self {
            Self::Accepted => matches!(next, Self::Succeeded | Self::Failed | Self::RolledBack),
            Self::Succeeded => next == Self::RolledBack,
            Self::Rejected | Self::Failed | Self::RolledBack => false,
        }
    }
}

/// L3 审批记录（对应 sta_policy_approval）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRecord {
    pub task_id: String,
    pub approver: String,
    pub approved: bool,
    pub reason: Option<String>,
    pub risk_level: String,
    pub approved_at_ms: i64,
}

/// 自动化动作记录（对应 sta_agent_action_log）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionRecord {
    pub action_id: String,
    pub task_id: String,
    pub tenant_id: Option<i64>,
    pub action_type: String,
    pub idempotency_key: String,
    pub verdict: VerdictSnapshot,
    pub risk_level: String,
    pub state: ActionState,
    pub verification_result: String,
    pub rollback_status: String,
    pub approver: Option<String>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

impl ActionRecord {
    pub fn new(
        action_id: String,
        task_id: String,
        tenant_id: Option<i64>,
        action_type: String,
        idempotency_key: String,
        verdict: &Verdict,
        risk_level: String,
        approver: Option<String>,
    ) -> Self {
        let now = chrono::Utc::now().timestamp_millis();
        Self {
            action_id,
            task_id,
            tenant_id,
            action_type,
            idempotency_key,
            verdict: VerdictSnapshot::from_verdict(verdict),
            risk_level,
            state: ActionState::Accepted,
            verification_result: "PENDING".to_owned(),
            rollback_status: "NONE".to_owned(),
            approver,
            created_at_ms: now,
            updated_at_ms: now,
        }
    }
}

/// 策略评估上下文快照。
///
/// 审批通过后必须在服务层重新调用 `policy_engine::evaluate`，否则 L3 动作
/// 拿到 `RequireApproval` 后仍无法放行。原始 ValidationContext 是瞬时结构，
/// 这里持久化为快照（V14 `sta_agent_eval_context`），使重启后仍能正确复评。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalContextSnapshot {
    pub task_id: String,
    pub agent_id: String,
    pub requested_tool: String,
    pub allowed_tools: Vec<String>,
    pub requester_tenant: Option<i64>,
    pub target_tenant: Option<i64>,
    pub is_platform_scope: bool,
    pub expires_at: Option<String>,
    pub created_at_ms: i64,
    pub verdict: VerdictSnapshot,
}

/// Agent 持久化统一契约。
#[async_trait]
pub trait AgentStore: Send + Sync {
    async fn save_task(&self, task: &AgentTask) -> Result<(), StoreError>;
    async fn get_task(&self, task_id: &str) -> Option<AgentTask>;

    async fn save_decision(&self, task_id: &str, decision: &AgentDecision) -> Result<(), StoreError>;
    async fn list_decisions(&self) -> Vec<(String, AgentDecision)>;
    async fn get_decision(&self, task_id: &str) -> Option<AgentDecision>;

    async fn save_eval_context(&self, ctx: EvalContextSnapshot) -> Result<(), StoreError>;
    async fn get_eval_context(&self, task_id: &str) -> Option<EvalContextSnapshot>;
    async fn overwrite_verdict(&self, task_id: &str, verdict: &Verdict) -> Result<(), StoreError>;

    async fn get_verdict(&self, task_id: &str) -> Option<Verdict>;

    async fn save_approval(&self, approval: ApprovalRecord) -> Result<(), StoreError>;
    async fn get_approval(&self, task_id: &str) -> Option<ApprovalRecord>;

    /// 返回 true 表示新插入，false 表示幂等键命中（重复请求）。
    async fn insert_action(&self, action: ActionRecord) -> Result<bool, StoreError>;
    async fn get_action(&self, action_id: &str) -> Option<ActionRecord>;
    async fn get_action_by_task(&self, task_id: &str) -> Option<ActionRecord>;
    async fn update_action(&self, action: ActionRecord) -> Result<(), StoreError>;
}

/// 从快照里的任务重建 AgentTask。MySQL 不存 Instant，读取时用当前时刻占位；
/// Instant 只用于本地重试计时，不作为审计真相源（审计真相源是 created_at 列）。
pub(crate) fn task_from_parts(
    id: String,
    agent_type: agent_runtime::AgentType,
    tenant_id: Option<i64>,
    idempotency_key: String,
    state: TaskState,
    attempts: u32,
) -> AgentTask {
    let mut t = AgentTask::new(id, agent_type, tenant_id, idempotency_key);
    t.state = state;
    t.attempts = attempts;
    t.created_at = Instant::now();
    t
}

pub fn parse_task_state(s: &str) -> TaskState {
    match s.to_ascii_uppercase().as_str() {
        "QUEUED" => TaskState::Queued,
        "RUNNING" => TaskState::Running,
        "COMPLETED" => TaskState::Completed,
        "FAILED" => TaskState::Failed,
        "CANCELLED" => TaskState::Cancelled,
        _ => TaskState::Created,
    }
}

pub fn parse_agent_type(s: &str) -> agent_runtime::AgentType {
    match s {
        "scheduler" => agent_runtime::AgentType::Scheduler,
        "security" => agent_runtime::AgentType::Security,
        _ => agent_runtime::AgentType::LogAnalyzer,
    }
}

pub fn parse_risk(s: &str) -> policy_engine::RiskLevel {
    match s {
        "L0" => policy_engine::RiskLevel::L0,
        "L1" => policy_engine::RiskLevel::L1,
        "L2" => policy_engine::RiskLevel::L2,
        "L3" => policy_engine::RiskLevel::L3,
        _ => policy_engine::RiskLevel::L4,
    }
}
