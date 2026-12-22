//! Agent Runtime（SRS V1.0 §5.3、§6.6-6.8 基础设施）。
//!
//! 一个 Runtime + 三个专业 Agent 模块（§5.2），同进程可运行。
//! - 任务状态机（创建/排队/领取/执行/完成/失败/取消/重试）；
//! - 工具注册表 + 白名单权限（最小权限，Agent 身份独立于人类）；
//! - 幂等键 + 重复任务检测；
//! - 超时/重试/退避/最大重试次数；
//! - 可插拔 ModelAdapter（默认离线桩，不成为核心同步依赖）。

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

/// 任务状态机（§5.3）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TaskState {
    Created,
    Queued,
    Running,
    Completed,
    Failed,
    Cancelled,
}

impl TaskState {
    /// 状态转移合法性：仅允许单向前进，终态不可再变。
    pub fn can_transition_to(&self, next: TaskState) -> bool {
        use TaskState::*;
        match self {
            Created => matches!(next, Queued | Cancelled),
            Queued => matches!(next, Running | Cancelled),
            Running => matches!(next, Completed | Failed | Cancelled | Queued), // Queued=失败重试
            Failed => matches!(next, Queued),                                   // 重试：回到队列
            Completed | Cancelled => false,
        }
    }
}

/// Agent 类型（独立于人类身份，§4）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AgentType {
    Scheduler,
    LogAnalyzer,
    Security,
}

impl AgentType {
    pub fn as_str(&self) -> &'static str {
        match self {
            AgentType::Scheduler => "scheduler",
            AgentType::LogAnalyzer => "log_analyzer",
            AgentType::Security => "security",
        }
    }
}

/// Agent 任务。
#[derive(Debug, Clone)]
pub struct AgentTask {
    pub id: String,
    pub agent_type: AgentType,
    pub tenant_id: Option<i64>,
    pub idempotency_key: String,
    pub state: TaskState,
    pub attempts: u32,
    pub created_at: Instant,
}

impl AgentTask {
    pub fn new(
        id: impl Into<String>,
        agent_type: AgentType,
        tenant_id: Option<i64>,
        idempotency_key: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            agent_type,
            tenant_id,
            idempotency_key: idempotency_key.into(),
            state: TaskState::Created,
            attempts: 0,
            created_at: Instant::now(),
        }
    }

    fn transition(&mut self, next: TaskState) -> Result<(), String> {
        if !self.state.can_transition_to(next) {
            return Err(format!("非法状态转移: {:?} -> {:?}", self.state, next));
        }
        self.state = next;
        Ok(())
    }
}

/// 重试策略（§5.3：重试次数与退避）。
#[derive(Debug, Clone)]
pub struct RetryPolicy {
    pub max_attempts: u32,
    pub base_backoff: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            base_backoff: Duration::from_millis(100),
        }
    }
}

impl RetryPolicy {
    pub fn backoff_for(&self, attempt: u32) -> Duration {
        // 指数退避 2^(attempt-1)，上限 30s，避免长尾。
        let exp = attempt.saturating_sub(1).min(5);
        self.base_backoff
            .saturating_mul(1u32 << exp)
            .min(Duration::from_secs(30))
    }
}

/// 幂等键注册表（§5.3 重复任务检测）。
#[derive(Debug, Clone, Default)]
pub struct IdempotencyStore {
    keys: HashSet<String>,
}

impl IdempotencyStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// 首次插入返回 true；重复返回 false（重复任务被检测）。
    pub fn insert(&mut self, key: &str) -> bool {
        self.keys.insert(key.to_owned())
    }

    pub fn contains(&self, key: &str) -> bool {
        self.keys.contains(key)
    }
}

/// 工具定义与权限（§5.3 工具注册 + §10.1 各 Agent 只用授权工具接口）。
#[derive(Debug, Clone)]
pub struct Tool {
    pub name: String,
    pub input_schema: String,
    pub allowed_agents: HashSet<AgentType>,
}

impl Tool {
    pub fn new(name: impl Into<String>, schema: impl Into<String>, allowed: &[AgentType]) -> Self {
        Self {
            name: name.into(),
            input_schema: schema.into(),
            allowed_agents: allowed.iter().copied().collect(),
        }
    }

    pub fn is_allowed_for(&self, agent: AgentType) -> bool {
        self.allowed_agents.contains(&agent)
    }
}

/// 工具注册中心。
#[derive(Debug, Clone, Default)]
pub struct ToolRegistry {
    tools: HashMap<String, Tool>,
}

impl ToolRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, tool: Tool) {
        self.tools.insert(tool.name.clone(), tool);
    }

    /// 列出全部已注册工具名（V1.2：策略网关 deny-by-default 白名单）。
    /// 输出排序保证判定稳定。
    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.tools.keys().cloned().collect();
        names.sort();
        names
    }

    /// 列出某 Agent 被授权的工具名（V1.1：审批复评需要重建 ValidationContext）。
    /// 输出排序保证同一策略下复评结果稳定。
    pub fn allowed_tools_for(&self, agent: AgentType) -> Vec<String> {
        let mut names: Vec<String> = self
            .tools
            .values()
            .filter(|t| t.is_allowed_for(agent))
            .map(|t| t.name.clone())
            .collect();
        names.sort();
        names
    }

    /// Agent 只能调用已注册且授权的工具（最小权限）。
    pub fn authorize(&self, agent: AgentType, tool_name: &str) -> Result<&Tool, String> {
        let tool = self
            .tools
            .get(tool_name)
            .ok_or_else(|| format!("未注册工具: {}", tool_name))?;
        if !tool.is_allowed_for(agent) {
            return Err(format!("Agent {:?} 未授权工具 {}", agent, tool_name));
        }
        Ok(tool)
    }
}

/// 模型调用结果（可插拔契约，§8.2 决策结构）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelOutput {
    pub raw: String,
    pub model_version: String,
    /// 模型不可用/无结论时 confident=false，上层策略引擎会拒绝自动执行。
    pub confident: bool,
}

/// 可插拔模型适配层（用户决策：可插拔 + 离线桩）。
pub trait ModelAdapter: Send + Sync {
    /// 调用模型；必须设置超时，由实现方保证不阻塞核心业务。
    fn infer(&self, prompt: &str) -> Result<ModelOutput, String>;
}

/// 离线桩：不调用任何外部服务，返回「无法判断」（FR-AGL-006）。
/// 保证无模型服务/凭证时系统仍可编译、测试、运行，且绝不伪造结论。
#[derive(Debug, Clone, Default)]
pub struct OfflineStubAdapter;

impl ModelAdapter for OfflineStubAdapter {
    fn infer(&self, _prompt: &str) -> Result<ModelOutput, String> {
        Ok(ModelOutput {
            raw: serde_json::json!({"verdict": "insufficient_evidence"}).to_string(),
            model_version: "offline-stub-v1".to_owned(),
            confident: false,
        })
    }
}

/// TaskStore：任务状态机执行器（纯内存，DB 持久化由服务层负责）。
#[derive(Debug, Clone, Default)]
pub struct Runtime {
    tasks: HashMap<String, AgentTask>,
    idem: IdempotencyStore,
    retry: RetryPolicy,
}

impl Runtime {
    pub fn new(retry: RetryPolicy) -> Self {
        Self {
            tasks: HashMap::new(),
            idem: IdempotencyStore::new(),
            retry,
        }
    }

    /// 创建任务；幂等键重复时拒绝（返回 Err）。
    pub fn create(&mut self, task: AgentTask) -> Result<(), String> {
        if !self.idem.insert(&task.idempotency_key) {
            return Err("重复任务（幂等键命中）".to_owned());
        }
        self.tasks.insert(task.id.clone(), task);
        Ok(())
    }

    pub fn queue(&mut self, id: &str) -> Result<(), String> {
        self.task_mut(id)?.transition(TaskState::Queued)
    }

    pub fn start(&mut self, id: &str) -> Result<(), String> {
        let task = self.task_mut(id)?;
        task.transition(TaskState::Running)?;
        task.attempts += 1;
        Ok(())
    }

    pub fn complete(&mut self, id: &str) -> Result<(), String> {
        self.task_mut(id)?.transition(TaskState::Completed)
    }

    pub fn fail(&mut self, id: &str) -> Result<(), String> {
        let max_attempts = self.retry.max_attempts;
        let task = self.task_mut(id)?;
        if task.attempts < max_attempts {
            task.transition(TaskState::Queued) // 重试
        } else {
            task.transition(TaskState::Failed)
        }
    }

    pub fn cancel(&mut self, id: &str) -> Result<(), String> {
        self.task_mut(id)?.transition(TaskState::Cancelled)
    }

    pub fn get(&self, id: &str) -> Option<&AgentTask> {
        self.tasks.get(id)
    }

    pub fn retry_policy(&self) -> &RetryPolicy {
        &self.retry
    }

    fn task_mut(&mut self, id: &str) -> Result<&mut AgentTask, String> {
        self.tasks
            .get_mut(id)
            .ok_or_else(|| format!("任务不存在: {}", id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn task() -> AgentTask {
        AgentTask::new("t1", AgentType::LogAnalyzer, Some(1), "idem_1")
    }

    #[test]
    fn task_state_machine_transitions() {
        let mut r = Runtime::new(RetryPolicy {
            max_attempts: 2,
            base_backoff: Duration::from_millis(10),
        });
        r.create(task()).unwrap();
        r.queue("t1").unwrap();
        r.start("t1").unwrap();
        assert_eq!(r.get("t1").unwrap().state, TaskState::Running);
        r.complete("t1").unwrap();
        assert_eq!(r.get("t1").unwrap().state, TaskState::Completed);
    }

    #[test]
    fn terminal_state_cannot_transition() {
        let mut t = task();
        t.transition(TaskState::Queued).unwrap();
        t.transition(TaskState::Running).unwrap();
        t.transition(TaskState::Completed).unwrap();
        assert!(t.transition(TaskState::Queued).is_err());
    }

    #[test]
    fn idempotency_prevents_duplicate_task() {
        let mut r = Runtime::new(RetryPolicy {
            max_attempts: 2,
            base_backoff: Duration::from_millis(10),
        });
        r.create(task()).unwrap();
        let dup = AgentTask::new("t2", AgentType::LogAnalyzer, Some(1), "idem_1");
        assert!(r.create(dup).is_err());
    }

    #[test]
    fn failed_task_retries_then_fails() {
        let mut r = Runtime::new(RetryPolicy {
            max_attempts: 2,
            base_backoff: Duration::from_millis(10),
        });
        r.create(task()).unwrap();
        r.queue("t1").unwrap();
        r.start("t1").unwrap();
        r.fail("t1").unwrap();
        assert_eq!(r.get("t1").unwrap().state, TaskState::Queued); // 第1次失败→重试
        r.start("t1").unwrap();
        r.fail("t1").unwrap();
        assert_eq!(r.get("t1").unwrap().state, TaskState::Failed); // 第2次失败→终态
    }

    #[test]
    fn tool_registry_enforces_least_privilege() {
        let mut reg = ToolRegistry::new();
        reg.register(Tool::new(
            "search_log",
            "{}",
            &[AgentType::LogAnalyzer, AgentType::Security],
        ));
        assert!(reg.authorize(AgentType::LogAnalyzer, "search_log").is_ok());
        assert!(reg.authorize(AgentType::Scheduler, "search_log").is_err()); // 未授权
        assert!(reg.authorize(AgentType::Security, "unknown").is_err()); // 未注册
    }

    #[test]
    fn offline_stub_never_claims_confidence() {
        let stub = OfflineStubAdapter;
        let out = stub.infer("anything").unwrap();
        assert!(!out.confident);
        assert_eq!(out.model_version, "offline-stub-v1");
        // 桩输出明确标记为证据不足，策略引擎会拒绝自动执行
    }

    #[test]
    fn backoff_is_bounded() {
        let p = RetryPolicy {
            max_attempts: 10,
            base_backoff: Duration::from_secs(10),
        };
        assert_eq!(p.backoff_for(1), Duration::from_secs(10));
        assert_eq!(p.backoff_for(2), Duration::from_secs(20));
        assert_eq!(p.backoff_for(99), Duration::from_secs(30)); // 上限 30s
    }

    #[test]
    fn cancel_from_running_allowed_but_from_completed_not() {
        let mut t = task();
        t.transition(TaskState::Queued).unwrap();
        t.transition(TaskState::Running).unwrap();
        assert!(t.transition(TaskState::Cancelled).is_ok());
        let mut t2 = task();
        t2.transition(TaskState::Queued).unwrap();
        t2.transition(TaskState::Running).unwrap();
        t2.transition(TaskState::Completed).unwrap();
        assert!(t2.transition(TaskState::Cancelled).is_err());
    }
}
