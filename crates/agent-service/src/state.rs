//! Agent 服务应用状态：持有内存任务/执行存储与白名单配置。
//! 生产可将 TaskStore 换为 DB 适配（SRS §9），引擎层无需改动。

use agent_runtime::{OfflineStubAdapter, Runtime, RetryPolicy, ToolRegistry, Tool, AgentType};
use policy_engine::{AgentDecision, Verdict};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone)]
pub struct AppState {
    pub runtime: Arc<Mutex<Runtime>>,
    pub tools: Arc<ToolRegistry>,
    pub model: Arc<OfflineStubAdapter>,
    pub internal_token: String,
    /// 已评估的决策（task_id -> decision），生产应落 sta_agent_decision。
    pub decisions: Arc<Mutex<HashMap<String, AgentDecision>>>,
    /// 审批状态（task_id -> bool），生产应落 sta_policy_approval。
    pub approvals: Arc<Mutex<HashMap<String, bool>>>,
    /// 策略仲裁结果（task_id -> Verdict）。
    pub verdicts: Arc<Mutex<HashMap<String, Verdict>>>,
    /// 当前策略版本。
    pub policy_version: String,
}

impl AppState {
    pub fn new(internal_token: String) -> Self {
        let mut tools = ToolRegistry::new();
        // 最小权限：每个工具只授权给需要的 Agent（§5.2/§10.1）。
        tools.register(Tool::new("search_log", "{}", &[AgentType::LogAnalyzer, AgentType::Security]));
        tools.register(Tool::new("query_metric", "{}", &[AgentType::Scheduler]));
        tools.register(Tool::new("query_audit", "{}", &[AgentType::Security, AgentType::LogAnalyzer]));

        Self {
            runtime: Arc::new(Mutex::new(Runtime::new(RetryPolicy {
                max_attempts: 3,
                base_backoff: Duration::from_millis(100),
            }))),
            tools: Arc::new(tools),
            model: Arc::new(OfflineStubAdapter),
            internal_token,
            decisions: Arc::new(Mutex::new(HashMap::new())),
            approvals: Arc::new(Mutex::new(HashMap::new())),
            verdicts: Arc::new(Mutex::new(HashMap::new())),
            policy_version: "v1".to_owned(),
        }
    }
}
