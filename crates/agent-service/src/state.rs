//! Agent 服务应用状态（V1.1）。
//! V1.0 把决策/仲裁/审批都放在内存 HashMap，导致 L3 审批无法真正放行、
//! 重启后闭环全丢。V1.1 统一改为 `AgentStore`：默认内存实现，
//! 生产可通过 `with_store()` 注入 MySQL 实现，引擎层与 Handler 无需分叉。

use agent_runtime::{AgentType, ModelAdapter, OfflineStubAdapter, RetryPolicy, Runtime, Tool, ToolRegistry};
use agent_store::{AgentStore, InMemoryStore};
use policy_compiler::{PolicyCompiler, RuleBasedCompiler};
use policy_engine::{ValidationContext, Verdict};
use policy_gateway::{AuditSink, GatewayClient, LocalGateway};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone)]
pub struct AppState {
    pub runtime: Arc<Mutex<Runtime>>,
    /// 工具注册表：复评时用真实授权列表重建 ValidationContext。
    pub tools: Arc<ToolRegistry>,
    /// 可插拔模型层：默认离线桩（不伪造结论），接入真实供应商时替换实现即可。
    pub model: Arc<dyn ModelAdapter>,
    pub internal_token: String,
    /// 统一持久化入口：内存 / MySQL 由启动时决定。
    pub store: Arc<dyn AgentStore>,
    /// 当前策略版本（版本化策略由 traffic-engine::PolicyRegistry 后续承接）。
    pub policy_version: String,
    /// 策略强制网关：Agent 工具调用必须过此强制点（deny-by-default）。
    pub gateway: Arc<dyn GatewayClient>,
    /// NL→正式策略编译器：默认确定性规则编译器（离线可测），
    /// 生产可替换为 LlmCompiler（输出仍需确定性校验）。
    pub compiler: Arc<dyn PolicyCompiler>,
}

impl AppState {
    pub fn new(internal_token: String) -> Self {
        Self::with_store(internal_token, Arc::new(InMemoryStore::new()))
    }

    pub fn with_store(internal_token: String, store: Arc<dyn AgentStore>) -> Self {
        let mut tools = ToolRegistry::new();
        // 最小权限：每个工具只授权给需要的 Agent（§5.2/§10.1）。
        tools.register(Tool::new(
            "search_log",
            "{}",
            &[AgentType::LogAnalyzer, AgentType::Security],
        ));
        tools.register(Tool::new("query_metric", "{}", &[AgentType::Scheduler]));
        tools.register(Tool::new(
            "query_audit",
            "{}",
            &[AgentType::Security, AgentType::LogAnalyzer],
        ));
        tools.register(Tool::new("generate_report", "{}", &[AgentType::LogAnalyzer]));
        tools.register(Tool::new("adjust_task_priority", "{}", &[AgentType::Scheduler]));
        tools.register(Tool::new("adjust_rate_limit", "{}", &[AgentType::Scheduler]));
        tools.register(Tool::new("lower_concurrency", "{}", &[AgentType::Scheduler]));
        // 高危工具也需注册，策略引擎按 L3 审批 / L4 禁止 分级处理，
        // 不靠"未注册"来伪装安全（FR-POL-002/§7）。
        tools.register(Tool::new("suspend_tenant", "{}", &[AgentType::Security]));
        tools.register(Tool::new("ban_account", "{}", &[AgentType::Security]));
        tools.register(Tool::new("modify_permission", "{}", &[AgentType::Security]));
        tools.register(Tool::new("delete_data", "{}", &[AgentType::Security]));
        tools.register(Tool::new("modify_audit_policy", "{}", &[AgentType::Security]));
        tools.register(Tool::new("key_operation", "{}", &[AgentType::Security]));

        let (audit_sink, audit_rx) = AuditSink::new(store.clone(), 256);
        tokio::spawn(AuditSink::run_batch_aggregator(audit_rx));
        let allowed: Vec<String> = tools.names();
        let gateway: Arc<dyn GatewayClient> = Arc::new(LocalGateway::new(allowed, "v1", audit_sink));

        Self {
            runtime: Arc::new(Mutex::new(Runtime::new(RetryPolicy {
                max_attempts: 3,
                base_backoff: Duration::from_millis(100),
            }))),
            tools: Arc::new(tools),
            model: Arc::new(OfflineStubAdapter) as Arc<dyn ModelAdapter>,
            internal_token,
            store,
            policy_version: "v1".to_owned(),
            gateway,
            compiler: Arc::new(RuleBasedCompiler),
        }
    }

    /// 替换模型适配器（真实模型接入点 / 测试注入点）。
    /// 不提供便捷入口是有意的：接入真实模型必须经过显式代码审查与密钥治理。
    pub fn with_model(mut self, model: Arc<dyn ModelAdapter>) -> Self {
        self.model = model;
        self
    }

    /// 审批通过后用同一上下文复评，返回复评后的 verdict。
    ///
    /// 必须由 `policy_engine::evaluate` 重算，不能直接把 verdict 改成 Allow：
    /// 否则会绕过 L4 黑名单 / 策略版本 / 租户范围 / 降级风险等确定性门禁（FR-POL-004）。
    pub async fn reevaluate(&self, task_id: &str, approval_granted: bool) -> Option<Verdict> {
        let decision = self.store.get_decision(task_id).await?;
        let mut snap = self.store.get_eval_context(task_id).await?;

        // V1.7：审批窗口校验（图1 Fail-Closed）——审批超时一律拒绝，不放行。
        let now_ms = chrono::Utc::now().timestamp_millis();
        let approval_ctx = if approval_granted {
            match self.store.get_approval(task_id).await {
                Some(a) if a.approved => {
                    let ttl_ms = 300_000i64; // 审批有效期 5 分钟，超时必须重新审批
                    if now_ms < a.approved_at_ms || now_ms >= a.approved_at_ms + ttl_ms {
                        None // 时间非法或超时 → 无有效审批上下文
                    } else {
                        Some(policy_engine::ApprovalContext::new(
                            a.approver,
                            a.approved_at_ms / 1000,
                            Some(ttl_ms / 1000),
                        ))
                    }
                }
                _ => None,
            }
        } else {
            None
        };
        let strict = approval_granted; // 声称已审批时必须提供有效审批上下文
        let ctx = ValidationContext {
            agent_id: snap.agent_id.clone(),
            agent_allowed_tools: snap.allowed_tools.clone(),
            requested_tool: snap.requested_tool.clone(),
            requester_tenant: snap.requester_tenant.or(decision.tenant_id),
            target_tenant: snap.target_tenant.or(decision.tenant_id),
            is_platform_scope: snap.is_platform_scope,
            current_policy_version: self.policy_version.clone(),
            now_sec: chrono::Utc::now().timestamp(),
            approval_granted,
            approval_context: approval_ctx,
            strict_approval_window: strict,
        };
        let verdict = policy_engine::evaluate(&decision, &ctx);
        let _ = self.store.overwrite_verdict(task_id, &verdict).await;
        snap.verdict = agent_store::VerdictSnapshot::from_verdict(&verdict);
        let _ = self.store.save_eval_context(snap).await;
        Some(verdict)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_store::{ApprovalRecord, EvalContextSnapshot, VerdictSnapshot};
    use policy_engine::{ActionType, AgentDecision, ProposedAction, RiskLevel, Verdict};
    use std::sync::Arc;

    async fn setup_l3(store: &Arc<dyn AgentStore>) {
        let dec = AgentDecision {
            task_id: "t1".to_owned(),
            tenant_id: Some(1),
            agent_type: "security".to_owned(),
            finding_type: "x".to_owned(),
            risk_level: RiskLevel::L3,
            evidence_refs: vec!["e1".to_owned()],
            summary: "x".to_owned(),
            proposed_action: ProposedAction {
                action_type: ActionType::SuspendTenant,
                parameters: serde_json::json!({}),
            },
            policy_version: "v1".to_owned(),
            requires_approval: true,
            expires_at: Some("9999999999".to_owned()),
            confident: true,
        };
        let ctx = EvalContextSnapshot {
            task_id: "t1".to_owned(),
            agent_id: "security".to_owned(),
            requested_tool: "suspend_tenant".to_owned(),
            allowed_tools: vec!["suspend_tenant".to_owned()],
            requester_tenant: Some(1),
            target_tenant: Some(1),
            is_platform_scope: false,
            expires_at: Some("9999999999".to_owned()),
            created_at_ms: chrono::Utc::now().timestamp_millis(),
            verdict: VerdictSnapshot::from_verdict(&Verdict::RequireApproval("x".to_owned())),
        };
        store.save_decision("t1", &dec).await.unwrap();
        store.save_eval_context(ctx).await.unwrap();
    }

    #[tokio::test]
    async fn expired_approval_denied_on_reevaluate() {
        let store: Arc<dyn AgentStore> = Arc::new(InMemoryStore::new());
        setup_l3(&store).await;
        // 审批时刻在 400 秒前（超过 300s 有效期）
        let old_ms = chrono::Utc::now().timestamp_millis() - 400_000;
        store
            .save_approval(ApprovalRecord {
                task_id: "t1".to_owned(),
                approver: "hr".to_owned(),
                approved: true,
                reason: None,
                risk_level: "L3".to_owned(),
                approved_at_ms: old_ms,
            })
            .await
            .unwrap();
        let state = AppState::with_store("t".to_owned(), store);
        let verdict = state.reevaluate("t1", true).await;
        assert!(
            matches!(verdict, Some(Verdict::Deny(_))),
            "审批超时必须拒绝: {verdict:?}"
        );
    }
}
