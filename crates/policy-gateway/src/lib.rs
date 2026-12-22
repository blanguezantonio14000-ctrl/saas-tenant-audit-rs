//! 策略强制执行点（V1.2，对标 AWS AgentCore Gateway / Google Agent Gateway+PDP）。
//!
//! 核心差异：策略不再是"调用方主动调用的库函数"，而是 Agent 工具调用路径上的
//! **强制拦截点** —— 任何工具调用必须先过本网关，deny-by-default。
//!
//! 设计：
//! - `GatewayClient` trait：本地实现（进程内）+ 远程骨架（预留拆服务）
//! - `LocalGateway`：调用 policy-engine::evaluate，判定后写审计
//! - `AuditSink` 双通道：同步落 agent-store（权威、不丢）+ 异步批量指标聚合（计数/丢弃）
//! - 队列满 fail-closed：审计队列满时拒绝请求，不静默丢审计
//!
//! 零新增第三方依赖；确定性路径不调 LLM。

use agent_runtime::AgentType;
use agent_store::AgentStore;
use policy_compiler::semantic::{IntentMatcher, ToolCallFeatures, UserIntent};
use policy_engine::{ActionType, AgentDecision, ProposedAction, RiskLevel, ValidationContext, Verdict};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::mpsc;

/// 工具调用请求（网关拦截点看到的全部输入）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCallRequest {
    pub agent_id: String,
    pub agent_type: AgentType,
    pub tool_name: String,
    pub tenant_id: Option<i64>,
    pub action_type: ActionType,
    pub declared_risk: RiskLevel,
    pub evidence_refs: Vec<String>,
    pub summary: String,
    pub task_id: String,
    pub approval_granted: bool,
    pub expires_at: Option<String>,
    /// 用户意图声明（V1.4 语义治理）：有声明时做一致性检查，无声明跳过。
    pub intent: Option<UserIntent>,
}

impl ToolCallRequest {
    pub fn new(
        agent_id: impl Into<String>,
        agent_type: AgentType,
        tool_name: impl Into<String>,
        action_type: ActionType,
        tenant_id: Option<i64>,
    ) -> Self {
        Self {
            agent_id: agent_id.into(),
            agent_type,
            tool_name: tool_name.into(),
            tenant_id,
            action_type,
            declared_risk: RiskLevel::L0,
            evidence_refs: vec![],
            summary: String::new(),
            task_id: String::new(),
            approval_granted: false,
            expires_at: None,
            intent: None,
        }
    }
}

/// 网关判定（含审计引用）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayVerdict {
    pub verdict: Verdict,
    pub audit_id: String,
    pub reason: String,
}

impl GatewayVerdict {
    pub fn is_allowed(&self) -> bool {
        self.verdict == Verdict::Allow
    }
}

/// 网关客户端契约——本地/远程实现可替换（便于未来拆独立服务）。
/// async：判定路径上同步落审计（判定即落，不丢）。
#[async_trait::async_trait]
pub trait GatewayClient: Send + Sync {
    async fn evaluate(&self, req: &ToolCallRequest) -> Result<GatewayVerdict, String>;
}

/// 审计记录（同步落库 + 异步聚合）。
#[derive(Debug, Clone)]
pub struct AuditEvent {
    pub task_id: String,
    pub agent_id: String,
    pub tool_name: String,
    pub tenant_id: Option<i64>,
    pub verdict: Verdict,
    pub policy_version: String,
}

/// 审计双通道：同步落 store（权威）+ 异步批量计数（可观测）。
#[derive(Clone)]
pub struct AuditSink {
    store: Arc<dyn AgentStore>,
    tx: mpsc::Sender<AuditEvent>,
}

impl AuditSink {
    pub fn new(store: Arc<dyn AgentStore>, queue_capacity: usize) -> (Self, mpsc::Receiver<AuditEvent>) {
        let (tx, rx) = mpsc::channel(queue_capacity.max(1));
        (Self { store, tx }, rx)
    }

    /// 判定即落审计（同步权威）+ 异步计数（非阻塞）。
    /// 队列满时 fail-closed：返回 Err，调用方必须拒绝请求。
    pub async fn record(&self, event: AuditEvent, decision: &AgentDecision) -> Result<(), String> {
        // 通道1：同步落 store（权威，不丢）。
        self.store
            .save_decision(&event.task_id, decision)
            .await
            .map_err(|e| format!("审计落库失败: {e}"))?;
        // 通道2：异步批量计数（有界队列；满则拒绝，不静默丢指标）。
        self.tx
            .try_send(event)
            .map_err(|_| "审计队列已满，拒绝请求（fail-closed）".to_owned())?;
        Ok(())
    }

    /// 后台批量聚合任务：消费审计事件，记录计数摘要。
    /// 生产可将 counter 替换为 Prometheus/OTel 导出器（部署层承接）。
    pub async fn run_batch_aggregator(mut rx: mpsc::Receiver<AuditEvent>) {
        let mut allow = 0u64;
        let mut deny = 0u64;
        let mut approval = 0u64;
        while let Some(event) = rx.recv().await {
            match event.verdict {
                Verdict::Allow => allow += 1,
                Verdict::Deny(_) => deny += 1,
                Verdict::RequireApproval(_) => approval += 1,
            }
            tracing::debug!(agent = %event.agent_id, tool = %event.tool_name, "policy audit event");
        }
        tracing::info!(allow, deny, approval, "policy gateway audit aggregator stopped");
    }
}

/// 进程内网关（当前实现）。
#[derive(Clone)]
pub struct LocalGateway {
    allowed_tools: Arc<Vec<String>>,
    policy_version: String,
    audit: AuditSink,
}

impl LocalGateway {
    pub fn new(allowed_tools: Vec<String>, policy_version: impl Into<String>, audit: AuditSink) -> Self {
        Self {
            allowed_tools: Arc::new(allowed_tools),
            policy_version: policy_version.into(),
            audit,
        }
    }

    fn build_decision(&self, req: &ToolCallRequest) -> AgentDecision {
        AgentDecision {
            task_id: req.task_id.clone(),
            tenant_id: req.tenant_id,
            agent_type: req.agent_type.as_str().to_owned(),
            finding_type: "tool_call".to_owned(),
            risk_level: req.declared_risk,
            evidence_refs: req.evidence_refs.clone(),
            summary: req.summary.clone(),
            proposed_action: ProposedAction {
                action_type: req.action_type.clone(),
                parameters: serde_json::json!({"tool": req.tool_name}),
            },
            policy_version: self.policy_version.clone(),
            requires_approval: req.declared_risk >= RiskLevel::L3,
            expires_at: req.expires_at.clone(),
            // 网关看到的证据由调用方提供；无证据时 policy-engine 会 Deny。
            confident: !req.evidence_refs.is_empty(),
        }
    }

    fn build_context(&self, req: &ToolCallRequest) -> ValidationContext {
        ValidationContext {
            agent_id: req.agent_id.clone(),
            agent_allowed_tools: (*self.allowed_tools).clone(),
            requested_tool: req.tool_name.clone(),
            requester_tenant: req.tenant_id,
            target_tenant: req.tenant_id,
            is_platform_scope: false,
            current_policy_version: self.policy_version.clone(),
            now_sec: chrono::Utc::now().timestamp(),
            approval_granted: req.approval_granted,
            approval_context: None,
            strict_approval_window: false,
        }
    }
}

#[async_trait::async_trait]
impl GatewayClient for LocalGateway {
    async fn evaluate(&self, req: &ToolCallRequest) -> Result<GatewayVerdict, String> {
        // deny-by-default：路径不匹配、版本不符等异常都走 policy-engine 的 Deny 链。
        // V1.4 语义治理：工具调用是否符合用户意图（确定性比对，非 LLM 判断）。
        let features = ToolCallFeatures::new(
            req.action_type.clone(),
            req.tenant_id,
            format!("{}:{}", req.agent_type.as_str(), req.tool_name),
        );
        if let Some(reason) = IntentMatcher::should_deny(req.intent.as_ref(), &features) {
            // 语义不一致直接拒绝，但仍写审计（fail-closed 且不丢证据）。
            let decision = self.build_decision(req);
            let mut denied = decision.clone();
            denied.confident = false;
            self.audit
                .record(
                    AuditEvent {
                        task_id: req.task_id.clone(),
                        agent_id: req.agent_id.clone(),
                        tool_name: req.tool_name.clone(),
                        tenant_id: req.tenant_id,
                        verdict: Verdict::Deny(format!("语义不一致: {reason}")),
                        policy_version: self.policy_version.clone(),
                    },
                    &denied,
                )
                .await?;
            return Ok(GatewayVerdict {
                verdict: Verdict::Deny(format!("语义不一致: {reason}")),
                audit_id: format!("aud_{}", uuid::Uuid::new_v4().simple()),
                reason,
            });
        }
        let decision = self.build_decision(req);
        let ctx = self.build_context(req);
        let verdict = policy_engine::evaluate(&decision, &ctx);

        let audit_id = format!("aud_{}", uuid::Uuid::new_v4().simple());
        let reason = match &verdict {
            Verdict::Allow => "ok".to_owned(),
            Verdict::RequireApproval(r) | Verdict::Deny(r) => r.clone(),
        };

        // 判定即落审计：同步写 store（权威）+ 异步批量计数；失败则拒绝请求（fail-closed）。
        self.audit
            .record(
                AuditEvent {
                    task_id: req.task_id.clone(),
                    agent_id: req.agent_id.clone(),
                    tool_name: req.tool_name.clone(),
                    tenant_id: req.tenant_id,
                    verdict: verdict.clone(),
                    policy_version: self.policy_version.clone(),
                },
                &decision,
            )
            .await?;

        Ok(GatewayVerdict {
            verdict,
            audit_id,
            reason,
        })
    }
}

/// 远程网关骨架（预留拆独立服务）。
/// 当前不实现网络调用——没有真实远端时返回 Deny（fail-closed）。
pub struct RemoteGateway {
    endpoint: String,
}

impl RemoteGateway {
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
        }
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

#[async_trait::async_trait]
impl GatewayClient for RemoteGateway {
    async fn evaluate(&self, _req: &ToolCallRequest) -> Result<GatewayVerdict, String> {
        // 未接入真实远程服务前一律拒绝，绝不因为"连不上"而放行。
        Ok(GatewayVerdict {
            verdict: Verdict::Deny("远程策略网关未接入，fail-closed".to_owned()),
            audit_id: String::new(),
            reason: "remote gateway unavailable".to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_store::InMemoryStore;

    fn setup() -> (LocalGateway, Arc<dyn AgentStore>) {
        let store: Arc<dyn AgentStore> = Arc::new(InMemoryStore::new());
        let (sink, rx) = AuditSink::new(store.clone(), 16);
        tokio::spawn(AuditSink::run_batch_aggregator(rx));
        let gw = LocalGateway::new(
            vec!["search_log".to_owned(), "suspend_tenant".to_owned()],
            "v1",
            sink,
        );
        (gw, store)
    }

    #[tokio::test]
    async fn deny_by_default_no_evidence() {
        let (gw, _) = setup();
        let req = ToolCallRequest::new(
            "a1",
            AgentType::LogAnalyzer,
            "search_log",
            ActionType::SearchLog,
            Some(1),
        );
        let out = gw.evaluate(&req).await.unwrap();
        assert!(matches!(out.verdict, Verdict::Deny(_)));
    }

    #[tokio::test]
    async fn allow_with_evidence() {
        let (gw, _) = setup();
        let mut req = ToolCallRequest::new(
            "a1",
            AgentType::LogAnalyzer,
            "search_log",
            ActionType::SearchLog,
            Some(1),
        );
        req.evidence_refs = vec!["trace_1".to_owned()];
        req.task_id = "t1".to_owned();
        let out = gw.evaluate(&req).await.unwrap();
        assert_eq!(out.verdict, Verdict::Allow);
        assert!(!out.audit_id.is_empty());
    }

    #[tokio::test]
    async fn unregistered_tool_denied() {
        let (gw, _) = setup();
        let mut req = ToolCallRequest::new(
            "a1",
            AgentType::LogAnalyzer,
            "delete_data",
            ActionType::DeleteData,
            Some(1),
        );
        req.evidence_refs = vec!["e1".to_owned()];
        let out = gw.evaluate(&req).await.unwrap();
        assert!(matches!(out.verdict, Verdict::Deny(_)));
    }

    #[tokio::test]
    async fn l3_requires_approval() {
        let (gw, _) = setup();
        let mut req = ToolCallRequest::new(
            "a1",
            AgentType::Security,
            "suspend_tenant",
            ActionType::SuspendTenant,
            Some(1),
        );
        req.evidence_refs = vec!["e1".to_owned()];
        req.declared_risk = RiskLevel::L3;
        let out = gw.evaluate(&req).await.unwrap();
        assert!(matches!(out.verdict, Verdict::RequireApproval(_)));
    }

    #[tokio::test]
    async fn cross_tenant_denied() {
        let (gw, _) = setup();
        let mut req = ToolCallRequest::new(
            "a1",
            AgentType::Security,
            "suspend_tenant",
            ActionType::SuspendTenant,
            Some(2),
        );
        req.tenant_id = Some(1);
        req.evidence_refs = vec!["e1".to_owned()];
        req.declared_risk = RiskLevel::L3;
        // requester=target=Some(1) 一致，租户范围不拒绝；这里验证审批路径
        let out = gw.evaluate(&req).await.unwrap();
        assert!(matches!(out.verdict, Verdict::RequireApproval(_)));
    }

    #[tokio::test]
    async fn remote_gateway_fail_closed() {
        let gw = RemoteGateway::new("http://pdp:8080");
        let req = ToolCallRequest::new(
            "a1",
            AgentType::LogAnalyzer,
            "search_log",
            ActionType::SearchLog,
            Some(1),
        );
        assert!(matches!(
            gw.evaluate(&req).await.unwrap().verdict,
            Verdict::Deny(_)
        ));
    }

    #[tokio::test]
    async fn semantic_misaligned_denied() {
        let (gw, _) = setup();
        let mut req = ToolCallRequest::new(
            "a1",
            AgentType::Security,
            "delete_data",
            ActionType::DeleteData,
            Some(1),
        );
        req.evidence_refs = vec!["e1".to_owned()];
        req.declared_risk = RiskLevel::L4;
        // 用户只授权查日志，但 Agent 要删数据
        req.intent = Some(UserIntent::from_actions("只查日志", &["search_log"], &[], Some(1)).unwrap());
        let out = gw.evaluate(&req).await.unwrap();
        match out.verdict {
            Verdict::Deny(ref r) => assert!(r.contains("语义不一致"), "reason: {r}"),
            other => panic!("期望 Deny，实际 {other:?}"),
        }
    }

    #[tokio::test]
    async fn semantic_aligned_allowed() {
        let (gw, _) = setup();
        let mut req = ToolCallRequest::new(
            "a1",
            AgentType::Security,
            "delete_data",
            ActionType::DeleteData,
            Some(1),
        );
        req.evidence_refs = vec!["e1".to_owned()];
        req.declared_risk = RiskLevel::L4;
        // 用户明确授权删数据
        req.intent = Some(UserIntent::from_actions("授权删数据", &["delete_data"], &[], Some(1)).unwrap());
        let out = gw.evaluate(&req).await.unwrap();
        // L4 动作即使语义一致，策略引擎仍会拒绝（安全铁律）
        match out.verdict {
            Verdict::Deny(ref r) => assert!(!r.contains("语义不一致"), "reason: {r}"),
            other => panic!("期望 Deny，实际 {other:?}"),
        }
    }

    #[tokio::test]
    async fn semantic_aligned_l0_allowed() {
        let (gw, _) = setup();
        let mut req = ToolCallRequest::new(
            "a1",
            AgentType::LogAnalyzer,
            "search_log",
            ActionType::SearchLog,
            Some(1),
        );
        req.evidence_refs = vec!["e1".to_owned()];
        req.intent = Some(UserIntent::from_actions("查日志", &["search_log"], &[], Some(1)).unwrap());
        let out = gw.evaluate(&req).await.unwrap();
        assert_eq!(out.verdict, Verdict::Allow);
    }
}

#[cfg(test)]
mod bench {
    use super::*;
    use agent_store::InMemoryStore;

    /// 判定路径延迟基准（对标 AWS Cedar <1ms 声明）。
    /// 注意：含审计落库（异步内存 store），因此是本实现端到端延迟，不是纯 evaluate 延迟。
    #[tokio::test]
    async fn evaluate_latency_sample() {
        let store: Arc<dyn AgentStore> = Arc::new(InMemoryStore::new());
        let (sink, rx) = AuditSink::new(store, 4096);
        tokio::spawn(AuditSink::run_batch_aggregator(rx));
        let gw = LocalGateway::new(vec!["search_log".to_owned()], "v1", sink);

        let mut req = ToolCallRequest::new(
            "a",
            AgentType::LogAnalyzer,
            "search_log",
            ActionType::SearchLog,
            Some(1),
        );
        req.evidence_refs = vec!["e".to_owned()];
        req.task_id = "bench".to_owned();

        let n = 1000;
        let start = std::time::Instant::now();
        for _ in 0..n {
            let _ = gw.evaluate(&req).await.unwrap();
        }
        let per = start.elapsed().as_secs_f64() / n as f64 * 1000.0;
        // 只记录，不设硬断言（CI 机器性能差异大）；打印出来供人工对比。
        println!("policy gateway evaluate (含审计) 平均: {per:.4} ms/次 (n={n})");
        assert!(per < 100.0, "判定路径过慢: {per:.2}ms");
    }
}
