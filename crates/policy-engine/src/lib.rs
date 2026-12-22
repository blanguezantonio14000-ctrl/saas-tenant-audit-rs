//! 策略引擎（SRS V1.0 §6.9 FR-POL-001~008、§7 风险分级、§8.2 决策契约）。
//!
//! 纯 Rust 确定性逻辑，**不依赖 LLM、不依赖 Agent Runtime**（§10.1）。
//! 安全拒绝规则优先于性能优化建议（FR-POL-004）。
//! Agent/模型/消息故障时策略仍有效（FR-POL-008）——本 crate 无外部 I/O。

use serde::{Deserialize, Serialize};

/// 风险等级（SRS §7）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RiskLevel {
    /// 查询监控/检索日志/生成报告——可自动执行。
    L0,
    /// 调整非关键后台任务优先级——规则授权后执行。
    L1,
    /// 临时调整限流阈值/降低低优先级并发——限定范围、有效期、回滚条件后执行。
    L2,
    /// 暂停租户/封禁账号/修改权限——人工审批。
    L3,
    /// 删除数据/改审计安全策略/密钥操作——Agent 禁止自主执行。
    L4,
}

impl RiskLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            RiskLevel::L0 => "L0",
            RiskLevel::L1 => "L1",
            RiskLevel::L2 => "L2",
            RiskLevel::L3 => "L3",
            RiskLevel::L4 => "L4",
        }
    }

    /// 该等级是否允许自动执行（无审批）。
    pub fn auto_executable(&self) -> bool {
        matches!(self, RiskLevel::L0 | RiskLevel::L1)
    }

    /// 该等级是否禁止 Agent 自主执行（L4 独立人工控制）。
    pub fn agent_forbidden(&self) -> bool {
        *self == RiskLevel::L4
    }
}

/// 动作类型（用于风险定级与审批判断）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActionType {
    QueryMetric,
    SearchLog,
    GenerateReport,
    AdjustTaskPriority,
    AdjustRateLimit,
    LowerConcurrency,
    SuspendTenant,
    BanAccount,
    ModifyPermission,
    DeleteData,
    ModifyAuditPolicy,
    KeyOperation,
}

impl ActionType {
    /// 稳定字符串表示（V1.1 内部 API / 落库使用）。
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::QueryMetric => "query_metric",
            Self::SearchLog => "search_log",
            Self::GenerateReport => "generate_report",
            Self::AdjustTaskPriority => "adjust_task_priority",
            Self::AdjustRateLimit => "adjust_rate_limit",
            Self::LowerConcurrency => "lower_concurrency",
            Self::SuspendTenant => "suspend_tenant",
            Self::BanAccount => "ban_account",
            Self::ModifyPermission => "modify_permission",
            Self::DeleteData => "delete_data",
            Self::ModifyAuditPolicy => "modify_audit_policy",
            Self::KeyOperation => "key_operation",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "query_metric" => Some(Self::QueryMetric),
            "search_log" => Some(Self::SearchLog),
            "generate_report" => Some(Self::GenerateReport),
            "adjust_task_priority" => Some(Self::AdjustTaskPriority),
            "adjust_rate_limit" => Some(Self::AdjustRateLimit),
            "lower_concurrency" => Some(Self::LowerConcurrency),
            "suspend_tenant" => Some(Self::SuspendTenant),
            "ban_account" => Some(Self::BanAccount),
            "modify_permission" => Some(Self::ModifyPermission),
            "delete_data" => Some(Self::DeleteData),
            "modify_audit_policy" => Some(Self::ModifyAuditPolicy),
            "key_operation" => Some(Self::KeyOperation),
            _ => None,
        }
    }
}

/// 动作风险定级（SRS §7 示例映射）。
pub fn risk_of(action: &ActionType) -> RiskLevel {
    match action {
        ActionType::QueryMetric | ActionType::SearchLog | ActionType::GenerateReport => RiskLevel::L0,
        ActionType::AdjustTaskPriority => RiskLevel::L1,
        ActionType::AdjustRateLimit | ActionType::LowerConcurrency => RiskLevel::L2,
        ActionType::SuspendTenant | ActionType::BanAccount | ActionType::ModifyPermission => RiskLevel::L3,
        ActionType::DeleteData | ActionType::ModifyAuditPolicy | ActionType::KeyOperation => RiskLevel::L4,
    }
}

/// 结构化动作建议（SRS §8.2 proposed_action）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProposedAction {
    pub action_type: ActionType,
    pub parameters: serde_json::Value,
}

/// Agent 决策（SRS §8.2 契约，带版本管理）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentDecision {
    pub task_id: String,
    pub tenant_id: Option<i64>,
    pub agent_type: String,
    pub finding_type: String,
    pub risk_level: RiskLevel,
    pub evidence_refs: Vec<String>,
    pub summary: String,
    pub proposed_action: ProposedAction,
    pub policy_version: String,
    pub requires_approval: bool,
    pub expires_at: Option<String>,
    /// 决策是否可信（证据不足/模型不可用时为 false，FR-AGL-006）。
    pub confident: bool,
}

/// 策略校验输入上下文。
#[derive(Debug, Clone)]
pub struct ValidationContext {
    pub agent_id: String,
    pub agent_allowed_tools: Vec<String>,
    pub requested_tool: String,
    pub requester_tenant: Option<i64>,
    pub target_tenant: Option<i64>,
    pub is_platform_scope: bool,
    pub current_policy_version: String,
    pub now_sec: i64,
    pub approval_granted: bool,
    /// 审批上下文（V1.7）：含审批时刻与有效期；L3 动作必须校验未超时。
    pub approval_context: Option<ApprovalContext>,
    /// 严格审批模式：true 时 L3 缺少审批上下文一律 Deny（fail-closed）。
    pub strict_approval_window: bool,
}

/// 审批上下文：记录审批时刻与有效期，防止"审批超时放行"反模式。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalContext {
    pub approver: String,
    pub approved_at_sec: i64,
    /// 审批有效期（秒）。None = 无有效期（不推荐，严格模式下拒绝）。
    pub valid_for_secs: Option<i64>,
}

impl ApprovalContext {
    pub fn new(approver: impl Into<String>, approved_at_sec: i64, valid_for_secs: Option<i64>) -> Self {
        Self {
            approver: approver.into(),
            approved_at_sec,
            valid_for_secs,
        }
    }

    /// 审批是否在 now_sec 仍有效。
    pub fn is_valid_at(&self, now_sec: i64) -> Result<(), String> {
        if self.approver.trim().is_empty() {
            return Err("审批人为空".to_owned());
        }
        match self.valid_for_secs {
            None => Err("审批未设置有效期".to_owned()),
            Some(ttl) => {
                if ttl <= 0 {
                    return Err("审批有效期必须为正".to_owned());
                }
                if now_sec < self.approved_at_sec {
                    return Err("审批时间在未来".to_owned());
                }
                if now_sec >= self.approved_at_sec + ttl {
                    return Err("审批已超时".to_owned());
                }
                Ok(())
            }
        }
    }
}

/// 策略校验结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// 允许自动执行。
    Allow,
    /// 需人工审批后才能执行。
    RequireApproval(String),
    /// 安全拒绝（FR-POL-004）。
    Deny(String),
}

/// 统一策略仲裁（FR-POL-001~004）。
///
/// 检查顺序体现"安全拒绝优先"：先做所有拒绝判断，最后才放行/审批。
pub fn evaluate(decision: &AgentDecision, ctx: &ValidationContext) -> Verdict {
    // 1. 不可信决策（证据不足/模型不可用）一律拒绝自动执行（FR-AGL-006）。
    if !decision.confident {
        return Verdict::Deny("决策证据不足或模型不可用，无法判断".to_owned());
    }

    // 2. 策略版本必须匹配当前有效版本（FR-POL-002/005）。
    if decision.policy_version != ctx.current_policy_version {
        return Verdict::Deny(format!(
            "策略版本不匹配：决策={} 当前={}",
            decision.policy_version, ctx.current_policy_version
        ));
    }

    // 3. 工具白名单（FR-POL-002 / §12 Prompt Injection 缓解）。
    if !ctx.agent_allowed_tools.iter().any(|t| t == &ctx.requested_tool) {
        return Verdict::Deny(format!("Agent 未授权工具: {}", ctx.requested_tool));
    }

    // 3.5 工具/动作一致性（V1.1）：防止"只读工具授权"被拿去执行高危动作。
    if ctx.requested_tool != decision.proposed_action.action_type.as_str() {
        return Verdict::Deny(format!(
            "请求工具与动作类型不一致: tool={} action={}",
            ctx.requested_tool,
            decision.proposed_action.action_type.as_str()
        ));
    }

    // 4. 租户范围（FR-POL-002）：非平台 Agent 不得跨租户。
    if !ctx.is_platform_scope && ctx.requester_tenant != ctx.target_tenant {
        return Verdict::Deny("跨租户操作被拒绝".to_owned());
    }

    // 5. 决策自身的风险等级与动作实际风险必须一致，防止降级绕过（FR-POL-004）。
    let actual_risk = risk_of(&decision.proposed_action.action_type);
    if decision.risk_level < actual_risk {
        return Verdict::Deny(format!(
            "风险等级被低估：声明={} 实际={}",
            decision.risk_level.as_str(),
            actual_risk.as_str()
        ));
    }

    // 6. 过期决策拒绝。
    if let Some(exp) = &decision.expires_at {
        if let Ok(exp_sec) = exp.parse::<i64>() {
            if ctx.now_sec >= exp_sec {
                return Verdict::Deny("决策已过期".to_owned());
            }
        } else if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(exp)
            && ctx.now_sec >= dt.timestamp()
        {
            return Verdict::Deny("决策已过期".to_owned());
        }
    }

    // 7. L4：Agent 禁止自主执行，独立人工控制（§7）。
    if actual_risk.agent_forbidden() {
        return Verdict::Deny("L4 动作禁止 Agent 自主执行，需独立人工控制".to_owned());
    }

    // 8. L3：必须人工审批 + 审批未超时（FR-SEC-004 / §7 / 图1 Fail-Closed）。
    if actual_risk == RiskLevel::L3 {
        if !ctx.approval_granted {
            return Verdict::RequireApproval("L3 动作需人工审批".to_owned());
        }
        // 已审批：校验审批窗口。严格模式缺上下文一律拒绝（fail-closed）。
        return if let Some(ac) = &ctx.approval_context {
            match ac.is_valid_at(ctx.now_sec) {
                Ok(()) => Verdict::Allow,
                Err(reason) => Verdict::Deny(format!("审批无效: {reason}")),
            }
        } else if ctx.strict_approval_window {
            Verdict::Deny("严格审批模式：L3 缺少审批上下文，拒绝".to_owned())
        } else {
            Verdict::Allow // 兼容模式：旧调用方无审批上下文
        };
    }

    // 9. L2：需限定范围+有效期+回滚条件（§7）。
    if actual_risk == RiskLevel::L2 {
        if decision.expires_at.is_none() {
            return Verdict::RequireApproval("L2 动作必须设置有效期".to_owned());
        }
        return Verdict::Allow;
    }

    // L0/L1：自动执行。
    Verdict::Allow
}

/// 回滚计划（FR-POL-006/007）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackPlan {
    pub conditions: Vec<String>,
    pub steps: Vec<String>,
    /// 不可安全回滚的动作不得自动执行（FR-POL-007）。
    pub safely_reversible: bool,
}

impl RollbackPlan {
    pub fn validate(&self) -> Result<(), String> {
        if self.safely_reversible && (self.conditions.is_empty() || self.steps.is_empty()) {
            return Err("声明可回滚但缺少条件或步骤".to_owned());
        }
        Ok(())
    }
}

/// 动作执行请求（已通过策略校验的结构化动作）。
#[derive(Debug, Clone)]
pub struct ActionRequest {
    pub decision: AgentDecision,
    pub verdict: Verdict,
    pub rollback: Option<RollbackPlan>,
}

/// 执行前最终门禁（FR-POL-005）：只有 Allow 且回滚计划有效才可执行。
pub fn can_execute(req: &ActionRequest) -> Result<(), String> {
    if req.verdict != Verdict::Allow {
        return Err(format!("未通过策略仲裁: {:?}", req.verdict));
    }
    let risk = risk_of(&req.decision.proposed_action.action_type);
    if risk >= RiskLevel::L2 {
        let plan = req
            .rollback
            .as_ref()
            .ok_or_else(|| "L2+ 动作必须定义回滚计划".to_owned())?;
        plan.validate()?;
        if !plan.safely_reversible && risk >= RiskLevel::L3 {
            return Err("不可安全回滚的 L3+ 动作禁止自动执行".to_owned());
        }
    }
    Ok(())
}

/// 风险分级评估（V1.7，一等公民结构化输出）。
///
/// 图2："内化为策略计算产物"——把风险等级、依据、审批要求、有效期、
/// 最大影响范围与可回滚性作为可消费的结构化结果，而非仅存在于 evaluate 内部。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RiskAssessment {
    pub action: ActionType,
    pub level: RiskLevel,
    /// 定级依据（规则名 + 动作）
    pub basis: Vec<String>,
    pub auto_executable: bool,
    pub requires_approval: bool,
    pub agent_forbidden: bool,
    /// 动作有效期（决策自带，None = 未设置）
    pub expires_at: Option<String>,
    /// 最大影响范围描述（租户/平台）
    pub max_scope: String,
    /// 是否可安全回滚
    pub safely_reversible: bool,
    /// 风险消减措施建议
    pub mitigations: Vec<String>,
}

/// 对动作做风险分级评估（纯函数，不依赖 LLM / IO）。
pub fn assess_risk(action: &ActionType, scope: &str, expires_at: Option<String>) -> RiskAssessment {
    let level = risk_of(action);
    let mut basis = vec![
        format!("action={}", action.as_str()),
        format!("risk_rule={}", level.as_str()),
    ];
    basis.push(format!("scope={scope}"));

    let safely_reversible = match action {
        ActionType::QueryMetric | ActionType::SearchLog | ActionType::GenerateReport => true,
        ActionType::AdjustTaskPriority | ActionType::AdjustRateLimit | ActionType::LowerConcurrency => true,
        ActionType::SuspendTenant => true, // 可恢复
        ActionType::BanAccount | ActionType::ModifyPermission => true, // 可撤销
        ActionType::DeleteData | ActionType::ModifyAuditPolicy | ActionType::KeyOperation => false,
    };

    let mut mitigations = Vec::new();
    if level >= RiskLevel::L2 {
        mitigations.push("限定有效期与最大影响范围".to_owned());
        mitigations.push("记录执行前后状态与审计".to_owned());
    }
    if level >= RiskLevel::L3 {
        mitigations.push("必须人工审批且审批需在有效期内".to_owned());
    }
    if level == RiskLevel::L4 {
        mitigations.push("Agent 禁止自主执行，采用独立人工控制".to_owned());
    }
    if !safely_reversible {
        mitigations.push("不可安全回滚，提高审批等级或禁止自动执行".to_owned());
    }

    RiskAssessment {
        action: action.clone(),
        level,
        basis,
        auto_executable: level.auto_executable(),
        requires_approval: level == RiskLevel::L3 || level == RiskLevel::L4,
        agent_forbidden: level.agent_forbidden(),
        expires_at,
        max_scope: scope.to_owned(),
        safely_reversible,
        mitigations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decision(action: ActionType, risk: RiskLevel) -> AgentDecision {
        AgentDecision {
            task_id: "task_1".to_owned(),
            tenant_id: Some(1),
            agent_type: "log_analyzer".to_owned(),
            finding_type: "abnormal_error_rate".to_owned(),
            risk_level: risk,
            evidence_refs: vec!["trace_1".to_owned()],
            summary: "test".to_owned(),
            proposed_action: ProposedAction {
                action_type: action,
                parameters: serde_json::json!({}),
            },
            policy_version: "v1".to_owned(),
            requires_approval: false,
            expires_at: Some("9999999999".to_owned()),
            confident: true,
        }
    }

    fn ctx() -> ValidationContext {
        ValidationContext {
            agent_id: "agent_1".to_owned(),
            agent_allowed_tools: vec!["search_log".to_owned(), "query_metric".to_owned()],
            requested_tool: "search_log".to_owned(),
            requester_tenant: Some(1),
            target_tenant: Some(1),
            is_platform_scope: false,
            current_policy_version: "v1".to_owned(),
            now_sec: 1000,
            approval_granted: false,
            approval_context: None,
            strict_approval_window: false,
        }
    }

    /// V1.1：默认上下文的 requestedTool 必须与被测动作一致，
    /// 否则会先被"工具/动作一致性"门禁拒绝，测不到目标分支。
    fn ctx_for(action: ActionType) -> ValidationContext {
        let mut c = ctx();
        c.requested_tool = action.as_str().to_owned();
        c.agent_allowed_tools.push(action.as_str().to_owned());
        c
    }

    #[test]
    fn l0_query_auto_allowed() {
        assert_eq!(
            evaluate(&decision(ActionType::SearchLog, RiskLevel::L0), &ctx()),
            Verdict::Allow
        );
    }

    #[test]
    fn untrusted_decision_denied() {
        let mut d = decision(ActionType::SearchLog, RiskLevel::L0);
        d.confident = false;
        assert!(matches!(evaluate(&d, &ctx()), Verdict::Deny(_)));
    }

    #[test]
    fn unauthorized_tool_denied() {
        let mut c = ctx();
        c.requested_tool = "delete_data".to_owned();
        assert!(matches!(
            evaluate(&decision(ActionType::SearchLog, RiskLevel::L0), &c),
            Verdict::Deny(_)
        ));
    }

    #[test]
    fn cross_tenant_denied() {
        let mut c = ctx();
        c.target_tenant = Some(2);
        assert!(matches!(
            evaluate(&decision(ActionType::SearchLog, RiskLevel::L0), &c),
            Verdict::Deny(_)
        ));
    }

    #[test]
    fn policy_version_mismatch_denied() {
        let mut c = ctx();
        c.current_policy_version = "v2".to_owned();
        assert!(matches!(
            evaluate(&decision(ActionType::SearchLog, RiskLevel::L0), &c),
            Verdict::Deny(_)
        ));
    }

    #[test]
    fn tool_action_mismatch_denied() {
        // V1.1：只读工具不能被用来提交高危动作。
        let mut c = ctx();
        c.requested_tool = "search_log".to_owned();
        c.agent_allowed_tools.push("search_log".to_owned());
        let verdict = evaluate(&decision(ActionType::SuspendTenant, RiskLevel::L3), &c);
        assert!(matches!(verdict, Verdict::Deny(ref r) if r.contains("不一致")));
    }

    #[test]
    fn risk_downgrade_denied() {
        // 声明 L0 但实际是 ModifyPermission(L3)，必须拒绝
        assert!(matches!(
            evaluate(
                &decision(ActionType::ModifyPermission, RiskLevel::L0),
                &ctx_for(ActionType::ModifyPermission),
            ),
            Verdict::Deny(_)
        ));
    }

    #[test]
    fn l3_requires_approval() {
        let d = decision(ActionType::SuspendTenant, RiskLevel::L3);
        assert!(matches!(
            evaluate(&d, &ctx_for(ActionType::SuspendTenant)),
            Verdict::RequireApproval(_)
        ));
        let mut c = ctx_for(ActionType::SuspendTenant);
        c.approval_granted = true;
        assert_eq!(evaluate(&d, &c), Verdict::Allow);
    }

    #[test]
    fn l4_always_denied_for_agent() {
        let mut c = ctx_for(ActionType::DeleteData);
        c.approval_granted = true;
        assert!(matches!(
            evaluate(&decision(ActionType::DeleteData, RiskLevel::L4), &c),
            Verdict::Deny(_)
        ));
    }

    #[test]
    fn platform_scope_can_cross_tenant() {
        let d = decision(ActionType::SearchLog, RiskLevel::L0);
        let mut c = ctx();
        c.is_platform_scope = true;
        c.requester_tenant = None;
        c.target_tenant = Some(999);
        assert_eq!(evaluate(&d, &c), Verdict::Allow);
    }

    #[test]
    fn tenant_cannot_read_platform_scope() {
        let mut d = decision(ActionType::SearchLog, RiskLevel::L0);
        d.confident = true;
        let mut c = ctx();
        c.is_platform_scope = false;
        c.requester_tenant = Some(1);
        c.target_tenant = None; // 平台作用域资源
        assert!(matches!(evaluate(&d, &c), Verdict::Deny(_)));
    }

    #[test]
    fn both_none_tenants_allowed_for_non_platform() {
        // 双方都 None 且非平台：当前实现认为相等（None==None），不拒绝。
        // 这是边界语义：无租户上下文的调用只能操作无租户资源。
        let d = decision(ActionType::SearchLog, RiskLevel::L0);
        let mut c = ctx();
        c.requester_tenant = None;
        c.target_tenant = None;
        assert_eq!(evaluate(&d, &c), Verdict::Allow);
    }

    #[test]
    fn cross_tenant_denied_even_for_low_risk() {
        let d = decision(ActionType::SearchLog, RiskLevel::L0);
        let mut c = ctx();
        c.requester_tenant = Some(1);
        c.target_tenant = Some(2);
        assert!(matches!(evaluate(&d, &c), Verdict::Deny(_)));
    }

    #[test]
    fn risk_assessment_is_first_class_output() {
        let a = assess_risk(
            &ActionType::SuspendTenant,
            "tenant:1",
            Some("1893456000".to_owned()),
        );
        assert_eq!(a.level, RiskLevel::L3);
        assert!(a.requires_approval);
        assert!(!a.auto_executable);
        assert!(a.safely_reversible);
        assert!(a.basis.iter().any(|b| b.contains("risk_rule")));
        assert!(a.mitigations.iter().any(|m| m.contains("人工审批")));
    }

    #[test]
    fn risk_assessment_l4_forbidden() {
        let a = assess_risk(&ActionType::DeleteData, "tenant:1", None);
        assert_eq!(a.level, RiskLevel::L4);
        assert!(a.agent_forbidden);
        assert!(!a.safely_reversible);
        assert!(a.mitigations.iter().any(|m| m.contains("禁止自主执行")));
    }

    #[test]
    fn risk_assessment_l0_auto() {
        let a = assess_risk(&ActionType::SearchLog, "tenant:1", None);
        assert!(a.auto_executable);
        assert!(!a.requires_approval);
        assert!(a.mitigations.is_empty());
    }

    #[test]
    fn approval_timeout_denied() {
        // L3 审批已超时 → Deny（图1：审批超时放行是反模式）
        let mut d = decision(ActionType::SuspendTenant, RiskLevel::L3);
        d.confident = true;
        let mut c = ctx();
        c.approval_granted = true;
        c.approval_context = Some(ApprovalContext::new("hr_admin", 1000, Some(60)));
        c.now_sec = 1100; // 超时 100s > 60s
        c.requested_tool = "suspend_tenant".to_owned();
        c.agent_allowed_tools = vec!["suspend_tenant".to_owned()];
        assert!(matches!(evaluate(&d, &c), Verdict::Deny(_)));
    }

    #[test]
    fn approval_within_window_allowed() {
        let mut d = decision(ActionType::SuspendTenant, RiskLevel::L3);
        d.confident = true;
        let mut c = ctx();
        c.approval_granted = true;
        c.approval_context = Some(ApprovalContext::new("hr_admin", 1000, Some(60)));
        c.now_sec = 1030; // 窗口内
        c.requested_tool = "suspend_tenant".to_owned();
        c.agent_allowed_tools = vec!["suspend_tenant".to_owned()];
        assert_eq!(evaluate(&d, &c), Verdict::Allow);
    }

    #[test]
    fn strict_mode_missing_approval_context_denied() {
        let mut d = decision(ActionType::SuspendTenant, RiskLevel::L3);
        d.confident = true;
        let mut c = ctx();
        c.approval_granted = true;
        c.approval_context = None;
        c.strict_approval_window = true;
        c.requested_tool = "suspend_tenant".to_owned();
        c.agent_allowed_tools = vec!["suspend_tenant".to_owned()];
        assert!(matches!(evaluate(&d, &c), Verdict::Deny(_)));
    }

    #[test]
    fn approval_without_ttl_denied() {
        let ac = ApprovalContext::new("hr", 1000, None);
        assert!(ac.is_valid_at(1001).is_err());
    }

    #[test]
    fn l2_requires_expiry() {
        let mut d = decision(ActionType::AdjustRateLimit, RiskLevel::L2);
        d.expires_at = None;
        assert!(matches!(
            evaluate(&d, &ctx_for(ActionType::AdjustRateLimit)),
            Verdict::RequireApproval(_)
        ));
    }

    #[test]
    fn expired_decision_denied() {
        let mut d = decision(ActionType::GenerateReport, RiskLevel::L0);
        d.expires_at = Some("500".to_owned());
        assert!(matches!(
            evaluate(&d, &ctx_for(ActionType::GenerateReport)),
            Verdict::Deny(_)
        ));
    }

    #[test]
    fn execution_gate_requires_rollback_for_l2() {
        let d = decision(ActionType::AdjustRateLimit, RiskLevel::L2);
        let req = ActionRequest {
            decision: d,
            verdict: Verdict::Allow,
            rollback: None,
        };
        assert!(can_execute(&req).is_err());

        let plan = RollbackPlan {
            conditions: vec!["error_rate>5%".to_owned()],
            steps: vec!["restore_prev_limit".to_owned()],
            safely_reversible: true,
        };
        let req2 = ActionRequest {
            decision: decision(ActionType::AdjustRateLimit, RiskLevel::L2),
            verdict: Verdict::Allow,
            rollback: Some(plan),
        };
        assert!(can_execute(&req2).is_ok());
    }

    #[test]
    fn non_allow_verdict_cannot_execute() {
        let req = ActionRequest {
            decision: decision(ActionType::SearchLog, RiskLevel::L0),
            verdict: Verdict::RequireApproval("x".to_owned()),
            rollback: None,
        };
        assert!(can_execute(&req).is_err());
    }

    #[test]
    fn l4_risk_mapping_is_correct() {
        assert_eq!(risk_of(&ActionType::QueryMetric), RiskLevel::L0);
        assert_eq!(risk_of(&ActionType::AdjustTaskPriority), RiskLevel::L1);
        assert_eq!(risk_of(&ActionType::LowerConcurrency), RiskLevel::L2);
        assert_eq!(risk_of(&ActionType::BanAccount), RiskLevel::L3);
        assert_eq!(risk_of(&ActionType::KeyOperation), RiskLevel::L4);
    }
}
