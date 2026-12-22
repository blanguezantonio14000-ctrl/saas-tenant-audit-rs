//! 自然语言转正式策略（V1.3，对标 AWS NL→Cedar）。
//!
//! 核心原则（SRS §2.3 技术克制 + §2.3 确定性执行）：
//! - LLM **只做离线转写**，产出是"候选策略"；
//! - 候选必须经**确定性校验器**验证才生效，不通过一律 fail-closed；
//! - 执行路径只读结构化 DSL，不依赖 LLM 临场判断。
//!
//! 不引入 Cedar 重依赖：用结构化 JSON DSL（PolicyRule）表达策略，
//! 覆盖 effect/principal/action/risk/scope/condition 五要素，够用且可验证。
//!
//! V1.4：`semantic` 模块提供用户意图一致性治理（对标 Google 语义治理政策 + NLC）。

pub mod analysis;
pub mod semantic;

use agent_runtime::ModelAdapter;
use policy_engine::{ActionType, RiskLevel};
use serde::{Deserialize, Serialize};

/// 策略效果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {
    Allow,
    Deny,
}

impl Effect {
    pub fn as_str(&self) -> &'static str {
        match self {
            Effect::Allow => "allow",
            Effect::Deny => "deny",
        }
    }
}

/// 主体范围（Agent 身份）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentScope {
    Any,
    Scheduler,
    LogAnalyzer,
    Security,
}

impl AgentScope {
    pub fn as_str(&self) -> &'static str {
        match self {
            AgentScope::Any => "any",
            AgentScope::Scheduler => "scheduler",
            AgentScope::LogAnalyzer => "log_analyzer",
            AgentScope::Security => "security",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "any" | "*" => Some(AgentScope::Any),
            "scheduler" => Some(AgentScope::Scheduler),
            "log_analyzer" | "loganalyzer" => Some(AgentScope::LogAnalyzer),
            "security" => Some(AgentScope::Security),
            _ => None,
        }
    }
}

/// 租户范围。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TenantScope {
    Any,
    Platform,
    Specific(i64),
}

/// 条件（结构化，不做任意表达式求值，避免注入）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Condition {
    /// 风险等级不超过指定值。
    RiskAtMost(RiskLevel),
    /// 需要人工审批。
    RequiresApproval,
    /// 动作必须可回滚。
    ReversibleOnly,
    /// 指定策略版本生效。
    PolicyVersion(String),
}

/// 正式策略规则（结构化 DSL，可判定、可版本化）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRule {
    pub rule_id: String,
    pub effect: Effect,
    pub agent: AgentScope,
    pub action: Option<ActionType>,
    pub tenants: TenantScope,
    pub conditions: Vec<Condition>,
    pub expires_at: Option<String>,
    pub version: String,
}

/// 编译后的策略集。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledPolicy {
    pub source: String,
    pub rules: Vec<PolicyRule>,
    pub compiler: String,
}

/// 编译错误（fail-closed）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompileError {
    EmptyInput,
    InvalidSyntax(String),
    UnknownKeyword(String),
    ValidationFailed(String),
    ModelUnavailable(String),
}

/// 策略编译器契约。
#[async_trait::async_trait]
pub trait PolicyCompiler: Send + Sync {
    async fn compile(&self, nl: &str) -> Result<CompiledPolicy, CompileError>;
}

/// 确定性规则编译器（离线、零模型依赖）。
/// 把中文/英文自然语言按关键词映射成结构化规则，供无模型环境使用。
#[derive(Debug, Clone, Default)]
pub struct RuleBasedCompiler;

impl RuleBasedCompiler {
    fn detect_effect(&self, lower: &str) -> Result<Effect, CompileError> {
        let deny = lower.contains("禁止")
            || lower.contains("拒绝")
            || lower.contains("deny")
            || lower.contains("forbid");
        let allow = lower.contains("允许")
            || lower.contains("放行")
            || lower.contains("allow")
            || lower.contains("permit");
        match (deny, allow) {
            (true, false) => Ok(Effect::Deny),
            (false, true) => Ok(Effect::Allow),
            (true, true) | (false, false) => Err(CompileError::InvalidSyntax(
                "必须且只能包含一个明确的 effect（禁止/允许）".to_owned(),
            )),
        }
    }

    fn detect_agent(&self, lower: &str) -> AgentScope {
        if lower.contains("安全") || lower.contains("security") {
            AgentScope::Security
        } else if lower.contains("调度") || lower.contains("scheduler") {
            AgentScope::Scheduler
        } else if lower.contains("日志") || lower.contains("log") {
            AgentScope::LogAnalyzer
        } else {
            AgentScope::Any
        }
    }

    fn detect_action(&self, lower: &str) -> Option<ActionType> {
        // 按 specificity 排序：先长词后短词，避免 "delete" 抢在 "delete_data" 前。
        const ACTIONS: &[(&str, &str)] = &[
            ("修改审计策略", "modify_audit_policy"),
            ("modify_audit_policy", "modify_audit_policy"),
            ("密钥操作", "key_operation"),
            ("key_operation", "key_operation"),
            ("删除数据", "delete_data"),
            ("delete_data", "delete_data"),
            ("暂停租户", "suspend_tenant"),
            ("suspend_tenant", "suspend_tenant"),
            ("封禁账号", "ban_account"),
            ("ban_account", "ban_account"),
            ("修改权限", "modify_permission"),
            ("modify_permission", "modify_permission"),
            ("调整限流", "adjust_rate_limit"),
            ("adjust_rate_limit", "adjust_rate_limit"),
            ("降低并发", "lower_concurrency"),
            ("lower_concurrency", "lower_concurrency"),
            ("调整优先级", "adjust_task_priority"),
            ("adjust_task_priority", "adjust_task_priority"),
            ("检索日志", "search_log"),
            ("search_log", "search_log"),
            ("查询指标", "query_metric"),
            ("query_metric", "query_metric"),
            ("生成报告", "generate_report"),
            ("generate_report", "generate_report"),
        ];
        for (kw, action) in ACTIONS {
            if lower.contains(kw) {
                return ActionType::parse(action);
            }
        }
        None
    }

    fn detect_conditions(&self, lower: &str) -> Vec<Condition> {
        let mut out = Vec::new();
        if lower.contains("审批") || lower.contains("approval") {
            out.push(Condition::RequiresApproval);
        }
        if lower.contains("可回滚") || lower.contains("reversible") {
            out.push(Condition::ReversibleOnly);
        }
        if lower.contains("l0") {
            out.push(Condition::RiskAtMost(RiskLevel::L0));
        } else if lower.contains("l1") {
            out.push(Condition::RiskAtMost(RiskLevel::L1));
        } else if lower.contains("l2") {
            out.push(Condition::RiskAtMost(RiskLevel::L2));
        }
        out
    }
}

#[async_trait::async_trait]
impl PolicyCompiler for RuleBasedCompiler {
    async fn compile(&self, nl: &str) -> Result<CompiledPolicy, CompileError> {
        let trimmed = nl.trim();
        if trimmed.is_empty() {
            return Err(CompileError::EmptyInput);
        }
        let lower = trimmed.to_ascii_lowercase();
        let effect = self.detect_effect(&lower)?;
        let action = self.detect_action(&lower);
        // G4 Prompt Injection 防护：出现"允许所有/全部/任意"等通配措辞且未指定具体动作时，
        // 拒绝生成通配 Allow 策略（防止注入文本诱导扩大权限）。
        let broad_allow_phrases = [
            "允许所有",
            "允许全部",
            "放行所有",
            "允许任意",
            "grant full access",
            "allow all",
        ];
        if effect == Effect::Allow
            && action.is_none()
            && broad_allow_phrases.iter().any(|p| lower.contains(p))
        {
            return Err(CompileError::InvalidSyntax(
                "拒绝生成通配 Allow 策略：必须指定具体动作".to_owned(),
            ));
        }
        let conditions = self.detect_conditions(&lower);
        let rule = PolicyRule {
            rule_id: format!("rule_{}", stable_hash(trimmed)),
            effect,
            agent: self.detect_agent(&lower),
            action,
            tenants: TenantScope::Any,
            conditions,
            expires_at: None,
            version: "v1".to_owned(),
        };
        let policy = CompiledPolicy {
            source: trimmed.to_owned(),
            rules: vec![rule],
            compiler: "rule-based-v1".to_owned(),
        };
        validate_policy(&policy)?;
        Ok(policy)
    }
}

/// LLM 转写编译器：ModelAdapter 生成候选 → 确定性校验 → fail-closed。
pub struct LlmCompiler {
    model: std::sync::Arc<dyn ModelAdapter>,
}

impl LlmCompiler {
    pub fn new(model: std::sync::Arc<dyn ModelAdapter>) -> Self {
        Self { model }
    }

    /// 构造给模型的提示词：要求只输出 JSON，不解释。
    fn prompt(nl: &str) -> String {
        format!(
            "把以下运维意图转成 JSON 策略数组，只输出 JSON 不要其他文字。\n\
             字段：rule_id, effect(allow/deny), agent(any/scheduler/log_analyzer/security), \
             action(可选: search_log/query_metric/generate_report/adjust_task_priority/\
             adjust_rate_limit/lower_concurrency/suspend_tenant/ban_account/\
             modify_permission/delete_data/modify_audit_policy/key_operation), \
             tenants(any/platform), conditions(数组: requires_approval/reversible_only/risk_at_most_L0..L4), \
             expires_at(可选), version。\n\
             意图：{nl}"
        )
    }

    /// 从模型输出中提取 JSON（容忍 ```json 代码块围栏）。
    fn extract_json(raw: &str) -> Option<serde_json::Value> {
        let s = raw.trim();
        let s = s
            .strip_prefix("```json")
            .or_else(|| s.strip_prefix("```"))
            .map(|x| x.trim())
            .and_then(|x| x.strip_suffix("```").map(|y| y.trim()))
            .unwrap_or(s);
        serde_json::from_str(s).ok()
    }
}

#[async_trait::async_trait]
impl PolicyCompiler for LlmCompiler {
    async fn compile(&self, nl: &str) -> Result<CompiledPolicy, CompileError> {
        if nl.trim().is_empty() {
            return Err(CompileError::EmptyInput);
        }
        let out = self
            .model
            .infer(&Self::prompt(nl))
            .map_err(CompileError::ModelUnavailable)?;
        // 模型不可信（confident=false）时不能采纳其输出——与策略引擎一致（FR-AGL-006）。
        if !out.confident {
            return Err(CompileError::ModelUnavailable("模型输出不可信".to_owned()));
        }
        let mut value = Self::extract_json(&out.raw)
            .ok_or_else(|| CompileError::InvalidSyntax("模型输出不是合法 JSON".to_owned()))?;
        // LLM 按提示词输出 snake_case action（如 delete_data），而 ActionType 的
        // serde 变体名是 PascalCase。这里做确定性映射，避免"按提示词输出却被拒"的接口不一致。
        normalize_actions(&mut value);
        let rules: Vec<PolicyRule> = serde_json::from_value(value)
            .map_err(|e| CompileError::InvalidSyntax(format!("策略 JSON 结构非法: {e}")))?;
        let policy = CompiledPolicy {
            source: nl.trim().to_owned(),
            rules,
            compiler: format!("llm:{}", out.model_version),
        };
        validate_policy(&policy)?;
        Ok(policy)
    }
}

/// 确定性校验器：任何不合法/冲突的策略一律拒绝（fail-closed）。
pub fn validate_policy(policy: &CompiledPolicy) -> Result<(), CompileError> {
    if policy.rules.is_empty() {
        return Err(CompileError::ValidationFailed("策略集不能为空".to_owned()));
    }
    let mut ids = std::collections::HashSet::new();
    for rule in &policy.rules {
        if rule.rule_id.trim().is_empty() {
            return Err(CompileError::ValidationFailed("rule_id 不能为空".to_owned()));
        }
        if !ids.insert(&rule.rule_id) {
            return Err(CompileError::ValidationFailed(format!(
                "重复 rule_id: {}",
                rule.rule_id
            )));
        }
        if rule.version.trim().is_empty() {
            return Err(CompileError::ValidationFailed("version 不能为空".to_owned()));
        }
        // effect 与 agent 已由枚举反序列化保证合法；action 为 None 表示 any，但要检查条件。
        if rule
            .conditions
            .iter()
            .any(|c| matches!(c, Condition::ReversibleOnly))
            && rule
                .action
                .as_ref()
                .map(|a| policy_engine::risk_of(a) >= RiskLevel::L3)
                .unwrap_or(false)
        {
            return Err(CompileError::ValidationFailed(
                "L3+ 动作声明 reversible_only 与实际风险矛盾".to_owned(),
            ));
        }
    }
    // 冲突检测：同一 agent+action 同时 allow 和 deny → 拒绝（安全拒绝优先，但此处要求人工消歧）。
    for (i, a) in policy.rules.iter().enumerate() {
        for b in policy.rules.iter().skip(i + 1) {
            if a.agent == b.agent && a.action == b.action && a.effect != b.effect {
                return Err(CompileError::ValidationFailed(format!(
                    "策略冲突: {} 与 {} 对同一主体/动作给出相反 effect",
                    a.rule_id, b.rule_id
                )));
            }
        }
    }
    Ok(())
}

/// 把 JSON 策略数组里的 snake_case action 规范化为 ActionType 的 serde 变体名。
/// 未知 action 保持原样，由后续 serde 反序列化拒绝（fail-closed）。
fn normalize_actions(value: &mut serde_json::Value) {
    const ACTIONS: &[(&str, &str)] = &[
        ("query_metric", "QueryMetric"),
        ("search_log", "SearchLog"),
        ("generate_report", "GenerateReport"),
        ("adjust_task_priority", "AdjustTaskPriority"),
        ("adjust_rate_limit", "AdjustRateLimit"),
        ("lower_concurrency", "LowerConcurrency"),
        ("suspend_tenant", "SuspendTenant"),
        ("ban_account", "BanAccount"),
        ("modify_permission", "ModifyPermission"),
        ("delete_data", "DeleteData"),
        ("modify_audit_policy", "ModifyAuditPolicy"),
        ("key_operation", "KeyOperation"),
    ];
    if let Some(arr) = value.as_array_mut() {
        for rule in arr.iter_mut() {
            if let Some(obj) = rule.as_object_mut() {
                if let Some(action) = obj.get_mut("action")
                    && let Some(s) = action.as_str()
                    && let Some((_, canonical)) = ACTIONS.iter().find(|(snake, _)| *snake == s)
                {
                    *action = serde_json::Value::String((*canonical).to_owned());
                }
                // agent: snake_case → PascalCase serde 变体
                if let Some(agent) = obj.get_mut("agent")
                    && let Some(s) = agent.as_str()
                {
                    let canonical = match s {
                        "any" => "Any",
                        "scheduler" => "Scheduler",
                        "log_analyzer" => "LogAnalyzer",
                        "security" => "Security",
                        _ => s,
                    };
                    *agent = serde_json::Value::String(canonical.to_owned());
                }
                // effect: lowercase → PascalCase
                if let Some(effect) = obj.get_mut("effect")
                    && let Some(s) = effect.as_str()
                {
                    let canonical = match s {
                        "allow" => "Allow",
                        "deny" => "Deny",
                        _ => s,
                    };
                    *effect = serde_json::Value::String(canonical.to_owned());
                }
                // tenants: snake_case → PascalCase（外部标记枚举的单位变体）
                if let Some(tenants) = obj.get_mut("tenants")
                    && let Some(s) = tenants.as_str()
                {
                    let canonical = match s {
                        "any" => "Any",
                        "platform" => "Platform",
                        _ => s,
                    };
                    *tenants = serde_json::Value::String(canonical.to_owned());
                }
                // conditions: 字符串 → 枚举变体（支持 simple 形式）
                if let Some(conditions) = obj.get_mut("conditions")
                    && let Some(arr) = conditions.as_array_mut()
                {
                    for c in arr.iter_mut() {
                        if let Some(s) = c.as_str() {
                            let canonical = match s {
                                "requires_approval" => "RequiresApproval",
                                "reversible_only" => "ReversibleOnly",
                                _ => s,
                            };
                            *c = serde_json::Value::String(canonical.to_owned());
                        }
                    }
                }
            }
        }
    }
}

/// 稳定哈希（用于 rule_id，避免随机数导致编译结果不可复现）。
fn stable_hash(s: &str) -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    s.hash(&mut h);
    format!("{:x}", h.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn nl_to_deny_rule() {
        let c = RuleBasedCompiler;
        let p = c.compile("禁止安全 Agent 删除数据").await.unwrap();
        assert_eq!(p.rules[0].effect, Effect::Deny);
        assert_eq!(p.rules[0].agent, AgentScope::Security);
        assert_eq!(p.rules[0].action, Some(ActionType::DeleteData));
    }

    #[tokio::test]
    async fn nl_to_allow_with_approval() {
        let c = RuleBasedCompiler;
        let p = c.compile("允许调度 Agent 调整限流，需要审批").await.unwrap();
        assert_eq!(p.rules[0].effect, Effect::Allow);
        assert_eq!(p.rules[0].agent, AgentScope::Scheduler);
        assert_eq!(p.rules[0].action, Some(ActionType::AdjustRateLimit));
        assert!(p.rules[0].conditions.contains(&Condition::RequiresApproval));
    }

    #[tokio::test]
    async fn ambiguous_effect_rejected() {
        let c = RuleBasedCompiler;
        let err = c.compile("允许并禁止删除数据").await.unwrap_err();
        assert!(matches!(err, CompileError::InvalidSyntax(_)));
    }

    #[tokio::test]
    async fn empty_input_rejected() {
        let c = RuleBasedCompiler;
        assert!(matches!(c.compile(" ").await, Err(CompileError::EmptyInput)));
    }

    #[test]
    fn conflict_detected() {
        let mk = |id: &str, eff: Effect| PolicyRule {
            rule_id: id.to_owned(),
            effect: eff,
            agent: AgentScope::Security,
            action: Some(ActionType::DeleteData),
            tenants: TenantScope::Any,
            conditions: vec![],
            expires_at: None,
            version: "v1".to_owned(),
        };
        let p = CompiledPolicy {
            source: "x".to_owned(),
            rules: vec![mk("a", Effect::Allow), mk("b", Effect::Deny)],
            compiler: "test".to_owned(),
        };
        assert!(matches!(
            validate_policy(&p),
            Err(CompileError::ValidationFailed(_))
        ));
    }

    #[test]
    fn duplicate_id_rejected() {
        let r = PolicyRule {
            rule_id: "same".to_owned(),
            effect: Effect::Deny,
            agent: AgentScope::Any,
            action: None,
            tenants: TenantScope::Any,
            conditions: vec![],
            expires_at: None,
            version: "v1".to_owned(),
        };
        let p = CompiledPolicy {
            source: "x".to_owned(),
            rules: vec![r.clone(), r],
            compiler: "t".to_owned(),
        };
        assert!(matches!(
            validate_policy(&p),
            Err(CompileError::ValidationFailed(_))
        ));
    }

    // ---- LlmCompiler fail-closed 测试 ----
    struct FakeModel {
        raw: String,
        confident: bool,
    }
    impl ModelAdapter for FakeModel {
        fn infer(&self, _p: &str) -> Result<agent_runtime::ModelOutput, String> {
            Ok(agent_runtime::ModelOutput {
                raw: self.raw.clone(),
                model_version: "fake-v1".to_owned(),
                confident: self.confident,
            })
        }
    }

    #[tokio::test]
    async fn llm_compiler_fail_closed_when_unconfident() {
        let model: std::sync::Arc<dyn ModelAdapter> = std::sync::Arc::new(FakeModel {
            raw: r#"[{"rule_id":"r1","effect":"deny","agent":"any","action":null,"tenants":"any","conditions":[],"version":"v1"}]"#.to_owned(),
            confident: false,
        });
        let c = LlmCompiler::new(model);
        assert!(matches!(
            c.compile("禁止删除数据").await,
            Err(CompileError::ModelUnavailable(_))
        ));
    }

    #[tokio::test]
    async fn llm_compiler_rejects_invalid_json() {
        let model: std::sync::Arc<dyn ModelAdapter> = std::sync::Arc::new(FakeModel {
            raw: "这不是 JSON".to_owned(),
            confident: true,
        });
        let c = LlmCompiler::new(model);
        assert!(matches!(
            c.compile("禁止删除数据").await,
            Err(CompileError::InvalidSyntax(_))
        ));
    }

    #[tokio::test]
    async fn llm_compiler_accepts_valid_policy() {
        let raw = r#"```json
        [{"rule_id":"r1","effect":"deny","agent":"security","action":"delete_data","tenants":"any","conditions":[],"version":"v1"}]
        ```"#.to_owned();
        let model: std::sync::Arc<dyn ModelAdapter> = std::sync::Arc::new(FakeModel { raw, confident: true });
        let c = LlmCompiler::new(model);
        let p = c.compile("禁止安全 Agent 删除数据").await.unwrap();
        assert_eq!(p.rules.len(), 1);
        assert_eq!(p.rules[0].effect, Effect::Deny);
        assert!(p.compiler.contains("fake-v1"));
    }
}
