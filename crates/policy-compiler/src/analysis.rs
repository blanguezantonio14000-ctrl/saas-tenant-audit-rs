//! 策略静态分析（V1.5，对标 AWS Greenlight 自动推理子集）。
//!
//! 边界声明：Greenlight 用 Lean 做形式化证明（证明策略对所有可能动作成立），
//! 本模块是**确定性静态分析**，检查冲突/过宽/遮蔽/不可达/过期/风险矛盾，
//! 不宣称形式化证明能力。目标是"发现明显错误"，不是"证明绝对正确"。
//!
//! 所有检测为纯函数，零依赖、可验证、可复现。

use serde::Serialize;

use super::{AgentScope, Condition, Effect, PolicyRule, TenantScope};
use policy_engine::RiskLevel;

/// 问题严重度。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warning,
    Error,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Warning => "WARNING",
            Severity::Error => "ERROR",
        }
    }
}

/// 问题类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    /// 同主体+动作相反 effect
    DirectConflict,
    /// 全放行通配（agent=any + action=None + Allow）
    OverlyBroad,
    /// 宽泛规则遮蔽精确规则
    Shadowing,
    /// 被更宽规则吞没、永不生效
    Unreachable,
    /// 已过期
    Expired,
    /// L4 动作配 Allow（违反安全铁律）
    RiskContradiction,
}

impl FindingKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            FindingKind::DirectConflict => "direct_conflict",
            FindingKind::OverlyBroad => "overly_broad",
            FindingKind::Shadowing => "shadowing",
            FindingKind::Unreachable => "unreachable",
            FindingKind::Expired => "expired",
            FindingKind::RiskContradiction => "risk_contradiction",
        }
    }
}

/// 分析发现。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyFinding {
    pub kind: FindingKind,
    pub severity: Severity,
    pub rule_id: String,
    pub related_rule_id: Option<String>,
    pub message: String,
    pub suggestion: String,
}

/// 分析结果汇总。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalysisReport {
    pub findings: Vec<PolicyFinding>,
    pub rules_checked: usize,
    pub error_count: usize,
    pub warning_count: usize,
}

impl AnalysisReport {
    pub fn has_errors(&self) -> bool {
        self.error_count > 0
    }
}

/// 判断规则 A 是否比规则 B 更宽泛（用于遮蔽/不可达检测）。
fn is_broader(a: &PolicyRule, b: &PolicyRule) -> bool {
    // AgentScope::Any 最宽泛；否则只有同主体才算"不比对方窄"。
    let agent_broader = matches!(a.agent, AgentScope::Any) || a.agent == b.agent;
    let action_broader = a.action.is_none() || a.action == b.action;
    let tenant_broader = matches!(a.tenants, TenantScope::Any) || a.tenants == b.tenants;
    agent_broader
        && action_broader
        && tenant_broader
        && !(a.agent == b.agent && a.action == b.action && a.tenants == b.tenants)
}

/// 规则是否针对 L4 动作。
fn is_l4(rule: &PolicyRule) -> bool {
    rule.action
        .as_ref()
        .map(|a| policy_engine::risk_of(a) == RiskLevel::L4)
        .unwrap_or(false)
}

/// 检查 expires_at 是否已过期（支持 Unix 秒与 RFC3339）。
fn is_expired(rule: &PolicyRule, now_sec: i64) -> bool {
    match &rule.expires_at {
        None => false,
        Some(s) => {
            if let Ok(v) = s.parse::<i64>() {
                now_sec >= v
            } else if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(s) {
                now_sec >= dt.timestamp()
            } else {
                false // 格式非法由 validate_policy 处理
            }
        }
    }
}

/// 对策略集做静态分析（纯函数，可复现）。
pub fn analyze_policy_set(rules: &[PolicyRule], now_sec: i64) -> AnalysisReport {
    let mut findings = Vec::new();

    for (i, rule) in rules.iter().enumerate() {
        // 1) 过宽通配
        if rule.effect == Effect::Allow
            && matches!(rule.agent, AgentScope::Any)
            && rule.action.is_none()
            && matches!(rule.tenants, TenantScope::Any)
        {
            findings.push(PolicyFinding {
                kind: FindingKind::OverlyBroad,
                severity: Severity::Error,
                rule_id: rule.rule_id.clone(),
                related_rule_id: None,
                message: "通配 Allow 规则对所有 Agent/动作/租户放行".to_owned(),
                suggestion: "限定 agent、action 或 tenants，避免全放行".to_owned(),
            });
        }

        // 2) 风险矛盾：L4 动作配 Allow
        if rule.effect == Effect::Allow && is_l4(rule) {
            findings.push(PolicyFinding {
                kind: FindingKind::RiskContradiction,
                severity: Severity::Error,
                rule_id: rule.rule_id.clone(),
                related_rule_id: None,
                message: "L4 动作（删数据/改审计策略/密钥）配置 Allow，违反安全铁律".to_owned(),
                suggestion: "改为 Deny，L4 必须独立人工控制".to_owned(),
            });
        }

        // 3) 过期规则
        if is_expired(rule, now_sec) {
            findings.push(PolicyFinding {
                kind: FindingKind::Expired,
                severity: Severity::Warning,
                rule_id: rule.rule_id.clone(),
                related_rule_id: None,
                message: "规则已过期".to_owned(),
                suggestion: "更新 expires_at 或删除该规则".to_owned(),
            });
        }

        // 4) 条件矛盾：L3+ 动作声明 reversible_only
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
            findings.push(PolicyFinding {
                kind: FindingKind::RiskContradiction,
                severity: Severity::Error,
                rule_id: rule.rule_id.clone(),
                related_rule_id: None,
                message: "L3+ 动作声明 reversible_only，与实际风险矛盾".to_owned(),
                suggestion: "移除 reversible_only 或降低动作风险等级".to_owned(),
            });
        }

        // 5) 与其他规则的冲突/遮蔽/不可达
        for (j, other) in rules.iter().enumerate() {
            if i == j {
                continue;
            }
            let same_scope =
                rule.agent == other.agent && rule.action == other.action && rule.tenants == other.tenants;
            if same_scope && rule.effect != other.effect {
                if i < j {
                    findings.push(PolicyFinding {
                        kind: FindingKind::DirectConflict,
                        severity: Severity::Error,
                        rule_id: rule.rule_id.clone(),
                        related_rule_id: Some(other.rule_id.clone()),
                        message: format!("与 {} 对同一主体/动作给出相反 effect", other.rule_id),
                        suggestion: "人工消歧：删除其中一条或缩小范围".to_owned(),
                    });
                }
            } else if j < i && is_broader(other, rule) && other.effect == rule.effect {
                findings.push(PolicyFinding {
                    kind: FindingKind::Unreachable,
                    severity: Severity::Warning,
                    rule_id: rule.rule_id.clone(),
                    related_rule_id: Some(other.rule_id.clone()),
                    message: format!("被更宽的同 effect 规则 {} 遮蔽，永不生效", other.rule_id),
                    suggestion: "将精确规则前移，或删除冗余规则".to_owned(),
                });
            } else if j < i && is_broader(other, rule) && other.effect != rule.effect {
                findings.push(PolicyFinding {
                    kind: FindingKind::Shadowing,
                    severity: Severity::Warning,
                    rule_id: rule.rule_id.clone(),
                    related_rule_id: Some(other.rule_id.clone()),
                    message: format!("前置的相反 effect 规则 {} 会遮蔽本规则", other.rule_id),
                    suggestion: "将本规则前移，或用条件区分两者".to_owned(),
                });
            }
        }
    }

    let error_count = findings.iter().filter(|f| f.severity == Severity::Error).count();
    let warning_count = findings
        .iter()
        .filter(|f| f.severity == Severity::Warning)
        .count();
    AnalysisReport {
        findings,
        rules_checked: rules.len(),
        error_count,
        warning_count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use policy_engine::ActionType;

    fn rule(id: &str, effect: Effect, agent: AgentScope, action: Option<ActionType>) -> PolicyRule {
        PolicyRule {
            rule_id: id.to_owned(),
            effect,
            agent,
            action,
            tenants: TenantScope::Any,
            conditions: vec![],
            expires_at: None,
            version: "v1".to_owned(),
        }
    }

    #[test]
    fn detects_overly_broad() {
        let r = rule("r1", Effect::Allow, AgentScope::Any, None);
        let report = analyze_policy_set(&[r], 1000);
        assert!(report.findings.iter().any(|f| f.kind == FindingKind::OverlyBroad));
        assert!(report.has_errors());
    }

    #[test]
    fn detects_direct_conflict() {
        let a = rule(
            "a",
            Effect::Allow,
            AgentScope::Security,
            Some(ActionType::DeleteData),
        );
        let b = rule(
            "b",
            Effect::Deny,
            AgentScope::Security,
            Some(ActionType::DeleteData),
        );
        let report = analyze_policy_set(&[a, b], 1000);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.kind == FindingKind::DirectConflict)
        );
    }

    #[test]
    fn detects_l4_allow() {
        let r = rule(
            "r1",
            Effect::Allow,
            AgentScope::Security,
            Some(ActionType::KeyOperation),
        );
        let report = analyze_policy_set(&[r], 1000);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.kind == FindingKind::RiskContradiction)
        );
    }

    #[test]
    fn detects_expired() {
        let mut r = rule(
            "r1",
            Effect::Deny,
            AgentScope::Security,
            Some(ActionType::DeleteData),
        );
        r.expires_at = Some("500".to_owned());
        let report = analyze_policy_set(&[r], 1000);
        assert!(report.findings.iter().any(|f| f.kind == FindingKind::Expired));
    }

    #[test]
    fn detects_shadowing() {
        // 宽泛 Deny 在前，精确 Allow 在后 → 遮蔽
        let broad = rule("broad", Effect::Deny, AgentScope::Any, None);
        let narrow = rule(
            "narrow",
            Effect::Allow,
            AgentScope::Security,
            Some(ActionType::SearchLog),
        );
        let report = analyze_policy_set(&[broad, narrow], 1000);
        assert!(report.findings.iter().any(|f| f.kind == FindingKind::Shadowing));
    }

    #[test]
    fn detects_unreachable() {
        // 宽泛 Allow 在前，同 effect 精确规则在后 → 不可达
        let broad = rule("broad", Effect::Allow, AgentScope::Any, None);
        let narrow = rule(
            "narrow",
            Effect::Allow,
            AgentScope::Security,
            Some(ActionType::SearchLog),
        );
        let report = analyze_policy_set(&[broad, narrow], 1000);
        assert!(report.findings.iter().any(|f| f.kind == FindingKind::Unreachable));
    }

    #[test]
    fn clean_policy_no_findings() {
        let r = rule(
            "r1",
            Effect::Deny,
            AgentScope::Security,
            Some(ActionType::DeleteData),
        );
        let report = analyze_policy_set(&[r], 1000);
        assert!(report.findings.is_empty(), "{:?}", report.findings);
        assert_eq!(report.rules_checked, 1);
    }
}
