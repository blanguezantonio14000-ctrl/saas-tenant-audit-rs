//! 权限治理分析（对标 AWS IAM Access Analyzer / 过度授权分析）。
//!
//! 纯函数静态分析，不依赖运行时流量：输入策略集 + 权限字典，输出分级 finding
//! 与汇总评分。findings 是「候选风险」而非确证漏洞，需人工确认（见 ADR-GOV-001 §2.2）。
//!
//! 不做：基于实际调用日志的「未使用权限」精确判定（需长期遥测，超出底座范围）。

use crate::abac::{AbacPolicy, Effect, wildcard_match};
use serde::{Deserialize, Serialize};

/// 风险等级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

/// Finding 类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FindingKind {
    WildcardAction,
    WildcardResource,
    PrincipalAny,
    UnknownPermission,
    ConditionlessSensitive,
    RedundantDeny,
    ConflictPair,
}

/// 一条治理发现。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub kind: FindingKind,
    pub severity: Severity,
    pub policy_id: String,
    /// 相关 action（通用发现可为空串）。
    pub action: String,
    pub detail: String,
    pub recommendation: String,
}

/// 敏感动作集合：这些动作若无条件约束视为高风险裸授权。
const SENSITIVE_ACTIONS: &[&str] = &[
    "audit:export",
    "tenant:role:manage",
    "tenant:member:manage",
    "security:*",
    "audit:*",
];

fn is_sensitive(action: &str) -> bool {
    SENSITIVE_ACTIONS.iter().any(|p| wildcard_match(p, action))
}

/// 分析一组策略，输出所有 finding（按 severity 降序）。
pub fn analyze(policies: &[AbacPolicy], permission_dictionary: &[String]) -> Vec<Finding> {
    let mut out = Vec::new();

    for p in policies {
        if p.effect == Effect::Allow {
            // 裸通配 action
            if p.actions.iter().any(|a| a == "*") {
                out.push(Finding {
                    kind: FindingKind::WildcardAction,
                    severity: Severity::High,
                    policy_id: p.policy_id.clone(),
                    action: "*".into(),
                    detail: "Allow 策略包含裸通配 action `*`，可覆盖所有操作".into(),
                    recommendation: "收敛为具体 action 前缀（如 `document:*`）".into(),
                });
            }
            // 裸通配 resource
            if p.resources.iter().any(|r| r == "*") {
                out.push(Finding {
                    kind: FindingKind::WildcardResource,
                    severity: Severity::High,
                    policy_id: p.policy_id.clone(),
                    action: String::new(),
                    detail: "Allow 策略包含裸通配 resource `*`，可覆盖所有资源".into(),
                    recommendation: "限定 resource 前缀或具体 ID".into(),
                });
            }
            // 主体全开
            if p.principals.iter().any(|x| x == "*") {
                out.push(Finding {
                    kind: FindingKind::PrincipalAny,
                    severity: Severity::Medium,
                    policy_id: p.policy_id.clone(),
                    action: String::new(),
                    detail: "Allow 策略对任意主体生效".into(),
                    recommendation: "绑定具体 user: / role: 主体".into(),
                });
            }

            for action in &p.actions {
                // 字典外权限码（裸 * 已在上面单独报，跳过）
                if action != "*"
                    && !action.contains('*')
                    && !permission_dictionary.iter().any(|d| d == action)
                {
                    out.push(Finding {
                        kind: FindingKind::UnknownPermission,
                        severity: Severity::Medium,
                        policy_id: p.policy_id.clone(),
                        action: action.clone(),
                        detail: format!("action `{}` 不在权限字典中（可能是无效策略）", action),
                        recommendation: "先注册到 sta_permission 字典，或修正拼写".into(),
                    });
                }
                // 敏感动作无条件
                if is_sensitive(action) && p.conditions.is_empty() {
                    out.push(Finding {
                        kind: FindingKind::ConditionlessSensitive,
                        severity: Severity::Critical,
                        policy_id: p.policy_id.clone(),
                        action: action.clone(),
                        detail: format!("敏感动作 `{}` 无任何条件约束", action),
                        recommendation: "补充条件（如 IP 段、时间窗、标签）后再授予".into(),
                    });
                }
            }
        }
    }

    // 冗余 Deny：该 Deny 能拦到的 action/resource，没有任何 Allow 同时命中（说明该 Deny 无人可拦）
    let allows: Vec<&AbacPolicy> = policies
        .iter()
        .filter(|p| p.effect == Effect::Allow && p.enabled)
        .collect();
    for d in policies.iter().filter(|p| p.effect == Effect::Deny && p.enabled) {
        let guards_something = allows.iter().any(|a| {
            d.actions.iter().any(|da| {
                a.actions
                    .iter()
                    .any(|aa| wildcard_match(da, aa) || wildcard_match(aa, da))
            }) && d.resources.iter().any(|dr| {
                a.resources
                    .iter()
                    .any(|ar| wildcard_match(dr, ar) || wildcard_match(ar, dr))
            })
        });
        if !guards_something {
            out.push(Finding {
                kind: FindingKind::RedundantDeny,
                severity: Severity::Low,
                policy_id: d.policy_id.clone(),
                action: String::new(),
                detail: "Deny 策略未覆盖任何现有 Allow（冗余或过度防御）".into(),
                recommendation: "确认是否为前瞻性防御；否则简化策略集".into(),
            });
        }
    }

    // 冲突对：同 action+resource 同时被 Allow 与 Deny 覆盖（依赖 Deny 兜底，需可见化）
    for d in policies.iter().filter(|p| p.effect == Effect::Deny && p.enabled) {
        for a in &allows {
            let shared_action = d
                .actions
                .iter()
                .flat_map(|da| a.actions.iter().map(move |aa| (da, aa)))
                .any(|(da, aa)| wildcard_match(da, aa) || wildcard_match(aa, da));
            let shared_resource = d
                .resources
                .iter()
                .flat_map(|dr| a.resources.iter().map(move |ar| (dr, ar)))
                .any(|(dr, ar)| wildcard_match(dr, ar) || wildcard_match(ar, dr));
            if shared_action && shared_resource {
                out.push(Finding {
                    kind: FindingKind::ConflictPair,
                    severity: Severity::Medium,
                    policy_id: d.policy_id.clone(),
                    action: a.actions.first().cloned().unwrap_or_default(),
                    detail: format!(
                        "Deny `{}` 与 Allow `{}` 覆盖重叠，最终以 Deny 为准",
                        d.policy_id, a.policy_id
                    ),
                    recommendation: "确认重叠是预期，或收敛其中一方范围".into(),
                });
            }
        }
    }

    out.sort_by(|a, b| b.severity.cmp(&a.severity));
    out
}

/// 治理汇总。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GovernanceSummary {
    pub total_policies: usize,
    pub total_findings: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    /// 启发式过度授权评分 0-100（越高越需关注）。
    pub over_privileged_score: u8,
}

/// 计算汇总与评分。
pub fn summarize(policies: &[AbacPolicy], findings: &[Finding]) -> GovernanceSummary {
    let count = |s| findings.iter().filter(|f| f.severity == s).count();
    let (critical, high, medium, low) = (
        count(Severity::Critical),
        count(Severity::High),
        count(Severity::Medium),
        count(Severity::Low),
    );
    let raw = critical * 25 + high * 15 + medium * 8 + low * 3;
    let over_privileged_score = if policies.is_empty() {
        0
    } else {
        (raw / policies.len()).min(100) as u8
    };
    GovernanceSummary {
        total_policies: policies.len(),
        total_findings: findings.len(),
        critical,
        high,
        medium,
        low,
        over_privileged_score,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abac::{Condition, Operator};

    fn policy(
        id: &str,
        effect: Effect,
        actions: &[&str],
        resources: &[&str],
        conditions: Vec<Condition>,
    ) -> AbacPolicy {
        AbacPolicy {
            policy_id: id.into(),
            tenant_id: 1,
            effect,
            actions: actions.iter().map(|s| s.to_string()).collect(),
            resources: resources.iter().map(|s| s.to_string()).collect(),
            principals: vec![],
            conditions,
            enabled: true,
            priority: 0,
        }
    }

    fn dict() -> Vec<String> {
        vec![
            "document:read".into(),
            "audit:export".into(),
            "tenant:role:manage".into(),
        ]
    }

    #[test]
    fn detects_wildcards() {
        let p = policy("p", Effect::Allow, &["*"], &["*"], vec![]);
        let fs = analyze(&[p], &dict());
        assert!(fs.iter().any(|f| f.kind == FindingKind::WildcardAction));
        assert!(fs.iter().any(|f| f.kind == FindingKind::WildcardResource));
    }

    #[test]
    fn detects_unknown_permission() {
        let p = policy("p", Effect::Allow, &["documnet:read"], &["*"], vec![]);
        let fs = analyze(&[p], &dict());
        assert!(
            fs.iter()
                .any(|f| f.kind == FindingKind::UnknownPermission && f.action == "documnet:read")
        );
    }

    #[test]
    fn detects_conditionless_sensitive_as_critical() {
        let p = policy("p", Effect::Allow, &["audit:export"], &["*"], vec![]);
        let fs = analyze(&[p], &dict());
        let f = fs
            .iter()
            .find(|f| f.kind == FindingKind::ConditionlessSensitive)
            .unwrap();
        assert_eq!(f.severity, Severity::Critical);
    }

    #[test]
    fn sensitive_with_condition_is_flagged() {
        let cond = Condition {
            key: "environment.sourceIp".into(),
            operator: Operator::IpAddress,
            values: vec!["10.0.0.0/8".into()],
            if_exists: false,
        };
        let p = policy("p", Effect::Allow, &["audit:export"], &["*"], vec![cond]);
        let fs = analyze(&[p], &dict());
        assert!(!fs.iter().any(|f| f.kind == FindingKind::ConditionlessSensitive));
    }

    #[test]
    fn detects_principal_any() {
        let mut p = policy("p", Effect::Allow, &["document:read"], &["*"], vec![]);
        p.principals = vec!["*".into()];
        let fs = analyze(&[p], &dict());
        assert!(fs.iter().any(|f| f.kind == FindingKind::PrincipalAny));
    }

    #[test]
    fn detects_redundant_deny() {
        let d = policy("deny", Effect::Deny, &["audit:*"], &["*"], vec![]);
        let fs = analyze(&[d], &dict());
        assert!(fs.iter().any(|f| f.kind == FindingKind::RedundantDeny));
    }

    #[test]
    fn detects_conflict_pair() {
        let a = policy("allow", Effect::Allow, &["audit:export"], &["*"], vec![]);
        let d = policy("deny", Effect::Deny, &["audit:*"], &["*"], vec![]);
        let fs = analyze(&[a, d], &dict());
        assert!(fs.iter().any(|f| f.kind == FindingKind::ConflictPair));
    }

    #[test]
    fn clean_policy_has_no_findings() {
        let cond = Condition {
            key: "principal.tag.department".into(),
            operator: Operator::StringEquals,
            values: vec!["finance".into()],
            if_exists: false,
        };
        let p = policy(
            "p",
            Effect::Allow,
            &["document:read"],
            &["document:*"],
            vec![cond],
        );
        let fs = analyze(&[p], &dict());
        assert!(fs.is_empty());
    }

    #[test]
    fn summarize_counts_and_score() {
        let p = policy("p", Effect::Allow, &["*"], &["*"], vec![]);
        let fs = analyze(&[p.clone()], &dict());
        let s = summarize(&[p], &fs);
        assert_eq!(s.total_findings, fs.len());
        assert!(s.high >= 2);
        assert!(s.over_privileged_score > 0);
    }

    #[test]
    fn empty_policies_score_zero() {
        let s = summarize(&[], &[]);
        assert_eq!(s.over_privileged_score, 0);
    }
}
