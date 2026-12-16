//! 策略可达性分析（ADR-P1-001 §2.4）。
//!
//! 与 governance.rs 互补：governance 管"过度授权"，本模块管"永不可达策略"。
//! 三类不可达：条件矛盾 / Allow 被 Deny 全覆盖 / 通配 Allow 被具体 Deny 吞没。
//! 纯函数，结构化规则判定，不做 SMT 求解。

use crate::abac::{AbacPolicy, Effect, wildcard_match};
use serde::{Deserialize, Serialize};

/// 不可达类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum UnreachableKind {
    /// 条件内部矛盾（同 key 要求互斥值）。
    ContradictoryCondition,
    /// Allow 被一条无条件 Deny 完全覆盖。
    AllowCoveredByDeny,
    /// 通配 Allow 被更具体的无条件 Deny 吞没。
    WildcardSwallowed,
}

/// 一条不可达发现。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UnreachableFinding {
    pub policy_id: String,
    pub kind: UnreachableKind,
    pub reason: String,
}

/// 判断 patterns_a 是否覆盖 patterns_b（a 中每条至少一个 b 模式能匹配到）。
/// 用于判定 Deny 的 action/resource 是否覆盖 Allow 的范围。
fn covers(deny_patterns: &[String], allow_patterns: &[String]) -> bool {
    allow_patterns
        .iter()
        .all(|a| deny_patterns.iter().any(|d| wildcard_match(d, a)))
}

/// 条件是否内部矛盾：同 key 的 StringEquals 要求不同单值。
fn conditions_contradictory(policy: &AbacPolicy) -> bool {
    use std::collections::BTreeMap;
    let mut by_key: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for c in &policy.conditions {
        // 只看精确等值且单值的条件（StringEquals 的语义子集）
        if matches!(c.operator, crate::abac::Operator::StringEquals) && c.values.len() == 1 {
            by_key
                .entry(c.key.as_str())
                .or_default()
                .push(c.values[0].as_str());
        }
    }
    by_key.values().any(|vals| {
        let first = vals[0];
        vals.iter().any(|v| *v != first)
    })
}

/// 分析策略集，输出所有不可达发现。
pub fn analyze_reachability(policies: &[AbacPolicy]) -> Vec<UnreachableFinding> {
    let mut out = Vec::new();
    let denies: Vec<&AbacPolicy> = policies
        .iter()
        .filter(|p| p.effect == Effect::Deny && p.enabled && p.conditions.is_empty())
        .collect();

    for p in policies {
        if !p.enabled {
            continue;
        }
        // (a) 条件矛盾
        if conditions_contradictory(p) {
            out.push(UnreachableFinding {
                policy_id: p.policy_id.clone(),
                kind: UnreachableKind::ContradictoryCondition,
                reason: "同一条件键要求互斥值，策略永不可达".to_owned(),
            });
        }
        if p.effect != Effect::Allow {
            continue;
        }
        // (b)/(c) 被无条件 Deny 覆盖
        for d in &denies {
            let action_covers = covers(&d.actions, &p.actions);
            let resource_covers = covers(&d.resources, &p.resources);
            let principal_covers = d.principals.is_empty() || covers(&d.principals, &p.principals);
            if action_covers && resource_covers && principal_covers {
                let has_wildcard =
                    p.actions.iter().any(|a| a.contains('*')) || p.resources.iter().any(|r| r.contains('*'));
                let kind = if has_wildcard && !p.conditions.is_empty() {
                    UnreachableKind::WildcardSwallowed
                } else {
                    UnreachableKind::AllowCoveredByDeny
                };
                out.push(UnreachableFinding {
                    policy_id: p.policy_id.clone(),
                    kind,
                    reason: format!("Allow 被无条件 Deny `{}` 全覆盖，永不会生效", d.policy_id),
                });
                break; // 每条 Allow 只报一次
            }
        }
    }
    out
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

    #[test]
    fn clean_policy_is_reachable() {
        let p = policy(
            "allow",
            Effect::Allow,
            &["document:read"],
            &["document:*"],
            vec![],
        );
        assert!(analyze_reachability(&[p]).is_empty());
    }

    #[test]
    fn allow_covered_by_unconditional_deny() {
        let a = policy(
            "allow",
            Effect::Allow,
            &["document:read"],
            &["document:*"],
            vec![],
        );
        let d = policy("deny", Effect::Deny, &["*"], &["*"], vec![]);
        let fs = analyze_reachability(&[a, d]);
        assert_eq!(fs.len(), 1);
        assert_eq!(fs[0].kind, UnreachableKind::AllowCoveredByDeny);
    }

    #[test]
    fn conditional_deny_does_not_cover() {
        let a = policy("allow", Effect::Allow, &["document:read"], &["*"], vec![]);
        let cond = Condition {
            key: "environment.sourceIp".into(),
            operator: Operator::IpAddress,
            values: vec!["10.0.0.0/8".into()],
            if_exists: false,
        };
        let d = policy("deny", Effect::Deny, &["*"], &["*"], vec![cond]);
        assert!(analyze_reachability(&[a, d]).is_empty());
    }

    #[test]
    fn contradictory_condition_detected() {
        let c1 = Condition {
            key: "principal.tag.dept".into(),
            operator: Operator::StringEquals,
            values: vec!["finance".into()],
            if_exists: false,
        };
        let c2 = Condition {
            key: "principal.tag.dept".into(),
            operator: Operator::StringEquals,
            values: vec!["hr".into()],
            if_exists: false,
        };
        let p = policy("p", Effect::Allow, &["x:y"], &["*"], vec![c1, c2]);
        let fs = analyze_reachability(&[p]);
        assert!(
            fs.iter()
                .any(|f| f.kind == UnreachableKind::ContradictoryCondition)
        );
    }

    #[test]
    fn wildcard_swallowed_when_allow_has_conditions() {
        let cond = Condition {
            key: "principal.tag.dept".into(),
            operator: Operator::StringEquals,
            values: vec!["finance".into()],
            if_exists: false,
        };
        let a = policy("allow", Effect::Allow, &["document:*"], &["*"], vec![cond]);
        let d = policy("deny", Effect::Deny, &["*"], &["*"], vec![]);
        let fs = analyze_reachability(&[a, d]);
        assert!(fs.iter().any(|f| f.kind == UnreachableKind::WildcardSwallowed));
    }

    #[test]
    fn disabled_policies_ignored() {
        let mut a = policy("allow", Effect::Allow, &["x:y"], &["*"], vec![]);
        let d = policy("deny", Effect::Deny, &["*"], &["*"], vec![]);
        a.enabled = false;
        assert!(analyze_reachability(&[a, d]).is_empty());
    }
}
