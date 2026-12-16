//! 五要素策略与判定引擎（对标阿里云 RAM `[effect, action, resource, principal, condition]`）。
//!
//! 判定顺序（AWS / GCP / 腾讯云共识）：
//! 1. 筛选 applicable 策略（租户 + action + resource + principal 均匹配，且启用）
//! 2. 任一 Deny 策略的 conditions 命中 → DENY（显式拒绝，最高优先级）
//! 3. 否则任一 Allow 策略的 conditions 命中 → ALLOW
//! 4. 否则 → NOT_APPLICABLE（由调用方按最小权限处理）

use super::operator::{Condition, condition_matches};
use super::value::{Environment, Principal, Resource};
use serde::{Deserialize, Serialize};

/// 策略效果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Effect {
    Allow,
    Deny,
}

/// 五要素策略。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AbacPolicy {
    pub policy_id: String,
    pub tenant_id: i64,
    pub effect: Effect,
    /// 操作匹配，支持 `*` 通配（`document:*`）与全通配 `*`。
    pub actions: Vec<String>,
    /// 资源匹配，如 `document:1001`、`document:*`、`*`。
    pub resources: Vec<String>,
    /// 主体约束（可选），支持 `user:42`、`role:ADMIN`、`*`。
    #[serde(default)]
    pub principals: Vec<String>,
    /// 条件块（AND 关系）：全部命中策略才 applicable。
    #[serde(default)]
    pub conditions: Vec<Condition>,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// 优先级，数值大者优先（用于 explain 排序展示，不影响 Deny 优先语义）。
    #[serde(default)]
    pub priority: i32,
}

fn default_enabled() -> bool {
    true
}

/// 判定上下文 = 五要素中的 principal + resource + environment + action/resource 名义值。
#[derive(Debug, Clone, Default)]
pub struct AbacContext {
    pub principal: Principal,
    pub resource: Resource,
    pub environment: Environment,
    /// 当前操作码，如 `document:download`。
    pub action: String,
    /// 资源名义标识，如 `document:1001`，用于 resource 要素匹配。
    pub resource_name: String,
}

/// 判定结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny,
    /// Allow 命中，但超出权限边界上限（ADR-GOV-001）。调用方应按 Deny 处理并告警。
    BoundaryExceeded,
    /// 无适用策略，调用方应按其默认策略（最小权限）处理。
    NotApplicable,
}

/// 通配符匹配（`*` / `?`），用于 action / resource / principal 要素。
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut i, mut j) = (0usize, 0usize);
    let (mut star, mut mark) = (None, 0usize);
    while j < t.len() {
        if i < p.len() && (p[i] == '?' || p[i] == t[j]) {
            i += 1;
            j += 1;
        } else if i < p.len() && p[i] == '*' {
            star = Some(i);
            mark = j;
            i += 1;
        } else if let Some(s) = star {
            mark += 1;
            j = mark;
            i = s + 1;
        } else {
            return false;
        }
    }
    while i < p.len() && p[i] == '*' {
        i += 1;
    }
    i == p.len()
}

pub(crate) fn any_match(patterns: &[String], value: &str) -> bool {
    patterns.iter().any(|p| wildcard_match(p, value))
}

pub(crate) fn principal_matches(patterns: &[String], principal: &Principal) -> bool {
    if patterns.is_empty() {
        return true;
    }
    patterns.iter().any(|p| {
        let p = p.to_ascii_lowercase();
        if p == "*" {
            return true;
        }
        if let Some(id) = p.strip_prefix("user:") {
            return principal.user_id.map(|u| u.to_string() == id).unwrap_or(false);
        }
        if let Some(role) = p.strip_prefix("role:") {
            return principal.roles.iter().any(|r| r.eq_ignore_ascii_case(role));
        }
        false
    })
}

pub(crate) fn conditions_match(policy: &AbacPolicy, ctx: &AbacContext) -> bool {
    policy
        .conditions
        .iter()
        .all(|c| condition_matches(c, &ctx.principal, &ctx.resource, &ctx.environment))
}

pub(crate) fn is_applicable(policy: &AbacPolicy, ctx: &AbacContext) -> bool {
    policy.enabled
        && policy.tenant_id == ctx.principal.tenant_id.unwrap_or(i64::MIN)
        && any_match(&policy.actions, &ctx.action)
        && any_match(&policy.resources, &ctx.resource_name)
        && principal_matches(&policy.principals, &ctx.principal)
        && conditions_match(policy, ctx)
}

/// 主判定函数（纯函数，无 IO、无副作用）。
pub fn evaluate(policies: &[AbacPolicy], ctx: &AbacContext) -> Decision {
    let mut has_deny = false;
    let mut has_allow = false;
    for p in policies {
        if !is_applicable(p, ctx) {
            continue;
        }
        match p.effect {
            Effect::Deny => has_deny = true,
            Effect::Allow => has_allow = true,
        }
    }
    if has_deny {
        Decision::Deny
    } else if has_allow {
        Decision::Allow
    } else {
        Decision::NotApplicable
    }
}

/// 判定轨迹条目，供 explain 调试（为何放行/拒绝）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceEntry {
    pub policy_id: String,
    pub effect: Effect,
    pub applicable: bool,
    pub reason: String,
}

/// 生成可读判定轨迹，定位"为何被拒/为何放行"。
pub fn explain(policies: &[AbacPolicy], ctx: &AbacContext) -> Vec<TraceEntry> {
    let mut sorted: Vec<&AbacPolicy> = policies.iter().collect();
    sorted.sort_by(|a, b| b.priority.cmp(&a.priority));
    sorted
        .into_iter()
        .map(|p| {
            let applicable = is_applicable(p, ctx);
            let reason = if !p.enabled {
                "disabled".to_owned()
            } else if p.tenant_id != ctx.principal.tenant_id.unwrap_or(i64::MIN) {
                "tenant_mismatch".to_owned()
            } else if !any_match(&p.actions, &ctx.action) {
                "action_mismatch".to_owned()
            } else if !any_match(&p.resources, &ctx.resource_name) {
                "resource_mismatch".to_owned()
            } else if !principal_matches(&p.principals, &ctx.principal) {
                "principal_mismatch".to_owned()
            } else if !conditions_match(p, ctx) {
                "condition_mismatch".to_owned()
            } else {
                "matched".to_owned()
            };
            TraceEntry {
                policy_id: p.policy_id.clone(),
                effect: p.effect,
                applicable,
                reason,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abac::operator::{Condition, Operator};
    use std::collections::BTreeMap;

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

    fn ctx_with(tags: BTreeMap<String, String>, role: &str, action: &str) -> AbacContext {
        AbacContext {
            principal: Principal {
                user_id: Some(42),
                tenant_id: Some(1),
                roles: vec![role.into()],
                tags,
                ..Default::default()
            },
            action: action.into(),
            resource_name: "document:1001".into(),
            ..Default::default()
        }
    }

    #[test]
    fn explicit_deny_overrides_allow() {
        let allow = policy("allow-all", Effect::Allow, &["*"], &["*"], vec![]);
        let deny = policy(
            "deny-secret",
            Effect::Deny,
            &["document:download"],
            &["*"],
            vec![],
        );
        let ctx = ctx_with(BTreeMap::new(), "MEMBER", "document:download");
        assert_eq!(evaluate(&[allow, deny.clone()], &ctx), Decision::Deny);
        // 顺序无关
        assert_eq!(
            evaluate(&[deny, policy("a", Effect::Allow, &["*"], &["*"], vec![])], &ctx),
            Decision::Deny
        );
    }

    #[test]
    fn implicit_deny_when_no_match() {
        let allow = policy("allow-read", Effect::Allow, &["document:read"], &["*"], vec![]);
        let ctx = ctx_with(BTreeMap::new(), "MEMBER", "document:delete");
        assert_eq!(evaluate(&[allow], &ctx), Decision::NotApplicable);
    }

    #[test]
    fn tag_condition_allows_or_denies() {
        let mut tags = BTreeMap::new();
        tags.insert("department".into(), "finance".into());
        let allow = policy(
            "allow-finance-read",
            Effect::Allow,
            &["document:read"],
            &["document:*"],
            vec![Condition {
                key: "principal.tag.department".into(),
                operator: Operator::StringEquals,
                values: vec!["finance".into()],
                if_exists: false,
            }],
        );
        let ctx_finance = ctx_with(tags.clone(), "MEMBER", "document:read");
        assert_eq!(evaluate(&[allow.clone()], &ctx_finance), Decision::Allow);

        let mut other = BTreeMap::new();
        other.insert("department".into(), "hr".into());
        let ctx_hr = ctx_with(other, "MEMBER", "document:read");
        assert_eq!(evaluate(&[allow], &ctx_hr), Decision::NotApplicable);
    }

    #[test]
    fn tenant_and_action_matching() {
        let mut p = policy("p", Effect::Allow, &["document:*"], &["document:*"], vec![]);
        let ctx = ctx_with(BTreeMap::new(), "MEMBER", "document:download");
        assert_eq!(evaluate(&[p.clone()], &ctx), Decision::Allow);

        p.tenant_id = 999;
        assert_eq!(evaluate(&[p.clone()], &ctx), Decision::NotApplicable);

        p.tenant_id = 1;
        p.actions = vec!["audit:*".into()];
        assert_eq!(evaluate(&[p], &ctx), Decision::NotApplicable);
    }

    #[test]
    fn disabled_policy_is_skipped() {
        let mut p = policy("p", Effect::Allow, &["*"], &["*"], vec![]);
        let ctx = ctx_with(BTreeMap::new(), "MEMBER", "anything");
        p.enabled = false;
        assert_eq!(evaluate(&[p], &ctx), Decision::NotApplicable);
    }

    #[test]
    fn explain_reports_reason() {
        let p = policy("p", Effect::Allow, &["document:read"], &["*"], vec![]);
        let ctx = ctx_with(BTreeMap::new(), "MEMBER", "document:delete");
        let trace = explain(&[p], &ctx);
        assert_eq!(trace.len(), 1);
        assert!(!trace[0].applicable);
        assert_eq!(trace[0].reason, "action_mismatch");
    }
}
