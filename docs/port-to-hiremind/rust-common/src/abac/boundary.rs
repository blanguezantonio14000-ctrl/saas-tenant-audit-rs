//! 权限边界（对标 AWS Permission Boundary / GCP PAB / 阿里云管控策略）。
//!
//! 边界是「权限上限」，**只限制不授予**：即使 Allow 命中，操作与资源必须
//! 同时落在所有 applicable 边界内才最终放行；否则 `BoundaryExceeded`。
//! 显式 Deny 始终最高优先。
//!
//! 多边界语义：**交集**（对齐 AWS 多权限边界 = 最严格），即所有匹配主体的
//! 启用边界都必须放行该 action + resource。

use super::policy::{AbacContext, AbacPolicy, Decision, Effect, any_match, is_applicable, principal_matches};
use serde::{Deserialize, Serialize};

/// 权限边界：主体可获授权的名义上限。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionBoundary {
    pub boundary_id: String,
    pub tenant_id: i64,
    /// 绑定的主体（user: / role: / *）。为空表示对该租户所有主体生效。
    #[serde(default)]
    pub principals: Vec<String>,
    /// 允许的最大操作集合（通配 `*` 语义同策略）。
    pub maximum_actions: Vec<String>,
    /// 允许的最大资源集合。
    pub maximum_resources: Vec<String>,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

fn default_enabled() -> bool {
    true
}

/// 边界是否适用于该主体（租户内 + 主体匹配）。
fn boundary_applies(b: &PermissionBoundary, ctx: &AbacContext) -> bool {
    b.enabled
        && b.tenant_id == ctx.principal.tenant_id.unwrap_or(i64::MIN)
        && principal_matches(&b.principals, &ctx.principal)
}

/// 边界是否放行当前 action + resource。
fn boundary_allows(b: &PermissionBoundary, ctx: &AbacContext) -> bool {
    any_match(&b.maximum_actions, &ctx.action) && any_match(&b.maximum_resources, &ctx.resource_name)
}

/// 综合判定：所有 applicable 边界的交集是否放行（无边界 = 放行）。
pub fn within_all_boundaries(boundaries: &[PermissionBoundary], ctx: &AbacContext) -> bool {
    let applicable: Vec<&PermissionBoundary> =
        boundaries.iter().filter(|b| boundary_applies(b, ctx)).collect();
    // 交集语义：所有适用边界都必须放行；无边界时不限制。
    applicable.iter().all(|b| boundary_allows(b, ctx))
}

/// 带权限边界的主判定函数（纯函数）。
///
/// 判定顺序：
/// 1. 显式 Deny 命中 → DENY（最高）
/// 2. 无 Allow → NOT_APPLICABLE
/// 3. Allow 且在所有边界内 → ALLOW
/// 4. Allow 但超出边界 → BOUNDARY_EXCEEDED
pub fn evaluate_with_boundary(
    policies: &[AbacPolicy],
    boundaries: &[PermissionBoundary],
    ctx: &AbacContext,
) -> Decision {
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
        return Decision::Deny;
    }
    if !has_allow {
        return Decision::NotApplicable;
    }
    if within_all_boundaries(boundaries, ctx) {
        Decision::Allow
    } else {
        Decision::BoundaryExceeded
    }
}

/// 边界轨迹条目（供 explain_boundaries 调试）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BoundaryTrace {
    pub boundary_id: String,
    pub applies: bool,
    pub allows: bool,
    pub reason: &'static str,
}

/// 生成边界判定轨迹，定位"为何被边界拦下"。
pub fn explain_boundaries(boundaries: &[PermissionBoundary], ctx: &AbacContext) -> Vec<BoundaryTrace> {
    boundaries
        .iter()
        .map(|b| {
            let applies = boundary_applies(b, ctx);
            let allows = if applies {
                boundary_allows(b, ctx)
            } else {
                true // 不适用不参与交集，视为不拦截
            };
            let reason = if !b.enabled {
                "disabled"
            } else if b.tenant_id != ctx.principal.tenant_id.unwrap_or(i64::MIN) {
                "tenant_mismatch"
            } else if !principal_matches(&b.principals, &ctx.principal) {
                "principal_mismatch"
            } else if !any_match(&b.maximum_actions, &ctx.action) {
                "action_out_of_boundary"
            } else if !any_match(&b.maximum_resources, &ctx.resource_name) {
                "resource_out_of_boundary"
            } else {
                "within"
            };
            BoundaryTrace {
                boundary_id: b.boundary_id.clone(),
                applies,
                allows,
                reason,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abac::value::Principal;
    use std::collections::BTreeMap;

    fn ctx(action: &str, resource: &str, role: &str) -> AbacContext {
        AbacContext {
            principal: Principal {
                user_id: Some(42),
                tenant_id: Some(1),
                roles: vec![role.into()],
                tags: BTreeMap::new(),
                ..Default::default()
            },
            action: action.into(),
            resource_name: resource.into(),
            ..Default::default()
        }
    }

    fn allow_policy(id: &str, actions: &[&str]) -> AbacPolicy {
        AbacPolicy {
            policy_id: id.into(),
            tenant_id: 1,
            effect: Effect::Allow,
            actions: actions.iter().map(|s| s.to_string()).collect(),
            resources: vec!["*".into()],
            principals: vec![],
            conditions: vec![],
            enabled: true,
            priority: 0,
        }
    }

    fn boundary(id: &str, actions: &[&str], principals: Vec<String>) -> PermissionBoundary {
        PermissionBoundary {
            boundary_id: id.into(),
            tenant_id: 1,
            principals,
            maximum_actions: actions.iter().map(|s| s.to_string()).collect(),
            maximum_resources: vec!["*".into()],
            enabled: true,
        }
    }

    #[test]
    fn allow_within_boundary_is_allowed() {
        let p = allow_policy("p", &["document:read"]);
        let b = boundary("b", &["document:*"], vec![]);
        assert_eq!(
            evaluate_with_boundary(&[p], &[b], &ctx("document:read", "document:1", "MEMBER")),
            Decision::Allow
        );
    }

    #[test]
    fn allow_beyond_boundary_is_boundary_exceeded() {
        let p = allow_policy("p", &["*"]);
        let b = boundary("b", &["document:*"], vec![]);
        assert_eq!(
            evaluate_with_boundary(&[p], &[b], &ctx("audit:export", "audit:1", "MEMBER")),
            Decision::BoundaryExceeded
        );
    }

    #[test]
    fn explicit_deny_beats_boundary() {
        let allow = allow_policy("allow", &["*"]);
        let deny = AbacPolicy {
            policy_id: "deny".into(),
            effect: Effect::Deny,
            ..allow.clone()
        };
        let b = boundary("b", &["document:*"], vec![]);
        assert_eq!(
            evaluate_with_boundary(&[allow, deny], &[b], &ctx("audit:export", "audit:1", "MEMBER")),
            Decision::Deny
        );
    }

    #[test]
    fn no_boundary_keeps_original_behavior() {
        let p = allow_policy("p", &["*"]);
        assert_eq!(
            evaluate_with_boundary(&[p], &[], &ctx("anything", "x:1", "MEMBER")),
            Decision::Allow
        );
    }

    #[test]
    fn multiple_boundaries_are_intersection() {
        let p = allow_policy("p", &["*"]);
        let b1 = boundary("b1", &["document:*"], vec![]);
        let b2 = boundary("b2", &["*:read"], vec![]);
        // document:read 同时在两条边界内 → Allow
        assert_eq!(
            evaluate_with_boundary(
                &[p.clone()],
                &[b1.clone(), b2.clone()],
                &ctx("document:read", "document:1", "MEMBER")
            ),
            Decision::Allow
        );
        // document:download 不在 b2 的 *:read 内 → BoundaryExceeded（交集）
        assert_eq!(
            evaluate_with_boundary(&[p], &[b1, b2], &ctx("document:download", "document:1", "MEMBER")),
            Decision::BoundaryExceeded
        );
    }

    #[test]
    fn boundary_scoped_to_role() {
        let p = allow_policy("p", &["*"]);
        let b = boundary("b", &["document:*"], vec!["role:AUDITOR".into()]);
        // MEMBER 不受该边界约束 → Allow
        assert_eq!(
            evaluate_with_boundary(
                &[p.clone()],
                &[b.clone()],
                &ctx("audit:export", "audit:1", "MEMBER")
            ),
            Decision::Allow
        );
        // AUDITOR 受边界约束 → BoundaryExceeded
        assert_eq!(
            evaluate_with_boundary(&[p], &[b], &ctx("audit:export", "audit:1", "AUDITOR")),
            Decision::BoundaryExceeded
        );
    }

    #[test]
    fn disabled_boundary_is_ignored() {
        let p = allow_policy("p", &["*"]);
        let mut b = boundary("b", &["document:*"], vec![]);
        b.enabled = false;
        assert_eq!(
            evaluate_with_boundary(&[p], &[b], &ctx("audit:export", "audit:1", "MEMBER")),
            Decision::Allow
        );
    }

    #[test]
    fn explain_boundaries_shows_reason() {
        let b = boundary("b", &["document:*"], vec![]);
        let trace = explain_boundaries(&[b], &ctx("audit:export", "audit:1", "MEMBER"));
        assert_eq!(trace.len(), 1);
        assert!(trace[0].applies);
        assert!(!trace[0].allows);
        assert_eq!(trace[0].reason, "action_out_of_boundary");
    }
}
