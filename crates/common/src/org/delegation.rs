//! 委派管理员（对标 AWS Organizations 委派管理员 / 阿里云资源目录委派管理员）。
//!
//! 判定：delegatee 匹配 + action 匹配 + target org 在 scope 后代内（含自身）。
//! 复用 ABAC 的通配符匹配与 org::tree 的 scope 判定，杜绝第二套语义。
//! 委派是「候选授权」，最终仍受权限边界 + 显式 Deny 约束（叠加，不绕过）。

use super::tree::{TreeIndex, is_within_scope};
use crate::abac::wildcard_match;
use serde::{Deserialize, Serialize};

/// 一条委派授权。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Delegation {
    pub delegation_id: String,
    /// 委派方组织根/单元。
    pub delegator_org_id: String,
    /// 被委派的用户 ID。
    pub delegatee_user_id: i64,
    /// 授权范围 OU；target 必须在其后代内。
    pub scope_org_id: String,
    /// 可管理操作（支持 * ? 通配）。
    pub actions: Vec<String>,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

fn default_enabled() -> bool {
    true
}

/// 委派判定结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DelegationDecision {
    /// 有委派授权。
    Granted,
    /// 用户不匹配。
    UserMismatch,
    /// 操作不在授权范围。
    ActionNotAllowed,
    /// 目标不在 scope 内（含 scope 未找到）。
    OutOfScope,
    /// 委派已停用。
    Disabled,
}

/// 单条委派是否授权给定 user + action + target org。
pub fn evaluate_delegation(
    delegation: &Delegation,
    index: &TreeIndex,
    user_id: i64,
    action: &str,
    target_org_id: &str,
) -> DelegationDecision {
    if !delegation.enabled {
        return DelegationDecision::Disabled;
    }
    if delegation.delegatee_user_id != user_id {
        return DelegationDecision::UserMismatch;
    }
    if !delegation.actions.iter().any(|a| wildcard_match(a, action)) {
        return DelegationDecision::ActionNotAllowed;
    }
    if !is_within_scope(index, Some(&delegation.scope_org_id), target_org_id) {
        return DelegationDecision::OutOfScope;
    }
    DelegationDecision::Granted
}

/// 综合判定：任一启用委派授权即 Granted（fail-closed：无委派 = 不授权）。
pub fn is_delegated(
    delegations: &[Delegation],
    index: &TreeIndex,
    user_id: i64,
    action: &str,
    target_org_id: &str,
) -> bool {
    delegations
        .iter()
        .any(|d| evaluate_delegation(d, index, user_id, action, target_org_id) == DelegationDecision::Granted)
}

/// 判定轨迹（调试用）：返回每条委派的结论。
pub fn explain_delegation(
    delegations: &[Delegation],
    index: &TreeIndex,
    user_id: i64,
    action: &str,
    target_org_id: &str,
) -> Vec<(String, DelegationDecision)> {
    delegations
        .iter()
        .map(|d| {
            (
                d.delegation_id.clone(),
                evaluate_delegation(d, index, user_id, action, target_org_id),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::org::tree::{OrgNode, OrgNodeType, build_index};

    fn tree() -> TreeIndex {
        let nodes = vec![
            OrgNode {
                org_id: "root".into(),
                organization_id: "org-1".into(),
                parent_org_id: None,
                node_type: OrgNodeType::Root,
                name: "root".into(),
                path: "/root".into(),
                depth: 0,
            },
            OrgNode {
                org_id: "ou_a".into(),
                organization_id: "org-1".into(),
                parent_org_id: Some("root".into()),
                node_type: OrgNodeType::Ou,
                name: "ou_a".into(),
                path: "/root/ou_a".into(),
                depth: 1,
            },
            OrgNode {
                org_id: "acct_1".into(),
                organization_id: "org-1".into(),
                parent_org_id: Some("ou_a".into()),
                node_type: OrgNodeType::Account,
                name: "acct_1".into(),
                path: "/root/ou_a/acct_1".into(),
                depth: 2,
            },
            OrgNode {
                org_id: "ou_b".into(),
                organization_id: "org-1".into(),
                parent_org_id: Some("root".into()),
                node_type: OrgNodeType::Ou,
                name: "ou_b".into(),
                path: "/root/ou_b".into(),
                depth: 1,
            },
        ];
        build_index(&nodes)
    }

    fn delegation() -> Delegation {
        Delegation {
            delegation_id: "del_1".into(),
            delegator_org_id: "root".into(),
            delegatee_user_id: 42,
            scope_org_id: "ou_a".into(),
            actions: vec!["member:*".into(), "role:assign".into()],
            enabled: true,
        }
    }

    #[test]
    fn grants_within_scope() {
        let index = tree();
        assert!(is_delegated(
            &[delegation()],
            &index,
            42,
            "member:invite",
            "acct_1"
        ));
        // scope 自身
        assert!(is_delegated(&[delegation()], &index, 42, "role:assign", "ou_a"));
    }

    #[test]
    fn denies_out_of_scope() {
        let index = tree();
        assert!(!is_delegated(
            &[delegation()],
            &index,
            42,
            "member:invite",
            "ou_b"
        ));
        assert_eq!(
            evaluate_delegation(&delegation(), &index, 42, "member:invite", "ou_b"),
            DelegationDecision::OutOfScope
        );
    }

    #[test]
    fn denies_wrong_user() {
        let index = tree();
        assert_eq!(
            evaluate_delegation(&delegation(), &index, 99, "member:invite", "acct_1"),
            DelegationDecision::UserMismatch
        );
    }

    #[test]
    fn denies_action_not_allowed() {
        let index = tree();
        assert_eq!(
            evaluate_delegation(&delegation(), &index, 42, "audit:export", "acct_1"),
            DelegationDecision::ActionNotAllowed
        );
    }

    #[test]
    fn disabled_delegation_denies() {
        let index = tree();
        let mut d = delegation();
        d.enabled = false;
        assert_eq!(
            evaluate_delegation(&d, &index, 42, "member:invite", "acct_1"),
            DelegationDecision::Disabled
        );
    }

    #[test]
    fn no_delegation_denies() {
        let index = tree();
        assert!(!is_delegated(&[], &index, 42, "member:invite", "acct_1"));
    }

    #[test]
    fn explain_reports_decisions() {
        let index = tree();
        let trace = explain_delegation(&[delegation()], &index, 42, "member:invite", "ou_b");
        assert_eq!(trace.len(), 1);
        assert_eq!(trace[0].1, DelegationDecision::OutOfScope);
    }
}
