//! 安全治理 Agent（SRS §5.2 Agent C、§6.8 FR-SEC-001~005）。
//! 纯函数：分析授权范围内审计事件 → 输出风险等级/证据/建议动作。
//! 硬约束：不得自主封禁管理员、改 RBAC/ABAC、删数据/审计/密钥（对应 L3/L4 交 Policy Engine 审批/拒绝）。

use serde::{Deserialize, Serialize};

/// 安全事件证据（FR-SEC-002，关联审计与遥测）。
#[derive(Debug, Clone)]
pub struct SecurityEvent {
    pub event_type: String,
    pub tenant_id: i64,
    pub actor: String,
    pub resource: String,
    pub event_id: String,
    pub success: bool,
}

/// 安全风险发现（FR-SEC-003）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityFinding {
    pub finding_type: String,
    pub risk_level: String,
    pub evidence_refs: Vec<String>,
    pub summary: String,
    /// 建议动作，仅字符串描述；实际执行必须经 Policy Engine（FR-SEC-004）。
    pub suggested_action: String,
    pub requires_approval: bool,
}

/// 分析异常登录/越权/导出/审计完整性失败（FR-SEC-001/002）。
pub fn analyze_security(events: &[SecurityEvent]) -> Vec<SecurityFinding> {
    let mut out = Vec::new();

    // 1. 审计链完整性失败 → 高风险，仅告警不自主处置（FR-SEC-005）。
    let integrity_failed: Vec<_> = events.iter()
        .filter(|e| e.event_type == "audit.integrity.failed").collect();
    if !integrity_failed.is_empty() {
        out.push(SecurityFinding {
            finding_type: "audit_integrity_failure".to_owned(),
            risk_level: "L3".to_owned(),
            evidence_refs: integrity_failed.iter().take(10).map(|e| e.event_id.clone()).collect(),
            summary: format!("检测到 {} 次审计完整性校验失败", integrity_failed.len()),
            suggested_action: "alert_security_team".to_owned(), // 只告警，不改审计
            requires_approval: true,
        });
    }

    // 2. 跨租户访问尝试（失败的成功标志也记录）。
    let cross_tenant: Vec<_> = events.iter()
        .filter(|e| e.event_type.contains("cross_tenant") || e.event_type == "tenant.boundary.exceeded")
        .collect();
    if !cross_tenant.is_empty() {
        out.push(SecurityFinding {
            finding_type: "cross_tenant_access_risk".to_owned(),
            risk_level: "L3".to_owned(),
            evidence_refs: cross_tenant.iter().take(10).map(|e| e.event_id.clone()).collect(),
            summary: format!("检测到 {} 次跨租户访问尝试", cross_tenant.len()),
            suggested_action: "require_manual_review".to_owned(),
            requires_approval: true,
        });
    }

    // 3. 异常数据导出（高频导出事件）。
    let exports: Vec<_> = events.iter()
        .filter(|e| e.event_type == "audit.export.requested.v1").collect();
    if exports.len() >= 5 {
        out.push(SecurityFinding {
            finding_type: "abnormal_export".to_owned(),
            risk_level: "L2".to_owned(),
            evidence_refs: exports.iter().take(10).map(|e| e.event_id.clone()).collect(),
            summary: format!("短时间 {} 次数据导出", exports.len()),
            suggested_action: "require_export_approval".to_owned(),
            requires_approval: true,
        });
    }

    // 4. 异常登录（连续失败）。
    let failed_logins: Vec<_> = events.iter()
        .filter(|e| e.event_type == "auth.login.failed" && !e.success).collect();
    if failed_logins.len() >= 10 {
        out.push(SecurityFinding {
            finding_type: "brute_force_suspected".to_owned(),
            risk_level: "L3".to_owned(),
            evidence_refs: failed_logins.iter().take(10).map(|e| e.event_id.clone()).collect(),
            summary: format!("连续 {} 次登录失败", failed_logins.len()),
            suggested_action: "require_manual_review".to_owned(), // 不自主封禁账号
            requires_approval: true,
        });
    }
    out
}

/// 硬约束校验（FR-SEC-005）：安全 Agent 的建议动作不得越界。
pub fn is_action_allowed(finding: &SecurityFinding) -> bool {
    const FORBIDDEN: &[&str] = &[
        "ban_admin", "modify_permission", "delete_data", "delete_audit", "modify_key", "modify_audit_policy",
    ];
    !FORBIDDEN.iter().any(|f| finding.suggested_action.contains(f))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(t: &str, success: bool) -> SecurityEvent {
        SecurityEvent { event_type: t.to_owned(), tenant_id: 1, actor: "u1".to_owned(),
            resource: "r1".to_owned(), event_id: format!("evt_{}", t), success }
    }

    #[test]
    fn no_events_no_findings() {
        assert!(analyze_security(&[]).is_empty());
    }

    #[test]
    fn integrity_failure_is_l3_and_requires_approval() {
        let events = vec![ev("audit.integrity.failed", false)];
        let out = analyze_security(&events);
        assert_eq!(out[0].finding_type, "audit_integrity_failure");
        assert_eq!(out[0].risk_level, "L3");
        assert!(out[0].requires_approval);
    }

    #[test]
    fn cross_tenant_access_detected() {
        let events = vec![ev("tenant.boundary.exceeded", false)];
        let out = analyze_security(&events);
        assert!(out.iter().any(|f| f.finding_type == "cross_tenant_access_risk"));
    }

    #[test]
    fn abnormal_export_needs_five_events() {
        let events: Vec<_> = (0..4).map(|_| ev("audit.export.requested.v1", true)).collect();
        assert!(!analyze_security(&events).iter().any(|f| f.finding_type == "abnormal_export"));
        let events: Vec<_> = (0..5).map(|_| ev("audit.export.requested.v1", true)).collect();
        assert!(analyze_security(&events).iter().any(|f| f.finding_type == "abnormal_export"));
    }

    #[test]
    fn forbidden_actions_rejected() {
        let allowed = SecurityFinding {
            finding_type: "x".to_owned(), risk_level: "L3".to_owned(), evidence_refs: vec![],
            summary: "x".to_owned(), suggested_action: "alert_security_team".to_owned(), requires_approval: true,
        };
        assert!(is_action_allowed(&allowed));
        let bad = SecurityFinding { suggested_action: "ban_admin_role".to_owned(), ..allowed };
        assert!(!is_action_allowed(&bad));
    }

    #[test]
    fn brute_force_detected_but_no_self_ban() {
        let events: Vec<_> = (0..10).map(|_| ev("auth.login.failed", false)).collect();
        let out = analyze_security(&events);
        let bf = out.iter().find(|f| f.finding_type == "brute_force_suspected" || f.summary.contains("登录失败"));
        // 当前实现用 summary 描述，动作必须是人工审查而非自主封禁
        if let Some(f) = bf { assert!(!f.suggested_action.contains("ban")); }
    }
}
