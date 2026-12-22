//! 端到端闭环集成测试（SRS §8.1 标准工作流 + §14.1 功能测试）。
//! 覆盖：任务创建 → 策略评估 → 风险分级 → 审批 → 执行门禁 → 回滚记录。
//! 全部用纯函数引擎，不依赖 DB/网络/模型服务。

use agent_runtime::{AgentTask, AgentType, ModelAdapter, OfflineStubAdapter, RetryPolicy, Runtime};
use policy_engine::{
    ActionType, AgentDecision, ProposedAction, RiskLevel, RollbackPlan, ValidationContext, Verdict, evaluate,
};
use std::time::Duration;
use task_executor::Executor;

#[test]
fn end_to_end_l0_auto_execute() {
    // 1) 创建任务（幂等）
    let mut rt = Runtime::new(RetryPolicy {
        max_attempts: 2,
        base_backoff: Duration::from_millis(10),
    });
    let task = AgentTask::new("t_l0", AgentType::LogAnalyzer, Some(1), "idem_l0");
    rt.create(task).unwrap();
    rt.queue("t_l0").unwrap();
    rt.start("t_l0").unwrap();
    assert_eq!(rt.get("t_l0").unwrap().attempts, 1);

    // 2) 三层决策：离线桩不伪造结论（L0 查询本可自动执行，但桩无证据→拒绝）
    let stub = OfflineStubAdapter;
    let out = stub.infer("analyze").unwrap();
    assert!(!out.confident);

    // 3) 策略仲裁：证据不足一律拒绝自动执行（FR-AGL-006）
    let decision = AgentDecision {
        task_id: "t_l0".to_owned(),
        tenant_id: Some(1),
        agent_type: "log_analyzer".to_owned(),
        finding_type: "abnormal_error_rate".to_owned(),
        risk_level: RiskLevel::L0,
        evidence_refs: vec!["trace_1".to_owned()],
        summary: "test".to_owned(),
        proposed_action: ProposedAction {
            action_type: ActionType::SearchLog,
            parameters: serde_json::json!({}),
        },
        policy_version: "v1".to_owned(),
        requires_approval: false,
        expires_at: Some("9999999999".to_owned()),
        confident: out.confident,
    };
    let ctx = ValidationContext {
        agent_id: "agent_1".to_owned(),
        agent_allowed_tools: vec!["search_log".to_owned()],
        requested_tool: "search_log".to_owned(),
        requester_tenant: Some(1),
        target_tenant: Some(1),
        is_platform_scope: false,
        current_policy_version: "v1".to_owned(),
        now_sec: 1000,
        approval_granted: false,
        approval_context: None,
        strict_approval_window: false,
    };
    let verdict = evaluate(&decision, &ctx);
    assert_eq!(
        verdict,
        Verdict::Deny("决策证据不足或模型不可用，无法判断".to_owned())
    );

    // 4) 执行器拒绝未通过仲裁的动作
    let mut exec = Executor::new(2, Duration::from_secs(1));
    let outcome = exec.execute("a_l0", "idem_a_l0", &verdict);
    assert!(matches!(outcome, task_executor::ExecuteOutcome::NotAllowed(_)));

    rt.complete("t_l0").unwrap();
    assert_eq!(rt.get("t_l0").unwrap().state, agent_runtime::TaskState::Completed);
}

#[test]
fn end_to_end_l3_approval_then_execute_with_rollback() {
    // L3 动作：未审批 → RequireApproval；审批后 → Allow；执行需回滚计划。
    let decision = AgentDecision {
        task_id: "t_l3".to_owned(),
        tenant_id: Some(1),
        agent_type: "security".to_owned(),
        finding_type: "cross_tenant_access_risk".to_owned(),
        risk_level: RiskLevel::L3,
        evidence_refs: vec!["evt_1".to_owned()],
        summary: "cross tenant".to_owned(),
        proposed_action: ProposedAction {
            action_type: ActionType::SuspendTenant,
            parameters: serde_json::json!({}),
        },
        policy_version: "v1".to_owned(),
        requires_approval: true,
        expires_at: Some("9999999999".to_owned()),
        confident: true,
    };
    let mut ctx = ValidationContext {
        agent_id: "agent_sec".to_owned(),
        agent_allowed_tools: vec!["suspend_tenant".to_owned()],
        requested_tool: "suspend_tenant".to_owned(),
        requester_tenant: Some(1),
        target_tenant: Some(1),
        is_platform_scope: false,
        current_policy_version: "v1".to_owned(),
        now_sec: 1000,
        approval_granted: false,
        approval_context: None,
        strict_approval_window: false,
    };
    assert!(matches!(evaluate(&decision, &ctx), Verdict::RequireApproval(_)));

    ctx.approval_granted = true;
    assert_eq!(evaluate(&decision, &ctx), Verdict::Allow);

    // 执行器接受 + 回滚记录
    let mut exec = Executor::new(2, Duration::from_secs(1));
    assert!(matches!(
        exec.execute("a_l3", "idem_a_l3", &Verdict::Allow),
        task_executor::ExecuteOutcome::Accepted(_)
    ));
    let mut rec = Executor::start_record("a_l3", "idem_a_l3");
    Executor::complete_record(&mut rec, true, vec!["evt_exec".to_owned()]);
    assert_eq!(rec.status, task_executor::ExecutionStatus::Succeeded);
    Executor::rollback_record(&mut rec);
    assert_eq!(rec.status, task_executor::ExecutionStatus::RolledBack);
}

#[test]
fn end_to_end_l4_never_auto_executes_even_with_approval() {
    let decision = AgentDecision {
        task_id: "t_l4".to_owned(),
        tenant_id: Some(1),
        agent_type: "security".to_owned(),
        finding_type: "audit_integrity_failure".to_owned(),
        risk_level: RiskLevel::L4,
        evidence_refs: vec![],
        summary: "delete".to_owned(),
        proposed_action: ProposedAction {
            action_type: ActionType::DeleteData,
            parameters: serde_json::json!({}),
        },
        policy_version: "v1".to_owned(),
        requires_approval: true,
        expires_at: None,
        confident: true,
    };
    let ctx = ValidationContext {
        agent_id: "agent_sec".to_owned(),
        agent_allowed_tools: vec!["delete_data".to_owned()],
        requested_tool: "delete_data".to_owned(),
        requester_tenant: Some(1),
        target_tenant: Some(1),
        is_platform_scope: false,
        current_policy_version: "v1".to_owned(),
        now_sec: 1000,
        approval_granted: true, // 即使审批通过也不行
        approval_context: None,
        strict_approval_window: false,
    };
    assert!(matches!(evaluate(&decision, &ctx), Verdict::Deny(_)));
}

#[test]
fn rollback_plan_validates_before_l2_execution() {
    let plan = RollbackPlan {
        conditions: vec!["error_rate>5%".to_owned()],
        steps: vec!["restore_prev".to_owned()],
        safely_reversible: true,
    };
    assert!(plan.validate().is_ok());
    let bad = RollbackPlan {
        conditions: vec![],
        steps: vec![],
        safely_reversible: true,
    };
    assert!(bad.validate().is_err());
}
