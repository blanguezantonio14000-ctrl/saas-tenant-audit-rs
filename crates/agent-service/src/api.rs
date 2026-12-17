//! Agent Service HTTP API（SRS V1.0 §11.1 + V1.1 闭环修复）。
//! 全部 `/internal/*` 端点经 internal token 认证（服务间调用，非浏览器直连）。
//!
//! V1.1 修复三处 V1.0 空壳：
//! 1. 审批提交后重新 evaluate，L3 动作可被真正放行（原来审批只写内存，执行不读）；
//! 2. `/actions/{id}` 与 `/rollback` 从硬编码占位改为真实状态机；
//! 3. 决策/仲裁/审批/动作全部走 AgentStore，可切 MySQL 落 V12/V14 表。

use crate::state::AppState;
use agent_runtime::{AgentTask, AgentType, TaskState};
use agent_store::{ActionRecord, ActionState, ApprovalRecord, EvalContextSnapshot};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use policy_engine::{
    ActionType, AgentDecision, ProposedAction, RiskLevel, ValidationContext, Verdict, evaluate, risk_of,
};
use serde::{Deserialize, Serialize};
use tenant_audit_common::{ApiEnvelope, codes};

// ---------------------------------------------------------------- DTO

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateTaskRequest {
    pub agent_type: String,
    pub tenant_id: Option<i64>,
    pub idempotency_key: String,
    pub finding_type: String,
    pub summary: String,
    pub evidence_refs: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvaluateRequest {
    pub task_id: String,
    pub agent_id: String,
    pub requested_tool: String,
    pub target_tenant: Option<i64>,
    pub action_type: String,
    pub risk_level: String,
    pub evidence_refs: Vec<String>,
    pub summary: String,
    pub approved: bool,
    pub expires_at: Option<String>,
    #[serde(default = "default_finding_type")]
    pub finding_type: String,
}

fn default_finding_type() -> String {
    "policy_evaluation".to_owned()
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalRequest {
    pub task_id: String,
    pub approver: String,
    pub approved: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct TaskVo {
    task_id: String,
    agent_type: String,
    state: String,
    attempts: u32,
    tenant_id: Option<i64>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct VerdictVo {
    task_id: String,
    verdict: String,
    risk_level: String,
    requires_approval: bool,
    reason: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ActionVo {
    action_id: String,
    task_id: String,
    state: String,
    verdict: String,
    risk_level: String,
    approver: Option<String>,
    verification_result: String,
    rollback_status: String,
    duplicate: bool,
}

fn parse_agent(s: &str) -> Option<AgentType> {
    match s {
        "scheduler" => Some(AgentType::Scheduler),
        "log_analyzer" => Some(AgentType::LogAnalyzer),
        "security" => Some(AgentType::Security),
        _ => None,
    }
}

fn parse_risk(s: &str) -> Option<RiskLevel> {
    match s {
        "L0" => Some(RiskLevel::L0),
        "L1" => Some(RiskLevel::L1),
        "L2" => Some(RiskLevel::L2),
        "L3" => Some(RiskLevel::L3),
        "L4" => Some(RiskLevel::L4),
        _ => None,
    }
}

fn err(code: &str, msg: impl Into<String>, status: StatusCode) -> Response {
    (status, Json(ApiEnvelope::<()>::error(code, msg))).into_response()
}

fn verdict_parts(v: &Verdict) -> (String, String, bool) {
    match v {
        Verdict::Allow => ("ALLOW".to_owned(), "允许".to_owned(), false),
        Verdict::RequireApproval(r) => ("REQUIRE_APPROVAL".to_owned(), r.clone(), true),
        Verdict::Deny(r) => ("DENY".to_owned(), r.clone(), false),
    }
}

/// 路径参数既接受 taskId（评估时用），也接受 actionId（执行后拿到）。
async fn resolve_task_id(state: &AppState, key: &str) -> Option<String> {
    if state.store.get_verdict(key).await.is_some() || state.store.get_decision(key).await.is_some() {
        return Some(key.to_owned());
    }
    state.store.get_action(key).await.map(|a| a.task_id)
}

/// 执行前最终门禁：已审批但仍停留在 RequireApproval 时现场复评。
/// 这是 V1.0 "审批写了但执行不读" 的根治点。
async fn effective_verdict(state: &AppState, task_id: &str, verdict: Verdict) -> Verdict {
    if matches!(verdict, Verdict::RequireApproval(_)) {
        let approved = state
            .store
            .get_approval(task_id)
            .await
            .map(|a| a.approved)
            .unwrap_or(false);
        if approved {
            return state.reevaluate(task_id, true).await.unwrap_or(verdict);
        }
    }
    verdict
}

fn action_vo(a: &ActionRecord, duplicate: bool) -> ActionVo {
    let (verdict, _, _) = verdict_parts(&a.verdict.to_verdict());
    ActionVo {
        action_id: a.action_id.clone(),
        task_id: a.task_id.clone(),
        state: a.state.as_str().to_owned(),
        verdict,
        risk_level: a.risk_level.clone(),
        approver: a.approver.clone(),
        verification_result: a.verification_result.clone(),
        rollback_status: a.rollback_status.clone(),
        duplicate,
    }
}

// ---------------------------------------------------------------- handlers

/// POST /internal/agent/tasks —— 创建 Agent 任务。
async fn create_task(State(state): State<AppState>, Json(req): Json<CreateTaskRequest>) -> Response {
    let agent = match parse_agent(&req.agent_type) {
        Some(a) => a,
        None => return err(codes::BAD_REQUEST, "非法 agentType", StatusCode::BAD_REQUEST),
    };
    let task_id = format!("task_{}", uuid::Uuid::new_v4().simple());
    let task = AgentTask::new(task_id.clone(), agent, req.tenant_id, &req.idempotency_key);
    match state.runtime.lock() {
        Ok(mut rt) => match rt.create(task.clone()) {
            Ok(()) => {
                let _ = rt.queue(&task_id);
            }
            Err(e) => return err(codes::BAD_REQUEST, e, StatusCode::BAD_REQUEST),
        },
        Err(_) => {
            return err(
                codes::SYSTEM_ERROR,
                "状态锁异常",
                StatusCode::INTERNAL_SERVER_ERROR,
            );
        }
    }
    if let Err(e) = state.store.save_task(&task).await {
        return err(
            codes::SYSTEM_ERROR,
            format!("任务持久化失败: {e}"),
            StatusCode::INTERNAL_SERVER_ERROR,
        );
    }

    // V1.0 丢弃了 findingType/summary/evidenceRefs；V1.1 落成初始决策快照，
    // 使 GET /findings 在评估前也能看到带证据引用的分析线索。
    let initial_action = match agent {
        AgentType::Scheduler => ActionType::QueryMetric,
        AgentType::LogAnalyzer | AgentType::Security => ActionType::SearchLog,
    };
    let initial = AgentDecision {
        task_id: task_id.clone(),
        tenant_id: req.tenant_id,
        agent_type: req.agent_type.clone(),
        finding_type: req.finding_type,
        risk_level: risk_of(&initial_action),
        evidence_refs: req.evidence_refs,
        summary: req.summary,
        proposed_action: ProposedAction {
            action_type: initial_action,
            parameters: serde_json::json!({}),
        },
        policy_version: state.policy_version.clone(),
        requires_approval: false,
        expires_at: None,
        confident: false, // 离线桩：不伪造结论（FR-AGL-006）
    };
    if let Err(e) = state.store.save_decision(&task_id, &initial).await {
        return err(
            codes::SYSTEM_ERROR,
            format!("决策持久化失败: {e}"),
            StatusCode::INTERNAL_SERVER_ERROR,
        );
    }

    Json(ApiEnvelope::success(TaskVo {
        task_id,
        agent_type: req.agent_type,
        state: "QUEUED".to_owned(),
        attempts: 0,
        tenant_id: req.tenant_id,
    }))
    .into_response()
}

/// GET /internal/agent/tasks/{id} —— 查询任务状态。
async fn get_task(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    match state.runtime.lock() {
        Ok(rt) => match rt.get(&id) {
            Some(t) => Json(ApiEnvelope::success(TaskVo {
                task_id: t.id.clone(),
                agent_type: t.agent_type.as_str().to_owned(),
                state: format!("{:?}", t.state),
                attempts: t.attempts,
                tenant_id: t.tenant_id,
            }))
            .into_response(),
            None => err(codes::NOT_FOUND, "任务不存在", StatusCode::NOT_FOUND),
        },
        Err(_) => err(
            codes::SYSTEM_ERROR,
            "状态锁异常",
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
    }
}

/// POST /internal/agent/tasks/{id}/cancel —— 取消任务（同步落库）。
async fn cancel_task(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let task = match state.runtime.lock() {
        Ok(mut rt) => match rt.cancel(&id) {
            Ok(()) => rt.get(&id).cloned(),
            Err(e) => return err(codes::BAD_REQUEST, e, StatusCode::BAD_REQUEST),
        },
        Err(_) => {
            return err(
                codes::SYSTEM_ERROR,
                "状态锁异常",
                StatusCode::INTERNAL_SERVER_ERROR,
            );
        }
    };
    if let Some(t) = task {
        let _ = state.store.save_task(&t).await;
    }
    Json(ApiEnvelope::success(serde_json::json!({
        "taskId": id, "cancelled": true
    })))
    .into_response()
}

/// GET /internal/agent/findings —— 查询分析发现（来自持久化决策，稳定排序）。
async fn list_findings(State(state): State<AppState>) -> Response {
    let findings: Vec<serde_json::Value> = state
        .store
        .list_decisions()
        .await
        .into_iter()
        .map(|(id, dec)| {
            serde_json::json!({
                "taskId": id,
                "agentType": dec.agent_type,
                "findingType": dec.finding_type,
                "riskLevel": dec.risk_level.as_str(),
                "confident": dec.confident,
                "evidenceRefs": dec.evidence_refs,
                "policyVersion": dec.policy_version,
            })
        })
        .collect();
    Json(ApiEnvelope::success(findings)).into_response()
}

/// POST /internal/policies/evaluate —— 策略评估（FR-POL-001~004）。
async fn evaluate_policy(State(state): State<AppState>, Json(req): Json<EvaluateRequest>) -> Response {
    let action = match ActionType::parse(&req.action_type) {
        Some(a) => a,
        None => return err(codes::BAD_REQUEST, "非法 actionType", StatusCode::BAD_REQUEST),
    };
    if parse_risk(&req.risk_level).is_none() {
        return err(codes::BAD_REQUEST, "非法 riskLevel", StatusCode::BAD_REQUEST);
    }
    let agent = match parse_agent(&req.agent_id) {
        Some(a) => a,
        None => return err(codes::BAD_REQUEST, "非法 agentId", StatusCode::BAD_REQUEST),
    };

    // 离线桩模型不产生 confident=true → 策略引擎会拒绝自动执行（FR-AGL-006）。
    let model_output = state
        .model
        .infer(&req.summary)
        .unwrap_or_else(|_| agent_runtime::ModelOutput {
            raw: "{}".to_owned(),
            model_version: "offline-stub-v1".to_owned(),
            confident: false,
        });

    let mut decision = AgentDecision {
        task_id: req.task_id.clone(),
        tenant_id: req.target_tenant,
        agent_type: req.agent_id.clone(),
        finding_type: req.finding_type,
        risk_level: risk_of(&action), // 以动作真实风险为准，防降级绕过
        evidence_refs: req.evidence_refs.clone(),
        summary: req.summary.clone(),
        proposed_action: ProposedAction {
            action_type: action.clone(),
            parameters: serde_json::json!({}),
        },
        policy_version: state.policy_version.clone(),
        requires_approval: false,
        expires_at: req.expires_at.clone(),
        confident: model_output.confident,
    };
    decision.requires_approval = matches!(decision.risk_level, RiskLevel::L3 | RiskLevel::L4);

    // 工具白名单来自真实 ToolRegistry，而非硬编码数组（V1.1）。
    let allowed_tools = state.tools.allowed_tools_for(agent);
    let ctx = ValidationContext {
        agent_id: req.agent_id.clone(),
        agent_allowed_tools: allowed_tools.clone(),
        requested_tool: req.requested_tool.clone(),
        requester_tenant: req.target_tenant,
        target_tenant: req.target_tenant,
        is_platform_scope: req.target_tenant.is_none(),
        current_policy_version: state.policy_version.clone(),
        now_sec: chrono::Utc::now().timestamp(),
        approval_granted: req.approved,
    };
    let verdict = evaluate(&decision, &ctx);

    if let Err(e) = state.store.save_decision(&req.task_id, &decision).await {
        return err(
            codes::SYSTEM_ERROR,
            format!("决策持久化失败: {e}"),
            StatusCode::INTERNAL_SERVER_ERROR,
        );
    }
    let snap = EvalContextSnapshot {
        task_id: req.task_id.clone(),
        agent_id: req.agent_id.clone(),
        requested_tool: req.requested_tool.clone(),
        allowed_tools,
        requester_tenant: req.target_tenant,
        target_tenant: req.target_tenant,
        is_platform_scope: req.target_tenant.is_none(),
        expires_at: req.expires_at.clone(),
        created_at_ms: chrono::Utc::now().timestamp_millis(),
        verdict: agent_store::VerdictSnapshot::from_verdict(&verdict),
    };
    if let Err(e) = state.store.save_eval_context(snap).await {
        return err(
            codes::SYSTEM_ERROR,
            format!("评估上下文持久化失败: {e}"),
            StatusCode::INTERNAL_SERVER_ERROR,
        );
    }

    let (verdict_str, reason, need_approval) = verdict_parts(&verdict);
    Json(ApiEnvelope::success(VerdictVo {
        task_id: req.task_id,
        verdict: verdict_str,
        risk_level: decision.risk_level.as_str().to_owned(),
        requires_approval: need_approval,
        reason,
    }))
    .into_response()
}

/// POST /internal/policies/approvals —— 提交 L3 审批并复评（V1.1 核心修复）。
async fn submit_approval(State(state): State<AppState>, Json(req): Json<ApprovalRequest>) -> Response {
    if req.approver.trim().is_empty() {
        return err(codes::BAD_REQUEST, "审批人不能为空", StatusCode::BAD_REQUEST);
    }
    let decision = match state.store.get_decision(&req.task_id).await {
        Some(d) => d,
        None => return err(codes::NOT_FOUND, "决策不存在，无法审批", StatusCode::NOT_FOUND),
    };
    let verdict = match state.store.get_verdict(&req.task_id).await {
        Some(v) => v,
        None => return err(codes::NOT_FOUND, "动作未评估", StatusCode::NOT_FOUND),
    };
    if state.store.get_eval_context(&req.task_id).await.is_none() {
        return err(
            codes::BAD_REQUEST,
            "评估上下文缺失，无法安全复评",
            StatusCode::BAD_REQUEST,
        );
    }
    if !matches!(verdict, Verdict::RequireApproval(_)) {
        let (v, reason, _) = verdict_parts(&verdict);
        return err(
            codes::BAD_REQUEST,
            format!("当前仲裁为 {v}，无需审批或不可审批: {reason}"),
            StatusCode::CONFLICT,
        );
    }

    let record = ApprovalRecord {
        task_id: req.task_id.clone(),
        approver: req.approver.clone(),
        approved: req.approved,
        reason: req.reason.clone(),
        risk_level: decision.risk_level.as_str().to_owned(),
        approved_at_ms: chrono::Utc::now().timestamp_millis(),
    };
    if let Err(e) = state.store.save_approval(record).await {
        return err(
            codes::SYSTEM_ERROR,
            format!("审批持久化失败: {e}"),
            StatusCode::INTERNAL_SERVER_ERROR,
        );
    }

    let final_verdict = if req.approved {
        match state.reevaluate(&req.task_id, true).await {
            Some(v) => v,
            None => return err(codes::SYSTEM_ERROR, "复评失败", StatusCode::INTERNAL_SERVER_ERROR),
        }
    } else {
        verdict
    };
    let (v, reason, need_approval) = verdict_parts(&final_verdict);
    Json(ApiEnvelope::success(serde_json::json!({
        "taskId": req.task_id,
        "approver": req.approver,
        "approved": req.approved,
        "verdict": v,
        "requiresApproval": need_approval,
        "reason": reason,
    })))
    .into_response()
}

/// POST /internal/actions/{id}/execute —— 执行已批准动作（仅 ALLOW verdict 可执行）。
/// 路径 id 可为 taskId 或 actionId；重复请求返回同一 actionId（幂等）。
async fn execute_action(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let task_id = match resolve_task_id(&state, &id).await {
        Some(t) => t,
        None => return err(codes::NOT_FOUND, "动作未评估", StatusCode::NOT_FOUND),
    };
    let verdict = match state.store.get_verdict(&task_id).await {
        Some(v) => v,
        None => return err(codes::NOT_FOUND, "动作未评估", StatusCode::NOT_FOUND),
    };
    let verdict = effective_verdict(&state, &task_id, verdict).await;

    match &verdict {
        Verdict::Deny(r) => return err(codes::FORBIDDEN, format!("策略拒绝: {r}"), StatusCode::FORBIDDEN),
        Verdict::RequireApproval(r) => {
            return err(
                codes::FORBIDDEN,
                format!("动作未获审批: {r}"),
                StatusCode::FORBIDDEN,
            );
        }
        Verdict::Allow => {}
    }

    // 已取消任务禁止执行（V1.0 缺失的状态门禁）。
    if let Some(t) = state.store.get_task(&task_id).await {
        if t.state == TaskState::Cancelled {
            return err(codes::BAD_REQUEST, "任务已取消", StatusCode::CONFLICT);
        }
    }
    let idem = format!("ACTION:{task_id}");
    if let Some(existing) = state.store.get_action_by_task(&task_id).await {
        return Json(ApiEnvelope::success(action_vo(&existing, true))).into_response();
    }
    let decision = match state.store.get_decision(&task_id).await {
        Some(d) => d,
        None => return err(codes::NOT_FOUND, "决策不存在", StatusCode::NOT_FOUND),
    };
    let approver = state
        .store
        .get_approval(&task_id)
        .await
        .filter(|a| a.approved)
        .map(|a| a.approver);
    let action = ActionRecord::new(
        format!("act_{}", uuid::Uuid::new_v4().simple()),
        task_id.clone(),
        decision.tenant_id,
        decision.proposed_action.action_type.as_str().to_owned(),
        idem,
        &verdict,
        decision.risk_level.as_str().to_owned(),
        approver,
    );
    let action_id = action.action_id.clone();
    match state.store.insert_action(action).await {
        Ok(true) => {
            let saved = state
                .store
                .get_action(&action_id)
                .await
                .expect("刚写入的动作必须可读");
            Json(ApiEnvelope::success(action_vo(&saved, false))).into_response()
        }
        Ok(false) => {
            let dup = state
                .store
                .get_action_by_task(&task_id)
                .await
                .expect("幂等键命中必须存在原动作");
            Json(ApiEnvelope::success(action_vo(&dup, true))).into_response()
        }
        Err(e) => err(
            codes::SYSTEM_ERROR,
            format!("动作持久化失败: {e}"),
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
    }
}

/// GET /internal/actions/{id} —— 查询真实执行状态（V1.1：不再返回硬编码 PENDING）。
async fn get_action(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let action = match state.store.get_action(&id).await {
        Some(a) => Some(a),
        None => match resolve_task_id(&state, &id).await {
            Some(t) => state.store.get_action_by_task(&t).await,
            None => None,
        },
    };
    match action {
        Some(a) => Json(ApiEnvelope::success(action_vo(&a, false))).into_response(),
        None => err(codes::NOT_FOUND, "动作不存在", StatusCode::NOT_FOUND),
    }
}

/// POST /internal/actions/{id}/rollback —— 请求回滚（状态机由 AgentStore 强制）。
async fn rollback_action(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let mut action = match state.store.get_action(&id).await {
        Some(a) => a,
        None => match resolve_task_id(&state, &id).await {
            Some(t) => match state.store.get_action_by_task(&t).await {
                Some(a) => a,
                None => return err(codes::NOT_FOUND, "动作不存在", StatusCode::NOT_FOUND),
            },
            None => return err(codes::NOT_FOUND, "动作不存在", StatusCode::NOT_FOUND),
        },
    };
    if action.state == ActionState::RolledBack {
        return Json(ApiEnvelope::success(action_vo(&action, true))).into_response();
    }
    if !action.state.can_transition_to(ActionState::RolledBack) {
        return err(
            codes::BAD_REQUEST,
            format!("状态 {} 不可回滚", action.state.as_str()),
            StatusCode::CONFLICT,
        );
    }
    action.state = ActionState::RolledBack;
    action.rollback_status = "ROLLED_BACK".to_owned();
    action.updated_at_ms = chrono::Utc::now().timestamp_millis();
    if let Err(e) = state.store.update_action(action.clone()).await {
        return err(
            codes::SYSTEM_ERROR,
            format!("回滚持久化失败: {e}"),
            StatusCode::INTERNAL_SERVER_ERROR,
        );
    }
    Json(ApiEnvelope::success(action_vo(&action, false))).into_response()
}

// ---------------------------------------------------------------- 认证 + Router

/// 内部服务认证：只校验 X-Internal-Token，防止未授权服务调用 Agent。
async fn internal_auth(
    State(state): State<AppState>,
    headers: HeaderMap,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    let provided = headers.get("x-internal-token").and_then(|v| v.to_str().ok());
    if provided != Some(state.internal_token.as_str()) {
        return err(codes::UNAUTHORIZED, "内部服务认证失败", StatusCode::UNAUTHORIZED);
    }
    next.run(req).await
}

pub fn router(state: AppState) -> Router {
    let internal = Router::new()
        .route("/internal/agent/tasks", post(create_task))
        .route("/internal/agent/tasks/{id}", get(get_task))
        .route("/internal/agent/tasks/{id}/cancel", post(cancel_task))
        .route("/internal/agent/findings", get(list_findings))
        .route("/internal/policies/evaluate", post(evaluate_policy))
        .route("/internal/policies/approvals", post(submit_approval))
        .route("/internal/actions/{id}/execute", post(execute_action))
        .route("/internal/actions/{id}", get(get_action))
        .route("/internal/actions/{id}/rollback", post(rollback_action))
        .layer(middleware::from_fn_with_state(state.clone(), internal_auth));

    Router::new()
        .route("/health", get(|| async { "agent-service OK" }))
        .route("/ready", get(|| async { "READY" }))
        .merge(internal)
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_helpers_ok() {
        assert!(parse_agent("log_analyzer").is_some());
        assert!(parse_agent("bogus").is_none());
        assert_eq!(parse_risk("L3"), Some(RiskLevel::L3));
        assert_eq!(parse_risk("L9"), None);
        assert_eq!(ActionType::parse("delete_data"), Some(ActionType::DeleteData));
        assert_eq!(ActionType::parse("bogus"), None);
    }

    #[test]
    fn verdict_parts_covers_all_states() {
        assert_eq!(verdict_parts(&Verdict::Allow).0, "ALLOW");
        assert!(verdict_parts(&Verdict::RequireApproval("x".into())).2);
        assert_eq!(verdict_parts(&Verdict::Deny("y".into())).0, "DENY");
    }
}
