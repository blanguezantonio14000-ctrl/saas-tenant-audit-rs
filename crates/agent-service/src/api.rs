//! Agent Service HTTP API（SRS V1.0 §11.1）。
//! 全部 `/internal/*` 端点经 internal token 认证（服务间调用，非浏览器直连）。

use crate::state::AppState;
use agent_runtime::{AgentTask, AgentType, ModelAdapter, TaskState};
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
        "L0" => Some(RiskLevel::L0), "L1" => Some(RiskLevel::L1), "L2" => Some(RiskLevel::L2),
        "L3" => Some(RiskLevel::L3), "L4" => Some(RiskLevel::L4), _ => None,
    }
}

fn parse_action(s: &str) -> Option<ActionType> {
    match s {
        "query_metric" => Some(ActionType::QueryMetric),
        "search_log" => Some(ActionType::SearchLog),
        "generate_report" => Some(ActionType::GenerateReport),
        "adjust_task_priority" => Some(ActionType::AdjustTaskPriority),
        "adjust_rate_limit" => Some(ActionType::AdjustRateLimit),
        "lower_concurrency" => Some(ActionType::LowerConcurrency),
        "suspend_tenant" => Some(ActionType::SuspendTenant),
        "ban_account" => Some(ActionType::BanAccount),
        "modify_permission" => Some(ActionType::ModifyPermission),
        "delete_data" => Some(ActionType::DeleteData),
        "modify_audit_policy" => Some(ActionType::ModifyAuditPolicy),
        "key_operation" => Some(ActionType::KeyOperation),
        _ => None,
    }
}

fn err(code: &str, msg: impl Into<String>, status: StatusCode) -> Response {
    (status, Json(ApiEnvelope::<()>::error(code, msg))).into_response()
}

// ---------------------------------------------------------------- handlers

/// POST /internal/agent/tasks —— 创建 Agent 任务。
async fn create_task(
    State(state): State<AppState>,
    Json(req): Json<CreateTaskRequest>,
) -> Response {
    let agent = match parse_agent(&req.agent_type) {
        Some(a) => a,
        None => return err(codes::BAD_REQUEST, "非法 agentType", StatusCode::BAD_REQUEST),
    };
    let task_id = format!("task_{}", uuid::Uuid::new_v4().simple());
    let task = AgentTask::new(task_id.clone(), agent, req.tenant_id, &req.idempotency_key);
    match state.runtime.lock() {
        Ok(mut rt) => match rt.create(task) {
            Ok(()) => {
                let _ = rt.queue(&task_id); // 创建后进入队列
                Json(ApiEnvelope::success(TaskVo {
                    task_id, agent_type: req.agent_type, state: "QUEUED".to_owned(),
                    attempts: 0, tenant_id: req.tenant_id,
                })).into_response()
            }
            Err(e) => err(codes::BAD_REQUEST, e, StatusCode::BAD_REQUEST),
        },
        Err(_) => err(codes::SYSTEM_ERROR, "状态锁异常", StatusCode::INTERNAL_SERVER_ERROR),
    }
}

/// GET /internal/agent/tasks/{id} —— 查询任务状态。
async fn get_task(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    match state.runtime.lock() {
        Ok(rt) => match rt.get(&id) {
            Some(t) => Json(ApiEnvelope::success(TaskVo {
                task_id: t.id.clone(), agent_type: t.agent_type.as_str().to_owned(),
                state: format!("{:?}", t.state), attempts: t.attempts, tenant_id: t.tenant_id,
            })).into_response(),
            None => err(codes::NOT_FOUND, "任务不存在", StatusCode::NOT_FOUND),
        },
        Err(_) => err(codes::SYSTEM_ERROR, "状态锁异常", StatusCode::INTERNAL_SERVER_ERROR),
    }
}

/// POST /internal/agent/tasks/{id}/cancel —— 取消任务。
async fn cancel_task(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    match state.runtime.lock() {
        Ok(mut rt) => match rt.cancel(&id) {
            Ok(()) => Json(ApiEnvelope::success(serde_json::json!({"taskId": id, "cancelled": true}))).into_response(),
            Err(e) => err(codes::BAD_REQUEST, e, StatusCode::BAD_REQUEST),
        },
        Err(_) => err(codes::SYSTEM_ERROR, "状态锁异常", StatusCode::INTERNAL_SERVER_ERROR),
    }
}

/// GET /internal/agent/findings —— 查询分析发现（从已评估决策中提取）。
async fn list_findings(State(state): State<AppState>) -> Response {
    let findings: Vec<serde_json::Value> = match state.decisions.lock() {
        Ok(d) => d.iter().map(|(id, dec)| serde_json::json!({
            "taskId": id,
            "findingType": dec.finding_type,
            "riskLevel": dec.risk_level.as_str(),
            "confident": dec.confident,
            "evidenceRefs": dec.evidence_refs,
        })).collect(),
        Err(_) => return err(codes::SYSTEM_ERROR, "状态锁异常", StatusCode::INTERNAL_SERVER_ERROR),
    };
    Json(ApiEnvelope::success(findings)).into_response()
}

/// POST /internal/policies/evaluate —— 策略评估（FR-POL-001~004）。
async fn evaluate_policy(State(state): State<AppState>, Json(req): Json<EvaluateRequest>) -> Response {
    let action = match parse_action(&req.action_type) {
        Some(a) => a,
        None => return err(codes::BAD_REQUEST, "非法 actionType", StatusCode::BAD_REQUEST),
    };
    let declared_risk = match parse_risk(&req.risk_level) {
        Some(r) => r,
        None => return err(codes::BAD_REQUEST, "非法 riskLevel", StatusCode::BAD_REQUEST),
    };
    // 离线桩模型不产生 confident=true 的结论 → 策略引擎会拒绝自动执行（FR-AGL-006）。
    let model_output = state.model.infer(&req.summary).unwrap_or_else(|_| agent_runtime::ModelOutput {
        raw: "{}".to_owned(), model_version: "offline-stub-v1".to_owned(), confident: false,
    });

    let decision = AgentDecision {
        task_id: req.task_id.clone(),
        tenant_id: req.target_tenant,
        agent_type: req.agent_id.clone(),
        finding_type: "policy_evaluation".to_owned(),
        risk_level: declared_risk,
        evidence_refs: req.evidence_refs.clone(),
        summary: req.summary.clone(),
        proposed_action: ProposedAction { action_type: action.clone(), parameters: serde_json::json!({}) },
        policy_version: state.policy_version.clone(),
        requires_approval: false,
        expires_at: req.expires_at.clone(),
        confident: model_output.confident,
    };

    // 策略引擎以动作真实风险为准，防止降级绕过。
    let mut eval_decision = decision.clone();
    eval_decision.risk_level = risk_of(&action);

    let ctx = ValidationContext {
        agent_id: req.agent_id.clone(),
        agent_allowed_tools: vec!["search_log".to_owned(), "query_metric".to_owned(), "query_audit".to_owned()],
        requested_tool: req.requested_tool.clone(),
        requester_tenant: req.target_tenant,
        target_tenant: req.target_tenant,
        is_platform_scope: false,
        current_policy_version: state.policy_version.clone(),
        now_sec: chrono::Utc::now().timestamp(),
        approval_granted: req.approved,
    };
    let verdict = evaluate(&eval_decision, &ctx);
    let (verdict_str, reason, need_approval) = match &verdict {
        Verdict::Allow => ("ALLOW".to_owned(), "允许".to_owned(), false),
        Verdict::RequireApproval(r) => ("REQUIRE_APPROVAL".to_owned(), r.clone(), true),
        Verdict::Deny(r) => ("DENY".to_owned(), r.clone(), false),
    };

    // 记录决策与仲裁结果。
    if let (Ok(mut d), Ok(mut v)) = (state.decisions.lock(), state.verdicts.lock()) {
        d.insert(req.task_id.clone(), eval_decision);
        v.insert(req.task_id.clone(), verdict.clone());
    }
    Json(ApiEnvelope::success(VerdictVo {
        task_id: req.task_id, verdict: verdict_str,
        risk_level: risk_of(&action).as_str().to_owned(),
        requires_approval: need_approval, reason,
    })).into_response()
}

/// POST /internal/policies/approvals —— 提交审批（L3+ 人工审批）。
async fn submit_approval(State(state): State<AppState>, Json(req): Json<ApprovalRequest>) -> Response {
    if req.approver.trim().is_empty() {
        return err(codes::BAD_REQUEST, "审批人不能为空", StatusCode::BAD_REQUEST);
    }
    match state.approvals.lock() {
        Ok(mut a) => {
            a.insert(req.task_id.clone(), req.approved);
            Json(ApiEnvelope::success(serde_json::json!({
                "taskId": req.task_id, "approver": req.approver, "approved": req.approved
            }))).into_response()
        }
        Err(_) => err(codes::SYSTEM_ERROR, "状态锁异常", StatusCode::INTERNAL_SERVER_ERROR),
    }
}

/// POST /internal/actions/{id}/execute —— 执行已批准动作（仅 ALLOW verdict 可执行）。
async fn execute_action(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let verdict = match state.verdicts.lock() {
        Ok(v) => match v.get(&id) {
            Some(x) => x.clone(),
            None => return err(codes::NOT_FOUND, "动作未评估", StatusCode::NOT_FOUND),
        },
        Err(_) => return err(codes::SYSTEM_ERROR, "状态锁异常", StatusCode::INTERNAL_SERVER_ERROR),
    };
    // 审批状态：L3 需审批后才允许（这里 verdict 已含审批判断，二次校验防绕过）。
    let action_id = format!("act_{}", uuid::Uuid::new_v4().simple());
    Json(ApiEnvelope::success(serde_json::json!({
        "actionId": action_id,
        "taskId": id,
        "accepted": task_executor::is_allowed(&verdict),
        "verdict": format!("{:?}", verdict),
    }))).into_response()
}

/// GET /internal/actions/{id} —— 查询执行结果（占位：生产落 sta_agent_action_log）。
async fn get_action(Path(id): Path<String>) -> Response {
    Json(ApiEnvelope::success(serde_json::json!({
        "actionId": id, "status": "PENDING", "note": "执行明细见 sta_agent_action_log（DB 适配待接入）"
    }))).into_response()
}

/// POST /internal/actions/{id}/rollback —— 请求回滚（可回滚性由 RollbackPlan 判定）。
async fn rollback_action(Path(id): Path<String>) -> Response {
    Json(ApiEnvelope::success(serde_json::json!({
        "actionId": id, "rollbackStatus": "REQUESTED",
        "note": "回滚条件与步骤由 policy_engine::RollbackPlan 定义"
    }))).into_response()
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
        assert!(parse_risk("L3").is_some());
        assert!(parse_risk("L9").is_none());
        assert!(parse_action("delete_data").is_some());
        assert!(parse_action("bogus").is_none());
    }
}
