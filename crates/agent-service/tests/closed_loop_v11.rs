//! V1.1 受控自动化闭环 HTTP 集成测试。
//!
//! 针对 V1.0 三处空壳做回归：审批门禁、动作状态查询、回滚状态机。
//! 同时覆盖负面路径：未审批执行、工具/动作错配、L4、取消任务、无 token。
//! 全部在内存中运行，不依赖 DB / 网络 / 真实模型。

use agent_runtime::{ModelAdapter, ModelOutput};
use agent_service::{api, state::AppState};
use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

/// 仅在测试里注入 confident=true 的模型，模拟"真实模型已给出有证据结论"。
/// 生产默认仍是 OfflineStub（confident=false），不会伪造结论。
struct ConfidentStub;

impl ModelAdapter for ConfidentStub {
    fn infer(&self, _prompt: &str) -> Result<ModelOutput, String> {
        Ok(ModelOutput {
            raw: "{}".to_owned(),
            model_version: "test-confident-v1".to_owned(),
            confident: true,
        })
    }
}

fn app() -> Router {
    let state = AppState::new("test-token".to_owned()).with_model(Arc::new(ConfidentStub));
    api::router(state)
}

async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
    token: Option<&str>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(t) = token {
        builder = builder.header("x-internal-token", t);
    }
    let req = builder
        .body(Body::from(body.map(|v| v.to_string()).unwrap_or_default()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

async fn create_task(app: &Router, idempotency_key: &str) -> String {
    let (status, body) = call(
        app,
        "POST",
        "/internal/agent/tasks",
        Some(json!({
            "agentType": "security",
            "tenantId": 7,
            "idempotencyKey": idempotency_key,
            "findingType": "cross_tenant_access",
            "summary": "跨租户访问",
            "evidenceRefs": ["evt_1", "trace_2"]
        })),
        Some("test-token"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "创建任务失败: {body}");
    body["data"]["taskId"].as_str().unwrap().to_owned()
}

async fn evaluate_l3(app: &Router, task_id: &str, tool: &str) -> (StatusCode, Value) {
    call(
        app,
        "POST",
        "/internal/policies/evaluate",
        Some(json!({
            "taskId": task_id,
            "agentId": "security",
            "requestedTool": tool,
            "targetTenant": 7,
            "actionType": "suspend_tenant",
            "riskLevel": "L0",             // 故意低估，策略引擎必须按真实 L3 处理
            "evidenceRefs": ["evt_1"],
            "summary": "跨租户访问",
            "approved": false,
            "expiresAt": "9999999999",
            "findingType": "cross_tenant_access"
        })),
        Some("test-token"),
    )
    .await
}

#[tokio::test]
async fn l3_requires_approval_then_can_execute_and_rollback() {
    let app = app();
    let task = create_task(&app, "idem-l3-happy").await;

    let (status, body) = evaluate_l3(&app, &task, "suspend_tenant").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["verdict"], "REQUIRE_APPROVAL", "{body}");
    assert_eq!(body["data"]["riskLevel"], "L3", "低估风险必须被纠正");

    // 未审批直接执行 → 403（V1.0 会返回 accepted=false 的 200，且审批写了也不读）
    let (status, body) = call(
        &app,
        "POST",
        &format!("/internal/actions/{task}/execute"),
        None,
        Some("test-token"),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    // 审批前 findings 保留证据引用
    let (_, findings) = call(&app, "GET", "/internal/agent/findings", None, Some("test-token")).await;
    let finds = findings["data"].as_array().unwrap();
    assert!(finds.iter().any(|f| f["evidenceRefs"][0] == "evt_1"));

    // 审批通过 → 复评得到 ALLOW
    let (status, body) = call(
        &app,
        "POST",
        "/internal/policies/approvals",
        Some(json!({
            "taskId": task,
            "approver": "hr_admin",
            "approved": true,
            "reason": "证据充分"
        })),
        Some("test-token"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["verdict"], "ALLOW", "审批后必须真正放行: {body}");

    // 执行 → 生成真实 action，且幂等
    let (status, body) = call(
        &app,
        "POST",
        &format!("/internal/actions/{task}/execute"),
        None,
        Some("test-token"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["state"], "ACCEPTED");
    assert_eq!(body["data"]["approver"], "hr_admin");
    let action_id = body["data"]["actionId"].as_str().unwrap().to_owned();

    let (_, dup) = call(
        &app,
        "POST",
        &format!("/internal/actions/{task}/execute"),
        None,
        Some("test-token"),
    )
    .await;
    assert!(dup["data"]["duplicate"].as_bool().unwrap());
    assert_eq!(dup["data"]["actionId"], action_id);

    // 查询真实状态（V1.0 永远返回 PENDING 占位）
    let (status, body) = call(
        &app,
        "GET",
        &format!("/internal/actions/{action_id}"),
        None,
        Some("test-token"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["state"], "ACCEPTED");
    assert_eq!(body["data"]["rollbackStatus"], "NONE");

    // 回滚 → 状态机推进，重复回滚幂等
    let (status, body) = call(
        &app,
        "POST",
        &format!("/internal/actions/{action_id}/rollback"),
        None,
        Some("test-token"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["state"], "ROLLED_BACK");

    let (_, body) = call(
        &app,
        "POST",
        &format!("/internal/actions/{action_id}/rollback"),
        None,
        Some("test-token"),
    )
    .await;
    assert!(body["data"]["duplicate"].as_bool().unwrap());
}

#[tokio::test]
async fn tool_action_mismatch_is_denied() {
    let app = app();
    let task = create_task(&app, "idem-mismatch").await;
    // 用只读工具 search_log 去执行 suspend_tenant，必须拒绝（V1.1 新增门禁）
    let (status, body) = evaluate_l3(&app, &task, "search_log").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["verdict"], "DENY", "{body}");
    assert!(body["data"]["reason"].as_str().unwrap().contains("不一致"));
}

#[tokio::test]
async fn l4_is_denied_even_after_approval_request() {
    let app = app();
    let task = create_task(&app, "idem-l4").await;
    let (status, body) = call(
        &app,
        "POST",
        "/internal/policies/evaluate",
        Some(json!({
            "taskId": task,
            "agentId": "security",
            "requestedTool": "delete_data",
            "targetTenant": 7,
            "actionType": "delete_data",
            "riskLevel": "L4",
            "evidenceRefs": ["evt_del"],
            "summary": "删除审计数据",
            "approved": true,
            "expiresAt": "9999999999"
        })),
        Some("test-token"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["verdict"], "DENY");

    let (status, _) = call(
        &app,
        "POST",
        &format!("/internal/actions/{task}/execute"),
        None,
        Some("test-token"),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn cancelled_task_cannot_execute() {
    let app = app();
    let task = create_task(&app, "idem-cancelled").await;
    let (status, _) = evaluate_l3(&app, &task, "suspend_tenant").await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = call(
        &app,
        "POST",
        &format!("/internal/agent/tasks/{task}/cancel"),
        None,
        Some("test-token"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = call(
        &app,
        "POST",
        "/internal/policies/approvals",
        Some(json!({"taskId": task, "approver": "hr", "approved": true})),
        Some("test-token"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = call(
        &app,
        "POST",
        &format!("/internal/actions/{task}/execute"),
        None,
        Some("test-token"),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn internal_token_is_required() {
    let app = app();
    let (status, _) = call(&app, "GET", "/internal/agent/findings", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = call(&app, "GET", "/health", None, None).await;
    assert_eq!(status, StatusCode::OK);
}
