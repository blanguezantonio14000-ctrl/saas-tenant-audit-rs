//! V1.2 策略强制执行点 HTTP 集成测试（对标 AWS Gateway / Google PDP）。
//!
//! 验证三件事：
//! 1. deny-by-default：未评估就 execute → 403，handler 无法绕过；
//! 2. 判定即落审计：每次网关判定都写 store，可查；
//! 3. 审批后 Allow 放行（兼容 V1.1 闭环）。
//! 全部内存运行，不依赖 DB / 网络 / 真实模型。

use agent_runtime::{ModelAdapter, ModelOutput};
use agent_service::{api, state::AppState};
use agent_store::{AgentStore, InMemoryStore};
use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

struct ConfidentStub;
impl ModelAdapter for ConfidentStub {
    fn infer(&self, _p: &str) -> Result<ModelOutput, String> {
        Ok(ModelOutput {
            raw: "{}".to_owned(),
            model_version: "test-v1".to_owned(),
            confident: true,
        })
    }
}

fn app_with_store(store: Arc<dyn AgentStore>) -> Router {
    let state = AppState::with_store("t".to_owned(), store).with_model(Arc::new(ConfidentStub));
    api::router(state)
}

async fn call(app: &Router, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .header("x-internal-token", "t")
        .body(Body::from(body.map(|v| v.to_string()).unwrap_or_default()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

#[tokio::test]
async fn deny_by_default_without_evaluation() {
    let store: Arc<dyn AgentStore> = Arc::new(InMemoryStore::new());
    let app = app_with_store(store.clone());
    // 直接 execute 一个从未评估过的动作：网关应拒绝，handler 不可绕过。
    let (status, body) = call(&app, "POST", "/internal/actions/NOT_EVALUATED/execute", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "deny-by-default 失败: {body}");
    assert!(body["message"].as_str().unwrap_or("").contains("策略网关"));
}

#[tokio::test]
async fn audit_recorded_on_evaluation() {
    let store: Arc<dyn AgentStore> = Arc::new(InMemoryStore::new());
    let app = app_with_store(store.clone());

    // 建任务
    let (status, body) = call(
        &app,
        "POST",
        "/internal/agent/tasks",
        Some(json!({
            "agentType": "log_analyzer",
            "tenantId": 3,
            "idempotencyKey": "idem-audit-1",
            "findingType": "abnormal_error_rate",
            "summary": "错误率升高",
            "evidenceRefs": ["trace_1"]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let task_id = body["data"]["taskId"].as_str().unwrap().to_owned();

    // 策略评估
    let (status, body) = call(
        &app,
        "POST",
        "/internal/policies/evaluate",
        Some(json!({
            "taskId": task_id,
            "agentId": "log_analyzer",
            "requestedTool": "search_log",
            "targetTenant": 3,
            "actionType": "search_log",
            "riskLevel": "L0",
            "evidenceRefs": ["trace_1"],
            "summary": "错误率升高",
            "approved": false
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // 审计应已落库（判定即落）
    let decisions = store.list_decisions().await;
    assert!(!decisions.is_empty(), "策略判定未落审计");
    assert!(decisions.iter().any(|(id, _)| id == &task_id));
}

#[tokio::test]
async fn l3_approval_then_gateway_allows() {
    let store: Arc<dyn AgentStore> = Arc::new(InMemoryStore::new());
    let app = app_with_store(store.clone());

    let (_, body) = call(
        &app,
        "POST",
        "/internal/agent/tasks",
        Some(json!({
            "agentType": "security",
            "tenantId": 9,
            "idempotencyKey": "idem-l3-1",
            "findingType": "cross_tenant",
            "summary": "跨租户",
            "evidenceRefs": ["evt_1"]
        })),
    )
    .await;
    let task_id = body["data"]["taskId"].as_str().unwrap().to_owned();

    // L3 评估 → RequireApproval
    let (status, body) = call(
        &app,
        "POST",
        "/internal/policies/evaluate",
        Some(json!({
            "taskId": task_id,
            "agentId": "security",
            "requestedTool": "suspend_tenant",
            "targetTenant": 9,
            "actionType": "suspend_tenant",
            "riskLevel": "L3",
            "evidenceRefs": ["evt_1"],
            "summary": "跨租户",
            "approved": false
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["verdict"], "REQUIRE_APPROVAL");

    // 未审批 execute → 403
    let (status, _) = call(
        &app,
        "POST",
        &format!("/internal/actions/{task_id}/execute"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 审批
    let (status, _) = call(
        &app,
        "POST",
        "/internal/policies/approvals",
        Some(json!({"taskId": task_id, "approver": "hr_admin", "approved": true})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 审批后 execute → 网关复评 Allow → 200
    let (status, body) = call(
        &app,
        "POST",
        &format!("/internal/actions/{task_id}/execute"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "审批后网关未放行: {body}");
}
