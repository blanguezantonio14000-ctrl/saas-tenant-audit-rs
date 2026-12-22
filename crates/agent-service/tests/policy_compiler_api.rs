//! V1.3 NL→正式策略 API 集成测试（对标 AWS NL→Cedar）。
//! 验证：编译预览可用、非法描述拒绝、预览不生效。

use agent_service::{api, state::AppState};
use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use serde_json::{Value, json};
use tower::ServiceExt;

fn app() -> Router {
    api::router(AppState::new("t".to_owned()))
}

async fn call(app: &Router, body: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri("/internal/policies/compile-preview")
        .header("content-type", "application/json")
        .header("x-internal-token", "t")
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

#[tokio::test]
async fn compile_nl_to_formal_policy() {
    let app = app();
    let (status, body) = call(&app, json!({"text": "禁止安全 Agent 删除数据"})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["effective"], false, "预览不得直接生效");
    let rules = body["data"]["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0]["effect"], "Deny");
    assert_eq!(rules[0]["agent"], "Security");
    assert_eq!(rules[0]["action"], "DeleteData");
}

#[tokio::test]
async fn ambiguous_nl_rejected() {
    let app = app();
    let (status, body) = call(&app, json!({"text": "允许并禁止删除数据"})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body["message"].as_str().unwrap_or("").contains("策略编译失败"));
}

#[tokio::test]
async fn empty_nl_rejected() {
    let app = app();
    let (status, _) = call(&app, json!({"text": "   "})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn preview_does_not_change_active_policy() {
    let app = app();
    // 编译一条 allow 策略
    let (status, _) = call(&app, json!({"text": "允许调度 Agent 查询指标"})).await;
    assert_eq!(status, StatusCode::OK);
    // 再用一条原本需要审批的动作测试：审批前仍应被拒（预览没改变策略）
    let task = Request::builder()
        .method("POST")
        .uri("/internal/agent/tasks")
        .header("content-type", "application/json")
        .header("x-internal-token", "t")
        .body(Body::from(
            json!({
                "agentType": "security", "tenantId": 1, "idempotencyKey": "idem-preview-1",
                "findingType": "x", "summary": "x", "evidenceRefs": ["e1"]
            })
            .to_string(),
        ))
        .unwrap();
    let resp = app.clone().oneshot(task).await.unwrap();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    let task_id = v["data"]["taskId"].as_str().unwrap().to_owned();

    let exec = Request::builder()
        .method("POST")
        .uri(format!("/internal/actions/{task_id}/execute"))
        .header("x-internal-token", "t")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(exec).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN, "预览策略不应影响执行门禁");
}
