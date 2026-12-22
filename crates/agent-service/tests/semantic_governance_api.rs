//! V1.4 语义治理 API 集成测试（对标 Google 语义治理政策 + NLC）。
//! 验证：意图对齐放行、越权动作拒绝、租户不符拒绝、无声明不阻塞。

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

async fn check(app: &Router, body: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri("/internal/policies/check-intent")
        .header("content-type", "application/json")
        .header("x-internal-token", "t")
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn aligned_intent_allowed() {
    let app = app();
    let (status, body) = check(
        &app,
        json!({
            "statement": "查日志", "allowedActions": ["search_log"], "forbiddenActions": [],
            "tenantId": 1, "actionType": "search_log", "callTenantId": 1, "resource": "res_1"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["result"], "ALIGNED");
    assert_eq!(body["data"]["allowed"], true);
}

#[tokio::test]
async fn out_of_scope_action_denied() {
    let app = app();
    let (status, body) = check(
        &app,
        json!({
            "statement": "只查日志", "allowedActions": ["search_log"], "forbiddenActions": [],
            "tenantId": 1, "actionType": "delete_data", "callTenantId": 1, "resource": "res_1"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["result"], "MISALIGNED");
    assert_eq!(body["data"]["allowed"], false);
    assert!(
        body["data"]["reason"]
            .as_str()
            .unwrap()
            .contains("不在用户授权范围")
    );
}

#[tokio::test]
async fn tenant_mismatch_denied() {
    let app = app();
    let (status, body) = check(
        &app,
        json!({
            "statement": "查日志", "allowedActions": ["search_log"], "forbiddenActions": [],
            "tenantId": 1, "actionType": "search_log", "callTenantId": 2, "resource": "res_1"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["result"], "MISALIGNED");
    assert!(body["data"]["reason"].as_str().unwrap().contains("租户"));
}

#[tokio::test]
async fn contradictory_intent_rejected() {
    let app = app();
    let (status, body) = check(
        &app,
        json!({
            "statement": "x", "allowedActions": ["search_log"], "forbiddenActions": ["search_log"],
            "tenantId": 1, "actionType": "search_log", "callTenantId": 1, "resource": "res_1"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

#[tokio::test]
async fn invalid_action_rejected() {
    let app = app();
    let (status, _) = check(
        &app,
        json!({
            "statement": "x", "allowedActions": [], "forbiddenActions": [],
            "tenantId": 1, "actionType": "unknown_action", "callTenantId": 1, "resource": "res_1"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
