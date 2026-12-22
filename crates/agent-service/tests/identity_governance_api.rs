//! V1.6 身份治理 API 集成测试。
//! 验证：身份令牌校验、凭证不落上下文、沙箱三态、分层权限、双重身份审计。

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

async fn auth(app: &Router, body: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri("/internal/identity/authorize")
        .header("content-type", "application/json")
        .header("x-internal-token", "t")
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn base() -> Value {
    json!({
        "identityId": "spiffe://hiremind/agent/security",
        "agentType": "security",
        "issuer": "internal-iam",
        "audience": "agent-service",
        "tokenIssuer": "internal-iam",
        "tokenAudience": "agent-service",
        "secretEnvNames": ["DASHSCOPE_API_KEY"],
        "permissions": ["search_log"],
        "requiredPermission": "search_log",
        "tenantId": 1,
        "spaceId": "hr",
        "appId": "recruit",
        "actorMode": "self",
        "action": "scan_logs"
    })
}

#[tokio::test]
async fn valid_identity_authorizes() {
    let app = app();
    let (status, body) = auth(&app, base()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["authorized"], true);
    assert_eq!(body["data"]["permissionKey"], "1:hr:recruit");
    assert_eq!(body["data"]["sandbox"], "NOT_PROVIDED");
    assert!(body["data"]["auditEventId"].as_str().unwrap().starts_with("evt_"));
}

#[tokio::test]
async fn forged_token_rejected() {
    let app = app();
    let mut b = base();
    b["tokenIssuer"] = json!("attacker");
    let (status, body) = auth(&app, b).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body["message"].as_str().unwrap().contains("issuer"));
}

#[tokio::test]
async fn missing_permission_rejected() {
    let app = app();
    let mut b = base();
    b["requiredPermission"] = json!("delete_data");
    let (status, _) = auth(&app, b).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn sandbox_deny_blocks() {
    let app = app();
    let mut b = base();
    b["sandbox"] = json!({
        "session_id": "s1", "file": "Deny", "command": "Deny", "network": "Deny",
        "network_allowlist": [], "workdirs": [], "max_ttl_secs": 300
    });
    let (status, body) = auth(&app, b).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body["message"].as_str().unwrap().contains("沙箱"));
}

#[tokio::test]
async fn sandbox_allow_passes() {
    let app = app();
    let mut b = base();
    b["sandbox"] = json!({
        "session_id": "s1", "file": "Allow", "command": "Allow", "network": "ReadOnly",
        "network_allowlist": [], "workdirs": [], "max_ttl_secs": 300
    });
    let (status, body) = auth(&app, b).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["sandbox"], "ALLOWED");
}

#[tokio::test]
async fn on_behalf_of_requires_user() {
    let app = app();
    let mut b = base();
    b["actorMode"] = json!("on_behalf_of");
    b["userId"] = json!(0);
    let (status, body) = auth(&app, b.clone()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    b["userId"] = json!(42);
    let (status, body) = auth(&app, b).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let actor = body["data"]["actorMode"].to_string();
    assert!(
        actor.contains("OnBehalfOf") || actor.contains("on_behalf_of"),
        "{actor}"
    );
}
