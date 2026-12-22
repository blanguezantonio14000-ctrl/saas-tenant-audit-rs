//! V1.5 策略静态分析 API 集成测试（对标 AWS Greenlight 子集）。
//! 验证：analyze 端点检出冲突/过宽；compile-preview 返回 findings。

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

async fn post(app: &Router, uri: &str, body: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri(uri)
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
async fn analyze_detects_conflict() {
    let app = app();
    let (status, body) = post(&app, "/internal/policies/analyze", json!({
        "rules": [
            {"rule_id":"a","effect":"Allow","agent":"Security","action":"DeleteData","tenants":"Any","conditions":[],"version":"v1"},
            {"rule_id":"b","effect":"Deny","agent":"Security","action":"DeleteData","tenants":"Any","conditions":[],"version":"v1"}
        ]
    })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["hasErrors"], true);
    let kinds: Vec<&str> = body["data"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["kind"].as_str())
        .collect();
    assert!(kinds.contains(&"direct_conflict"), "{kinds:?}");
}

#[tokio::test]
async fn analyze_detects_overly_broad() {
    let app = app();
    let (status, body) = post(&app, "/internal/policies/analyze", json!({
        "rules": [
            {"rule_id":"broad","effect":"Allow","agent":"Any","action":null,"tenants":"Any","conditions":[],"version":"v1"}
        ]
    })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let kinds: Vec<&str> = body["data"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["kind"].as_str())
        .collect();
    assert!(kinds.contains(&"overly_broad"), "{kinds:?}");
}

#[tokio::test]
async fn clean_policy_no_errors() {
    let app = app();
    let (status, body) = post(&app, "/internal/policies/analyze", json!({
        "rules": [
            {"rule_id":"r1","effect":"Deny","agent":"Security","action":"DeleteData","tenants":"Any","conditions":[],"version":"v1"}
        ]
    })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["hasErrors"], false);
    assert_eq!(body["data"]["errorCount"], 0);
}

#[tokio::test]
async fn compile_preview_includes_findings() {
    let app = app();
    let (status, body) = post(
        &app,
        "/internal/policies/compile-preview",
        json!({
            "text": "禁止安全 Agent 删除数据"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body["data"]["findings"].is_array(),
        "compile-preview 应返回 findings"
    );
    assert!(body["data"]["errorCount"].is_number());
    assert_eq!(body["data"]["effective"], false);
}
