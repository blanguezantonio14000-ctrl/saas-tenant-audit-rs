//! 审计完整性接入层（ADR-WORM-001）。
//!
//! 负责把纯函数引擎（`tenant_audit_common::integrity`）接入 audit-service：
//! - 事务内分配 seq_no（`sta_audit_seq` 行锁），算 event_hash 与 prev_hash；
//! - 生成 RSA 签名摘要（append-only `sta_audit_digest`）；
//! - 校验链的完整性（逐条重算）与摘要签名。
//!
//! 边界：对象存储级 WORM 需部署层配置，本模块只产出摘要与校验结果。

use crate::state::AppState;
use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::Row;
use tenant_audit_common::ApiError;
use tenant_audit_common::integrity::{
    ChainEntry, ChainValidity, DigestData, GENESIS_HASH, SigningKeyMaterial, VerifyingKeyMaterial,
    compute_event_hash, fingerprint, parse_public_key_pem, sign_digest, verify_chain, verify_digest,
};

const CHAIN_NAME: &str = "audit-main";

fn db_err(e: impl std::fmt::Display) -> ApiError {
    ApiError::hidden(
        tenant_audit_common::codes::SYSTEM_ERROR,
        StatusCode::INTERNAL_SERVER_ERROR,
        e,
    )
}

/// 链写入所需字段（由 ingest 一并 INSERT）。
#[derive(Debug, Clone)]
pub struct ChainFields {
    pub seq_no: i64,
    pub prev_hash: String,
    pub event_hash: String,
}

/// 在事务内分配序号并计算哈希。
///
/// 调用方把一个已 `BEGIN` 的事务传入；本函数用 `SELECT ... FOR UPDATE` 锁计数器行，
/// 保证并发写入序号连续。返回字段需在同一事务内随事件 INSERT 落库。
pub async fn assign_chain_fields<'a>(
    tx: &mut sqlx::Transaction<'a, sqlx::MySql>,
    event: &Value,
) -> Result<ChainFields, ApiError> {
    let prev_seq: i64 =
        sqlx::query_scalar("SELECT last_seq FROM sta_audit_seq WHERE chain_name = ? FOR UPDATE")
            .bind(CHAIN_NAME)
            .fetch_one(&mut **tx)
            .await
            .map_err(db_err)?;

    let seq_no = prev_seq + 1;
    // 上一条 event_hash（seq_no-1）；创世用全零。
    let prev_hash: Option<String> = if seq_no <= 1 {
        None
    } else {
        sqlx::query_scalar("SELECT event_hash FROM sta_audit_event WHERE seq_no = ?")
            .bind(seq_no - 1)
            .fetch_optional(&mut **tx)
            .await
            .map_err(db_err)?
    };
    let prev_hash = prev_hash.unwrap_or_else(|| GENESIS_HASH.to_owned());
    let event_hash = compute_event_hash(event, seq_no, &prev_hash);

    sqlx::query("UPDATE sta_audit_seq SET last_seq = ? WHERE chain_name = ?")
        .bind(seq_no)
        .bind(CHAIN_NAME)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;

    Ok(ChainFields {
        seq_no,
        prev_hash,
        event_hash,
    })
}

/// 生成并落库一个签名摘要（append-only）。
///
/// 汇总当前 `from_seq..to_seq` 的链头，用 RSA 私钥签名。私钥缺失返回 Err（由调用方告警）。
pub async fn create_digest(state: &AppState, to_seq: i64) -> Result<Value, ApiError> {
    let Some(key) = &state.signing_key else {
        return Err(ApiError::new(
            tenant_audit_common::codes::AUDIT_DIGEST_FAILED,
            "未配置 AUDIT_SIGNING_KEY_PEM，无法生成签名摘要",
            StatusCode::INTERNAL_SERVER_ERROR,
        ));
    };

    let from_seq: i64 = sqlx::query_scalar("SELECT COALESCE(MAX(to_seq), 0) + 1 FROM sta_audit_digest")
        .fetch_one(&state.db)
        .await
        .map_err(db_err)?;
    if to_seq < from_seq {
        return Err(ApiError::bad_request("to_seq 小于已有摘要区间"));
    }
    let head_hash: String = sqlx::query_scalar("SELECT event_hash FROM sta_audit_event WHERE seq_no = ?")
        .bind(to_seq)
        .fetch_optional(&state.db)
        .await
        .map_err(db_err)?
        .ok_or_else(|| ApiError::not_found("指定 seq_no 的事件不存在"))?;

    let signed_at = tenant_audit_common::response::utc_now();
    let data = DigestData {
        from_seq,
        to_seq,
        head_hash: head_hash.clone(),
        signed_at: signed_at.clone(),
    };
    let signature = sign_digest(key, &data).map_err(|e| {
        ApiError::new(
            tenant_audit_common::codes::AUDIT_DIGEST_FAILED,
            format!("摘要签名失败: {}", e),
            StatusCode::INTERNAL_SERVER_ERROR,
        )
    })?;

    let fp = state
        .config
        .audit_public_key_pem
        .as_deref()
        .and_then(|pem| fingerprint(pem).ok())
        .unwrap_or_default();
    let digest_id = format!("dgt_{}", uuid::Uuid::new_v4().simple());

    sqlx::query(
        "INSERT INTO sta_audit_digest \
         (digest_id, from_seq, to_seq, head_hash, algorithm, signature, public_key_fp, signed_at) \
         VALUES (?, ?, ?, ?, 'RSA-PSS-SHA256', ?, ?, ?)",
    )
    .bind(&digest_id)
    .bind(from_seq)
    .bind(to_seq)
    .bind(&head_hash)
    .bind(&signature)
    .bind(&fp)
    .bind(&signed_at)
    .execute(&state.db)
    .await
    .map_err(db_err)?;

    Ok(json!({
        "digestId": digest_id,
        "fromSeq": from_seq,
        "toSeq": to_seq,
        "headHash": head_hash,
        "algorithm": "RSA-PSS-SHA256",
        "publicKeyFp": fp,
        "signature": signature,
    }))
}

/// 校验指定区间的哈希链完整性。
pub async fn verify_chain_range(state: &AppState, from_seq: i64, to_seq: i64) -> Result<Value, ApiError> {
    let rows = sqlx::query(
        "SELECT seq_no, event_id, event_hash, event_type, action, resource_type, resource_id, \
         actor_type, result, tenant_id, actor_user_id, occurred_at \
         FROM sta_audit_event WHERE seq_no BETWEEN ? AND ? ORDER BY seq_no",
    )
    .bind(from_seq)
    .bind(to_seq)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;

    let mut entries = Vec::with_capacity(rows.len());
    for row in &rows {
        let seq: i64 = row.try_get("seq_no").unwrap_or_default();
        // 与 ingest 共用同一 canonical 定义（AuditEventCanonical），杜绝写验漂移。
        let canonical = tenant_audit_common::integrity::AuditEventCanonical {
            event_id: row.try_get("event_id").unwrap_or_default(),
            tenant_id: row
                .try_get::<Option<i64>, _>("tenant_id")
                .ok()
                .flatten()
                .map(|v| v.to_string()),
            actor_user_id: row
                .try_get::<Option<i64>, _>("actor_user_id")
                .ok()
                .flatten()
                .map(|v| v.to_string()),
            actor_type: row.try_get::<String, _>("actor_type").unwrap_or_default(),
            event_type: row.try_get::<String, _>("event_type").unwrap_or_default(),
            action: row.try_get::<String, _>("action").unwrap_or_default(),
            resource_type: row.try_get::<Option<String>, _>("resource_type").ok().flatten(),
            resource_id: row.try_get::<Option<String>, _>("resource_id").ok().flatten(),
            result: row.try_get::<String, _>("result").unwrap_or_default(),
            occurred_at: row
                .try_get::<chrono::NaiveDateTime, _>("occurred_at")
                .map(|v| v.and_utc().to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
                .unwrap_or_default(),
        };
        let event = canonical.to_value();
        entries.push(ChainEntry {
            seq_no: seq,
            event,
            stored_hash: row.try_get("event_hash").unwrap_or_default(),
        });
    }

    let validity = verify_chain(&entries);
    let (ok, detail) = match &validity {
        ChainValidity::Valid { count, head_hash } => (true, json!({ "count": count, "headHash": head_hash })),
        ChainValidity::Broken { seq_no, reason } => (false, json!({ "seqNo": seq_no, "reason": reason })),
        ChainValidity::Empty => (false, json!({ "reason": "empty" })),
    };
    if !ok {
        return Err(ApiError::new(
            tenant_audit_common::codes::INTEGRITY_BROKEN,
            format!("完整性校验失败: {}", detail),
            StatusCode::CONFLICT,
        ));
    }
    Ok(json!({ "valid": true, "detail": detail }))
}

/// 校验一个已存在的签名摘要（离线可验：只需公钥）。
pub async fn verify_digest_by_id(state: &AppState, digest_id: &str) -> Result<Value, ApiError> {
    let row = sqlx::query(
        "SELECT from_seq, to_seq, head_hash, signature, public_key_fp, signed_at \
         FROM sta_audit_digest WHERE digest_id = ?",
    )
    .bind(digest_id)
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?
    .ok_or_else(|| ApiError::not_found("摘要不存在"))?;

    // 优先用调用方注入的公钥；否则用配置公钥。
    let pem = state.config.audit_public_key_pem.as_deref().ok_or_else(|| {
        ApiError::new(
            tenant_audit_common::codes::AUDIT_DIGEST_FAILED,
            "未配置 AUDIT_PUBLIC_KEY_PEM，无法验签",
            StatusCode::INTERNAL_SERVER_ERROR,
        )
    })?;
    let key: VerifyingKeyMaterial = parse_public_key_pem(pem).map_err(|e| {
        ApiError::new(
            tenant_audit_common::codes::AUDIT_DIGEST_FAILED,
            format!("公钥解析失败: {}", e),
            StatusCode::INTERNAL_SERVER_ERROR,
        )
    })?;
    let data = DigestData {
        from_seq: row.try_get("from_seq").unwrap_or_default(),
        to_seq: row.try_get("to_seq").unwrap_or_default(),
        head_hash: row.try_get("head_hash").unwrap_or_default(),
        signed_at: row
            .try_get::<chrono::NaiveDateTime, _>("signed_at")
            .map(|v| v.and_utc().to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
            .unwrap_or_default(),
    };
    let signature: String = row.try_get("signature").unwrap_or_default();
    verify_digest(&key, &data, &signature).map_err(|e| {
        ApiError::new(
            tenant_audit_common::codes::INTEGRITY_BROKEN,
            format!("摘要验签失败: {}", e),
            StatusCode::CONFLICT,
        )
    })?;
    Ok(json!({ "valid": true, "digestId": digest_id }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tenant_audit_common::integrity::{SigningKeyMaterial, parse_private_key_pem};

    // 仅验证"引擎密钥材料能被加载"这一层；完整签名语义已在 common 单测覆盖。
    #[test]
    fn signing_key_material_type_is_usable() {
        let pem = include_str!("../../../crates/common/tests/fixtures/test_rsa_private.pem");
        let key: Result<SigningKeyMaterial, _> = parse_private_key_pem(pem);
        assert!(key.is_ok());
    }
}
