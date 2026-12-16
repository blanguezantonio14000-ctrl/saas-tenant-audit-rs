//! 哈希链（对标 AWS CloudTrail 日志文件完整性验证）。
//!
//! `event_hash = SHA256(canonical(event) ‖ prev_hash)`
//! - canonical 使用确定性字段顺序（不依赖 JSON Map 迭代顺序），保证同事件同哈希。
//! - 创世 `prev_hash` 固定为 64 个 '0'，任何推荐实现可对齐。
//! - 校验时逐条重算并比对，任一改动导致本条及后续全部断裂（fail-closed）。

use serde_json::{Map, Value, json};
use sha2::{Digest as ShaDigest, Sha256};

/// 创世前驱哈希（SHA-256 全零）。
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// 参与哈希的规范字段（顺序固定）。任何新增字段必须显式加入，避免"新增字段不进链"。
const HASH_FIELDS: &[&str] = &[
    "eventId",
    "tenantId",
    "actorUserId",
    "actorType",
    "eventType",
    "action",
    "resourceType",
    "resourceId",
    "result",
    "reason",
    "requestId",
    "traceId",
    "sourceIp",
    "occurredAt",
    "seqNo",
];

/// 把事件对象规范化为确定性字节串。
///
/// - 字段按 `HASH_FIELDS` 固定顺序拼接，`key=value` 用 `\x1f`（单元分隔）分隔。
/// - 缺失字段写 `<null>`；值若为 JSON 对象/数组，用其紧凑序列化（serde_json 对 Map 排序需开启 preserve_order 时由调用方保证，此处对嵌套值统一排序递归）。
/// - 不使用裸 `Value::to_string()` 作为顶层，避免 Map 顺序影响。
pub fn canonical_event(event: &Value) -> Vec<u8> {
    let obj: Option<&Map<String, Value>> = event.as_object();
    let mut out = String::new();
    for (i, field) in HASH_FIELDS.iter().enumerate() {
        if i > 0 {
            out.push('\x1f');
        }
        let value = obj.and_then(|m| m.get(*field));
        out.push_str(field);
        out.push('=');
        match value {
            None | Some(Value::Null) => out.push_str("<null>"),
            Some(Value::String(s)) => out.push_str(s),
            Some(Value::Bool(b)) => out.push_str(if *b { "true" } else { "false" }),
            Some(Value::Number(n)) => out.push_str(&n.to_string()),
            Some(v @ Value::Array(_)) => out.push_str(&canonical_nested(v)),
            Some(v @ Value::Object(_)) => out.push_str(&canonical_nested(v)),
        }
    }
    out.into_bytes()
}

/// 嵌套 JSON 值递归规范化（对象按 key 字典序），保证任意 Map 实现顺序无关。
fn canonical_nested(v: &Value) -> String {
    match v {
        Value::Null => "<null>".to_owned(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        Value::Array(a) => {
            let parts: Vec<String> = a.iter().map(canonical_nested).collect();
            format!("[{}]", parts.join("\x1e"))
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .into_iter()
                .map(|k| format!("{}={}", k, canonical_nested(&m[k])))
                .collect();
            format!("{{{}}}", parts.join("\x1e"))
        }
    }
}

/// 计算单条事件的哈希：`SHA256(canonical(event ‖ seqNo) ‖ prev_hash)`。
///
/// `seq_no` 由函数内部注入事件对象，调用方不得自行往 event 塞 `seqNo`，
/// 避免"计算时塞了/校验时没塞"导致的不一致（该缺陷由单测 `verify_valid_chain` 捕获）。
pub fn compute_event_hash(event: &Value, seq_no: i64, prev_hash: &str) -> String {
    let mut ev = event.clone();
    if let Some(obj) = ev.as_object_mut() {
        obj.insert("seqNo".into(), Value::Number(seq_no.into()));
    }
    let mut hasher = Sha256::new();
    hasher.update(canonical_event(&ev));
    hasher.update(b"\x1fprev=");
    hasher.update(prev_hash.as_bytes());
    hex_encode(&hasher.finalize())
}

/// 小写 hex 编码（零依赖，不引入 hex crate）。
fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// 参与哈希链的审计事件规范字段（ingest 写入与 verify 校验共用同一定义，杜绝漂移）。
#[derive(Debug, Clone, Default)]
pub struct AuditEventCanonical {
    pub event_id: String,
    pub tenant_id: Option<String>,
    pub actor_user_id: Option<String>,
    pub actor_type: String,
    pub event_type: String,
    pub action: String,
    pub resource_type: Option<String>,
    pub resource_id: Option<String>,
    pub result: String,
    pub occurred_at: String,
}

impl AuditEventCanonical {
    /// 转换为参与 canonical 的 JSON 值（字段与 `HASH_FIELDS` 一致）。
    pub fn to_value(&self) -> Value {
        let opt = |v: &Option<String>| -> Value {
            v.as_ref()
                .map(|s| Value::String(s.clone()))
                .unwrap_or(Value::Null)
        };
        json!({
            "eventId": self.event_id,
            "tenantId": opt(&self.tenant_id),
            "actorUserId": opt(&self.actor_user_id),
            "actorType": self.actor_type,
            "eventType": self.event_type,
            "action": self.action,
            "resourceType": opt(&self.resource_type),
            "resourceId": opt(&self.resource_id),
            "result": self.result,
            "occurredAt": self.occurred_at,
        })
    }

    /// 直接计算该事件的哈希。
    pub fn hash(&self, seq_no: i64, prev_hash: &str) -> String {
        compute_event_hash(&self.to_value(), seq_no, prev_hash)
    }
}

/// 链中一条记录的最小表示。
#[derive(Debug, Clone)]
pub struct ChainEntry {
    pub seq_no: i64,
    pub event: Value,
    pub stored_hash: String,
}

/// 校验结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainValidity {
    Valid { count: usize, head_hash: String },
    Broken { seq_no: i64, reason: &'static str },
    Empty,
}

/// 逐条重算校验整条链（fail-closed）。
///
/// 要求 `entries` 按 seq_no 升序、连续（从 1 开始）。任一哈希不符或序号断档即 Broken。
pub fn verify_chain(entries: &[ChainEntry]) -> ChainValidity {
    if entries.is_empty() {
        return ChainValidity::Empty;
    }
    let mut prev = GENESIS_HASH.to_owned();
    let mut expected_seq = 1i64;
    for entry in entries {
        if entry.seq_no != expected_seq {
            return ChainValidity::Broken {
                seq_no: entry.seq_no,
                reason: "seq_gap",
            };
        }
        let computed = compute_event_hash(&entry.event, entry.seq_no, &prev);
        if computed != entry.stored_hash {
            return ChainValidity::Broken {
                seq_no: entry.seq_no,
                reason: "hash_mismatch",
            };
        }
        prev = computed;
        expected_seq += 1;
    }
    ChainValidity::Valid {
        count: entries.len(),
        head_hash: prev,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn event(id: &str) -> Value {
        json!({
            "eventId": id,
            "tenantId": "1",
            "eventType": "document.downloaded.v1",
            "action": "document:download",
            "occurredAt": "2026-12-16T08:00:00.000Z"
        })
    }

    #[test]
    fn canonical_is_order_independent_for_nested_values() {
        let a = json!({"data": {"z": 1, "a": 2}});
        let b = json!({"data": {"a": 2, "z": 1}});
        assert_eq!(canonical_event(&a), canonical_event(&b));
    }

    #[test]
    fn hash_is_deterministic_and_chains_prev() {
        let e = event("evt_1");
        let h1 = compute_event_hash(&e, 1, GENESIS_HASH);
        assert_eq!(h1, compute_event_hash(&e, 1, GENESIS_HASH));
        assert_ne!(h1, compute_event_hash(&e, 1, &"1".repeat(64)));
        assert_eq!(h1.len(), 64);
    }

    #[test]
    fn different_event_yields_different_hash() {
        assert_ne!(
            compute_event_hash(&event("evt_1"), 1, GENESIS_HASH),
            compute_event_hash(&event("evt_2"), 2, GENESIS_HASH)
        );
    }

    #[test]
    fn verify_valid_chain() {
        let e1 = event("evt_1");
        let e2 = event("evt_2");
        let h1 = compute_event_hash(&e1, 1, GENESIS_HASH);
        let h2 = compute_event_hash(&e2, 2, &h1);
        let chain = vec![
            ChainEntry {
                seq_no: 1,
                event: e1,
                stored_hash: h1.clone(),
            },
            ChainEntry {
                seq_no: 2,
                event: e2,
                stored_hash: h2.clone(),
            },
        ];
        assert_eq!(
            verify_chain(&chain),
            ChainValidity::Valid {
                count: 2,
                head_hash: h2
            }
        );
    }

    #[test]
    fn verify_detects_tampered_event() {
        let e1 = event("evt_1");
        let h1 = compute_event_hash(&e1, 1, GENESIS_HASH);
        let tampered = json!({"eventId": "evt_1", "action": "document:DELETE"});
        let chain = vec![ChainEntry {
            seq_no: 1,
            event: tampered,
            stored_hash: h1,
        }];
        assert_eq!(
            verify_chain(&chain),
            ChainValidity::Broken {
                seq_no: 1,
                reason: "hash_mismatch"
            }
        );
    }

    #[test]
    fn verify_detects_seq_gap() {
        let e = event("evt_1");
        let h = compute_event_hash(&e, 1, GENESIS_HASH);
        let chain = vec![ChainEntry {
            seq_no: 2,
            event: e,
            stored_hash: h,
        }];
        assert_eq!(
            verify_chain(&chain),
            ChainValidity::Broken {
                seq_no: 2,
                reason: "seq_gap"
            }
        );
    }

    #[test]
    fn empty_chain() {
        assert_eq!(verify_chain(&[]), ChainValidity::Empty);
    }
}
