//! 写入前数据脱敏（ADR-P1-001 §2.1）。
//!
//! 对标大厂"写入前脱敏"：服务端按字段路径规则递归脱敏 payload，原始敏感值不落库。
//! 替代 README"禁止放敏感信息"靠自觉的做法，改为代码强制。
//!
//! 纯函数，无 IO。HASH 动作用 SHA-256 前 16 位（可关联不泄露原文）。

use serde_json::{Map, Value};

/// 脱敏动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum RedactAction {
    /// 部分保留（keep_prefix + '*' + keep_suffix）。
    Partial,
    /// 全部掩码为 '***'。
    Mask,
    /// 删除该字段。
    Delete,
    /// 确定性哈希（SHA-256 前 16 位 hex）。
    Hash,
}

/// 脱敏规则：按 JSON 点分路径匹配（支持 `*` 单层通配）。
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RedactionRule {
    pub field_path: String,
    pub action: RedactAction,
    #[serde(default)]
    pub keep_prefix: usize,
    #[serde(default)]
    pub keep_suffix: usize,
}

impl RedactionRule {
    pub fn new(field_path: &str, action: RedactAction) -> Self {
        Self {
            field_path: field_path.to_owned(),
            action,
            keep_prefix: 0,
            keep_suffix: 0,
        }
    }
}

/// 规则校验。
pub fn validate_rule(rule: &RedactionRule) -> Result<(), String> {
    if rule.field_path.trim().is_empty() {
        return Err("fieldPath 不能为空".to_owned());
    }
    if rule.action == RedactAction::Partial && rule.keep_prefix == 0 && rule.keep_suffix == 0 {
        return Err("PARTIAL 动作需指定 keepPrefix 或 keepSuffix".to_owned());
    }
    Ok(())
}

/// 路径匹配：点分段，`*` 匹配任意单段。
fn path_matches(pattern: &str, path: &[String]) -> bool {
    let parts: Vec<&str> = pattern.split('.').collect();
    if parts.len() != path.len() {
        return false;
    }
    parts
        .iter()
        .zip(path.iter())
        .all(|(p, s)| *p == "*" || *p == s.as_str())
}

fn partial_keep(s: &str, prefix: usize, suffix: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    let n = chars.len();
    let pre = prefix.min(n);
    let suf = suffix.min(n.saturating_sub(pre));
    let mid = n.saturating_sub(pre + suf);
    let mut out: String = chars[..pre].iter().collect();
    out.push_str(&"*".repeat(mid.max(1)));
    out.extend(chars[n - suf..].iter());
    out
}

/// 递归脱敏：对 JSON 值按路径应用规则。
///
/// - 命中多条规则时按规则列表顺序逐条应用（后者基于前者结果）
/// - fail-closed：PARTIAL 遇到非字符串字段 → 转字符串后脱敏；HASH 同理
/// - 数组中每个元素用索引段（`data.items.0.email`）匹配，`*` 可匹配索引段
pub fn redact_payload(value: &Value, rules: &[RedactionRule]) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                let child_path = vec![k.clone()];
                let processed = apply_at_path(v, &child_path, rules);
                out.insert(k.clone(), processed);
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn apply_at_path(value: &Value, path: &[String], rules: &[RedactionRule]) -> Value {
    // 先递归处理子结构（对象/数组），再处理当前节点。
    let descended = match value {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                let mut child = path.to_vec();
                child.push(k.clone());
                out.insert(k.clone(), apply_at_path(v, &child, rules));
            }
            Value::Object(out)
        }
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for (i, v) in items.iter().enumerate() {
                let mut child = path.to_vec();
                child.push(i.to_string());
                out.push(apply_at_path(v, &child, rules));
            }
            Value::Array(out)
        }
        other => other.clone(),
    };

    let mut current = descended;
    for rule in rules {
        if !path_matches(&rule.field_path, path) {
            continue;
        }
        current = match rule.action {
            RedactAction::Delete => Value::Null,
            RedactAction::Mask => Value::String("***".to_owned()),
            RedactAction::Partial => {
                let s = value_to_string(&current);
                Value::String(partial_keep(&s, rule.keep_prefix, rule.keep_suffix))
            }
            RedactAction::Hash => {
                let s = value_to_string(&current);
                Value::String(sha256_hex(s.as_bytes())[..16].to_owned())
            }
        };
    }
    current
}

fn value_to_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// 最小 SHA-256（与 retention/alerting 同构，零依赖）。
fn sha256_hex(data: &[u8]) -> String {
    use std::convert::TryInto;
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d) = (h[0], h[1], h[2], h[3]);
        let (mut e, mut f, mut g, mut hh) = (h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{:08x}", word));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn mask_and_delete() {
        let data = json!({ "user": { "name": "alice", "ssn": "123" }, "note": "x" });
        let rules = vec![
            RedactionRule::new("user.name", RedactAction::Mask),
            RedactionRule::new("note", RedactAction::Delete),
        ];
        let out = redact_payload(&data, &rules);
        assert_eq!(out["user"]["name"], "***");
        assert_eq!(out["user"]["ssn"], "123");
        assert!(out.get("note").unwrap().is_null());
    }

    #[test]
    fn partial_keeps_prefix_and_suffix() {
        let data = json!({ "phone": "13800138000" });
        let rules = vec![RedactionRule {
            field_path: "phone".into(),
            action: RedactAction::Partial,
            keep_prefix: 3,
            keep_suffix: 4,
        }];
        let out = redact_payload(&data, &rules);
        assert_eq!(out["phone"], "138****8000");
    }

    #[test]
    fn hash_is_deterministic_and_truncated() {
        let data = json!({ "email": "a@example.com" });
        let rules = vec![RedactionRule::new("email", RedactAction::Hash)];
        let o1 = redact_payload(&data, &rules);
        let o2 = redact_payload(&data, &rules);
        assert_eq!(o1, o2);
        assert_eq!(o1["email"].as_str().unwrap().len(), 16);
        assert!(!o1["email"].as_str().unwrap().contains("example"));
    }

    #[test]
    fn recursive_path_with_array_wildcard() {
        let data = json!({ "items": [{ "email": "a@x" }, { "email": "b@y" }] });
        let rules = vec![RedactionRule::new("items.*.email", RedactAction::Mask)];
        let out = redact_payload(&data, &rules);
        assert_eq!(out["items"][0]["email"], "***");
        assert_eq!(out["items"][1]["email"], "***");
    }

    #[test]
    fn non_string_partial_is_fail_closed() {
        let data = json!({ "code": 12345 });
        let rules = vec![RedactionRule {
            field_path: "code".into(),
            action: RedactAction::Partial,
            keep_prefix: 2,
            keep_suffix: 0,
        }];
        let out = redact_payload(&data, &rules);
        assert!(out["code"].as_str().unwrap().starts_with("12*"));
    }

    #[test]
    fn validate_partial_requires_keep() {
        let r = RedactionRule::new("x", RedactAction::Partial);
        assert!(validate_rule(&r).is_err());
        let r2 = RedactionRule { keep_prefix: 1, ..r };
        assert!(validate_rule(&r2).is_ok());
    }

    #[test]
    fn sha256_standard_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
