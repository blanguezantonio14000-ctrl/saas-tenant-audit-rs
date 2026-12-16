//! 条件算子（对标 AWS IAM condition operators / 阿里云 RAM condition / 腾讯云 CAM condition）。
//!
//! 每个算子为纯函数，输入已解析的 `AttributeValue` 与期望值，输出 bool。
//! values 为 `Vec<String>`：集合语义下元素间为 OR（AWS 默认），
//! ForAllValues 例外（全称量词）。

use super::value::AttributeValue;
use chrono::DateTime;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::str::FromStr;

/// 条件算子集合。命名对齐 AWS，便于上游策略平滑迁移。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum Operator {
    // 字符串
    StringEquals,
    StringNotEquals,
    StringEqualsIgnoreCase,
    StringLike,
    StringNotLike,
    // 数值
    NumericEquals,
    NumericNotEquals,
    NumericLessThan,
    NumericLessThanEquals,
    NumericGreaterThan,
    NumericGreaterThanEquals,
    // 布尔
    Bool,
    // IP / CIDR（对标 aws:SourceIp）
    IpAddress,
    NotIpAddress,
    // 日期（对标 aws:CurrentTime）
    DateEquals,
    DateLessThan,
    DateGreaterThan,
    // 空值存在性（对标 AWS ...IfExists / Null）
    Null,
    // 集合量词（对标 AWS ForAllValues / ForAnyValue）
    ForAllValuesStringEquals,
    ForAnyValueStringEquals,
}

/// 条件块：一个属性 + 一个算子 + 期望值集合。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Condition {
    pub key: String,
    pub operator: Operator,
    /// 期望值。单值时为一个元素；IP 段/日期/数值均以字符串承载。
    pub values: Vec<String>,
    /// 对标 AWS `IfExists`：属性不存在时视为匹配（默认 false = 不匹配）。
    #[serde(default)]
    pub if_exists: bool,
}

/// 通配符匹配（`*` 任意长度、`?` 单字符），对标 AWS StringLike。
/// 采用迭代回溯，避免递归爆栈；O(n*m) 上界，输入长度受策略配置约束。
fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut i, mut j) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut match_after_star = 0usize;

    while j < t.len() {
        if i < p.len() && (p[i] == '?' || p[i] == t[j]) {
            i += 1;
            j += 1;
        } else if i < p.len() && p[i] == '*' {
            star = Some(i);
            match_after_star = j;
            i += 1;
        } else if let Some(s) = star {
            match_after_star += 1;
            j = match_after_star;
            i = s + 1;
        } else {
            return false;
        }
    }
    while i < p.len() && p[i] == '*' {
        i += 1;
    }
    i == p.len()
}

/// 单值 × 期望值 的算子判定。
fn apply_single(op: Operator, actual: &AttributeValue, expected: &str) -> bool {
    match op {
        Operator::StringEquals => actual.as_compare_str().map(|s| s == expected).unwrap_or(false),
        Operator::StringEqualsIgnoreCase => actual
            .as_compare_str()
            .map(|s| s.eq_ignore_ascii_case(expected))
            .unwrap_or(false),
        Operator::StringNotEquals => actual.as_compare_str().map(|s| s != expected).unwrap_or(false),
        Operator::StringLike => actual
            .as_compare_str()
            .map(|s| wildcard_match(expected, &s))
            .unwrap_or(false),
        Operator::StringNotLike => actual
            .as_compare_str()
            .map(|s| !wildcard_match(expected, &s))
            .unwrap_or(false),

        Operator::NumericEquals => match (actual.as_num(), expected.parse::<f64>().ok()) {
            (Some(a), Some(e)) => (a - e).abs() < f64::EPSILON,
            _ => false,
        },
        Operator::NumericNotEquals => match (actual.as_num(), expected.parse::<f64>().ok()) {
            (Some(a), Some(e)) => (a - e).abs() >= f64::EPSILON,
            _ => false,
        },
        Operator::NumericLessThan => match (actual.as_num(), expected.parse::<f64>().ok()) {
            (Some(a), Some(e)) => a < e,
            _ => false,
        },
        Operator::NumericLessThanEquals => match (actual.as_num(), expected.parse::<f64>().ok()) {
            (Some(a), Some(e)) => a <= e,
            _ => false,
        },
        Operator::NumericGreaterThan => match (actual.as_num(), expected.parse::<f64>().ok()) {
            (Some(a), Some(e)) => a > e,
            _ => false,
        },
        Operator::NumericGreaterThanEquals => match (actual.as_num(), expected.parse::<f64>().ok()) {
            (Some(a), Some(e)) => a >= e,
            _ => false,
        },

        Operator::Bool => match (actual.as_bool(), expected.parse::<bool>().ok()) {
            (Some(a), Some(e)) => a == e,
            _ => false,
        },

        Operator::IpAddress | Operator::NotIpAddress => {
            let inside = actual
                .as_compare_str()
                .and_then(|s| IpAddr::from_str(&s).ok())
                .and_then(|ip| {
                    expected
                        .split(',')
                        .filter_map(|c| IpNet::from_str(c.trim()).ok())
                        .find(|net| net.contains(&ip))
                })
                .is_some();
            if op == Operator::IpAddress {
                inside
            } else {
                !inside
            }
        }

        Operator::DateEquals | Operator::DateLessThan | Operator::DateGreaterThan => {
            let actual_time = actual.as_time();
            let expected_time = DateTime::parse_from_rfc3339(expected)
                .ok()
                .map(|d| d.with_timezone(&chrono::Utc));
            match (actual_time, expected_time) {
                (Some(a), Some(e)) => match op {
                    Operator::DateEquals => a == e,
                    Operator::DateLessThan => a < e,
                    Operator::DateGreaterThan => a > e,
                    _ => unreachable!(),
                },
                _ => false,
            }
        }

        // 集合量词与 Null 在 condition_matches 中单独处理，不走单值路径。
        Operator::Null | Operator::ForAllValuesStringEquals | Operator::ForAnyValueStringEquals => false,
    }
}

/// 判定一个条件块是否成立。
///
/// 语义（对齐 AWS）：
/// - `Null`：判断属性是否存在；values[0] 为 "true" 表示"要求不存在"，"false" 表示"要求存在"。
/// - 集合量词：属性为 Set 时，ForAnyValue=存在交集，ForAllValues=全集包含；
///   AWS 的 ForAllValues 对空集合返回 true（vacuous truth），此处一致。
/// - 普通算子：values 之间 OR。
/// - 属性缺失：Null 单独处理；if_exists=true 视为匹配，否则不匹配（fail-closed）。
pub fn condition_matches(
    cond: &Condition,
    principal: &super::value::Principal,
    resource: &super::value::Resource,
    environment: &super::value::Environment,
) -> bool {
    use super::value::resolve_attribute;

    let actual = resolve_attribute(&cond.key, principal, resource, environment);

    if cond.operator == Operator::Null {
        let want_absent = cond
            .values
            .first()
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        return actual.is_none() == want_absent;
    }

    let Some(value) = actual else {
        return cond.if_exists;
    };

    match cond.operator {
        Operator::ForAnyValueStringEquals => {
            let Some(set) = value.as_set() else {
                return false;
            };
            set.iter().any(|item| cond.values.iter().any(|e| item == e))
        }
        Operator::ForAllValuesStringEquals => {
            let Some(set) = value.as_set() else {
                return false;
            };
            // AWS 语义：空集合 vacuously true
            set.iter().all(|item| cond.values.iter().any(|e| item == e))
        }
        _ => cond
            .values
            .iter()
            .any(|expected| apply_single(cond.operator, &value, expected)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abac::value::{AttributeValue as V, Environment, Principal, Resource};

    #[test]
    fn string_operators() {
        let s = V::Str("Document.Read".into());
        assert!(apply_single(Operator::StringEquals, &s, "Document.Read"));
        assert!(!apply_single(Operator::StringEquals, &s, "document.read"));
        assert!(apply_single(
            Operator::StringEqualsIgnoreCase,
            &s,
            "document.read"
        ));
        assert!(apply_single(Operator::StringNotEquals, &s, "other"));
        assert!(apply_single(Operator::StringLike, &s, "Document.*"));
        assert!(apply_single(Operator::StringLike, &s, "D*cument.Read"));
        assert!(apply_single(Operator::StringNotLike, &s, "Audit.*"));
    }

    #[test]
    fn wildcard_edge_cases() {
        assert!(wildcard_match("*", "anything"));
        assert!(wildcard_match("a?c", "abc"));
        assert!(!wildcard_match("a?c", "ac"));
        assert!(wildcard_match("doc*read", "document_read"));
        assert!(!wildcard_match("doc*read", "document_write"));
        assert!(wildcard_match("", ""));
        assert!(!wildcard_match("x", ""));
    }

    #[test]
    fn numeric_operators() {
        let n = V::Num(42.0);
        assert!(apply_single(Operator::NumericEquals, &n, "42"));
        assert!(apply_single(Operator::NumericLessThan, &n, "50"));
        assert!(apply_single(Operator::NumericGreaterThanEquals, &n, "42"));
        assert!(!apply_single(Operator::NumericGreaterThan, &n, "42"));
        let s = V::Str("30".into());
        assert!(apply_single(Operator::NumericLessThan, &s, "40"));
    }

    #[test]
    fn bool_operator() {
        assert!(apply_single(Operator::Bool, &V::Bool(true), "true"));
        assert!(apply_single(Operator::Bool, &V::Str("false".into()), "false"));
        assert!(!apply_single(Operator::Bool, &V::Bool(true), "false"));
    }

    #[test]
    fn ip_cidr_operators() {
        let ip = V::Str("10.1.2.3".into());
        assert!(apply_single(Operator::IpAddress, &ip, "10.0.0.0/8"));
        assert!(apply_single(
            Operator::IpAddress,
            &ip,
            "192.168.0.0/16,10.1.0.0/16"
        ));
        assert!(apply_single(Operator::NotIpAddress, &ip, "192.168.0.0/16"));
        assert!(!apply_single(Operator::IpAddress, &ip, "192.168.0.0/16"));
        // IPv6
        let ip6 = V::Str("2001:db8::1".into());
        assert!(apply_single(Operator::IpAddress, &ip6, "2001:db8::/32"));
        // 非法 IP 不匹配，NotIpAddress 反向为 true（fail-closed 语义由策略层保证）
        let bad = V::Str("not-an-ip".into());
        assert!(!apply_single(Operator::IpAddress, &bad, "10.0.0.0/8"));
    }

    #[test]
    fn date_operators() {
        let t = V::Str("2026-12-16T08:00:00Z".into());
        assert!(apply_single(Operator::DateEquals, &t, "2026-12-16T08:00:00Z"));
        assert!(apply_single(Operator::DateLessThan, &t, "2026-12-17T00:00:00Z"));
        assert!(apply_single(
            Operator::DateGreaterThan,
            &t,
            "2026-01-01T00:00:00Z"
        ));
        assert!(!apply_single(
            Operator::DateGreaterThan,
            &t,
            "2026-12-31T00:00:00Z"
        ));
    }

    fn sample() -> (Principal, Resource, Environment) {
        (
            Principal {
                roles: vec!["ADMIN".into(), "AUDITOR".into()],
                ..Default::default()
            },
            Resource {
                resource_type: Some("document".into()),
                ..Default::default()
            },
            Environment {
                source_ip: Some("10.1.2.3".into()),
                ..Default::default()
            },
        )
    }

    #[test]
    fn null_and_if_exists_semantics() {
        let (p, r, e) = sample();
        let missing = Condition {
            key: "principal.tag.nope".into(),
            operator: Operator::Null,
            values: vec!["true".into()],
            if_exists: false,
        };
        assert!(condition_matches(&missing, &p, &r, &e));

        let absent_no_ifexists = Condition {
            key: "principal.tag.nope".into(),
            operator: Operator::StringEquals,
            values: vec!["x".into()],
            if_exists: false,
        };
        assert!(!condition_matches(&absent_no_ifexists, &p, &r, &e));

        let absent_ifexists = Condition {
            key: "principal.tag.nope".into(),
            operator: Operator::StringEquals,
            values: vec!["x".into()],
            if_exists: true,
        };
        assert!(condition_matches(&absent_ifexists, &p, &r, &e));
    }

    #[test]
    fn set_quantifiers() {
        let (p, r, e) = sample();
        let any = Condition {
            key: "principal.roles".into(),
            operator: Operator::ForAnyValueStringEquals,
            values: vec!["AUDITOR".into(), "FINANCE".into()],
            if_exists: false,
        };
        assert!(condition_matches(&any, &p, &r, &e));

        let all_ok = Condition {
            key: "principal.roles".into(),
            operator: Operator::ForAllValuesStringEquals,
            values: vec!["ADMIN".into(), "AUDITOR".into()],
            if_exists: false,
        };
        assert!(condition_matches(&all_ok, &p, &r, &e));

        let all_fail = Condition {
            key: "principal.roles".into(),
            operator: Operator::ForAllValuesStringEquals,
            values: vec!["ADMIN".into()],
            if_exists: false,
        };
        assert!(!condition_matches(&all_fail, &p, &r, &e));
    }

    #[test]
    fn ip_condition_end_to_end() {
        let (p, r, e) = sample();
        let cond = Condition {
            key: "aws:SourceIp".into(),
            operator: Operator::IpAddress,
            values: vec!["10.0.0.0/8".into()],
            if_exists: false,
        };
        assert!(condition_matches(&cond, &p, &r, &e));
    }
}
