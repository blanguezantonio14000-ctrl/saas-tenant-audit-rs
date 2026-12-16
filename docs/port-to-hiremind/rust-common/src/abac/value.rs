//! 属性上下文与属性路径解析（对标 AWS condition key / GCP CEL 属性）。
//!
//! 属性路径语法：`principal.<field>`、`resource.<field>`、`environment.<field>`、
//! `principal.tag.<key>`、`resource.tag.<key>`。所有解析为纯函数，大小写不敏感
//! （对齐 AWS condition key 大小写不敏感的语义）。

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// 主体属性（对应 AWS `aws:Principal*` / GCP `principal.*`）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Principal {
    pub user_id: Option<i64>,
    pub tenant_id: Option<i64>,
    pub roles: Vec<String>,
    pub permissions: Vec<String>,
    /// 主体标签，如部门、职级、用工类型。
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
}

/// 资源属性（对应 AWS `aws:ResourceTag/*` / GCP `resource.*`）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Resource {
    pub resource_type: Option<String>,
    pub resource_id: Option<String>,
    pub tenant_id: Option<i64>,
    /// 资源标签，如密级、归属部门、项目。
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
}

/// 请求环境属性（对标 AWS `aws:SourceIp` / `aws:CurrentTime`）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Environment {
    /// 客户端 IP（点分十进制或 IPv6）。
    pub source_ip: Option<String>,
    /// UTC 时间（RFC3339）。为空时由调用方决定是否注入当前时间。
    pub current_time: Option<String>,
    pub method: Option<String>,
    pub path: Option<String>,
}

/// 属性解析后的强类型值。
#[derive(Debug, Clone, PartialEq)]
pub enum AttributeValue {
    Str(String),
    Num(f64),
    Bool(bool),
    Time(DateTime<Utc>),
    /// 多值属性（角色、权限集合），用于集合量词算子。
    Set(Vec<String>),
}

impl AttributeValue {
    /// 归一化为字符串比较形式，大小写保留（由算子决定是否忽略大小写）。
    pub fn as_compare_str(&self) -> Option<String> {
        match self {
            AttributeValue::Str(s) => Some(s.clone()),
            AttributeValue::Num(n) => Some(n.to_string()),
            AttributeValue::Bool(b) => Some(b.to_string()),
            AttributeValue::Time(t) => Some(t.to_rfc3339()),
            AttributeValue::Set(_) => None,
        }
    }

    pub fn as_set(&self) -> Option<&[String]> {
        match self {
            AttributeValue::Set(v) => Some(v.as_slice()),
            _ => None,
        }
    }

    pub fn as_num(&self) -> Option<f64> {
        match self {
            AttributeValue::Num(n) => Some(*n),
            AttributeValue::Str(s) => s.parse::<f64>().ok(),
            _ => None,
        }
    }

    pub fn as_time(&self) -> Option<DateTime<Utc>> {
        match self {
            AttributeValue::Time(t) => Some(*t),
            AttributeValue::Str(s) => DateTime::parse_from_rfc3339(s)
                .ok()
                .map(|d| d.with_timezone(&Utc)),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            AttributeValue::Bool(b) => Some(*b),
            AttributeValue::Str(s) => match s.trim().to_ascii_lowercase().as_str() {
                "true" | "1" => Some(true),
                "false" | "0" => Some(false),
                _ => None,
            },
            _ => None,
        }
    }
}

/// 大小写不敏感的标签查找。
fn tag_get(tags: &BTreeMap<String, String>, key: &str) -> Option<String> {
    let target = key.trim().to_ascii_lowercase();
    tags.iter()
        .find(|(k, _)| k.trim().to_ascii_lowercase() == target)
        .map(|(_, v)| v.clone())
}

/// 解析属性路径。未命中返回 `None`，由算子层按 Null / IfExists 语义处理。
///
/// 支持的路径（大小写不敏感）：
/// - `principal.userId` / `principal.tenantId` / `principal.roles` / `principal.permissions`
/// - `principal.tag.<key>` / `principal.tags.<key>`
/// - `resource.type` / `resource.id` / `resource.tenantId` / `resource.tag.<key>`
/// - `environment.sourceIp` / `environment.currentTime` / `environment.method` / `environment.path`
/// - AWS 别名：`aws:SourceIp` → sourceIp，`aws:CurrentTime` → currentTime
pub fn resolve_attribute(
    path: &str,
    principal: &Principal,
    resource: &Resource,
    environment: &Environment,
) -> Option<AttributeValue> {
    let raw = path.trim();
    let lower = raw.to_ascii_lowercase();

    // AWS 兼容别名
    if lower == "aws:sourceip" {
        return environment.source_ip.clone().map(AttributeValue::Str);
    }
    if lower == "aws:currenttime" {
        return environment.current_time.clone().map(AttributeValue::Str);
    }

    let mut parts = lower.splitn(3, '.');
    let root = parts.next()?;
    let field = parts.next()?;
    let tail = parts.next();

    match (root, field, tail) {
        ("principal", "userid", None) => principal.user_id.map(|v| AttributeValue::Num(v as f64)),
        ("principal", "tenantid", None) => principal.tenant_id.map(|v| AttributeValue::Num(v as f64)),
        ("principal", "roles" | "role", None) => Some(AttributeValue::Set(principal.roles.clone())),
        ("principal", "permissions" | "permission", None) => {
            Some(AttributeValue::Set(principal.permissions.clone()))
        }
        ("principal", "tag" | "tags", Some(key)) => tag_get(&principal.tags, key).map(AttributeValue::Str),
        ("resource", "type" | "resourcetype", None) => {
            resource.resource_type.clone().map(AttributeValue::Str)
        }
        ("resource", "id" | "resourceid", None) => resource.resource_id.clone().map(AttributeValue::Str),
        ("resource", "tenantid", None) => resource.tenant_id.map(|v| AttributeValue::Num(v as f64)),
        ("resource", "tag" | "tags", Some(key)) => tag_get(&resource.tags, key).map(AttributeValue::Str),
        ("environment", "sourceip" | "ip", None) => environment.source_ip.clone().map(AttributeValue::Str),
        ("environment", "currenttime" | "time", None) => {
            environment.current_time.clone().map(AttributeValue::Str)
        }
        ("environment", "method", None) => environment.method.clone().map(AttributeValue::Str),
        ("environment", "path", None) => environment.path.clone().map(AttributeValue::Str),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> (Principal, Resource, Environment) {
        let mut ptags = BTreeMap::new();
        ptags.insert("department".into(), "R&D".into());
        let mut rtags = BTreeMap::new();
        rtags.insert("classification".into(), "confidential".into());
        (
            Principal {
                user_id: Some(42),
                tenant_id: Some(7),
                roles: vec!["ADMIN".into(), "AUDITOR".into()],
                permissions: vec!["document:read".into()],
                tags: ptags,
            },
            Resource {
                resource_type: Some("document".into()),
                resource_id: Some("1001".into()),
                tenant_id: Some(7),
                tags: rtags,
            },
            Environment {
                source_ip: Some("10.1.2.3".into()),
                current_time: Some("2026-12-16T08:00:00Z".into()),
                method: Some("GET".into()),
                path: Some("/api/v1/docs".into()),
            },
        )
    }

    #[test]
    fn resolves_scalar_paths_case_insensitively() {
        let (p, r, e) = ctx();
        assert_eq!(
            resolve_attribute("PRINCIPAL.userId", &p, &r, &e),
            Some(AttributeValue::Num(42.0))
        );
        assert_eq!(
            resolve_attribute("resource.tenantId", &p, &r, &e),
            Some(AttributeValue::Num(7.0))
        );
        assert_eq!(
            resolve_attribute("environment.sourceIp", &p, &r, &e),
            Some(AttributeValue::Str("10.1.2.3".into()))
        );
    }

    #[test]
    fn resolves_tags_and_sets() {
        let (p, r, e) = ctx();
        assert_eq!(
            resolve_attribute("principal.tag.DEPARTMENT", &p, &r, &e),
            Some(AttributeValue::Str("R&D".into()))
        );
        assert_eq!(
            resolve_attribute("resource.tags.classification", &p, &r, &e),
            Some(AttributeValue::Str("confidential".into()))
        );
        assert_eq!(
            resolve_attribute("principal.roles", &p, &r, &e),
            Some(AttributeValue::Set(vec!["ADMIN".into(), "AUDITOR".into()]))
        );
    }

    #[test]
    fn aws_aliases_and_missing_paths() {
        let (p, r, e) = ctx();
        assert_eq!(
            resolve_attribute("aws:SourceIp", &p, &r, &e),
            Some(AttributeValue::Str("10.1.2.3".into()))
        );
        assert_eq!(resolve_attribute("principal.tag.nope", &p, &r, &e), None);
        assert_eq!(resolve_attribute("unknown.field", &p, &r, &e), None);
    }
}
