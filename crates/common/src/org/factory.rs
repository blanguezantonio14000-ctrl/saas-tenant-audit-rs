//! 账号工厂（对标 AWS Account Factory / Landing Zone 账号供给）。
//!
//! 模板 + 参数 → 待创建账号描述（纯函数展开）。幂等键 = (template_id, account_code)。
//! 不负责真实云资源供给（见 ADR-ORG-001 §2）。

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// 账号工厂模板。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountFactoryTemplate {
    pub template_id: String,
    /// 账号编码前缀（如 `sub_`）。
    pub account_code_prefix: String,
    /// 默认角色集合。
    #[serde(default)]
    pub default_roles: Vec<String>,
    /// 默认权限边界 ID（可选）。
    #[serde(default)]
    pub default_boundary_id: Option<String>,
    /// 默认标签。
    #[serde(default)]
    pub default_tags: BTreeMap<String, String>,
    /// 默认账号类型。
    #[serde(default = "default_account_type")]
    pub account_type: String,
}

fn default_account_type() -> String {
    "ENTERPRISE".to_owned()
}

/// 账号创建参数。
#[derive(Debug, Clone)]
pub struct AccountCreateParams {
    /// 账号编码后缀（与模板前缀拼接成唯一 code）。
    pub account_code_suffix: String,
    pub account_name: String,
    /// 归属组织单元 ID。
    pub org_id: String,
    /// 父租户 ID（可选，形成账号层级）。
    pub parent_tenant_id: Option<i64>,
    /// 覆盖默认标签。
    pub tags_override: BTreeMap<String, String>,
}

/// 展开后的待创建账号。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedAccount {
    pub account_code: String,
    pub account_name: String,
    pub account_type: String,
    pub org_id: String,
    pub parent_tenant_id: Option<i64>,
    pub roles: Vec<String>,
    pub boundary_id: Option<String>,
    pub tags: BTreeMap<String, String>,
    /// 幂等键，供 DB 唯一索引使用。
    pub idempotency_key: String,
}

/// 校验并展开账号。
///
/// 失败路径（返回 Err）：
/// - 后缀为空 / 含非 [A-Za-z0-9_-] 字符
/// - 名称为空
/// - 模板前缀为空
pub fn expand_account(
    template: &AccountFactoryTemplate,
    params: &AccountCreateParams,
) -> Result<PlannedAccount, String> {
    if template.template_id.trim().is_empty() {
        return Err("模板 ID 不能为空".to_owned());
    }
    if template.account_code_prefix.trim().is_empty() {
        return Err("账号编码前缀不能为空".to_owned());
    }
    let suffix = params.account_code_suffix.trim();
    if suffix.is_empty() {
        return Err("账号编码后缀不能为空".to_owned());
    }
    if !suffix
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err("账号编码后缀仅允许字母/数字/下划线/连字符".to_owned());
    }
    if params.account_name.trim().is_empty() {
        return Err("账号名称不能为空".to_owned());
    }
    if params.org_id.trim().is_empty() {
        return Err("归属组织单元不能为空".to_owned());
    }

    let account_code = format!("{}{}", template.account_code_prefix, suffix);
    let mut tags = template.default_tags.clone();
    for (k, v) in &params.tags_override {
        tags.insert(k.clone(), v.clone());
    }
    let mut roles = template.default_roles.clone();
    roles.sort();
    roles.dedup();

    Ok(PlannedAccount {
        idempotency_key: format!("{}:{}", template.template_id, account_code),
        account_code,
        account_name: params.account_name.clone(),
        account_type: template.account_type.clone(),
        org_id: params.org_id.clone(),
        parent_tenant_id: params.parent_tenant_id,
        roles,
        boundary_id: template.default_boundary_id.clone(),
        tags,
    })
}

/// 批量展开（同一模板多组参数），跳过非法项并记录索引。
pub fn expand_batch(
    template: &AccountFactoryTemplate,
    params_list: &[AccountCreateParams],
) -> (Vec<PlannedAccount>, Vec<(usize, String)>) {
    let mut ok = Vec::new();
    let mut errors = Vec::new();
    for (i, params) in params_list.iter().enumerate() {
        match expand_account(template, params) {
            Ok(p) => ok.push(p),
            Err(e) => errors.push((i, e)),
        }
    }
    (ok, errors)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn template() -> AccountFactoryTemplate {
        let mut tags = BTreeMap::new();
        tags.insert("env".into(), "prod".into());
        AccountFactoryTemplate {
            template_id: "tpl_sub".into(),
            account_code_prefix: "sub_".into(),
            default_roles: vec!["AUDITOR".into(), "MEMBER".into(), "AUDITOR".into()],
            default_boundary_id: Some("bnd_doc".into()),
            default_tags: tags,
            account_type: "ENTERPRISE".into(),
        }
    }

    fn params() -> AccountCreateParams {
        AccountCreateParams {
            account_code_suffix: "sales".into(),
            account_name: "销售子公司".into(),
            org_id: "ou_a".into(),
            parent_tenant_id: Some(1),
            tags_override: BTreeMap::new(),
        }
    }

    #[test]
    fn expand_produces_planned_account() {
        let p = expand_account(&template(), &params()).unwrap();
        assert_eq!(p.account_code, "sub_sales");
        assert_eq!(p.org_id, "ou_a");
        assert_eq!(p.roles, vec!["AUDITOR", "MEMBER"]); // 去重排序
        assert_eq!(p.tags.get("env").unwrap(), "prod");
        assert_eq!(p.idempotency_key, "tpl_sub:sub_sales");
    }

    #[test]
    fn tags_override_wins() {
        let mut p = params();
        p.tags_override.insert("env".into(), "staging".into());
        let plan = expand_account(&template(), &p).unwrap();
        assert_eq!(plan.tags.get("env").unwrap(), "staging");
    }

    #[test]
    fn idempotency_key_is_stable() {
        let p1 = expand_account(&template(), &params()).unwrap();
        let p2 = expand_account(&template(), &params()).unwrap();
        assert_eq!(p1.idempotency_key, p2.idempotency_key);
    }

    #[test]
    fn rejects_invalid_inputs() {
        let mut p = params();
        p.account_code_suffix = "".into();
        assert!(expand_account(&template(), &p).is_err());

        let mut p2 = params();
        p2.account_code_suffix = "bad code!".into();
        assert!(expand_account(&template(), &p2).is_err());

        let mut p3 = params();
        p3.account_name = "".into();
        assert!(expand_account(&template(), &p3).is_err());
    }

    #[test]
    fn batch_skips_invalid_items() {
        let mut bad = params();
        bad.account_code_suffix = "".into();
        let (ok, errors) = expand_batch(&template(), &[params(), bad]);
        assert_eq!(ok.len(), 1);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].0, 1);
    }
}
