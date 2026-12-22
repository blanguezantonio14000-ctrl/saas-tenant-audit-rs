//! 语义治理：判断工具调用是否符合用户意图（对标 Google 语义治理政策 + NLC）。
//!
//! 核心原则（SRS §2.3 确定性执行）：
//! - 用户意图先结构化为 `UserIntent`（允许/禁止动作、租户范围、资源范围）；
//! - 工具调用与意图由**确定性匹配器**比对，不靠 LLM 临场判断；
//! - LLM 只做可选的离线意图提取，提取结果仍是"声明"，最终判定由 matcher 做。
//!
//! 兼容策略：无意图声明时返回 `NoIntentDeclared`，由其他策略继续判定（不 fail-closed），
//! 保证既有 API 不受影响；有声明时严格比对，不一致一律 Deny。

use policy_engine::ActionType;
use serde::{Deserialize, Serialize};

/// 用户意图的结构化声明。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserIntent {
    /// 原始意图文本（审计用，不参与判定）。
    pub statement: String,
    /// 明确允许的动作（空 = 不限定）。
    pub allowed_actions: Vec<ActionType>,
    /// 明确禁止的动作（优先于 allowed）。
    pub forbidden_actions: Vec<ActionType>,
    /// 允许的租户范围（None = 不限定；Some = 仅该租户）。
    pub tenant_id: Option<i64>,
    /// 允许的资源前缀（空 = 不限定）。
    pub resource_prefixes: Vec<String>,
    /// 意图声明版本（审计用）。
    pub version: String,
}

impl UserIntent {
    /// 从自然语言构造一个最小意图声明（供 API 使用）。
    pub fn new(statement: impl Into<String>) -> Self {
        Self {
            statement: statement.into(),
            allowed_actions: vec![],
            forbidden_actions: vec![],
            tenant_id: None,
            resource_prefixes: vec![],
            version: "v1".to_owned(),
        }
    }

    /// 校验声明自洽：同一动作不能同时允许和禁止。
    pub fn validate(&self) -> Result<(), String> {
        for a in &self.forbidden_actions {
            let key = a.as_str();
            if self.allowed_actions.iter().any(|x| x.as_str() == key) {
                return Err(format!("动作 {key} 同时出现在允许与禁止列表"));
            }
        }
        Ok(())
    }

    /// 从可序列化的字符串动作列表构造（供 LLM 提取/API 入参）。
    pub fn from_actions(
        statement: impl Into<String>,
        allowed: &[&str],
        forbidden: &[&str],
        tenant_id: Option<i64>,
    ) -> Result<Self, String> {
        let parse_all = |items: &[&str]| -> Result<Vec<ActionType>, String> {
            items
                .iter()
                .map(|s| ActionType::parse(s).ok_or_else(|| format!("未知动作: {s}")))
                .collect()
        };
        let intent = Self {
            statement: statement.into(),
            allowed_actions: parse_all(allowed)?,
            forbidden_actions: parse_all(forbidden)?,
            tenant_id,
            resource_prefixes: vec![],
            version: "v1".to_owned(),
        };
        intent.validate()?;
        Ok(intent)
    }
}

/// 语义一致性检查结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntentCheck {
    /// 一致：工具调用落在用户意图范围内。
    Aligned,
    /// 不一致：工具调用超出意图范围（应 Deny）。
    Misaligned(String),
    /// 无意图声明：跳过语义检查，由其他策略判定。
    NoIntentDeclared,
}

/// 工具调用的特征（供匹配器比对，避免耦合 policy-gateway 的 ToolCallRequest）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCallFeatures {
    pub action: ActionType,
    pub tenant_id: Option<i64>,
    pub resource: String,
}

impl ToolCallFeatures {
    pub fn new(action: ActionType, tenant_id: Option<i64>, resource: impl Into<String>) -> Self {
        Self {
            action,
            tenant_id,
            resource: resource.into(),
        }
    }
}

/// 确定性意图匹配器。
pub struct IntentMatcher;

impl IntentMatcher {
    /// 比对工具调用是否符合用户意图。
    ///
    /// 判定顺序（安全拒绝优先）：
    /// 1. 无声明 → NoIntentDeclared（不影响既有策略）
    /// 2. 禁止列表命中 → Misaligned
    /// 3. 允许列表非空且未命中 → Misaligned
    /// 4. 租户范围不符 → Misaligned
    /// 5. 资源前缀不符 → Misaligned
    /// 6. 其余 → Aligned
    pub fn check(intent: Option<&UserIntent>, call: &ToolCallFeatures) -> IntentCheck {
        let intent = match intent {
            Some(i) => i,
            None => return IntentCheck::NoIntentDeclared,
        };
        if intent.validate().is_err() {
            return IntentCheck::Misaligned("意图声明自相矛盾".to_owned());
        }
        let action_key = call.action.as_str();
        if intent.forbidden_actions.iter().any(|a| a.as_str() == action_key) {
            return IntentCheck::Misaligned(format!("动作 {action_key} 被用户明确禁止"));
        }
        if !intent.allowed_actions.is_empty()
            && !intent.allowed_actions.iter().any(|a| a.as_str() == action_key)
        {
            return IntentCheck::Misaligned(format!("动作 {action_key} 不在用户授权范围内"));
        }
        if let Some(want) = intent.tenant_id
            && call.tenant_id != Some(want)
        {
            return IntentCheck::Misaligned("工具调用租户与用户意图不符".to_owned());
        }
        if !intent.resource_prefixes.is_empty()
            && !intent
                .resource_prefixes
                .iter()
                .any(|p| call.resource.starts_with(p))
        {
            return IntentCheck::Misaligned("工具调用资源超出用户意图范围".to_owned());
        }
        IntentCheck::Aligned
    }

    /// 是否应当拒绝（供网关快速判定）。
    pub fn should_deny(intent: Option<&UserIntent>, call: &ToolCallFeatures) -> Option<String> {
        match Self::check(intent, call) {
            IntentCheck::Misaligned(reason) => Some(reason),
            _ => None,
        }
    }
}

/// 从自然语言提取意图声明的编译器契约（可选，LLM 实现）。
/// 注意：提取结果仍是 `UserIntent` 声明，最终判定由 `IntentMatcher` 做，
/// 不信任 LLM 的"是否一致"判断。
#[async_trait::async_trait]
pub trait IntentExtractor: Send + Sync {
    async fn extract(&self, statement: &str) -> Result<UserIntent, String>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_intent_does_not_block() {
        let call = ToolCallFeatures::new(ActionType::DeleteData, Some(1), "res_1");
        assert_eq!(IntentMatcher::check(None, &call), IntentCheck::NoIntentDeclared);
        assert_eq!(IntentMatcher::should_deny(None, &call), None);
    }

    #[test]
    fn aligned_action_allowed() {
        let intent = UserIntent::from_actions("查日志", &["search_log"], &[], Some(1)).unwrap();
        let call = ToolCallFeatures::new(ActionType::SearchLog, Some(1), "res_1");
        assert_eq!(IntentMatcher::check(Some(&intent), &call), IntentCheck::Aligned);
    }

    #[test]
    fn forbidden_action_denied() {
        let intent = UserIntent::from_actions("删数据", &[], &["delete_data"], Some(1)).unwrap();
        let call = ToolCallFeatures::new(ActionType::DeleteData, Some(1), "res_1");
        assert!(matches!(
            IntentMatcher::check(Some(&intent), &call),
            IntentCheck::Misaligned(_)
        ));
    }

    #[test]
    fn action_outside_allowed_denied() {
        let intent = UserIntent::from_actions("只查日志", &["search_log"], &[], Some(1)).unwrap();
        let call = ToolCallFeatures::new(ActionType::DeleteData, Some(1), "res_1");
        assert!(matches!(
            IntentMatcher::check(Some(&intent), &call),
            IntentCheck::Misaligned(_)
        ));
    }

    #[test]
    fn tenant_mismatch_denied() {
        let intent = UserIntent::from_actions("查日志", &["search_log"], &[], Some(1)).unwrap();
        let call = ToolCallFeatures::new(ActionType::SearchLog, Some(2), "res_1");
        assert!(matches!(
            IntentMatcher::check(Some(&intent), &call),
            IntentCheck::Misaligned(_)
        ));
    }

    #[test]
    fn resource_prefix_enforced() {
        let mut intent = UserIntent::from_actions("查日志", &["search_log"], &[], Some(1)).unwrap();
        intent.resource_prefixes = vec!["order:".to_owned()];
        let bad = ToolCallFeatures::new(ActionType::SearchLog, Some(1), "resume:123");
        let good = ToolCallFeatures::new(ActionType::SearchLog, Some(1), "order:123");
        assert!(matches!(
            IntentMatcher::check(Some(&intent), &bad),
            IntentCheck::Misaligned(_)
        ));
        assert_eq!(IntentMatcher::check(Some(&intent), &good), IntentCheck::Aligned);
    }

    #[test]
    fn contradictory_intent_denied() {
        let err = UserIntent::from_actions("x", &["search_log"], &["search_log"], Some(1));
        assert!(err.is_err());
    }
}
