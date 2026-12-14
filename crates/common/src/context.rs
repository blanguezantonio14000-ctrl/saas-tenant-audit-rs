//! 租户授权上下文（技术设计文档 §5.4）。
//!
//! **只能**由认证中间件与 Tenant Authorization Service 创建；Handler 不得
//! 从请求 JSON 或普通 Header 构造（TEN-011）。

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TenantContext {
    pub tenant_id: i64,
    pub user_id: i64,
    pub member_id: i64,
    pub roles: Vec<String>,
    pub permissions: Vec<String>,
    /// SELF / DEPARTMENT / TENANT / PLATFORM
    pub data_scope: String,
}

impl TenantContext {
    pub fn has_permission(&self, permission: &str) -> bool {
        self.permissions.iter().any(|p| p == permission || p == "*")
    }

    pub fn has_role(&self, role: &str) -> bool {
        self.roles.iter().any(|r| r == role)
    }

    pub fn is_platform(&self) -> bool {
        self.data_scope == "PLATFORM" || self.has_role("PLATFORM_ADMIN")
    }

    /// 资源是否属于当前租户；平台上下文允许显式跨租户查询（仍需审计）。
    pub fn can_access_tenant(&self, resource_tenant_id: i64) -> bool {
        self.is_platform() || self.tenant_id == resource_tenant_id
    }
}

#[cfg(test)]
mod tests {
    use super::TenantContext;

    fn ctx() -> TenantContext {
        TenantContext {
            tenant_id: 100,
            user_id: 200,
            member_id: 300,
            roles: vec!["MEMBER".into()],
            permissions: vec!["document:read".into()],
            data_scope: "TENANT".into(),
        }
    }

    #[test]
    fn permission_check_is_exact() {
        assert!(ctx().has_permission("document:read"));
        assert!(!ctx().has_permission("document:download"));
    }

    #[test]
    fn cross_tenant_is_denied_for_normal_tenant() {
        assert!(ctx().can_access_tenant(100));
        assert!(!ctx().can_access_tenant(999));
    }
}
