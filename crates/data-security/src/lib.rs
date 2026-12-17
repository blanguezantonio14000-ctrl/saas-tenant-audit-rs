//! 数据安全护栏（SRS V1.0 §6.3 FR-DATA-001~008）。
//!
//! 纯函数校验工具，供服务层在数据库查询/导出前调用（不直接耦合业务表）。
//! - 租户上下文绑定校验（FR-DATA-001/002）；
//! - 默认拒绝的权限检查（FR-DATA-003）；
//! - 数据分类与敏感字段（FR-DATA-004，复用脱敏原则不重复实现）；
//! - 导出风险检测与数量上限（FR-DATA-005）；
//! - 密钥句柄（FR-DATA-008：只存环境变量名，永不含明文）。

/// 可信租户上下文（由认证服务构造，不接受客户端声明）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedContext {
    pub tenant_id: Option<i64>,
    pub user_id: i64,
    pub permissions: Vec<String>,
    pub is_platform_scope: bool,
}

impl TrustedContext {
    /// 校验上下文自洽：平台作用域不得带租户 ID；租户作用域必须有正 tenant_id。
    pub fn validate(&self) -> Result<(), String> {
        if self.is_platform_scope && self.tenant_id.is_some() {
            return Err("平台作用域不得携带 tenant_id".to_owned());
        }
        if !self.is_platform_scope && self.tenant_id.map(|t| t <= 0).unwrap_or(true) {
            return Err("租户作用域必须有正 tenant_id".to_owned());
        }
        if self.user_id <= 0 {
            return Err("user_id 必须为正".to_owned());
        }
        Ok(())
    }
}

/// 查询租户绑定校验（FR-DATA-001/002）：查询的 tenant_id 必须由可信上下文授权。
/// 返回 Ok 表示允许；Err 表示跨租户或越权，调用方必须拒绝。
pub fn authorize_tenant_scope(ctx: &TrustedContext, query_tenant: Option<i64>) -> Result<(), String> {
    ctx.validate()?;
    if ctx.is_platform_scope {
        return Ok(()); // 平台作用域可查全部（但仍需权限校验，由 has_permission 负责）
    }
    let ctx_tenant = ctx.tenant_id.ok_or_else(|| "缺少可信租户上下文".to_owned())?;
    match query_tenant {
        Some(q) if q == ctx_tenant => Ok(()),
        Some(_) => Err("跨租户访问被拒绝".to_owned()),
        None => Err("租户上下文查询必须绑定 tenant_id".to_owned()),
    }
}

/// 默认拒绝的权限检查（FR-DATA-003）：显式授权才放行，通配符 * 仅平台作用域有效。
pub fn has_permission(ctx: &TrustedContext, required: &str) -> bool {
    if ctx.permissions.iter().any(|p| p == required) {
        return true;
    }
    ctx.is_platform_scope && ctx.permissions.iter().any(|p| p == "*")
}

/// 数据分类（FR-DATA-004）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DataClass {
    Public,
    Internal,
    Confidential,
    Restricted,
}

impl DataClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            DataClass::Public => "public",
            DataClass::Internal => "internal",
            DataClass::Confidential => "confidential",
            DataClass::Restricted => "restricted",
        }
    }
}

/// 导出请求风险检测（FR-DATA-005）。
#[derive(Debug, Clone)]
pub struct ExportRequest {
    pub tenant_id: i64,
    pub requester: i64,
    pub row_count: u64,
    pub contains_sensitive: bool,
    pub data_class: DataClass,
    pub has_export_permission: bool,
    pub approved: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportDecision {
    Allow,
    Deny(String),
    RequireApproval(String),
}

/// 导出校验：权限 + 数量上限 + 敏感数据分级审批。
pub fn authorize_export(req: &ExportRequest, max_rows: u64) -> ExportDecision {
    if !req.has_export_permission {
        return ExportDecision::Deny("缺少导出权限".to_owned());
    }
    if req.row_count == 0 {
        return ExportDecision::Deny("导出行数为 0".to_owned());
    }
    if req.row_count > max_rows {
        return ExportDecision::Deny(format!("导出行数 {} 超过上限 {}", req.row_count, max_rows));
    }
    // 敏感/受限数据需审批
    if req.contains_sensitive || req.data_class >= DataClass::Confidential {
        if req.approved {
            ExportDecision::Allow
        } else {
            ExportDecision::RequireApproval("敏感或机密数据导出需审批".to_owned())
        }
    } else {
        ExportDecision::Allow
    }
}

/// 密钥句柄（FR-DATA-008）：仅保存环境变量名与指纹，永不持有明文。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretHandle {
    /// 环境变量名，如 "AUDIT_SIGNING_KEY_PEM"。
    pub env_var: &'static str,
    /// 可选指纹（如 SHA-256 前缀），用于比对版本，不含密钥内容。
    pub fingerprint: Option<String>,
}

impl SecretHandle {
    pub fn new(env_var: &'static str) -> Self {
        Self { env_var, fingerprint: None }
    }

    /// 从环境读取（仅供服务层在受控路径调用，返回 Option<String> 由调用方负责不写日志）。
    pub fn load(&self) -> Option<String> {
        std::env::var(self.env_var).ok().filter(|s| !s.is_empty())
    }
}

/// 参数化查询守卫（FR-DATA-006）：检测 SQL 中是否存在可疑拼接痕迹。
/// 这是防御性检查，实际参数化由 sqlx 绑定保证。
pub fn looks_like_sql_injection(input: &str) -> bool {
    let upper = input.to_ascii_uppercase();
    const MARKERS: &[&str] = &[" OR 1=1", "'; DROP", "--", "/*", " UNION SELECT"];
    MARKERS.iter().any(|m| upper.contains(m))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tenant_ctx() -> TrustedContext {
        TrustedContext {
            tenant_id: Some(1), user_id: 10,
            permissions: vec!["audit:read".to_owned()], is_platform_scope: false,
        }
    }

    #[test]
    fn tenant_scope_authorized_for_own_data() {
        let ctx = tenant_ctx();
        assert!(authorize_tenant_scope(&ctx, Some(1)).is_ok());
    }

    #[test]
    fn cross_tenant_access_denied() {
        let ctx = tenant_ctx();
        assert!(authorize_tenant_scope(&ctx, Some(2)).is_err());
    }

    #[test]
    fn tenant_query_without_tenant_id_denied() {
        let ctx = tenant_ctx();
        assert!(authorize_tenant_scope(&ctx, None).is_err());
    }

    #[test]
    fn platform_scope_with_tenant_id_is_invalid() {
        let ctx = TrustedContext {
            tenant_id: Some(1), user_id: 10, permissions: vec!["*".to_owned()], is_platform_scope: true,
        };
        assert!(ctx.validate().is_err());
    }

    #[test]
    fn default_deny_permission() {
        let ctx = tenant_ctx();
        assert!(has_permission(&ctx, "audit:read"));
        assert!(!has_permission(&ctx, "audit:delete"));
        assert!(!has_permission(&ctx, "*")); // 租户通配符无效
    }

    #[test]
    fn platform_wildcard_permission() {
        let ctx = TrustedContext { tenant_id: None, user_id: 1, permissions: vec!["*".to_owned()], is_platform_scope: true };
        assert!(has_permission(&ctx, "anything"));
    }

    #[test]
    fn export_requires_permission_and_limit() {
        let base = ExportRequest {
            tenant_id: 1, requester: 10, row_count: 100, contains_sensitive: false,
            data_class: DataClass::Internal, has_export_permission: false, approved: false,
        };
        assert!(matches!(authorize_export(&base, 1000), ExportDecision::Deny(_)));
        let mut ok = base.clone(); ok.has_export_permission = true;
        assert_eq!(authorize_export(&ok, 1000), ExportDecision::Allow);
        let mut too_many = ok.clone(); too_many.row_count = 1001;
        assert!(matches!(authorize_export(&too_many, 1000), ExportDecision::Deny(_)));
    }

    #[test]
    fn sensitive_export_requires_approval() {
        let req = ExportRequest {
            tenant_id: 1, requester: 10, row_count: 10, contains_sensitive: true,
            data_class: DataClass::Confidential, has_export_permission: true, approved: false,
        };
        assert!(matches!(authorize_export(&req, 1000), ExportDecision::RequireApproval(_)));
        let mut approved = req; approved.approved = true;
        assert_eq!(authorize_export(&approved, 1000), ExportDecision::Allow);
    }

    #[test]
    fn secret_handle_has_no_plaintext_field() {
        let h = SecretHandle::new("AUDIT_SIGNING_KEY_PEM");
        let debug = format!("{:?}", h);
        assert!(debug.contains("AUDIT_SIGNING_KEY_PEM"));
        // 句柄结构无明文 value 字段
    }

    #[test]
    fn sql_injection_markers_detected() {
        assert!(looks_like_sql_injection("admin' OR 1=1"));
        assert!(looks_like_sql_injection("x'; DROP TABLE y"));
        assert!(!looks_like_sql_injection("normal_user_123"));
    }
}
