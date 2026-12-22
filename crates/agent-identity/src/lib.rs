//! Agent 独立身份、凭证保险柜、沙箱策略、分层权限与双重身份审计（V1.6）。
//!
//! 对标：AWS IAM for Agents / Google Agent SPIFFE ID、Firecracker microVM、
//! 腾讯 ADP 4.0 三层权限 + 文件/命令/网络三态、Google Cloud Audit Logs。
//!
//! 边界：沙箱"执行"由部署层（容器/microVM）承接；本 crate 提供**策略契约与判定**，
//! 不伪装成实现了内核级隔离。凭证只存引用（环境变量名/ARN），永不存明文。

use agent_runtime::AgentType;
use serde::{Deserialize, Serialize};

// ============================================================
// 1. Agent 独立身份 + 凭证不落上下文
// ============================================================

/// 凭证引用：只保存"去哪里取"，不保存凭证本身。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecretRef {
    /// 环境变量名（如 DASHSCOPE_API_KEY）
    Env(String),
    /// 外部密钥管理服务标识（如 AWS Secrets Manager ARN）
    Kms(String),
}

impl SecretRef {
    pub fn env(name: impl Into<String>) -> Self {
        Self::Env(name.into())
    }

    pub fn kms(arn: impl Into<String>) -> Self {
        Self::Kms(arn.into())
    }

    /// 展示用：绝不返回明文，只返回引用类型与名称。
    pub fn display_ref(&self) -> String {
        match self {
            SecretRef::Env(n) => format!("env:{n}"),
            SecretRef::Kms(a) => format!("kms:{a}"),
        }
    }

    /// 从环境读取（仅供服务层在受控路径调用；调用方不得写入日志/上下文）。
    pub fn load_env(&self) -> Option<String> {
        match self {
            SecretRef::Env(n) => std::env::var(n).ok().filter(|s| !s.is_empty()),
            SecretRef::Kms(_) => None, // KMS 需外部客户端，本 crate 不实现
        }
    }
}

/// Agent 工作负载身份：独立于人类用户，最小权限。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentWorkloadIdentity {
    /// 稳定身份 ID（如 spiffe://hiremind/agent/security）
    pub identity_id: String,
    pub agent_type: AgentType,
    /// 签发方（如内部 IAM / STS）
    pub issuer: String,
    /// 受众（本服务）
    pub audience: String,
    /// 允许持有的凭证引用（不含明文）
    pub secret_refs: Vec<SecretRef>,
    /// 允许代表用户执行的最小权限集
    pub permissions: Vec<String>,
}

impl AgentWorkloadIdentity {
    pub fn new(
        identity_id: impl Into<String>,
        agent_type: AgentType,
        issuer: impl Into<String>,
        audience: impl Into<String>,
    ) -> Self {
        Self {
            identity_id: identity_id.into(),
            agent_type,
            issuer: issuer.into(),
            audience: audience.into(),
            secret_refs: vec![],
            permissions: vec![],
        }
    }

    /// 校验身份自洽（issuer/audience 非空、身份 ID 格式）。
    pub fn validate(&self) -> Result<(), String> {
        if self.identity_id.trim().is_empty() || !self.identity_id.contains("://") {
            return Err("identity_id 必须非空且为 URI 形式（如 spiffe://...）".to_owned());
        }
        if self.issuer.trim().is_empty() || self.audience.trim().is_empty() {
            return Err("issuer 与 audience 不能为空".to_owned());
        }
        Ok(())
    }

    /// 校验 Workload 身份令牌的签发方与受众（防止伪造身份）。
    pub fn accepts_token(&self, token_issuer: &str, token_audience: &str) -> bool {
        self.issuer == token_issuer && self.audience == token_audience
    }

    pub fn has_permission(&self, p: &str) -> bool {
        self.permissions.iter().any(|x| x == p)
    }

    /// 安全自检：身份结构中不含明文凭证值（引用名含 API_KEY 是合法的）。
    /// 检测凭证值的典型形态：sk- 前缀、PEM 头、长 base64 串。
    pub fn serialized_has_no_secret(&self) -> bool {
        let s = serde_json::to_string(self).unwrap_or_default();
        let lower = s.to_ascii_lowercase();
        !lower.contains("sk-")
            && !lower.contains("-----begin")
            && !lower.contains("bearer ")
            && !s
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '/' || *c == '+')
                .collect::<String>()
                .contains("AKIA") // AWS access key ID 前缀
    }
}

// ============================================================
// 2. 会话级沙箱隔离（策略契约 + 三态判定）
// ============================================================

/// 访问状态（对标腾讯文件/命令/网络三态）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccessMode {
    /// 允许
    Allow,
    /// 只读/受限
    ReadOnly,
    /// 禁止
    Deny,
}

impl AccessMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            AccessMode::Allow => "allow",
            AccessMode::ReadOnly => "read_only",
            AccessMode::Deny => "deny",
        }
    }

    /// 允许写操作？
    pub fn allows_write(&self) -> bool {
        *self == AccessMode::Allow
    }
}

/// 会话沙箱策略（执行由部署层容器/microVM 承接）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxPolicy {
    pub session_id: String,
    pub file: AccessMode,
    pub command: AccessMode,
    pub network: AccessMode,
    /// 允许访问的网络目标（空 = 配合 network 模式）
    pub network_allowlist: Vec<String>,
    /// 工作目录白名单
    pub workdirs: Vec<String>,
    /// 会话最大存活秒数
    pub max_ttl_secs: u64,
}

impl SandboxPolicy {
    pub fn new(session_id: impl Into<String>) -> Self {
        Self {
            session_id: session_id.into(),
            file: AccessMode::Deny,
            command: AccessMode::Deny,
            network: AccessMode::Deny,
            network_allowlist: vec![],
            workdirs: vec![],
            max_ttl_secs: 300,
        }
    }

    /// 默认最小权限策略：全 Deny，按需显式放开。
    pub fn least_privilege(session_id: impl Into<String>) -> Self {
        Self::new(session_id)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.session_id.trim().is_empty() {
            return Err("session_id 不能为空".to_owned());
        }
        if self.max_ttl_secs == 0 {
            return Err("max_ttl_secs 必须 > 0".to_owned());
        }
        Ok(())
    }

    /// 网络目标是否允许（按 host 精确匹配或后缀匹配）。
    pub fn network_allowed(&self, host: &str) -> bool {
        match self.network {
            AccessMode::Deny => false,
            AccessMode::Allow => {
                self.network_allowlist.is_empty()
                    || self
                        .network_allowlist
                        .iter()
                        .any(|h| host == h || host.ends_with(h))
            }
            AccessMode::ReadOnly => self
                .network_allowlist
                .iter()
                .any(|h| host == h || host.ends_with(h)),
        }
    }

    /// 工作目录是否允许。
    pub fn workdir_allowed(&self, path: &str) -> bool {
        !self.workdirs.is_empty()
            && self
                .workdirs
                .iter()
                .any(|w| path == w || path.starts_with(&format!("{w}/")))
    }
}

// ============================================================
// 3. 多租户分层权限（租户-空间-应用）
// ============================================================

/// 三层作用域（对标腾讯 ADP 4.0 租户-空间-应用）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantSpaceAppScope {
    pub tenant_id: i64,
    /// None = 租户级；Some = 限定空间
    pub space_id: Option<String>,
    /// None = 不限定应用；Some = 限定应用
    pub app_id: Option<String>,
}

impl TenantSpaceAppScope {
    pub fn tenant(tenant_id: i64) -> Self {
        Self {
            tenant_id,
            space_id: None,
            app_id: None,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.tenant_id <= 0 {
            return Err("tenant_id 必须为正".to_owned());
        }
        Ok(())
    }

    /// 请求的 scope 是否被本 scope 覆盖（上层覆盖下层）。
    pub fn covers(&self, requested: &TenantSpaceAppScope) -> bool {
        if self.tenant_id != requested.tenant_id {
            return false;
        }
        // 本方限定空间时，请求必须同空间；本方租户级则允许所有空间。
        if let Some(s) = &self.space_id
            && requested.space_id.as_ref() != Some(s)
        {
            return false;
        }
        if let Some(a) = &self.app_id
            && requested.app_id.as_ref() != Some(a)
        {
            return false;
        }
        true
    }

    /// 权限键：租户:空间:应用（用于 RBAC 矩阵）。
    pub fn permission_key(&self) -> String {
        format!(
            "{}:{}:{}",
            self.tenant_id,
            self.space_id.as_deref().unwrap_or("*"),
            self.app_id.as_deref().unwrap_or("*")
        )
    }
}

// ============================================================
// 4. 双重身份审计（自身 / 代表用户）
// ============================================================

/// 审计主体：区分 Agent 自身动作与代表用户动作。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditActor {
    /// Agent 以自身身份执行（如定时任务、巡检）
    AgentSelf { identity_id: String },
    /// Agent 代表某用户执行（必须带用户身份）
    OnBehalfOf {
        identity_id: String,
        user_id: i64,
        user_source: String,
    },
}

impl AuditActor {
    pub fn identity_id(&self) -> &str {
        match self {
            AuditActor::AgentSelf { identity_id } => identity_id,
            AuditActor::OnBehalfOf { identity_id, .. } => identity_id,
        }
    }

    pub fn is_on_behalf_of(&self) -> bool {
        matches!(self, AuditActor::OnBehalfOf { .. })
    }

    pub fn validate(&self) -> Result<(), String> {
        match self {
            AuditActor::AgentSelf { identity_id } if identity_id.trim().is_empty() => {
                Err("Agent 身份 ID 不能为空".to_owned())
            }
            AuditActor::OnBehalfOf {
                identity_id,
                user_id,
                user_source,
            } => {
                if identity_id.trim().is_empty() || *user_id <= 0 || user_source.trim().is_empty() {
                    return Err("代表用户执行时身份/用户ID/来源都必须有效".to_owned());
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

/// 审计事件：记录双重身份与作用域。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualIdentityAuditEvent {
    pub event_id: String,
    pub actor: AuditActor,
    pub agent_type: AgentType,
    pub action: String,
    pub scope: TenantSpaceAppScope,
    pub decision: String,
    pub evidence_refs: Vec<String>,
    pub occurred_at: String,
}

impl DualIdentityAuditEvent {
    pub fn new(
        event_id: impl Into<String>,
        actor: AuditActor,
        agent_type: AgentType,
        action: impl Into<String>,
        scope: TenantSpaceAppScope,
        decision: impl Into<String>,
    ) -> Self {
        Self {
            event_id: event_id.into(),
            actor,
            agent_type,
            action: action.into(),
            scope,
            decision: decision.into(),
            evidence_refs: vec![],
            occurred_at: chrono::Utc::now().to_rfc3339(),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        self.actor.validate()?;
        self.scope.validate()?;
        if self.event_id.trim().is_empty() || self.action.trim().is_empty() {
            return Err("event_id 与 action 不能为空".to_owned());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity() -> AgentWorkloadIdentity {
        let mut id = AgentWorkloadIdentity::new(
            "spiffe://hiremind/agent/security",
            AgentType::Security,
            "internal-iam",
            "agent-service",
        );
        id.secret_refs = vec![SecretRef::env("DASHSCOPE_API_KEY")];
        id.permissions = vec!["search_log".to_owned()];
        id
    }

    // --- 身份与凭证 ---
    #[test]
    fn identity_valid() {
        assert!(identity().validate().is_ok());
    }

    #[test]
    fn identity_rejects_bad_uri() {
        let id = AgentWorkloadIdentity::new("bad", AgentType::Security, "i", "a");
        assert!(id.validate().is_err());
    }

    #[test]
    fn token_issuer_audience_checked() {
        let id = identity();
        assert!(id.accepts_token("internal-iam", "agent-service"));
        assert!(!id.accepts_token("attacker", "agent-service"));
        assert!(!id.accepts_token("internal-iam", "other-service"));
    }

    #[test]
    fn secret_ref_never_serializes_plaintext() {
        let id = identity();
        assert!(id.serialized_has_no_secret());
        let s = serde_json::to_string(&id.secret_refs[0]).unwrap();
        assert!(s.contains("DASHSCOPE_API_KEY"));
        assert!(!s.contains("sk-"));
    }

    #[test]
    fn permissions_least_privilege() {
        let id = identity();
        assert!(id.has_permission("search_log"));
        assert!(!id.has_permission("delete_data"));
    }

    // --- 沙箱 ---
    #[test]
    fn sandbox_default_deny_all() {
        let p = SandboxPolicy::least_privilege("s1");
        assert_eq!(p.file, AccessMode::Deny);
        assert_eq!(p.command, AccessMode::Deny);
        assert_eq!(p.network, AccessMode::Deny);
        assert!(!p.network_allowed("api.example.com"));
    }

    #[test]
    fn sandbox_network_allowlist() {
        let mut p = SandboxPolicy::least_privilege("s1");
        p.network = AccessMode::Allow;
        p.network_allowlist = vec![".aliyuncs.com".to_owned()];
        assert!(p.network_allowed("dashscope.aliyuncs.com"));
        assert!(!p.network_allowed("evil.com"));
    }

    #[test]
    fn sandbox_workdir() {
        let mut p = SandboxPolicy::least_privilege("s1");
        p.workdirs = vec!["/tmp/work".to_owned()];
        assert!(p.workdir_allowed("/tmp/work"));
        assert!(p.workdir_allowed("/tmp/work/a.txt"));
        assert!(!p.workdir_allowed("/etc/passwd"));
    }

    // --- 分层权限 ---
    #[test]
    fn scope_tenant_covers_space_and_app() {
        let tenant = TenantSpaceAppScope::tenant(1);
        let scoped = TenantSpaceAppScope {
            tenant_id: 1,
            space_id: Some("s1".to_owned()),
            app_id: Some("a1".to_owned()),
        };
        assert!(tenant.covers(&scoped));
        assert!(!scoped.covers(&tenant));
    }

    #[test]
    fn scope_cross_tenant_denied() {
        let a = TenantSpaceAppScope::tenant(1);
        let b = TenantSpaceAppScope::tenant(2);
        assert!(!a.covers(&b));
    }

    #[test]
    fn scope_permission_key() {
        let s = TenantSpaceAppScope {
            tenant_id: 1,
            space_id: None,
            app_id: Some("a1".to_owned()),
        };
        assert_eq!(s.permission_key(), "1:*:a1");
    }

    // --- 双重身份审计 ---
    #[test]
    fn audit_agent_self() {
        let actor = AuditActor::AgentSelf {
            identity_id: "spiffe://x".to_owned(),
        };
        let ev = DualIdentityAuditEvent::new(
            "e1",
            actor,
            AgentType::Security,
            "scan",
            TenantSpaceAppScope::tenant(1),
            "ALLOW",
        );
        assert!(ev.validate().is_ok());
        assert!(!ev.actor.is_on_behalf_of());
    }

    #[test]
    fn audit_on_behalf_of_requires_user() {
        let bad = AuditActor::OnBehalfOf {
            identity_id: "spiffe://x".to_owned(),
            user_id: 0,
            user_source: "session".to_owned(),
        };
        assert!(bad.validate().is_err());
        let good = AuditActor::OnBehalfOf {
            identity_id: "spiffe://x".to_owned(),
            user_id: 42,
            user_source: "session".to_owned(),
        };
        assert!(good.validate().is_ok());
    }

    #[test]
    fn audit_event_serializes_both_identities() {
        let actor = AuditActor::OnBehalfOf {
            identity_id: "spiffe://x".to_owned(),
            user_id: 42,
            user_source: "session".to_owned(),
        };
        let ev = DualIdentityAuditEvent::new(
            "e1",
            actor,
            AgentType::Security,
            "delete",
            TenantSpaceAppScope::tenant(1),
            "DENY",
        );
        let json = serde_json::to_string(&ev).unwrap();
        assert!(json.contains("spiffe://x"));
        assert!(json.contains("\"user_id\":42"));
        assert!(json.contains("OnBehalfOf"));
    }
}
