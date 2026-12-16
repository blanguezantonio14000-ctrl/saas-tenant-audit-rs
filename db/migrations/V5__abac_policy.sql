-- =====================================================================
-- V5 ABAC 策略表（ADR-ABAC-001）—— 唯一写入方：Rust Tenant Service
-- 对标阿里云 RAM 五要素 [effect, action, resource, principal, condition]
-- 与现有 RBAC 共存：RBAC 提供基础权限与主体属性，ABAC 在其上叠加条件与显式 Deny。
-- =====================================================================

CREATE TABLE IF NOT EXISTS sta_abac_policy (
    id             BIGINT       NOT NULL AUTO_INCREMENT,
    policy_id      VARCHAR(64)  NOT NULL COMMENT '稳定策略ID，如 pol_xxx',
    tenant_id      BIGINT       NOT NULL,
    effect         VARCHAR(16)  NOT NULL COMMENT 'ALLOW / DENY',
    actions        JSON         NOT NULL COMMENT '操作匹配数组，支持 * 与 ? 通配',
    resources      JSON         NOT NULL COMMENT '资源匹配数组，如 document:*',
    principals     JSON         DEFAULT NULL COMMENT '主体约束数组，如 user:42 / role:ADMIN / *',
    conditions     JSON         DEFAULT NULL COMMENT '条件块数组，块间 AND；每块 {key,operator,values,ifExists}',
    priority       INT          NOT NULL DEFAULT 0 COMMENT '展示/调试排序，Deny 优先语义不受影响',
    status         VARCHAR(24)  NOT NULL DEFAULT 'ACTIVE' COMMENT 'ACTIVE / INACTIVE',
    description    VARCHAR(512) DEFAULT NULL,
    created_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_abac_policy_id (policy_id),
    KEY idx_abac_tenant_status (tenant_id, status),
    KEY idx_abac_tenant_effect (tenant_id, effect)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='ABAC 策略（五要素）';

-- 主体标签：写入 principal.tag.<key> 属性（对标 aws:PrincipalTag/*）
CREATE TABLE IF NOT EXISTS sta_principal_tag (
    id          BIGINT       NOT NULL AUTO_INCREMENT,
    tenant_id   BIGINT       NOT NULL,
    user_id     BIGINT       NOT NULL,
    tag_key     VARCHAR(64)  NOT NULL,
    tag_value   VARCHAR(256) NOT NULL,
    created_at  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_principal_tag (tenant_id, user_id, tag_key),
    KEY idx_principal_tag_lookup (tenant_id, user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='主体属性标签';

-- 资源标签：写入 resource.tag.<key> 属性（对标 aws:ResourceTag/*）
-- 上游业务系统维护本表；Audit/Tenant Service 只读。
CREATE TABLE IF NOT EXISTS sta_resource_tag (
    id          BIGINT       NOT NULL AUTO_INCREMENT,
    tenant_id   BIGINT       NOT NULL,
    resource_type VARCHAR(64) NOT NULL,
    resource_id  VARCHAR(128) NOT NULL,
    tag_key     VARCHAR(64)  NOT NULL,
    tag_value   VARCHAR(256) NOT NULL,
    created_at  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_resource_tag (tenant_id, resource_type, resource_id, tag_key),
    KEY idx_resource_tag_lookup (tenant_id, resource_type, resource_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='资源属性标签';
