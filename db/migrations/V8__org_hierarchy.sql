-- =====================================================================
-- V8 组织层级与多租户治理（ADR-ORG-001）—— 唯一写入方：Rust Tenant Service
-- 对标 AWS Organizations+OU / 阿里云资源目录 / 腾讯云 Landing Zone。
-- 现有 sta_tenant / sta_tenant_department 语义不变，本迁移为新增覆盖层。
-- =====================================================================

-- 1) sta_tenant 增加组织归属列（可空；空 = 顶层账号，保持现状行为）。
ALTER TABLE sta_tenant
    ADD COLUMN org_id BIGINT DEFAULT NULL COMMENT '归属组织单元ID（sta_org_node.org_id 数值）',
    ADD COLUMN parent_tenant_id BIGINT DEFAULT NULL COMMENT '父账号 tenant id（账号层级）',
    ADD KEY idx_tenant_org (org_id),
    ADD KEY idx_tenant_parent (parent_tenant_id);

-- 2) 组织单元表（邻接表 + 物化路径 + 深度）。
CREATE TABLE IF NOT EXISTS sta_org_node (
    id              BIGINT       NOT NULL AUTO_INCREMENT,
    org_id          BIGINT       NOT NULL COMMENT '稳定组织节点ID',
    organization_id BIGINT       NOT NULL COMMENT '组织根ID',
    parent_org_id   BIGINT       DEFAULT NULL,
    node_type       VARCHAR(16)  NOT NULL COMMENT 'ROOT / OU / ACCOUNT',
    name            VARCHAR(128) NOT NULL,
    path            VARCHAR(1024) NOT NULL DEFAULT '' COMMENT '物化路径 /root/ou/...',
    depth           INT          NOT NULL DEFAULT 0,
    status          VARCHAR(24)  NOT NULL DEFAULT 'ACTIVE',
    created_at      DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at      DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_org_node_id (org_id),
    KEY idx_org_parent (organization_id, parent_org_id),
    KEY idx_org_path (organization_id, path(255))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='组织单元树节点';

-- 3) 账号工厂模板。
CREATE TABLE IF NOT EXISTS sta_account_factory_template (
    id                  BIGINT       NOT NULL AUTO_INCREMENT,
    template_id         VARCHAR(64)  NOT NULL,
    organization_id     BIGINT       NOT NULL,
    account_code_prefix VARCHAR(64)  NOT NULL,
    default_roles       JSON         DEFAULT NULL,
    default_boundary_id VARCHAR(64)  DEFAULT NULL,
    default_tags        JSON         DEFAULT NULL,
    account_type        VARCHAR(32)  NOT NULL DEFAULT 'ENTERPRISE',
    status              VARCHAR(24)  NOT NULL DEFAULT 'ACTIVE',
    created_at          DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at          DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_factory_template_id (template_id),
    KEY idx_factory_org (organization_id, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='账号工厂模板';

-- 4) 委派管理员授权。
CREATE TABLE IF NOT EXISTS sta_org_delegation (
    id                BIGINT       NOT NULL AUTO_INCREMENT,
    delegation_id     VARCHAR(64)  NOT NULL,
    delegator_org_id  BIGINT       NOT NULL,
    delegatee_user_id BIGINT       NOT NULL,
    scope_org_id      BIGINT       NOT NULL,
    actions           JSON         NOT NULL,
    status            VARCHAR(24)  NOT NULL DEFAULT 'ACTIVE',
    created_at        DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at        DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_delegation_id (delegation_id),
    KEY idx_delegation_lookup (delegatee_user_id, status),
    KEY idx_delegation_scope (scope_org_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='组织委派管理员';

-- 5) 历史兼容说明：
--    V8 前所有 sta_tenant 的 org_id / parent_tenant_id 均为 NULL，表示顶层账号，
--    现有 tenant→member→department→role 的 flat 行为完全不变。
--    组织树为新增覆盖层，按需要逐步把账号挂到 org 节点下。
