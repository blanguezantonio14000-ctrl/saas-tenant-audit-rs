-- =====================================================================
-- V1 租户核心表（唯一写入方：Rust Tenant Service）
-- Source: this repository, crates/tenant-service.
-- 主键策略与 Java 现有表统一：BIGINT AUTO_INCREMENT。
-- =====================================================================

CREATE TABLE IF NOT EXISTS sta_tenant (
    id            BIGINT       NOT NULL AUTO_INCREMENT,
    tenant_code   VARCHAR(64)  NOT NULL,
    tenant_name   VARCHAR(128) NOT NULL,
    tenant_type   VARCHAR(32)  NOT NULL DEFAULT 'ENTERPRISE',
    status        VARCHAR(24)  NOT NULL DEFAULT 'ACTIVE',
    plan_code     VARCHAR(32)  DEFAULT NULL,
    expire_at     DATETIME(3)  DEFAULT NULL,
    created_at    DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at    DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_tenant_code (tenant_code),
    KEY idx_tenant_status (status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS sta_tenant_member (
    id             BIGINT      NOT NULL AUTO_INCREMENT,
    tenant_id      BIGINT      NOT NULL,
    user_id        BIGINT      NOT NULL,
    member_status  VARCHAR(24) NOT NULL DEFAULT 'ACTIVE',
    joined_at      DATETIME(3) DEFAULT NULL,
    created_at     DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at     DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_tenant_user (tenant_id, user_id),
    KEY idx_member_user (user_id),
    KEY idx_member_tenant_status (tenant_id, member_status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS sta_tenant_department (
    id               BIGINT       NOT NULL AUTO_INCREMENT,
    tenant_id        BIGINT       NOT NULL,
    parent_id        BIGINT       DEFAULT NULL,
    department_code  VARCHAR(64)  NOT NULL,
    department_name  VARCHAR(128) NOT NULL,
    status           VARCHAR(24)  NOT NULL DEFAULT 'ACTIVE',
    created_at       DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at       DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_department_code (tenant_id, department_code),
    KEY idx_department_parent (tenant_id, parent_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS sta_role (
    id          BIGINT       NOT NULL AUTO_INCREMENT,
    tenant_id   BIGINT       NOT NULL,
    role_code   VARCHAR(64)  NOT NULL,
    role_name   VARCHAR(128) NOT NULL,
    is_system   TINYINT      NOT NULL DEFAULT 0,
    status      VARCHAR(24)  NOT NULL DEFAULT 'ACTIVE',
    created_at  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_role_code (tenant_id, role_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS sta_permission (
    id                BIGINT       NOT NULL AUTO_INCREMENT,
    permission_code   VARCHAR(128) NOT NULL,
    permission_name   VARCHAR(128) NOT NULL,
    resource_type     VARCHAR(64)  NOT NULL,
    action            VARCHAR(64)  NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uk_permission_code (permission_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS sta_role_permission (
    id             BIGINT     NOT NULL AUTO_INCREMENT,
    tenant_id      BIGINT     NOT NULL,
    role_id        BIGINT     NOT NULL,
    permission_id  BIGINT     NOT NULL,
    created_at     DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_role_permission (tenant_id, role_id, permission_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS sta_member_role (
    id          BIGINT      NOT NULL AUTO_INCREMENT,
    tenant_id   BIGINT      NOT NULL,
    member_id   BIGINT      NOT NULL,
    role_id     BIGINT      NOT NULL,
    created_at  DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_member_role (tenant_id, member_id, role_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Example permission catalogue. Replace with your own resource:action codes.
INSERT IGNORE INTO sta_permission (permission_code, permission_name, resource_type, action) VALUES
('tenant:read',          'Read tenant',         'tenant',        'read'),
('tenant:update',        'Update tenant',       'tenant',        'update'),
('tenant:member:manage', 'Manage members',      'tenant_member', 'manage'),
('tenant:role:manage',   'Manage roles',        'tenant_role',   'manage'),
('document:read',        'Read document',       'document',      'read'),
('document:download',    'Download document',   'document',      'download'),
('audit:read',           'Read audit log',      'audit',         'read'),
('audit:export',         'Export audit log',    'audit',         'export'),
('security-log:read',    'Read security log',   'security-log',  'read'),
('user:read',            'Read user',           'user',          'read'),
('user:write',           'Write user',          'user',          'write'),
('review:evaluate',      'Evaluate review',     'review',        'evaluate');

-- 默认租户：存量单租户数据回填的目标（V4 使用 id=1）
INSERT IGNORE INTO sta_tenant (id, tenant_code, tenant_name, status)
VALUES (1, 'DEFAULT', 'Default tenant', 'ACTIVE');
