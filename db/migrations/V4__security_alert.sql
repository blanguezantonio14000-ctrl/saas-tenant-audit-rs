-- =====================================================================
-- V4 安全加固补齐：安全告警、处置留痕、外部身份映射
-- 唯一 DDL 源：Flyway。Rust 只做只读 schema 校验，不执行建表。
-- All tables use the sta_ prefix and are owned by these services.
-- =====================================================================

-- 安全告警：四类关键事件（管理员新增/权限变更/审计配置变更/导出）
CREATE TABLE IF NOT EXISTS sta_security_alert (
    id             BIGINT       NOT NULL AUTO_INCREMENT,
    alert_id       VARCHAR(64)  NOT NULL,
    tenant_id      BIGINT       NOT NULL,
    alert_type     VARCHAR(48)  NOT NULL COMMENT 'ADMIN_CREATED/PERMISSION_CHANGED/AUDIT_CONFIG_CHANGED/AUDIT_EXPORTED',
    severity       VARCHAR(16)  NOT NULL DEFAULT 'WARN' COMMENT 'INFO/WARN/CRITICAL',
    title          VARCHAR(256) NOT NULL,
    detail         JSON         DEFAULT NULL,
    actor_user_id  BIGINT       DEFAULT NULL,
    status         VARCHAR(24)  NOT NULL DEFAULT 'OPEN' COMMENT 'OPEN/ACK/RESOLVED/IGNORED',
    created_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_alert_id (alert_id),
    KEY idx_alert_tenant_status (tenant_id, status),
    KEY idx_alert_type (tenant_id, alert_type)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='安全告警事件';

-- 告警处置留痕：不可修改，只追加
CREATE TABLE IF NOT EXISTS sta_alert_handle (
    id               BIGINT      NOT NULL AUTO_INCREMENT,
    handle_id        VARCHAR(64) NOT NULL,
    tenant_id        BIGINT      NOT NULL,
    alert_id         VARCHAR(64) NOT NULL,
    action           VARCHAR(24) NOT NULL COMMENT 'ACK/RESOLVE/IGNORE',
    note             VARCHAR(512) DEFAULT NULL,
    operator_user_id BIGINT      DEFAULT NULL,
    created_at       DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_handle_id (handle_id),
    KEY idx_handle_alert (tenant_id, alert_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='安全告警处置留痕';

-- 外部登录 ID -> 租户成员 user_id 映射。
-- login_type: STAFF / CUSTOMER / SERVICE
-- Populate this table before disabling DEV_ALLOW_UNAUTHENTICATED.
CREATE TABLE IF NOT EXISTS sta_login_identity (
    id          BIGINT      NOT NULL AUTO_INCREMENT,
    tenant_id   BIGINT      NOT NULL,
    login_id    VARCHAR(128) NOT NULL COMMENT 'External login ID from your auth provider',
    login_type  VARCHAR(24) NOT NULL DEFAULT 'STAFF',
    user_id     BIGINT      NOT NULL COMMENT '映射到 sta_tenant_member.user_id',
    status      VARCHAR(24) NOT NULL DEFAULT 'ACTIVE',
    created_at  DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at  DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_tenant_login (tenant_id, login_id),
    KEY idx_login_id (login_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='外部身份到租户成员映射';

-- Example mapping. Replace with real identities from your auth provider.
-- This only creates the mapping; tenant activation is a separate explicit step.
INSERT IGNORE INTO sta_login_identity (tenant_id, login_id, login_type, user_id, status)
VALUES (1, 'example-user-1', 'STAFF', 1, 'ACTIVE');
