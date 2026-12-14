-- =====================================================================
-- V3 鉴权缓存失效：可靠事件日志 + 租户级版本号
-- Rust Tenant Service 在成员/角色/租户状态变更后写入一条事件，
-- Clients may poll the revision endpoint or consume it through their own cache layer.
-- The revision table is the durable fallback and audit trail.
-- =====================================================================

CREATE TABLE IF NOT EXISTS sta_auth_invalidate (
    id          BIGINT      NOT NULL AUTO_INCREMENT,
    tenant_id   BIGINT      NOT NULL,
    user_id     BIGINT      NOT NULL COMMENT '0 表示该租户全体成员',
    reason      VARCHAR(64) NOT NULL COMMENT 'MEMBER_CHANGED / ROLE_CHANGED / TENANT_STATUS / MANUAL',
    revision    BIGINT      NOT NULL DEFAULT 0,
    created_at  DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    KEY idx_invalidate_lookup (tenant_id, user_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS sta_auth_revision (
    tenant_id   BIGINT      NOT NULL,
    revision    BIGINT      NOT NULL DEFAULT 0,
    updated_at  DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (tenant_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- tenant_id = 0 为全局 revision：任何成员/角色/租户写操作都会递增它，
-- Clients poll this value to invalidate their local authorization cache across nodes.
INSERT IGNORE INTO sta_auth_revision (tenant_id, revision) VALUES (0, 1);
INSERT IGNORE INTO sta_auth_revision (tenant_id, revision) VALUES (1, 1);
