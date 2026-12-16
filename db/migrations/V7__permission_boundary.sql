-- =====================================================================
-- V7 权限边界（ADR-GOV-001）—— 唯一写入方：Rust Tenant Service
-- 对标 AWS Permission Boundary / GCP PAB / 阿里云管控策略。
-- 边界是「权限上限」，只限制不授予；多边界取交集（最严格）。
-- =====================================================================

CREATE TABLE IF NOT EXISTS sta_permission_boundary (
    id                BIGINT       NOT NULL AUTO_INCREMENT,
    boundary_id       VARCHAR(64)  NOT NULL COMMENT '稳定边界ID，如 bnd_xxx',
    tenant_id         BIGINT       NOT NULL,
    principals        JSON         DEFAULT NULL COMMENT '绑定主体数组 user:/role:/*；空=租户全体',
    maximum_actions   JSON         NOT NULL COMMENT '最大操作集合（支持 * ? 通配）',
    maximum_resources JSON         NOT NULL COMMENT '最大资源集合',
    status            VARCHAR(24)  NOT NULL DEFAULT 'ACTIVE' COMMENT 'ACTIVE / INACTIVE',
    description       VARCHAR(512) DEFAULT NULL,
    created_at        DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at        DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_boundary_id (boundary_id),
    KEY idx_boundary_tenant_status (tenant_id, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='权限边界（权限上限）';

-- append-only：边界变更走「新建 + 旧置 INACTIVE」，禁止直接 UPDATE/DELETE 历史行。
-- 注意：status 从 ACTIVE→INACTIVE 是唯一允许的更新，用触发器白名单放行该单列变更。
DROP TRIGGER IF EXISTS trg_boundary_no_update;
DELIMITER $$
CREATE TRIGGER trg_boundary_no_update BEFORE UPDATE ON sta_permission_boundary
FOR EACH ROW
BEGIN
    -- 仅允许 status 单列从 ACTIVE 变为 INACTIVE，其余字段必须不变。
    IF NOT (OLD.status = 'ACTIVE' AND NEW.status = 'INACTIVE'
            AND OLD.boundary_id = NEW.boundary_id
            AND OLD.tenant_id = NEW.tenant_id
            AND OLD.principals <=> NEW.principals
            AND OLD.maximum_actions <=> NEW.maximum_actions
            AND OLD.maximum_resources <=> NEW.maximum_resources) THEN
        SIGNAL SQLSTATE '45000'
            SET MESSAGE_TEXT = 'WORM: boundary only allows ACTIVE->INACTIVE transition';
    END IF;
END$$
DELIMITER ;

DROP TRIGGER IF EXISTS trg_boundary_no_delete;
DELIMITER $$
CREATE TRIGGER trg_boundary_no_delete BEFORE DELETE ON sta_permission_boundary
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000'
        SET MESSAGE_TEXT = 'WORM: sta_permission_boundary is append-only; DELETE denied';
END$$
DELIMITER ;
