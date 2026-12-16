-- =====================================================================
-- V9 合规留存 / 冷热分层 / 归档投递（ADR-RET-001）—— 唯一写入方：Rust Audit Service
-- 归档 = 逻辑分层 + 外投清单，不物理删除审计行（与 V6 WORM 触发器共存）。
-- =====================================================================

-- 1) 留存策略（tenant 级覆盖默认；默认 90/730/4380 天）。
CREATE TABLE IF NOT EXISTS sta_retention_policy (
    id            BIGINT       NOT NULL AUTO_INCREMENT,
    policy_id     VARCHAR(64)  NOT NULL,
    tenant_id     BIGINT       NOT NULL COMMENT '租户ID；0=全局默认策略',
    online_days   INT          NOT NULL DEFAULT 90 COMMENT '在线期天数',
    analyze_days  INT          NOT NULL DEFAULT 730 COMMENT '分析期天数（等保下限180）',
    archive_days  INT          NOT NULL DEFAULT 4380 COMMENT '长期归档天数',
    status        VARCHAR(24)  NOT NULL DEFAULT 'ACTIVE',
    created_at    DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at    DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_retention_policy (tenant_id, policy_id),
    KEY idx_retention_tenant_status (tenant_id, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='留存分层策略';

-- 插入全局默认策略（tenant_id=0）。
INSERT IGNORE INTO sta_retention_policy
    (policy_id, tenant_id, online_days, analyze_days, archive_days, status)
VALUES ('default', 0, 90, 730, 4380, 'ACTIVE');

-- 2) 归档清单（append-only）。生成后由部署层对象存储 worker 消费（复用 outbox 状态机）。
CREATE TABLE IF NOT EXISTS sta_audit_archive_manifest (
    id               BIGINT        NOT NULL AUTO_INCREMENT,
    batch_id         VARCHAR(64)   NOT NULL,
    tenant_id        BIGINT        NOT NULL,
    event_count      INT           NOT NULL DEFAULT 0,
    from_event_id    VARCHAR(128)  NOT NULL DEFAULT '',
    to_event_id      VARCHAR(128)  NOT NULL DEFAULT '',
    content_sha256   CHAR(64)      NOT NULL COMMENT '批次内容确定性 SHA256',
    tier             VARCHAR(16)   NOT NULL COMMENT 'WARM / COLD',
    object_key       VARCHAR(512)  NOT NULL COMMENT '对象存储键（模板）',
    publish_status   VARCHAR(24)   NOT NULL DEFAULT 'PENDING' COMMENT 'PENDING/PUBLISHED/DEAD_LETTER',
    retry_count      INT           NOT NULL DEFAULT 0,
    next_retry_at    DATETIME(3)   DEFAULT NULL,
    published_at     DATETIME(3)   DEFAULT NULL,
    last_error       VARCHAR(1000) DEFAULT NULL,
    created_at       DATETIME(3)   NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_archive_batch (tenant_id, batch_id),
    KEY idx_archive_status_next (publish_status, next_retry_at, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='审计归档清单';

-- 3) append-only 触发器：归档清单禁止改删（状态流转由专用 UPDATE 白名单放行）。
DROP TRIGGER IF EXISTS trg_archive_manifest_no_update;
DELIMITER $$
CREATE TRIGGER trg_archive_manifest_no_update BEFORE UPDATE ON sta_audit_archive_manifest
FOR EACH ROW
BEGIN
    -- 仅允许状态机字段流转（publish_status/retry_count/next_retry_at/published_at/last_error），
    -- 清单内容字段（batch_id/tenant_id/sha256/tier/object_key 等）不可变。
    IF NOT (OLD.batch_id = NEW.batch_id
            AND OLD.tenant_id = NEW.tenant_id
            AND OLD.content_sha256 = NEW.content_sha256
            AND OLD.tier = NEW.tier
            AND OLD.object_key = NEW.object_key
            AND OLD.event_count = NEW.event_count) THEN
        SIGNAL SQLSTATE '45000'
            SET MESSAGE_TEXT = 'WORM: archive manifest content is immutable';
    END IF;
END$$
DELIMITER ;

DROP TRIGGER IF EXISTS trg_archive_manifest_no_delete;
DELIMITER $$
CREATE TRIGGER trg_archive_manifest_no_delete BEFORE DELETE ON sta_audit_archive_manifest
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000'
        SET MESSAGE_TEXT = 'WORM: archive manifest is append-only; DELETE denied';
END$$
DELIMITER ;

-- 4) 说明：
--    - sta_audit_event 永不 DELETE（V6 WORM），在线库保留全部事件；
--    - 归档清单只是"哪些事件该外投到哪"的确定性描述，外投由部署层 worker 执行；
--    - 超期查询（>90天）由调用方按 object_key 到对象存储读取，底座不实现对象存储读取。
