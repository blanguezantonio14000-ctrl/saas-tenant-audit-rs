-- =====================================================================
-- V11 P1-01~05 能力补齐（ADR-P1-001）—— 唯一写入方：Rust Services
-- 脱敏规则 / 传播 ACK / 多目的地投递 / 审计防护告警扩展。
-- =====================================================================

-- 1) P1-01 写入前脱敏规则（按字段路径）。
CREATE TABLE IF NOT EXISTS sta_redaction_rule (
    id            BIGINT       NOT NULL AUTO_INCREMENT,
    rule_id       VARCHAR(64)  NOT NULL,
    tenant_id     BIGINT       NOT NULL,
    field_path    VARCHAR(256) NOT NULL COMMENT '点分路径，支持 * 单层通配',
    action        VARCHAR(16)  NOT NULL COMMENT 'MASK/DELETE/HASH/PARTIAL',
    keep_prefix   INT          NOT NULL DEFAULT 0,
    keep_suffix   INT          NOT NULL DEFAULT 0,
    status        VARCHAR(24)  NOT NULL DEFAULT 'ACTIVE',
    created_at    DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at    DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_redaction_rule (tenant_id, rule_id),
    KEY idx_redaction_lookup (tenant_id, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='写入前脱敏规则';

-- 2) P1-03 权限生效延迟：revision bump 时间 + 节点 ACK。
CREATE TABLE IF NOT EXISTS sta_auth_revision_event (
    revision       BIGINT       NOT NULL,
    bumped_at_ms   BIGINT       NOT NULL COMMENT 'bump 时间 epoch ms',
    created_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (revision)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='revision bump 事件';

CREATE TABLE IF NOT EXISTS sta_auth_propagation (
    id              BIGINT       NOT NULL AUTO_INCREMENT,
    revision        BIGINT       NOT NULL,
    bumped_at_ms    BIGINT       NOT NULL COMMENT 'revision bump 时间 epoch ms',
    node_id         VARCHAR(128) NOT NULL COMMENT '上报节点ID',
    ack_revision    BIGINT       NOT NULL COMMENT '节点 ACK 时的 revision',
    ack_ms          BIGINT       NOT NULL COMMENT 'ACK 时间 epoch ms',
    created_at      DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_propagation_ack (revision, node_id),
    KEY idx_propagation_time (bumped_at_ms)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='权限生效传播 ACK';

CREATE TABLE IF NOT EXISTS sta_auth_sla_policy (
    id            BIGINT       NOT NULL AUTO_INCREMENT,
    tenant_id     BIGINT       NOT NULL COMMENT '0=全局默认',
    sla_ms        BIGINT       NOT NULL DEFAULT 30000 COMMENT '权限生效 SLA 毫秒，默认30秒',
    status        VARCHAR(24)  NOT NULL DEFAULT 'ACTIVE',
    created_at    DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_sla_policy (tenant_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='权限生效 SLA 策略';

INSERT IGNORE INTO sta_auth_sla_policy (tenant_id, sla_ms, status) VALUES (0, 30000, 'ACTIVE');

-- 3) P1-05 多目的地投递：每个目的地独立状态/重试（复用 outbox 状态机）。
CREATE TABLE IF NOT EXISTS sta_delivery_destination (
    id             BIGINT       NOT NULL AUTO_INCREMENT,
    destination_id VARCHAR(64)  NOT NULL,
    tenant_id      BIGINT       NOT NULL COMMENT '0=全局',
    destination_type VARCHAR(32) NOT NULL COMMENT 'KAFKA/WEBHOOK/SIEM 等逻辑类型',
    config         JSON         DEFAULT NULL COMMENT '非凭证配置；凭证由部署层注入',
    status         VARCHAR(24)  NOT NULL DEFAULT 'ACTIVE',
    created_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_delivery_dest (tenant_id, destination_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='多目的地投递配置';

CREATE TABLE IF NOT EXISTS sta_delivery_outbox (
    id              BIGINT       NOT NULL AUTO_INCREMENT,
    delivery_id     VARCHAR(64)  NOT NULL,
    destination_id  VARCHAR(64)  NOT NULL,
    tenant_id       BIGINT       NOT NULL,
    topic           VARCHAR(128) NOT NULL,
    payload         JSON         NOT NULL,
    publish_status  VARCHAR(24)  NOT NULL DEFAULT 'PENDING' COMMENT 'PENDING/PUBLISHED/DEAD_LETTER',
    retry_count     INT          NOT NULL DEFAULT 0,
    next_retry_at   DATETIME(3)  DEFAULT NULL,
    published_at    DATETIME(3)  DEFAULT NULL,
    last_error      VARCHAR(1000) DEFAULT NULL,
    created_at      DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_delivery_outbox (destination_id, delivery_id),
    KEY idx_delivery_status_next (publish_status, next_retry_at, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='多目的地投递 outbox';

-- 4) P1-02 审计防护：扩展 sta_security_alert 的 alert_type 注释范围，
--    新增 AUDIT_PROTECTION 类型（StopLogging 类）。无新表，复用既有告警表 + V10 SIEM 出口。
--    触发器：AUDIT_PROTECTION 告警的 severity 不可被改为低于 CRITICAL。
DROP TRIGGER IF EXISTS trg_alert_protection_severity;
DELIMITER $$
CREATE TRIGGER trg_alert_protection_severity BEFORE UPDATE ON sta_security_alert
FOR EACH ROW
BEGIN
    IF OLD.alert_type = 'AUDIT_PROTECTION' AND NEW.severity != 'CRITICAL' THEN
        SIGNAL SQLSTATE '45000'
            SET MESSAGE_TEXT = 'AUDIT_PROTECTION severity must remain CRITICAL';
    END IF;
END$$
DELIMITER ;
