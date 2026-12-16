-- =====================================================================
-- V10 实时告警工程化 + SIEM 出口（ADR-ALERT-001）—— 唯一写入方：Rust Audit Service
-- 规则引擎 + 动态阈值 + 多通道通知 + SIEM 标准化出口。
-- =====================================================================

-- 1) 告警规则（静态阈值 / 动态阈值）。
CREATE TABLE IF NOT EXISTS sta_alert_rule (
    id                   BIGINT       NOT NULL AUTO_INCREMENT,
    rule_id              VARCHAR(64)  NOT NULL,
    tenant_id            BIGINT       NOT NULL,
    alert_type           VARCHAR(48)  NOT NULL COMMENT '白名单四类告警类型',
    mode                 VARCHAR(32)  NOT NULL COMMENT 'STATIC_COUNT / DYNAMIC_BASELINE',
    threshold_count      INT          NOT NULL DEFAULT 0 COMMENT '静态阈值：窗口内事件数',
    window_minutes       INT          NOT NULL DEFAULT 5,
    baseline_multiplier  DOUBLE       NOT NULL DEFAULT 2.0 COMMENT '动态阈值 k（mean+k*stddev）',
    min_baseline         DOUBLE       NOT NULL DEFAULT 0 COMMENT '最小基线，防样本不足误报',
    severity             VARCHAR(16)  NOT NULL DEFAULT 'WARN' COMMENT 'INFO/WARN/CRITICAL',
    status               VARCHAR(24)  NOT NULL DEFAULT 'ACTIVE',
    created_at           DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at           DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_alert_rule (tenant_id, rule_id),
    KEY idx_rule_lookup (tenant_id, alert_type, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='告警规则';

-- 2) 多通道通知配置（endpoint 不含凭证，凭证由部署层注入）。
CREATE TABLE IF NOT EXISTS sta_alert_channel (
    id            BIGINT       NOT NULL AUTO_INCREMENT,
    channel_id    VARCHAR(64)  NOT NULL,
    tenant_id     BIGINT       NOT NULL,
    channel_type  VARCHAR(24)  NOT NULL COMMENT 'WEBHOOK / SLACK / EMAIL',
    endpoint      VARCHAR(512) NOT NULL COMMENT '目标地址（不含密钥）',
    alert_types   JSON         DEFAULT NULL COMMENT '订阅告警类型数组；空=全部',
    status        VARCHAR(24)  NOT NULL DEFAULT 'ACTIVE',
    created_at    DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at    DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_alert_channel (tenant_id, channel_id),
    KEY idx_channel_lookup (tenant_id, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='告警通知通道';

-- 3) SIEM 出口清单（append-only + outbox 状态机，复用 EventPublisher）。
CREATE TABLE IF NOT EXISTS sta_siem_export (
    id             BIGINT        NOT NULL AUTO_INCREMENT,
    siem_event_id  VARCHAR(64)   NOT NULL,
    tenant_id      BIGINT        NOT NULL,
    alert_id       VARCHAR(64)   NOT NULL,
    alert_type     VARCHAR(48)   NOT NULL,
    severity       VARCHAR(16)   NOT NULL,
    schema_version VARCHAR(16)   NOT NULL DEFAULT '1.0',
    payload        JSON          NOT NULL COMMENT '标准化 SIEM 事件',
    content_sha256 CHAR(64)      NOT NULL,
    publish_status VARCHAR(24)   NOT NULL DEFAULT 'PENDING' COMMENT 'PENDING/PUBLISHED/DEAD_LETTER',
    retry_count    INT           NOT NULL DEFAULT 0,
    next_retry_at  DATETIME(3)   DEFAULT NULL,
    published_at   DATETIME(3)   DEFAULT NULL,
    last_error     VARCHAR(1000) DEFAULT NULL,
    created_at     DATETIME(3)   NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_siem_event (siem_event_id),
    KEY idx_siem_status_next (publish_status, next_retry_at, id),
    KEY idx_siem_tenant (tenant_id, alert_type)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='SIEM 标准化出口清单';

-- append-only：内容字段不可变，仅状态机字段可流转。
DROP TRIGGER IF EXISTS trg_siem_export_no_update;
DELIMITER $$
CREATE TRIGGER trg_siem_export_no_update BEFORE UPDATE ON sta_siem_export
FOR EACH ROW
BEGIN
    IF NOT (OLD.siem_event_id = NEW.siem_event_id
            AND OLD.tenant_id = NEW.tenant_id
            AND OLD.alert_id = NEW.alert_id
            AND OLD.content_sha256 = NEW.content_sha256
            AND OLD.payload <=> NEW.payload) THEN
        SIGNAL SQLSTATE '45000'
            SET MESSAGE_TEXT = 'WORM: siem export content is immutable';
    END IF;
END$$
DELIMITER ;

DROP TRIGGER IF EXISTS trg_siem_export_no_delete;
DELIMITER $$
CREATE TRIGGER trg_siem_export_no_delete BEFORE DELETE ON sta_siem_export
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000'
        SET MESSAGE_TEXT = 'WORM: siem export is append-only; DELETE denied';
END$$
DELIMITER ;
