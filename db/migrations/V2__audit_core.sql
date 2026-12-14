-- =====================================================================
-- V2 审计核心表（唯一写入方：Rust Audit Service）
-- Source: this repository, crates/audit-service/src/schema.rs.
-- MySQL 为权威记录，ES 为可重建的检索副本。
-- =====================================================================

CREATE TABLE IF NOT EXISTS sta_audit_event (
    id BIGINT NOT NULL AUTO_INCREMENT,
    event_id VARCHAR(64) NOT NULL,
    tenant_id BIGINT DEFAULT NULL,
    actor_user_id BIGINT DEFAULT NULL,
    actor_type VARCHAR(32) NOT NULL,
    event_type VARCHAR(128) NOT NULL,
    action VARCHAR(128) NOT NULL,
    resource_type VARCHAR(64) DEFAULT NULL,
    resource_id VARCHAR(128) DEFAULT NULL,
    result VARCHAR(24) NOT NULL,
    reason VARCHAR(512) DEFAULT NULL,
    request_id VARCHAR(64) DEFAULT NULL,
    trace_id VARCHAR(64) DEFAULT NULL,
    source_ip VARCHAR(45) DEFAULT NULL,
    before_data JSON DEFAULT NULL,
    after_data JSON DEFAULT NULL,
    occurred_at DATETIME(3) NOT NULL,
    created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_audit_event_id (event_id),
    KEY idx_audit_tenant_time (tenant_id, occurred_at),
    KEY idx_audit_resource (tenant_id, resource_type, resource_id),
    KEY idx_audit_actor_time (tenant_id, actor_user_id, occurred_at),
    KEY idx_audit_request (request_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS sta_event_outbox (
    id BIGINT NOT NULL AUTO_INCREMENT,
    event_id VARCHAR(64) NOT NULL,
    tenant_id BIGINT DEFAULT NULL,
    aggregate_type VARCHAR(64) DEFAULT NULL,
    aggregate_id VARCHAR(128) DEFAULT NULL,
    event_type VARCHAR(128) NOT NULL,
    topic VARCHAR(128) NOT NULL,
    partition_key VARCHAR(256) NOT NULL,
    payload JSON NOT NULL,
    publish_status VARCHAR(24) NOT NULL DEFAULT 'PENDING',
    retry_count INT NOT NULL DEFAULT 0,
    next_retry_at DATETIME(3) DEFAULT NULL,
    created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    published_at DATETIME(3) DEFAULT NULL,
    last_error VARCHAR(1000) DEFAULT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uk_outbox_event (event_id),
    KEY idx_outbox_status_next (publish_status, next_retry_at, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS sta_event_consume (
    id BIGINT NOT NULL AUTO_INCREMENT,
    consumer_group VARCHAR(128) NOT NULL,
    event_id VARCHAR(64) NOT NULL,
    consumed_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_consumer_event (consumer_group, event_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS sta_audit_export (
    id BIGINT NOT NULL AUTO_INCREMENT,
    export_id VARCHAR(64) NOT NULL,
    tenant_id BIGINT DEFAULT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'PENDING',
    object_key VARCHAR(512) DEFAULT NULL,
    sha256 VARCHAR(128) DEFAULT NULL,
    created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    finished_at DATETIME(3) DEFAULT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uk_export_id (export_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
