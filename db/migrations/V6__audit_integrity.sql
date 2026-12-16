-- =====================================================================
-- V6 审计防篡改 / WORM（ADR-WORM-001）—— 唯一写入方：Rust Audit Service
-- 三层：哈希链（篡改可见）+ RSA 签名摘要（可离线验证）+ 触发器只读（改动被拒）
-- 注意：触发器拒绝 UPDATE/DELETE，是数据库层 WORM；对象存储级 WORM 见对接文档。
-- =====================================================================

-- 1) 审计事件增加哈希链列。
ALTER TABLE sta_audit_event
    ADD COLUMN seq_no    BIGINT     NOT NULL DEFAULT 0 COMMENT '链序号，从1递增，0=迁移前的历史行',
    ADD COLUMN prev_hash CHAR(64)   NOT NULL DEFAULT '0000000000000000000000000000000000000000000000000000000000000000' COMMENT '前一条 event_hash',
    ADD COLUMN event_hash CHAR(64)  NOT NULL DEFAULT '' COMMENT '本条 SHA256(canonical||prev_hash)，空=历史行';

ALTER TABLE sta_audit_event
    ADD UNIQUE KEY uk_audit_seq (seq_no);

-- 1b) 链序号计数器：事务内 SELECT ... FOR UPDATE 取号，保证并发写入序号连续无重复。
CREATE TABLE IF NOT EXISTS sta_audit_seq (
    chain_name  VARCHAR(32) NOT NULL COMMENT '链名，默认 audit-main',
    last_seq    BIGINT      NOT NULL DEFAULT 0,
    updated_at  DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (chain_name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='审计哈希链序号计数器';
INSERT IGNORE INTO sta_audit_seq (chain_name, last_seq) VALUES ('audit-main', 0);

-- 2) 签名摘要表（对标 AWS signed digest file）。append-only。
CREATE TABLE IF NOT EXISTS sta_audit_digest (
    id             BIGINT       NOT NULL AUTO_INCREMENT,
    digest_id      VARCHAR(64)  NOT NULL COMMENT '稳定摘要ID，如 dgt_xxx',
    from_seq       BIGINT       NOT NULL,
    to_seq         BIGINT       NOT NULL,
    head_hash      CHAR(64)     NOT NULL COMMENT 'to_seq 对应 event_hash',
    algorithm      VARCHAR(32)  NOT NULL DEFAULT 'RSA-PSS-SHA256',
    signature      VARCHAR(512) NOT NULL COMMENT 'hex(PSS 签名)',
    public_key_fp  VARCHAR(64)  NOT NULL COMMENT '公钥指纹 SHA256(SPKI)[:16]',
    signed_at      DATETIME(3)  NOT NULL,
    created_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_digest_id (digest_id),
    UNIQUE KEY uk_digest_range (from_seq, to_seq),
    KEY idx_digest_to_seq (to_seq)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='审计完整性签名摘要';

-- 3) 只读触发器：数据库层拒绝修改/删除审计事件。
--    即使有人绕过应用直连 DB，改动也会被 SIGNAL 中断（真正的 WORM 护栏）。
DROP TRIGGER IF EXISTS trg_audit_event_no_update;
DELIMITER $$
CREATE TRIGGER trg_audit_event_no_update BEFORE UPDATE ON sta_audit_event
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000'
        SET MESSAGE_TEXT = 'WORM: sta_audit_event is append-only; UPDATE denied';
END$$
DELIMITER ;

DROP TRIGGER IF EXISTS trg_audit_event_no_delete;
DELIMITER $$
CREATE TRIGGER trg_audit_event_no_delete BEFORE DELETE ON sta_audit_event
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000'
        SET MESSAGE_TEXT = 'WORM: sta_audit_event is append-only; DELETE denied';
END$$
DELIMITER ;

-- 4) 摘要表同样 append-only。
DROP TRIGGER IF EXISTS trg_audit_digest_no_update;
DELIMITER $$
CREATE TRIGGER trg_audit_digest_no_update BEFORE UPDATE ON sta_audit_digest
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000'
        SET MESSAGE_TEXT = 'WORM: sta_audit_digest is append-only; UPDATE denied';
END$$
DELIMITER ;

DROP TRIGGER IF EXISTS trg_audit_digest_no_delete;
DELIMITER $$
CREATE TRIGGER trg_audit_digest_no_delete BEFORE DELETE ON sta_audit_digest
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000'
        SET MESSAGE_TEXT = 'WORM: sta_audit_digest is append-only; DELETE denied';
END$$
DELIMITER ;

-- =====================================================================
-- 历史数据说明：迁移前已存在的事件 seq_no=0、event_hash=''，不参与哈希链校验。
-- 从迁移后第一条新事件开始 seq_no=1、prev_hash=GENESIS_HASH 形成链。
-- verify_chain 仅校验 seq_no>=1 的连续区间。
-- =====================================================================
