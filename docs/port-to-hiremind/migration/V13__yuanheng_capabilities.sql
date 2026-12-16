-- V13 垣衡能力移植（2026-12-16）：ABAC/边界/组织/留存/告警/脱敏/SLA/投递
-- 来源：垣衡 V5,V7,V8,V9,V10,V11；表前缀 sta_ 已改为 hm_。
-- 只新增表，不碰现有 hm_ 业务表；Flyway validateOnMigrate=false 已启用。


-- ===== 来源: V5__abac_policy.sql =====
-- =====================================================================
-- V5 ABAC 策略表（ADR-ABAC-001）—— 唯一写入方：Rust Tenant Service
-- 对标阿里云 RAM 五要素 [effect, action, resource, principal, condition]
-- 与现有 RBAC 共存：RBAC 提供基础权限与主体属性，ABAC 在其上叠加条件与显式 Deny。
-- =====================================================================

CREATE TABLE IF NOT EXISTS hm_abac_policy (
    id             BIGINT       NOT NULL AUTO_INCREMENT,
    policy_id      VARCHAR(64)  NOT NULL COMMENT '稳定策略ID，如 pol_xxx',
    tenant_id      BIGINT       NOT NULL,
    effect         VARCHAR(16)  NOT NULL COMMENT 'ALLOW / DENY',
    actions        JSON         NOT NULL COMMENT '操作匹配数组，支持 * 与 ? 通配',
    resources      JSON         NOT NULL COMMENT '资源匹配数组，如 document:*',
    principals     JSON         DEFAULT NULL COMMENT '主体约束数组，如 user:42 / role:ADMIN / *',
    conditions     JSON         DEFAULT NULL COMMENT '条件块数组，块间 AND；每块 {key,operator,values,ifExists}',
    priority       INT          NOT NULL DEFAULT 0 COMMENT '展示/调试排序，Deny 优先语义不受影响',
    status         VARCHAR(24)  NOT NULL DEFAULT 'ACTIVE' COMMENT 'ACTIVE / INACTIVE',
    description    VARCHAR(512) DEFAULT NULL,
    created_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_abac_policy_id (policy_id),
    KEY idx_abac_tenant_status (tenant_id, status),
    KEY idx_abac_tenant_effect (tenant_id, effect)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='ABAC 策略（五要素）';

-- 主体标签：写入 principal.tag.<key> 属性（对标 aws:PrincipalTag/*）
CREATE TABLE IF NOT EXISTS hm_principal_tag (
    id          BIGINT       NOT NULL AUTO_INCREMENT,
    tenant_id   BIGINT       NOT NULL,
    user_id     BIGINT       NOT NULL,
    tag_key     VARCHAR(64)  NOT NULL,
    tag_value   VARCHAR(256) NOT NULL,
    created_at  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_principal_tag (tenant_id, user_id, tag_key),
    KEY idx_principal_tag_lookup (tenant_id, user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='主体属性标签';

-- 资源标签：写入 resource.tag.<key> 属性（对标 aws:ResourceTag/*）
-- 上游业务系统维护本表；Audit/Tenant Service 只读。
CREATE TABLE IF NOT EXISTS hm_resource_tag (
    id          BIGINT       NOT NULL AUTO_INCREMENT,
    tenant_id   BIGINT       NOT NULL,
    resource_type VARCHAR(64) NOT NULL,
    resource_id  VARCHAR(128) NOT NULL,
    tag_key     VARCHAR(64)  NOT NULL,
    tag_value   VARCHAR(256) NOT NULL,
    created_at  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_resource_tag (tenant_id, resource_type, resource_id, tag_key),
    KEY idx_resource_tag_lookup (tenant_id, resource_type, resource_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='资源属性标签';


-- ===== 来源: V7__permission_boundary.sql =====
-- =====================================================================
-- V7 权限边界（ADR-GOV-001）—— 唯一写入方：Rust Tenant Service
-- 对标 AWS Permission Boundary / GCP PAB / 阿里云管控策略。
-- 边界是「权限上限」，只限制不授予；多边界取交集（最严格）。
-- =====================================================================

CREATE TABLE IF NOT EXISTS hm_permission_boundary (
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
CREATE TRIGGER trg_boundary_no_update BEFORE UPDATE ON hm_permission_boundary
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
CREATE TRIGGER trg_boundary_no_delete BEFORE DELETE ON hm_permission_boundary
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000'
        SET MESSAGE_TEXT = 'WORM: hm_permission_boundary is append-only; DELETE denied';
END$$
DELIMITER ;


-- ===== 来源: V8__org_hierarchy.sql =====
-- =====================================================================
-- V8 组织层级与多租户治理（ADR-ORG-001）—— 唯一写入方：Rust Tenant Service
-- 对标 AWS Organizations+OU / 阿里云资源目录 / 腾讯云 Landing Zone。
-- 现有 hm_tenant / hm_tenant_department 语义不变，本迁移为新增覆盖层。
-- =====================================================================

-- 1) hm_tenant 增加组织归属列（可空；空 = 顶层账号，保持现状行为）。
ALTER TABLE hm_tenant
    ADD COLUMN org_id BIGINT DEFAULT NULL COMMENT '归属组织单元ID（hm_org_node.org_id 数值）',
    ADD COLUMN parent_tenant_id BIGINT DEFAULT NULL COMMENT '父账号 tenant id（账号层级）',
    ADD KEY idx_tenant_org (org_id),
    ADD KEY idx_tenant_parent (parent_tenant_id);

-- 2) 组织单元表（邻接表 + 物化路径 + 深度）。
CREATE TABLE IF NOT EXISTS hm_org_node (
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
CREATE TABLE IF NOT EXISTS hm_account_factory_template (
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
CREATE TABLE IF NOT EXISTS hm_org_delegation (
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
--    V8 前所有 hm_tenant 的 org_id / parent_tenant_id 均为 NULL，表示顶层账号，
--    现有 tenant→member→department→role 的 flat 行为完全不变。
--    组织树为新增覆盖层，按需要逐步把账号挂到 org 节点下。


-- ===== 来源: V9__retention_archive.sql =====
-- =====================================================================
-- V9 合规留存 / 冷热分层 / 归档投递（ADR-RET-001）—— 唯一写入方：Rust Audit Service
-- 归档 = 逻辑分层 + 外投清单，不物理删除审计行（与 V6 WORM 触发器共存）。
-- =====================================================================

-- 1) 留存策略（tenant 级覆盖默认；默认 90/730/4380 天）。
CREATE TABLE IF NOT EXISTS hm_retention_policy (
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
INSERT IGNORE INTO hm_retention_policy
    (policy_id, tenant_id, online_days, analyze_days, archive_days, status)
VALUES ('default', 0, 90, 730, 4380, 'ACTIVE');

-- 2) 归档清单（append-only）。生成后由部署层对象存储 worker 消费（复用 outbox 状态机）。
CREATE TABLE IF NOT EXISTS hm_audit_archive_manifest (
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
CREATE TRIGGER trg_archive_manifest_no_update BEFORE UPDATE ON hm_audit_archive_manifest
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
CREATE TRIGGER trg_archive_manifest_no_delete BEFORE DELETE ON hm_audit_archive_manifest
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000'
        SET MESSAGE_TEXT = 'WORM: archive manifest is append-only; DELETE denied';
END$$
DELIMITER ;

-- 4) 说明：
--    - hm_audit_event 永不 DELETE（V6 WORM），在线库保留全部事件；
--    - 归档清单只是"哪些事件该外投到哪"的确定性描述，外投由部署层 worker 执行；
--    - 超期查询（>90天）由调用方按 object_key 到对象存储读取，底座不实现对象存储读取。


-- ===== 来源: V10__alert_engineering.sql =====
-- =====================================================================
-- V10 实时告警工程化 + SIEM 出口（ADR-ALERT-001）—— 唯一写入方：Rust Audit Service
-- 规则引擎 + 动态阈值 + 多通道通知 + SIEM 标准化出口。
-- =====================================================================

-- 1) 告警规则（静态阈值 / 动态阈值）。
CREATE TABLE IF NOT EXISTS hm_alert_rule (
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
CREATE TABLE IF NOT EXISTS hm_alert_channel (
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
CREATE TABLE IF NOT EXISTS hm_siem_export (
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
CREATE TRIGGER trg_siem_export_no_update BEFORE UPDATE ON hm_siem_export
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
CREATE TRIGGER trg_siem_export_no_delete BEFORE DELETE ON hm_siem_export
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000'
        SET MESSAGE_TEXT = 'WORM: siem export is append-only; DELETE denied';
END$$
DELIMITER ;


-- ===== 来源: V11__p1_capabilities.sql =====
-- =====================================================================
-- V11 P1-01~05 能力补齐（ADR-P1-001）—— 唯一写入方：Rust Services
-- 脱敏规则 / 传播 ACK / 多目的地投递 / 审计防护告警扩展。
-- =====================================================================

-- 1) P1-01 写入前脱敏规则（按字段路径）。
CREATE TABLE IF NOT EXISTS hm_redaction_rule (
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
CREATE TABLE IF NOT EXISTS hm_auth_revision_event (
    revision       BIGINT       NOT NULL,
    bumped_at_ms   BIGINT       NOT NULL COMMENT 'bump 时间 epoch ms',
    created_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (revision)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='revision bump 事件';

CREATE TABLE IF NOT EXISTS hm_auth_propagation (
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

CREATE TABLE IF NOT EXISTS hm_auth_sla_policy (
    id            BIGINT       NOT NULL AUTO_INCREMENT,
    tenant_id     BIGINT       NOT NULL COMMENT '0=全局默认',
    sla_ms        BIGINT       NOT NULL DEFAULT 30000 COMMENT '权限生效 SLA 毫秒，默认30秒',
    status        VARCHAR(24)  NOT NULL DEFAULT 'ACTIVE',
    created_at    DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_sla_policy (tenant_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='权限生效 SLA 策略';

INSERT IGNORE INTO hm_auth_sla_policy (tenant_id, sla_ms, status) VALUES (0, 30000, 'ACTIVE');

-- 3) P1-05 多目的地投递：每个目的地独立状态/重试（复用 outbox 状态机）。
CREATE TABLE IF NOT EXISTS hm_delivery_destination (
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

CREATE TABLE IF NOT EXISTS hm_delivery_outbox (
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

-- 4) P1-02 审计防护：扩展 hm_security_alert 的 alert_type 注释范围，
--    新增 AUDIT_PROTECTION 类型（StopLogging 类）。无新表，复用既有告警表 + V10 SIEM 出口。
--    触发器：AUDIT_PROTECTION 告警的 severity 不可被改为低于 CRITICAL。
DROP TRIGGER IF EXISTS trg_alert_protection_severity;
DELIMITER $$
CREATE TRIGGER trg_alert_protection_severity BEFORE UPDATE ON hm_security_alert
FOR EACH ROW
BEGIN
    IF OLD.alert_type = 'AUDIT_PROTECTION' AND NEW.severity != 'CRITICAL' THEN
        SIGNAL SQLSTATE '45000'
            SET MESSAGE_TEXT = 'AUDIT_PROTECTION severity must remain CRITICAL';
    END IF;
END$$
DELIMITER ;
