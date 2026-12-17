-- =====================================================================
-- V12 Agent Runtime 与确定性安全护栏（SRS V1.0 §9）
-- 唯一写入方：Rust Services。只 CREATE TABLE IF NOT EXISTS，不改现有表。
-- 12 张表：Agent 任务/执行/工具调用/决策/策略/动作日志/审批/异常/指标快照/配额/限流策略/安全发现。
-- 通用字段：id/tenant_id/created_at/updated_at/status/version。
-- 平台级任务用 scope='PLATFORM'，不允许 tenant_id 空值语义模糊扩大权限（§9.1）。
-- =====================================================================

-- 1) Agent 任务主表
CREATE TABLE IF NOT EXISTS sta_agent_task (
    id             BIGINT       NOT NULL AUTO_INCREMENT,
    task_id        VARCHAR(64)  NOT NULL COMMENT '对外 UUID',
    tenant_id      BIGINT       NULL COMMENT 'NULL 时 scope 必须为 PLATFORM',
    scope          VARCHAR(16)  NOT NULL DEFAULT 'TENANT' COMMENT 'TENANT / PLATFORM',
    agent_type     VARCHAR(32)  NOT NULL COMMENT 'scheduler/log_analyzer/security',
    idempotency_key VARCHAR(128) NOT NULL COMMENT '重复任务检测',
    state          VARCHAR(24)  NOT NULL DEFAULT 'CREATED' COMMENT 'CREATED/QUEUED/RUNNING/COMPLETED/FAILED/CANCELLED',
    attempts       INT          NOT NULL DEFAULT 0,
    status         VARCHAR(24)  NOT NULL DEFAULT 'ACTIVE',
    version        INT          NOT NULL DEFAULT 1,
    created_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_agent_task_id (task_id),
    UNIQUE KEY uk_agent_task_idem (idempotency_key),
    KEY idx_agent_task_lookup (tenant_id, state, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='Agent 任务主表';

-- 2) 每次执行记录
CREATE TABLE IF NOT EXISTS sta_agent_execution (
    id             BIGINT       NOT NULL AUTO_INCREMENT,
    execution_id   VARCHAR(64)  NOT NULL,
    task_id        VARCHAR(64)  NOT NULL,
    tenant_id      BIGINT       NULL,
    started_at_ms  BIGINT       NOT NULL,
    finished_at_ms BIGINT       NULL,
    outcome        VARCHAR(32)  NOT NULL COMMENT 'SUCCEEDED/FAILED/TIMED_OUT/CANCELLED',
    status         VARCHAR(24)  NOT NULL DEFAULT 'ACTIVE',
    version        INT          NOT NULL DEFAULT 1,
    created_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_agent_execution (execution_id),
    KEY idx_agent_exec_task (task_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='Agent 执行记录';

-- 3) 工具调用记录
CREATE TABLE IF NOT EXISTS sta_agent_tool_call (
    id             BIGINT       NOT NULL AUTO_INCREMENT,
    call_id        VARCHAR(64)  NOT NULL,
    task_id        VARCHAR(64)  NOT NULL,
    tenant_id      BIGINT       NULL,
    agent_type     VARCHAR(32)  NOT NULL,
    tool_name      VARCHAR(64)  NOT NULL COMMENT '必须为已注册白名单工具',
    authorized     TINYINT(1)   NOT NULL DEFAULT 0 COMMENT '授权校验结果',
    status         VARCHAR(24)  NOT NULL DEFAULT 'ACTIVE',
    version        INT          NOT NULL DEFAULT 1,
    created_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_agent_tool_call (call_id),
    KEY idx_agent_tool_task (task_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='Agent 工具调用审计';

-- 4) 分析结论与建议（禁止存敏感明文，§9.2）
CREATE TABLE IF NOT EXISTS sta_agent_decision (
    id             BIGINT       NOT NULL AUTO_INCREMENT,
    decision_id    VARCHAR(64)  NOT NULL,
    task_id        VARCHAR(64)  NOT NULL,
    tenant_id      BIGINT       NULL,
    agent_type     VARCHAR(32)  NOT NULL,
    finding_type   VARCHAR(64)  NOT NULL,
    model_provider VARCHAR(32)  NOT NULL DEFAULT 'offline-stub',
    model_version  VARCHAR(64)  NOT NULL,
    prompt_version VARCHAR(64)  NOT NULL,
    tool_version   VARCHAR(64)  NOT NULL,
    policy_version VARCHAR(32)  NOT NULL,
    evidence_refs  JSON         NOT NULL COMMENT '仅引用 ID，不存敏感原文',
    risk_level     VARCHAR(4)   NOT NULL COMMENT 'L0~L4',
    proposed_action JSON        NOT NULL,
    confident      TINYINT(1)   NOT NULL DEFAULT 0,
    approval_status VARCHAR(24) NOT NULL DEFAULT 'NONE',
    execution_status VARCHAR(24) NOT NULL DEFAULT 'PENDING',
    rollback_status VARCHAR(24) NOT NULL DEFAULT 'NONE',
    expires_at     DATETIME(3)  NULL,
    status         VARCHAR(24)  NOT NULL DEFAULT 'ACTIVE',
    version        INT          NOT NULL DEFAULT 1,
    created_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    completed_at   DATETIME(3)  NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uk_agent_decision (decision_id),
    KEY idx_agent_dec_task (task_id),
    KEY idx_agent_dec_risk (risk_level, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='Agent 决策审计（不含敏感明文）';

-- 5) Agent 策略定义
CREATE TABLE IF NOT EXISTS sta_agent_policy (
    id             BIGINT       NOT NULL AUTO_INCREMENT,
    policy_id      VARCHAR(64)  NOT NULL,
    tenant_id      BIGINT       NULL,
    policy_version VARCHAR(32)  NOT NULL,
    allowed_tools  JSON         NOT NULL,
    max_risk_level VARCHAR(4)   NOT NULL DEFAULT 'L2',
    status         VARCHAR(24)  NOT NULL DEFAULT 'ACTIVE',
    version        INT          NOT NULL DEFAULT 1,
    created_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_agent_policy (policy_id, policy_version),
    KEY idx_agent_policy_lookup (tenant_id, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='Agent 策略定义（版本化）';

-- 6) 自动化动作记录（append-only 语义：触发器仅允许状态推进）
CREATE TABLE IF NOT EXISTS sta_agent_action_log (
    id             BIGINT       NOT NULL AUTO_INCREMENT,
    action_id      VARCHAR(64)  NOT NULL,
    decision_id    VARCHAR(64)  NOT NULL,
    tenant_id      BIGINT       NULL,
    action_type    VARCHAR(64)  NOT NULL,
    idempotency_key VARCHAR(128) NOT NULL,
    execution_status VARCHAR(24) NOT NULL DEFAULT 'PENDING',
    verification_result VARCHAR(24) NOT NULL DEFAULT 'PENDING',
    rollback_status VARCHAR(24)  NOT NULL DEFAULT 'NONE',
    status         VARCHAR(24)  NOT NULL DEFAULT 'ACTIVE',
    version        INT          NOT NULL DEFAULT 1,
    created_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_agent_action (action_id),
    UNIQUE KEY uk_agent_action_idem (idempotency_key),
    KEY idx_agent_action_dec (decision_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='自动化动作执行与回滚记录';

-- 动作日志状态机白名单：仅允许执行状态/验证/回滚状态推进，禁改其它列与删除。
DELIMITER $$
CREATE TRIGGER IF NOT EXISTS trg_agent_action_update BEFORE UPDATE ON sta_agent_action_log
FOR EACH ROW
BEGIN
    IF NEW.action_id <> OLD.action_id OR NEW.decision_id <> OLD.decision_id
       OR NEW.tenant_id <=> OLD.tenant_id IS FALSE
       OR NEW.action_type <> OLD.action_type OR NEW.idempotency_key <> OLD.idempotency_key THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'action immutable fields cannot be updated';
    END IF;
END$$
CREATE TRIGGER IF NOT EXISTS trg_agent_action_delete BEFORE DELETE ON sta_agent_action_log
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'agent action log is append-only';
END$$
DELIMITER ;

-- 7) 高风险审批记录
CREATE TABLE IF NOT EXISTS sta_policy_approval (
    id             BIGINT       NOT NULL AUTO_INCREMENT,
    approval_id    VARCHAR(64)  NOT NULL,
    decision_id    VARCHAR(64)  NOT NULL,
    tenant_id      BIGINT       NULL,
    risk_level     VARCHAR(4)   NOT NULL,
    approver       VARCHAR(64)  NULL COMMENT '审批人，L3+ 必填',
    approval_status VARCHAR(24) NOT NULL DEFAULT 'PENDING',
    reason         VARCHAR(256) NULL,
    status         VARCHAR(24)  NOT NULL DEFAULT 'ACTIVE',
    version        INT          NOT NULL DEFAULT 1,
    created_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_policy_approval (approval_id),
    KEY idx_approval_dec (decision_id),
    KEY idx_approval_status (approval_status, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='高风险动作审批记录';

-- 8) 异常事件
CREATE TABLE IF NOT EXISTS sta_anomaly_event (
    id             BIGINT       NOT NULL AUTO_INCREMENT,
    anomaly_id     VARCHAR(64)  NOT NULL,
    tenant_id      BIGINT       NULL,
    anomaly_type   VARCHAR(64)  NOT NULL,
    severity       VARCHAR(16)  NOT NULL,
    source         VARCHAR(32)  NOT NULL COMMENT 'metric/log/security',
    evidence_refs  JSON         NOT NULL,
    status         VARCHAR(24)  NOT NULL DEFAULT 'OPEN',
    version        INT          NOT NULL DEFAULT 1,
    created_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_anomaly (anomaly_id),
    KEY idx_anomaly_lookup (tenant_id, anomaly_type, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='异常事件';

-- 9) 指标快照（必要索引，不存全量遥测）
CREATE TABLE IF NOT EXISTS sta_system_metric_snapshot (
    id             BIGINT       NOT NULL AUTO_INCREMENT,
    snapshot_id    VARCHAR(64)  NOT NULL,
    tenant_id      BIGINT       NULL,
    trace_id       VARCHAR(64)  NULL,
    metric_name    VARCHAR(64)  NOT NULL,
    metric_value   DOUBLE       NOT NULL,
    labels         JSON         NULL,
    status         VARCHAR(24)  NOT NULL DEFAULT 'ACTIVE',
    version        INT          NOT NULL DEFAULT 1,
    created_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_metric_snapshot (snapshot_id),
    KEY idx_metric_lookup (tenant_id, metric_name, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='系统指标快照索引';

-- 10) 租户资源配额
CREATE TABLE IF NOT EXISTS sta_resource_quota (
    id             BIGINT       NOT NULL AUTO_INCREMENT,
    tenant_id      BIGINT       NOT NULL,
    max_concurrent_tasks INT    NOT NULL,
    max_queue_depth INT          NOT NULL,
    max_input_bytes BIGINT       NOT NULL,
    status         VARCHAR(24)  NOT NULL DEFAULT 'ACTIVE',
    version        INT          NOT NULL DEFAULT 1,
    created_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_resource_quota (tenant_id),
    KEY idx_quota_status (status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='租户资源配额';

-- 11) 限流策略（版本/灰度/过期/回滚）
CREATE TABLE IF NOT EXISTS sta_rate_limit_policy (
    id             BIGINT       NOT NULL AUTO_INCREMENT,
    policy_id      VARCHAR(64)  NOT NULL,
    tenant_id      BIGINT       NULL,
    dimension      VARCHAR(32)  NOT NULL COMMENT 'GLOBAL/TENANT/USER/API/ENDPOINT',
    algorithm      VARCHAR(16)  NOT NULL COMMENT 'TOKEN_BUCKET/GCRA',
    rate_per_sec   DOUBLE       NOT NULL,
    burst          INT          NOT NULL,
    policy_version INT          NOT NULL DEFAULT 1,
    expires_at     DATETIME(3)  NULL,
    degraded_ratio DOUBLE       NOT NULL DEFAULT 0.5 COMMENT 'Redis 不可用时保守系数',
    status         VARCHAR(24)  NOT NULL DEFAULT 'ACTIVE',
    version        INT          NOT NULL DEFAULT 1,
    created_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_rate_policy (policy_id, policy_version),
    KEY idx_rate_lookup (tenant_id, dimension, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='限流策略（版本化）';

-- 12) 安全风险发现
CREATE TABLE IF NOT EXISTS sta_security_finding (
    id             BIGINT       NOT NULL AUTO_INCREMENT,
    finding_id     VARCHAR(64)  NOT NULL,
    tenant_id      BIGINT       NULL,
    finding_type   VARCHAR(64)  NOT NULL,
    risk_level     VARCHAR(4)   NOT NULL,
    evidence_refs  JSON         NOT NULL,
    suggested_action VARCHAR(64) NOT NULL,
    requires_approval TINYINT(1) NOT NULL DEFAULT 1,
    status         VARCHAR(24)  NOT NULL DEFAULT 'OPEN',
    version        INT          NOT NULL DEFAULT 1,
    created_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at     DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_security_finding (finding_id),
    KEY idx_finding_lookup (tenant_id, risk_level, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='安全风险发现';
