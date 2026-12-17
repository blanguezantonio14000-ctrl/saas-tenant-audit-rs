-- =====================================================================
-- V14 Agent 受控闭环补齐（V1.1 迭代）
-- 版本号跳过 V13：docs/port-to-hiremind/migration/ 已有 V13，移植到 HireMind 时避免版本冲突。
-- 背景：V12 建了 12 张 sta_* 表，但 V1.0 的 agent-service 全部使用内存
-- HashMap，决策/仲裁/审批/动作没有持久化；审批提交后也没有复评路径，
-- 导致 L3 动作实际上无法被真正放行。本迁移只新增表，不改 V12 既有表。
-- 唯一写入方：Rust agent-service（agent-store crate）。
-- =====================================================================

-- 1) 评估上下文 + 决策快照
--    作用：审批通过后用同一份上下文重新 evaluate，避免"审批了却仍不放行"；
--    同时把完整 AgentDecision 以 JSON 留存，保证重启后 decisions/findings 可恢复。
CREATE TABLE IF NOT EXISTS sta_agent_eval_context (
    task_id           VARCHAR(64)  NOT NULL,
    tenant_id         BIGINT       NULL,
    agent_id          VARCHAR(64)  NOT NULL DEFAULT '',
    requested_tool    VARCHAR(64)  NOT NULL DEFAULT '',
    allowed_tools     JSON         NULL,
    is_platform_scope TINYINT(1)   NOT NULL DEFAULT 0,
    expires_at        VARCHAR(64)  NULL COMMENT 'epoch秒或RFC3339，与策略引擎一致',
    verdict_json      JSON         NULL COMMENT 'VerdictSnapshot: Allow / RequireApproval(reason) / Deny(reason)',
    decision_json     JSON         NULL COMMENT '完整 AgentDecision 快照，仅引用 ID 不含敏感明文',
    status            VARCHAR(24)  NOT NULL DEFAULT 'ACTIVE',
    version           INT          NOT NULL DEFAULT 1,
    created_at        DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at        DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (task_id),
    KEY idx_eval_ctx_tenant (tenant_id, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='策略评估上下文与决策快照（审批复评依据）';

-- 2) 动作扩展元数据
--    V12 sta_agent_action_log 偏审计（append-only 触发器限制改列），
--    把会变化的运行期字段放这里，避免与触发器冲突。
CREATE TABLE IF NOT EXISTS sta_agent_action_meta (
    action_id      VARCHAR(64)  NOT NULL,
    task_id        VARCHAR(64)  NOT NULL,
    approver       VARCHAR(64)  NULL,
    risk_level     VARCHAR(4)   NOT NULL DEFAULT 'L0',
    verdict_json   JSON         NULL,
    created_at_ms  BIGINT       NOT NULL,
    updated_at_ms  BIGINT       NOT NULL,
    status         VARCHAR(24)  NOT NULL DEFAULT 'ACTIVE',
    version        INT          NOT NULL DEFAULT 1,
    PRIMARY KEY (action_id),
    KEY idx_action_meta_task (task_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='Agent 动作运行期元数据';
