//! MySQL 版 AgentStore：sqlx 运行期查询（无 query! 宏，不要求编译期活库）。
//!
//! 写入 V12 `sta_agent_task / sta_agent_decision / sta_policy_approval /
//! sta_agent_action_log` 与 V14 `sta_agent_eval_context / sta_agent_action_meta`。
//! 敏感明文不落库：evidence_refs 只存 ID，决策存结构化 JSON。

use crate::{
    ActionRecord, ActionState, AgentStore, ApprovalRecord, EvalContextSnapshot, StoreError, VerdictSnapshot,
    parse_agent_type, parse_task_state, task_from_parts,
};
use agent_runtime::AgentTask;
use async_trait::async_trait;
use chrono::NaiveDateTime;
use policy_engine::{AgentDecision, Verdict};
use serde_json::Value;
use sqlx::mysql::MySqlPool;

/// 把决策/上下文从 JSON 还原；JSON 损坏时返回 None，调用方按"无记录"处理而非 panic。
fn from_json<T: serde::de::DeserializeOwned>(v: Option<Value>) -> Option<T> {
    v.and_then(|x| serde_json::from_value(x).ok())
}

fn decision_id(task_id: &str) -> String {
    format!("dec_{}", task_id)
}

fn task_id_from_decision(dec: &str) -> String {
    dec.strip_prefix("dec_").unwrap_or(dec).to_owned()
}

#[derive(Debug, Clone)]
pub struct MySqlStore {
    pool: MySqlPool,
}

impl MySqlStore {
    pub fn new(pool: MySqlPool) -> Self {
        Self { pool }
    }

    pub fn pool(&self) -> &MySqlPool {
        &self.pool
    }

    async fn find_action_by_idem(&self, idem: &str) -> Result<Option<ActionRecord>, StoreError> {
        let row: Option<(String, String)> = sqlx::query_as(
            "SELECT action_id, decision_id FROM sta_agent_action_log WHERE idempotency_key = ?",
        )
        .bind(idem)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        match row {
            Some((id, _)) => Ok(self.get_action(&id).await),
            None => Ok(None),
        }
    }

    async fn hydrate_action(
        &self,
        row: (
            String,
            String,
            Option<i64>,
            String,
            String,
            String,
            String,
            String,
        ),
    ) -> Result<Option<ActionRecord>, StoreError> {
        let (action_id, dec, tenant_id, action_type, idem, exec, verification, rollback) = row;
        let meta: (Option<String>, String, Option<Value>, i64, i64) = match sqlx::query_as(
            "SELECT approver, risk_level, verdict_json, created_at_ms, updated_at_ms \
             FROM sta_agent_action_meta WHERE action_id = ?",
        )
        .bind(&action_id)
        .fetch_optional(&self.pool)
        .await
        {
            Ok(Some(m)) => m,
            _ => (None, "L0".to_owned(), None, 0, 0),
        };
        let (approver, risk, verdict, created, updated) = meta;
        Ok(Some(ActionRecord {
            action_id,
            task_id: task_id_from_decision(&dec),
            tenant_id,
            action_type,
            idempotency_key: idem,
            verdict: from_json(verdict).unwrap_or(VerdictSnapshot::Deny("元数据缺失".to_owned())),
            risk_level: risk,
            state: match exec.as_str() {
                "REJECTED" => ActionState::Rejected,
                "SUCCEEDED" => ActionState::Succeeded,
                "FAILED" => ActionState::Failed,
                "ROLLED_BACK" => ActionState::RolledBack,
                _ => ActionState::Accepted,
            },
            verification_result: verification,
            rollback_status: rollback,
            approver,
            created_at_ms: created,
            updated_at_ms: updated,
        }))
    }
}

#[async_trait]
impl AgentStore for MySqlStore {
    async fn save_task(&self, task: &AgentTask) -> Result<(), StoreError> {
        let scope = if task.tenant_id.is_none() {
            "PLATFORM"
        } else {
            "TENANT"
        };
        sqlx::query(
            "INSERT INTO sta_agent_task \
             (task_id, tenant_id, scope, agent_type, idempotency_key, state, attempts) \
             VALUES (?, ?, ?, ?, ?, ?, ?) \
             ON DUPLICATE KEY UPDATE state = VALUES(state), attempts = VALUES(attempts)",
        )
        .bind(&task.id)
        .bind(task.tenant_id)
        .bind(scope)
        .bind(task.agent_type.as_str())
        .bind(&task.idempotency_key)
        .bind(format!("{:?}", task.state).to_uppercase())
        .bind(task.attempts as i32)
        .execute(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    async fn get_task(&self, task_id: &str) -> Option<AgentTask> {
        let row: (String, Option<i64>, String, String, i32) = match sqlx::query_as(
            "SELECT task_id, tenant_id, agent_type, state, attempts \
             FROM sta_agent_task WHERE task_id = ?",
        )
        .bind(task_id)
        .fetch_optional(&self.pool)
        .await
        {
            Ok(Some(r)) => r,
            _ => return None,
        };
        let (id, tenant, agent, state, attempts) = row;
        Some(task_from_parts(
            id,
            parse_agent_type(&agent),
            tenant,
            String::new(),
            parse_task_state(&state),
            attempts as u32,
        ))
    }

    async fn save_decision(&self, task_id: &str, decision: &AgentDecision) -> Result<(), StoreError> {
        let evidence =
            serde_json::to_value(&decision.evidence_refs).map_err(|e| StoreError::Backend(e.to_string()))?;
        let proposed = serde_json::to_value(&decision.proposed_action)
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let snapshot = serde_json::to_value(decision).map_err(|e| StoreError::Backend(e.to_string()))?;

        // V12：审计可读性（BI/合规直接查列）
        sqlx::query(
            "INSERT INTO sta_agent_decision \
             (decision_id, task_id, tenant_id, agent_type, finding_type, model_provider, \
              model_version, prompt_version, tool_version, policy_version, evidence_refs, \
              risk_level, proposed_action, confident, approval_status, execution_status, rollback_status) \
             VALUES (?, ?, ?, ?, ?, 'offline-stub', 'offline-stub-v1', 'v1', 'v1', ?, ?, ?, ?, ?, 'NONE', 'PENDING', 'NONE') \
             ON DUPLICATE KEY UPDATE policy_version = VALUES(policy_version), \
               evidence_refs = VALUES(evidence_refs), risk_level = VALUES(risk_level), \
               proposed_action = VALUES(proposed_action), confident = VALUES(confident)",
        )
        .bind(decision_id(task_id))
        .bind(task_id)
        .bind(decision.tenant_id)
        .bind(&decision.agent_type)
        .bind(&decision.finding_type)
        .bind(&decision.policy_version)
        .bind(evidence)
        .bind(decision.risk_level.as_str())
        .bind(proposed)
        .bind(if decision.confident { 1i8 } else { 0i8 })
        .execute(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;

        // V14：完整快照，供重启后重建 decisions/findings。
        sqlx::query(
            "INSERT INTO sta_agent_eval_context (task_id, tenant_id, decision_json) \
             VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE decision_json = VALUES(decision_json)",
        )
        .bind(task_id)
        .bind(decision.tenant_id)
        .bind(snapshot)
        .execute(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    async fn list_decisions(&self) -> Vec<(String, AgentDecision)> {
        let rows: Vec<(String, Value)> = sqlx::query_as(
            "SELECT task_id, decision_json FROM sta_agent_eval_context \
             WHERE decision_json IS NOT NULL ORDER BY task_id",
        )
        .fetch_all(&self.pool)
        .await
        .unwrap_or_default();
        rows.into_iter()
            .filter_map(|(id, v)| from_json::<AgentDecision>(Some(v)).map(|d| (id, d)))
            .collect()
    }

    async fn get_decision(&self, task_id: &str) -> Option<AgentDecision> {
        let row: Option<Value> =
            sqlx::query_scalar("SELECT decision_json FROM sta_agent_eval_context WHERE task_id = ?")
                .bind(task_id)
                .fetch_optional(&self.pool)
                .await
                .ok()??;
        from_json(row)
    }

    async fn save_eval_context(&self, ctx: EvalContextSnapshot) -> Result<(), StoreError> {
        let allowed =
            serde_json::to_value(&ctx.allowed_tools).map_err(|e| StoreError::Backend(e.to_string()))?;
        let verdict = serde_json::to_value(&ctx.verdict).map_err(|e| StoreError::Backend(e.to_string()))?;
        sqlx::query(
            "INSERT INTO sta_agent_eval_context \
             (task_id, tenant_id, agent_id, requested_tool, allowed_tools, \
              is_platform_scope, expires_at, verdict_json) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
             ON DUPLICATE KEY UPDATE agent_id = VALUES(agent_id), \
               requested_tool = VALUES(requested_tool), allowed_tools = VALUES(allowed_tools), \
               is_platform_scope = VALUES(is_platform_scope), expires_at = VALUES(expires_at), \
               verdict_json = VALUES(verdict_json)",
        )
        .bind(&ctx.task_id)
        .bind(ctx.requester_tenant)
        .bind(&ctx.agent_id)
        .bind(&ctx.requested_tool)
        .bind(allowed)
        .bind(if ctx.is_platform_scope { 1i8 } else { 0i8 })
        .bind(&ctx.expires_at)
        .bind(verdict)
        .execute(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    async fn get_eval_context(&self, task_id: &str) -> Option<EvalContextSnapshot> {
        let row: (
            Option<i64>,
            String,
            String,
            Value,
            i8,
            Option<String>,
            Option<Value>,
        ) = match sqlx::query_as(
            "SELECT tenant_id, agent_id, requested_tool, allowed_tools, is_platform_scope, \
                 expires_at, verdict_json FROM sta_agent_eval_context WHERE task_id = ?",
        )
        .bind(task_id)
        .fetch_optional(&self.pool)
        .await
        {
            Ok(Some(r)) => r,
            _ => return None,
        };
        let (tenant, agent_id, tool, allowed, platform, expires, verdict) = row;
        Some(EvalContextSnapshot {
            task_id: task_id.to_owned(),
            agent_id,
            requested_tool: tool,
            allowed_tools: from_json(Some(allowed)).unwrap_or_default(),
            requester_tenant: tenant,
            target_tenant: tenant,
            is_platform_scope: platform != 0,
            expires_at: expires,
            created_at_ms: 0,
            verdict: from_json(verdict).unwrap_or(VerdictSnapshot::Deny("快照缺失".to_owned())),
        })
    }

    async fn overwrite_verdict(&self, task_id: &str, verdict: &Verdict) -> Result<(), StoreError> {
        let v = serde_json::to_value(VerdictSnapshot::from_verdict(verdict))
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        sqlx::query("UPDATE sta_agent_eval_context SET verdict_json = ? WHERE task_id = ?")
            .bind(v)
            .bind(task_id)
            .execute(&self.pool)
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    async fn get_verdict(&self, task_id: &str) -> Option<Verdict> {
        let row: Option<Value> =
            sqlx::query_scalar("SELECT verdict_json FROM sta_agent_eval_context WHERE task_id = ?")
                .bind(task_id)
                .fetch_optional(&self.pool)
                .await
                .ok()??;
        from_json::<VerdictSnapshot>(row).map(|v| v.to_verdict())
    }

    async fn save_approval(&self, approval: ApprovalRecord) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO sta_policy_approval \
             (approval_id, decision_id, tenant_id, risk_level, approver, approval_status, reason) \
             VALUES (?, ?, ?, ?, ?, ?, ?) \
             ON DUPLICATE KEY UPDATE approver = VALUES(approver), \
               approval_status = VALUES(approval_status), reason = VALUES(reason)",
        )
        .bind(format!("appr_{}", approval.task_id))
        .bind(decision_id(&approval.task_id))
        .bind(None::<i64>)
        .bind(&approval.risk_level)
        .bind(&approval.approver)
        .bind(if approval.approved { "APPROVED" } else { "REJECTED" })
        .bind(&approval.reason)
        .execute(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    async fn get_approval(&self, task_id: &str) -> Option<ApprovalRecord> {
        let row: (String, String, Option<String>, NaiveDateTime) = match sqlx::query_as(
            "SELECT approver, approval_status, reason, created_at \
             FROM sta_policy_approval WHERE approval_id = ?",
        )
        .bind(format!("appr_{}", task_id))
        .fetch_optional(&self.pool)
        .await
        {
            Ok(Some(r)) => r,
            _ => return None,
        };
        let (approver, status, reason, created) = row;
        Some(ApprovalRecord {
            task_id: task_id.to_owned(),
            approver,
            approved: status == "APPROVED",
            reason,
            risk_level: "L3".to_owned(),
            approved_at_ms: created.and_utc().timestamp_millis(),
        })
    }

    async fn insert_action(&self, action: ActionRecord) -> Result<bool, StoreError> {
        if self.find_action_by_idem(&action.idempotency_key).await?.is_some() {
            return Ok(false);
        }
        let verdict =
            serde_json::to_value(&action.verdict).map_err(|e| StoreError::Backend(e.to_string()))?;
        sqlx::query(
            "INSERT INTO sta_agent_action_log \
             (action_id, decision_id, tenant_id, action_type, idempotency_key, \
              execution_status, verification_result, rollback_status) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&action.action_id)
        .bind(decision_id(&action.task_id))
        .bind(action.tenant_id)
        .bind(&action.action_type)
        .bind(&action.idempotency_key)
        .bind(action.state.as_str())
        .bind(&action.verification_result)
        .bind(&action.rollback_status)
        .execute(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;

        sqlx::query(
            "INSERT INTO sta_agent_action_meta \
             (action_id, task_id, approver, risk_level, verdict_json, created_at_ms, updated_at_ms) \
             VALUES (?, ?, ?, ?, ?, ?, ?) \
             ON DUPLICATE KEY UPDATE updated_at_ms = VALUES(updated_at_ms)",
        )
        .bind(&action.action_id)
        .bind(&action.task_id)
        .bind(&action.approver)
        .bind(&action.risk_level)
        .bind(verdict)
        .bind(action.created_at_ms)
        .bind(action.updated_at_ms)
        .execute(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(true)
    }

    async fn get_action(&self, action_id: &str) -> Option<ActionRecord> {
        let row: (
            String,
            String,
            Option<i64>,
            String,
            String,
            String,
            String,
            String,
        ) = match sqlx::query_as(
            "SELECT action_id, decision_id, tenant_id, action_type, idempotency_key, \
                 execution_status, verification_result, rollback_status \
                 FROM sta_agent_action_log WHERE action_id = ?",
        )
        .bind(action_id)
        .fetch_optional(&self.pool)
        .await
        {
            Ok(Some(r)) => r,
            _ => return None,
        };
        self.hydrate_action(row).await.ok()?
    }

    async fn get_action_by_task(&self, task_id: &str) -> Option<ActionRecord> {
        let row: (
            String,
            String,
            Option<i64>,
            String,
            String,
            String,
            String,
            String,
        ) = match sqlx::query_as(
            "SELECT action_id, decision_id, tenant_id, action_type, idempotency_key, \
                 execution_status, verification_result, rollback_status \
                 FROM sta_agent_action_log WHERE decision_id = ? ORDER BY id DESC LIMIT 1",
        )
        .bind(decision_id(task_id))
        .fetch_optional(&self.pool)
        .await
        {
            Ok(Some(r)) => r,
            _ => return None,
        };
        self.hydrate_action(row).await.ok()?
    }

    async fn update_action(&self, action: ActionRecord) -> Result<(), StoreError> {
        let old = self
            .get_action(&action.action_id)
            .await
            .ok_or_else(|| StoreError::NotFound(action.action_id.clone()))?;
        if old.idempotency_key != action.idempotency_key || old.task_id != action.task_id {
            return Err(StoreError::InvalidTransition("动作不可变字段被修改".to_owned()));
        }
        if old.state != action.state && !old.state.can_transition_to(action.state) {
            return Err(StoreError::InvalidTransition(format!(
                "{} -> {}",
                old.state.as_str(),
                action.state.as_str()
            )));
        }
        // V12 触发器只放行执行/验证/回滚三列，这里恰好只改这三列。
        sqlx::query(
            "UPDATE sta_agent_action_log SET execution_status = ?, verification_result = ?, \
             rollback_status = ? WHERE action_id = ?",
        )
        .bind(action.state.as_str())
        .bind(&action.verification_result)
        .bind(&action.rollback_status)
        .bind(&action.action_id)
        .execute(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        sqlx::query("UPDATE sta_agent_action_meta SET updated_at_ms = ?, approver = ? WHERE action_id = ?")
            .bind(action.updated_at_ms)
            .bind(&action.approver)
            .bind(&action.action_id)
            .execute(&self.pool)
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_risk;

    #[test]
    fn decision_id_roundtrip() {
        assert_eq!(task_id_from_decision(&decision_id("task_abc")), "task_abc");
        assert_eq!(task_id_from_decision("weird_id"), "weird_id");
    }

    #[test]
    fn verdict_snapshot_json_contract() {
        let v = VerdictSnapshot::from_verdict(&Verdict::RequireApproval("L3 需审批".to_owned()));
        let json = serde_json::to_string(&v).unwrap();
        assert!(json.contains("RequireApproval"));
        let back: VerdictSnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(
            back.to_verdict(),
            Verdict::RequireApproval("L3 需审批".to_owned())
        );
    }

    #[test]
    fn parse_helpers_default_safe() {
        assert_eq!(parse_task_state("CANCELLED"), agent_runtime::TaskState::Cancelled);
        assert_eq!(parse_task_state("???"), agent_runtime::TaskState::Created);
        assert_eq!(parse_risk("L3"), policy_engine::RiskLevel::L3);
        assert_eq!(parse_risk("???"), policy_engine::RiskLevel::L4); // 未知一律最高风险
        assert_eq!(parse_agent_type("scheduler"), agent_runtime::AgentType::Scheduler);
    }
}
