//! 内存版 AgentStore：默认后端，零外部依赖，供离线演示与单测使用。

use crate::{ActionRecord, AgentStore, ApprovalRecord, EvalContextSnapshot, StoreError, VerdictSnapshot};
use agent_runtime::AgentTask;
use async_trait::async_trait;
use policy_engine::{AgentDecision, Verdict};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Default)]
pub struct InMemoryStore {
    inner: Arc<Mutex<Inner>>,
}

#[derive(Debug, Default)]
struct Inner {
    tasks: HashMap<String, (AgentTask, String)>, // id -> (task, scope)
    decisions: HashMap<String, AgentDecision>,
    contexts: HashMap<String, EvalContextSnapshot>,
    verdicts: HashMap<String, VerdictSnapshot>,
    approvals: HashMap<String, ApprovalRecord>,
    actions: HashMap<String, ActionRecord>,
}

impl InMemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl AgentStore for InMemoryStore {
    async fn save_task(&self, task: &AgentTask) -> Result<(), StoreError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let scope = if task.tenant_id.is_none() {
            "PLATFORM"
        } else {
            "TENANT"
        };
        inner
            .tasks
            .insert(task.id.clone(), (task.clone(), scope.to_owned()));
        Ok(())
    }

    async fn get_task(&self, task_id: &str) -> Option<AgentTask> {
        self.inner.lock().ok()?.tasks.get(task_id).map(|(t, _)| t.clone())
    }

    async fn save_decision(&self, task_id: &str, decision: &AgentDecision) -> Result<(), StoreError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        inner.decisions.insert(task_id.to_owned(), decision.clone());
        Ok(())
    }

    async fn list_decisions(&self) -> Vec<(String, AgentDecision)> {
        self.inner
            .lock()
            .map(|inner| {
                let mut rows: Vec<_> = inner
                    .decisions
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                rows.sort_by(|a, b| a.0.cmp(&b.0)); // 稳定输出，便于审计比对
                rows
            })
            .unwrap_or_default()
    }

    async fn get_decision(&self, task_id: &str) -> Option<AgentDecision> {
        self.inner.lock().ok()?.decisions.get(task_id).cloned()
    }

    async fn save_eval_context(&self, ctx: EvalContextSnapshot) -> Result<(), StoreError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        // 上下文快照里的 verdict 是真相源（与 MySQL 实现一致），同步镜像一份便于快速读取。
        inner.verdicts.insert(ctx.task_id.clone(), ctx.verdict.clone());
        inner.contexts.insert(ctx.task_id.clone(), ctx);
        Ok(())
    }

    async fn get_eval_context(&self, task_id: &str) -> Option<EvalContextSnapshot> {
        self.inner.lock().ok()?.contexts.get(task_id).cloned()
    }

    async fn overwrite_verdict(&self, task_id: &str, verdict: &Verdict) -> Result<(), StoreError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        inner
            .verdicts
            .insert(task_id.to_owned(), VerdictSnapshot::from_verdict(verdict));
        if let Some(ctx) = inner.contexts.get_mut(task_id) {
            ctx.verdict = VerdictSnapshot::from_verdict(verdict);
        }
        Ok(())
    }

    async fn get_verdict(&self, task_id: &str) -> Option<Verdict> {
        let inner = self.inner.lock().ok()?;
        inner
            .verdicts
            .get(task_id)
            .map(|v| v.to_verdict())
            .or_else(|| inner.contexts.get(task_id).map(|c| c.verdict.to_verdict()))
    }

    async fn save_approval(&self, approval: ApprovalRecord) -> Result<(), StoreError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        inner.approvals.insert(approval.task_id.clone(), approval);
        Ok(())
    }

    async fn get_approval(&self, task_id: &str) -> Option<ApprovalRecord> {
        self.inner.lock().ok()?.approvals.get(task_id).cloned()
    }

    async fn insert_action(&self, action: ActionRecord) -> Result<bool, StoreError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        if inner
            .actions
            .values()
            .any(|a| a.idempotency_key == action.idempotency_key)
        {
            return Ok(false);
        }
        inner.actions.insert(action.action_id.clone(), action);
        Ok(true)
    }

    async fn get_action(&self, action_id: &str) -> Option<ActionRecord> {
        self.inner.lock().ok()?.actions.get(action_id).cloned()
    }

    async fn get_action_by_task(&self, task_id: &str) -> Option<ActionRecord> {
        self.inner
            .lock()
            .ok()?
            .actions
            .values()
            .find(|a| a.task_id == task_id)
            .cloned()
    }

    async fn update_action(&self, action: ActionRecord) -> Result<(), StoreError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let old = inner
            .actions
            .get(&action.action_id)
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
        inner.actions.insert(action.action_id.clone(), action);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ActionState, parse_agent_type};
    use agent_runtime::{AgentType, TaskState};
    use policy_engine::{ActionType, ProposedAction, RiskLevel};

    fn verdict() -> Verdict {
        Verdict::RequireApproval("需审批".to_owned())
    }

    fn decision(task_id: &str, risk: RiskLevel) -> AgentDecision {
        AgentDecision {
            task_id: task_id.to_owned(),
            tenant_id: Some(1),
            agent_type: "security".to_owned(),
            finding_type: "cross_tenant".to_owned(),
            risk_level: risk,
            evidence_refs: vec!["evt_1".to_owned()],
            summary: "s".to_owned(),
            proposed_action: ProposedAction {
                action_type: ActionType::SuspendTenant,
                parameters: serde_json::json!({}),
            },
            policy_version: "v1".to_owned(),
            requires_approval: true,
            expires_at: Some("9999999999".to_owned()),
            confident: true,
        }
    }

    #[tokio::test]
    async fn verdict_roundtrip_keeps_reason() {
        let store = InMemoryStore::new();
        store.overwrite_verdict("t1", &verdict()).await.unwrap();
        assert_eq!(store.get_verdict("t1").await, Some(verdict()));
        store.overwrite_verdict("t1", &Verdict::Allow).await.unwrap();
        assert_eq!(store.get_verdict("t1").await, Some(Verdict::Allow));
    }

    #[tokio::test]
    async fn approval_does_not_mutate_verdict_implicitly() {
        // 关键回归：写审批不能自动放行，必须由服务层显式复评（FR-SEC-004）。
        let store = InMemoryStore::new();
        store
            .save_decision("t1", &decision("t1", RiskLevel::L3))
            .await
            .unwrap();
        store.overwrite_verdict("t1", &verdict()).await.unwrap();
        store
            .save_approval(ApprovalRecord {
                task_id: "t1".to_owned(),
                approver: "hr".to_owned(),
                approved: true,
                reason: None,
                risk_level: "L3".to_owned(),
                approved_at_ms: 1,
            })
            .await
            .unwrap();
        assert_eq!(store.get_verdict("t1").await, Some(verdict()));
        assert!(store.get_approval("t1").await.unwrap().approved);
    }

    #[tokio::test]
    async fn action_idempotency_and_transition_guard() {
        let store = InMemoryStore::new();
        let a = ActionRecord::new(
            "a1".to_owned(),
            "t1".to_owned(),
            Some(1),
            "suspend_tenant".to_owned(),
            "ACTION:t1".to_owned(),
            &Verdict::Allow,
            "L3".to_owned(),
            Some("hr".to_owned()),
        );
        assert!(store.insert_action(a.clone()).await.unwrap());
        assert!(!store.insert_action(a.clone()).await.unwrap());
        assert_eq!(store.get_action_by_task("t1").await.unwrap().action_id, "a1");

        let mut done = a.clone();
        done.state = ActionState::Succeeded;
        done.verification_result = "VERIFIED".to_owned();
        store.update_action(done.clone()).await.unwrap();

        let mut bad = done.clone();
        bad.state = ActionState::Accepted; // 终态不能回退
        assert!(store.update_action(bad).await.is_err());
    }

    #[tokio::test]
    async fn task_persistence_roundtrip() {
        let store = InMemoryStore::new();
        let t = AgentTask::new("t1", AgentType::Security, Some(7), "idem");
        store.save_task(&t).await.unwrap();
        let got = store.get_task("t1").await.unwrap();
        assert_eq!(got.agent_type, parse_agent_type("security"));
        assert_eq!(got.tenant_id, Some(7));
        assert_eq!(got.state, TaskState::Created);
    }

    #[tokio::test]
    async fn cancelled_task_is_still_readable() {
        let store = InMemoryStore::new();
        let mut t = AgentTask::new("t2", AgentType::LogAnalyzer, None, "idem2");
        t.state = TaskState::Cancelled;
        store.save_task(&t).await.unwrap();
        assert_eq!(store.get_task("t2").await.unwrap().state, TaskState::Cancelled);
    }
}
