//! 调度与容量分析 Agent（SRS §5.2 Agent A、§6.7 FR-AGS-001~005）。
//! 纯函数：读授权指标 → 识别热点/积压 → 生成带依据+影响+风险+有效期的建议。
//! 建议必须经 Policy Engine 校验后才能执行（FR-AGS-004），本 crate 不执行任何变更。

use serde::{Deserialize, Serialize};

/// 系统指标快照（FR-AGS-001，由授权工具读取）。
#[derive(Debug, Clone)]
pub struct MetricSnapshot {
    pub tenant_id: i64,
    pub cpu_pct: f64,
    pub memory_pct: f64,
    pub queue_depth: usize,
    pub queue_capacity: usize,
    pub request_rate: f64,
    pub connection_pool_used: usize,
    pub connection_pool_max: usize,
}

impl MetricSnapshot {
    pub fn validate(&self) -> Result<(), String> {
        if !(0.0..=100.0).contains(&self.cpu_pct) || !(0.0..=100.0).contains(&self.memory_pct) {
            return Err("cpu/memory 百分比必须在 [0,100]".to_owned());
        }
        if self.connection_pool_max == 0 || self.queue_capacity == 0 {
            return Err("容量上限必须 > 0".to_owned());
        }
        Ok(())
    }
}

/// 容量建议（FR-AGS-003：依据/影响/风险/有效期）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapacitySuggestion {
    pub finding_type: String,
    pub severity: String,
    pub basis: Vec<String>,
    pub impact_scope: String,
    pub risk_level: String,
    pub suggested_action: String,
    pub value: Option<f64>,
    pub evidence_refs: Vec<String>,
    pub expires_at_sec: Option<i64>,
}

/// 分析资源热点（FR-AGS-002）。
pub fn analyze_capacity(s: &MetricSnapshot, now_sec: i64, ttl_sec: i64) -> Vec<CapacitySuggestion> {
    if s.validate().is_err() {
        return vec![];
    }
    let mut out = Vec::new();
    let queue_ratio = s.queue_depth as f64 / s.queue_capacity as f64;

    if s.cpu_pct >= 85.0 || s.memory_pct >= 90.0 {
        out.push(CapacitySuggestion {
            finding_type: "resource_hotspot".to_owned(),
            severity: "warn".to_owned(),
            basis: vec![format!("cpu={:.0}%", s.cpu_pct), format!("memory={:.0}%", s.memory_pct)],
            impact_scope: format!("tenant:{}", s.tenant_id),
            risk_level: "L2".to_owned(),
            suggested_action: "adjust_rate_limit".to_owned(),
            value: Some(s.request_rate * 0.8), // 建议降 20%，仅为建议不执行
            evidence_refs: vec![format!("metric:cpu:{}", s.tenant_id)],
            expires_at_sec: Some(now_sec + ttl_sec),
        });
    }
    if queue_ratio >= 0.9 {
        out.push(CapacitySuggestion {
            finding_type: "queue_backlog".to_owned(),
            severity: "critical".to_owned(),
            basis: vec![format!("queue={}/{}={:.0}%", s.queue_depth, s.queue_capacity, queue_ratio * 100.0)],
            impact_scope: format!("tenant:{}", s.tenant_id),
            risk_level: "L2".to_owned(),
            suggested_action: "lower_background_concurrency".to_owned(),
            value: Some(1.0),
            evidence_refs: vec![format!("metric:queue:{}", s.tenant_id)],
            expires_at_sec: Some(now_sec + ttl_sec),
        });
    }
    let pool_ratio = s.connection_pool_used as f64 / s.connection_pool_max as f64;
    if pool_ratio >= 0.95 {
        out.push(CapacitySuggestion {
            finding_type: "connection_pool_exhaustion".to_owned(),
            severity: "critical".to_owned(),
            basis: vec![format!("pool={}/{}", s.connection_pool_used, s.connection_pool_max)],
            impact_scope: format!("tenant:{}", s.tenant_id),
            risk_level: "L2".to_owned(),
            suggested_action: "lower_concurrency".to_owned(),
            value: None,
            evidence_refs: vec![format!("metric:pool:{}", s.tenant_id)],
            expires_at_sec: Some(now_sec + ttl_sec),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    fn snap() -> MetricSnapshot {
        MetricSnapshot { tenant_id: 1, cpu_pct: 30.0, memory_pct: 40.0, queue_depth: 1,
            queue_capacity: 100, request_rate: 100.0, connection_pool_used: 2, connection_pool_max: 10 }
    }
    #[test]
    fn healthy_metrics_produce_no_suggestion() {
        assert!(analyze_capacity(&snap(), 0, 60).is_empty());
    }
    #[test]
    fn cpu_hotspot_produces_l2_suggestion_with_ttl() {
        let mut s = snap(); s.cpu_pct = 92.0;
        let out = analyze_capacity(&s, 1000, 60);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].risk_level, "L2");
        assert_eq!(out[0].expires_at_sec, Some(1060));
        assert!(!out[0].basis.is_empty());
    }
    #[test]
    fn queue_backlog_detected() {
        let mut s = snap(); s.queue_depth = 95;
        let out = analyze_capacity(&s, 0, 60);
        assert!(out.iter().any(|x| x.finding_type == "queue_backlog"));
    }
    #[test]
    fn suggestions_suggest_only_not_execute() {
        let mut s = snap(); s.memory_pct = 95.0;
        let out = analyze_capacity(&s, 0, 60);
        // 建议仅是字段值，crate 无任何执行/写操作
        assert!(out[0].suggested_action.contains("adjust") || out[0].suggested_action.contains("lower"));
    }
    #[test]
    fn invalid_snapshot_returns_empty() {
        let mut s = snap(); s.cpu_pct = 150.0;
        assert!(analyze_capacity(&s, 0, 60).is_empty());
    }
}
