//! 日志分析与检索 Agent（SRS §5.2 Agent B、§6.6 FR-AGL-001~006）。
//!
//! 纯函数分析逻辑：输入已授权的日志/审计证据 → 输出结构化发现。
//! 不直接检索 DB/ES（工具由 agent-runtime 白名单授权后调用），不调用模型也能做规则预筛选。
//! 证据不足时明确返回 insufficient（FR-AGL-006），不伪造结论。

use serde::{Deserialize, Serialize};

/// 归一化日志证据（由授权工具检索后传入，已脱敏）。
#[derive(Debug, Clone)]
pub struct LogEvidence {
    pub trace_id: String,
    pub request_id: String,
    pub tenant_id: Option<i64>,
    pub level: String,
    pub event_type: String,
    pub message: String,
    pub occurred_at: String,
}

/// 分析发现（FR-AGL-003：异常分类/证据引用/影响范围/置信度）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub finding_type: String,
    pub severity: String,
    pub evidence_refs: Vec<String>,
    pub summary: String,
    /// 0.0~1.0；0 表示无法判断。
    pub confidence: f64,
    pub needs_more_evidence: bool,
}

/// 错误率分析（FR-AGL-001/002/003）。
/// error_count / total 超阈值归为 abnormal_error_rate。
pub fn analyze_error_rate(
    evidences: &[LogEvidence],
    error_threshold: f64,
) -> Finding {
    if evidences.is_empty() {
        return Finding {
            finding_type: "insufficient_evidence".to_owned(),
            severity: "none".to_owned(),
            evidence_refs: vec![],
            summary: "无日志证据，无法判断".to_owned(),
            confidence: 0.0,
            needs_more_evidence: true,
        };
    }
    let errors: Vec<&LogEvidence> = evidences.iter()
        .filter(|e| e.level.eq_ignore_ascii_case("error") || e.level.eq_ignore_ascii_case("fatal"))
        .collect();
    let rate = errors.len() as f64 / evidences.len() as f64;
    let refs: Vec<String> = errors.iter().take(10).map(|e| e.trace_id.clone()).collect();
    if rate >= error_threshold {
        Finding {
            finding_type: "abnormal_error_rate".to_owned(),
            severity: if rate >= error_threshold * 2.0 { "critical" } else { "warn" }.to_owned(),
            evidence_refs: refs,
            summary: format!("错误率 {:.1}% 超过阈值 {:.1}%", rate * 100.0, error_threshold * 100.0),
            confidence: (rate.min(1.0)).into(),
            needs_more_evidence: false,
        }
    } else {
        Finding {
            finding_type: "normal".to_owned(),
            severity: "none".to_owned(),
            evidence_refs: refs,
            summary: format!("错误率 {:.1}% 在阈值内", rate * 100.0),
            confidence: (1.0 - rate).into(),
            needs_more_evidence: false,
        }
    }
}

/// TraceID 聚合（FR-AGL-002）：把同一 trace 的事件聚在一起。
pub fn group_by_trace(evidences: &[LogEvidence]) -> std::collections::BTreeMap<String, Vec<&LogEvidence>> {
    let mut out: std::collections::BTreeMap<String, Vec<&LogEvidence>> = std::collections::BTreeMap::new();
    for e in evidences {
        out.entry(e.trace_id.clone()).or_default().push(e);
    }
    out
}

/// 重复错误聚类（FR-AGL-003 异常模式识别）。
pub fn cluster_repeated_errors(evidences: &[LogEvidence], min_count: usize) -> Vec<(String, usize)> {
    let mut counts: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for e in evidences {
        if e.level.eq_ignore_ascii_case("error") || e.level.eq_ignore_ascii_case("fatal") {
            *counts.entry(e.event_type.clone()).or_insert(0) += 1;
        }
    }
    let mut result: Vec<(String, usize)> = counts.into_iter().filter(|(_, c)| *c >= min_count).collect();
    result.sort_by(|a, b| b.1.cmp(&a.1));
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(trace: &str, level: &str, event: &str) -> LogEvidence {
        LogEvidence {
            trace_id: trace.to_owned(), request_id: "r1".to_owned(), tenant_id: Some(1),
            level: level.to_owned(), event_type: event.to_owned(), message: "m".to_owned(),
            occurred_at: "2026-12-17T00:00:00Z".to_owned(),
        }
    }

    #[test]
    fn empty_evidence_returns_insufficient() {
        let f = analyze_error_rate(&[], 0.2);
        assert_eq!(f.finding_type, "insufficient_evidence");
        assert_eq!(f.confidence, 0.0);
        assert!(f.needs_more_evidence);
    }

    #[test]
    fn high_error_rate_detected() {
        let evidences = vec![ev("t1", "ERROR", "x"), ev("t2", "ERROR", "x"), ev("t3", "INFO", "x")];
        let f = analyze_error_rate(&evidences, 0.5);
        assert_eq!(f.finding_type, "abnormal_error_rate");
        assert_eq!(f.evidence_refs.len(), 2);
    }

    #[test]
    fn normal_error_rate_not_flagged() {
        let evidences = vec![ev("t1", "ERROR", "x"), ev("t2", "INFO", "x"), ev("t3", "INFO", "x")];
        let f = analyze_error_rate(&evidences, 0.5);
        assert_eq!(f.finding_type, "normal");
    }

    #[test]
    fn trace_grouping() {
        let evidences = vec![ev("t1", "ERROR", "x"), ev("t1", "INFO", "y"), ev("t2", "INFO", "z")];
        let groups = group_by_trace(&evidences);
        assert_eq!(groups["t1"].len(), 2);
        assert_eq!(groups["t2"].len(), 1);
    }

    #[test]
    fn repeated_errors_clustered() {
        let evidences = vec![
            ev("t1", "ERROR", "db_timeout"), ev("t2", "ERROR", "db_timeout"),
            ev("t3", "FATAL", "oom"), ev("t4", "INFO", "ok"),
        ];
        let clusters = cluster_repeated_errors(&evidences, 2);
        assert_eq!(clusters, vec![("db_timeout".to_owned(), 2)]);
    }
}
