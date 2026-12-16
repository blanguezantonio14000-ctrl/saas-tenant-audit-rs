//! 权限生效延迟可视化（ADR-P1-001 §2.3）。
//!
//! 对标大厂缓存失效 SLA 明示：基于 revision bump 时间与各节点 ACK 时间，
//! 纯函数计算延迟分位数（p50/p95/p99）、SLA 达标率、超阈值节点。
//! 时间统一用 i64 毫秒时间戳，避免依赖具体时钟实现。

use serde::{Deserialize, Serialize};

/// 默认 SLA：30 秒内生效。
pub const DEFAULT_SLA_MS: i64 = 30_000;

/// 单节点 ACK 记录。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NodeAck {
    pub node_id: String,
    /// ACK 时的 revision；落后于目标 revision 视为未生效。
    pub revision: i64,
    /// ACK 时间（epoch ms）。
    pub ack_ms: i64,
}

/// 一次 revision 传播记录。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PropagationRecord {
    pub revision: i64,
    /// bump 时间（epoch ms）。
    pub bumped_at_ms: i64,
    pub acks: Vec<NodeAck>,
}

/// 单节点延迟结果。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NodeLatency {
    pub node_id: String,
    /// 延迟毫秒；未追上目标 revision 时为 None。
    pub latency_ms: Option<i64>,
    pub met_sla: bool,
}

/// 计算单次传播的各节点延迟与 SLA 达标情况。
pub fn node_latencies(record: &PropagationRecord, sla_ms: i64) -> Vec<NodeLatency> {
    record
        .acks
        .iter()
        .map(|a| {
            let caught_up = a.revision >= record.revision;
            let latency = if caught_up {
                Some(a.ack_ms.saturating_sub(record.bumped_at_ms).max(0))
            } else {
                None // 未追上目标 revision，不能算生效
            };
            let met = latency.map(|l| l <= sla_ms).unwrap_or(false);
            NodeLatency {
                node_id: a.node_id.clone(),
                latency_ms: latency,
                met_sla: met,
            }
        })
        .collect()
}

/// 分位数（线性插值），输入需为已排序的正整数毫秒序列。
pub fn percentile(sorted: &[i64], p: f64) -> Option<i64> {
    if sorted.is_empty() {
        return None;
    }
    if sorted.len() == 1 {
        return Some(sorted[0]);
    }
    let rank = (p / 100.0) * (sorted.len() - 1) as f64;
    let lo = rank.floor() as usize;
    let hi = rank.ceil() as usize;
    if lo == hi {
        return Some(sorted[lo]);
    }
    let frac = rank - lo as f64;
    let interpolated = sorted[lo] as f64 + frac * (sorted[hi] - sorted[lo]) as f64;
    Some(interpolated.round() as i64)
}

/// SLA 报告。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlaReport {
    pub revision: i64,
    pub sla_ms: i64,
    pub node_count: usize,
    /// 达标节点数 / 总节点数。未 ACK 的节点不算达标。
    pub met_count: usize,
    pub compliance_rate: f64,
    pub p50_ms: Option<i64>,
    pub p95_ms: Option<i64>,
    pub p99_ms: Option<i64>,
    /// 超阈值或未追上的节点 ID。
    pub violating_nodes: Vec<String>,
}

/// 生成 SLA 报告（单一 revision 的传播）。
pub fn sla_report(record: &PropagationRecord, sla_ms: i64) -> SlaReport {
    let latencies = node_latencies(record, sla_ms);
    let node_count = latencies.len();
    let met_count = latencies.iter().filter(|l| l.met_sla).count();
    let compliance_rate = if node_count == 0 {
        0.0
    } else {
        met_count as f64 / node_count as f64
    };
    let mut observed: Vec<i64> = latencies.iter().filter_map(|l| l.latency_ms).collect();
    observed.sort();
    let violating_nodes = latencies
        .iter()
        .filter(|l| !l.met_sla)
        .map(|l| l.node_id.clone())
        .collect();
    SlaReport {
        revision: record.revision,
        sla_ms,
        node_count,
        met_count,
        compliance_rate,
        p50_ms: percentile(&observed, 50.0),
        p95_ms: percentile(&observed, 95.0),
        p99_ms: percentile(&observed, 99.0),
        violating_nodes,
    }
}

/// 多 revision 汇总达标率（纯函数）。
pub fn aggregate_compliance(reports: &[SlaReport]) -> f64 {
    let total_nodes: usize = reports.iter().map(|r| r.node_count).sum();
    let total_met: usize = reports.iter().map(|r| r.met_count).sum();
    if total_nodes == 0 {
        0.0
    } else {
        total_met as f64 / total_nodes as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> PropagationRecord {
        PropagationRecord {
            revision: 10,
            bumped_at_ms: 1000,
            acks: vec![
                NodeAck {
                    node_id: "n1".into(),
                    revision: 10,
                    ack_ms: 1050,
                },
                NodeAck {
                    node_id: "n2".into(),
                    revision: 10,
                    ack_ms: 20000,
                },
                NodeAck {
                    node_id: "n3".into(),
                    revision: 10,
                    ack_ms: 40000,
                },
                NodeAck {
                    node_id: "n4".into(),
                    revision: 9,
                    ack_ms: 1100,
                }, // 未追上
            ],
        }
    }

    #[test]
    fn node_latencies_computed() {
        let ls = node_latencies(&record(), DEFAULT_SLA_MS);
        assert_eq!(ls[0].latency_ms, Some(50));
        assert!(ls[0].met_sla);
        assert_eq!(ls[2].latency_ms, Some(39000));
        assert!(!ls[2].met_sla);
        assert_eq!(ls[3].latency_ms, None); // 未追上 revision
    }

    #[test]
    fn percentile_interpolates() {
        assert_eq!(percentile(&[1, 2, 3, 4], 50.0), Some(3)); // rank=1.5 → 插值 2.5 → round=3
        assert_eq!(percentile(&[], 50.0), None);
        assert_eq!(percentile(&[7], 99.0), Some(7));
    }

    #[test]
    fn sla_report_counts_and_violations() {
        let r = sla_report(&record(), DEFAULT_SLA_MS);
        assert_eq!(r.node_count, 4);
        assert_eq!(r.met_count, 2); // n1(50ms) + n2(19000ms)
        assert!((r.compliance_rate - 0.5).abs() < 1e-9);
        assert!(r.violating_nodes.contains(&"n3".to_owned()));
        assert!(r.violating_nodes.contains(&"n4".to_owned()));
        assert_eq!(r.p50_ms, Some(19000)); // sorted observed [50, 19000, 39000], p50 → 19000
    }

    #[test]
    fn empty_report_rate_zero() {
        let empty = PropagationRecord {
            revision: 1,
            bumped_at_ms: 0,
            acks: vec![],
        };
        let r = sla_report(&empty, DEFAULT_SLA_MS);
        assert_eq!(r.compliance_rate, 0.0);
        assert_eq!(r.p50_ms, None);
    }

    #[test]
    fn aggregate_compliance_weighted_by_nodes() {
        let r1 = sla_report(&record(), DEFAULT_SLA_MS); // 2/4
        let r2 = sla_report(
            &PropagationRecord {
                revision: 11,
                bumped_at_ms: 0,
                acks: vec![NodeAck {
                    node_id: "n1".into(),
                    revision: 11,
                    ack_ms: 100,
                }],
            },
            DEFAULT_SLA_MS,
        ); // 1/1
        assert!((aggregate_compliance(&[r1, r2]) - 0.6).abs() < 1e-9); // 3/5
    }
}
