//! 合规留存 / 冷热分层 / 归档投递引擎（ADR-RET-001）。
//!
//! 对标在线 90 天→对象存储→数据湖、Azure 分析 2 年 + 长期 12 年、等保 ≥180 天。
//! 核心为**无 IO 纯函数**；归档是逻辑分层 + 外投清单，不物理删除（与 WORM 共存）。

use serde::{Deserialize, Serialize};

/// 合规下限：等保要求审计留存 ≥ 180 天。
pub const COMPLIANCE_MIN_DAYS: i64 = 180;
/// 默认在线期（与 query::MAX_RANGE_DAYS 对齐）。
pub const DEFAULT_ONLINE_DAYS: i64 = 90;
/// 默认分析期：2 年。
pub const DEFAULT_ANALYZE_DAYS: i64 = 730;
/// 默认长期归档期：12 年。
pub const DEFAULT_ARCHIVE_DAYS: i64 = 4380;

/// 留存策略。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RetentionPolicy {
    pub policy_id: String,
    pub tenant_id: i64,
    /// 在线期（天）。
    pub online_days: i64,
    /// 分析期（天，WARM 上界）。
    pub analyze_days: i64,
    /// 长期归档期（天，COLD 上界）。
    pub archive_days: i64,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

fn default_enabled() -> bool {
    true
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            policy_id: "default".into(),
            tenant_id: 0,
            online_days: DEFAULT_ONLINE_DAYS,
            analyze_days: DEFAULT_ANALYZE_DAYS,
            archive_days: DEFAULT_ARCHIVE_DAYS,
            enabled: true,
        }
    }
}

/// 存储层级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum StorageTier {
    /// 在线库（MySQL）。
    Hot,
    /// 对象存储标准层。
    Warm,
    /// 对象存储归档层 / 数据湖。
    Cold,
    /// 到期，待合规审批处置。
    Expired,
}

/// 分层判定：`age_days >= 上界` 进入下一层。
pub fn classify_tier(age_days: i64, policy: &RetentionPolicy) -> StorageTier {
    if age_days < 0 {
        // 未来时间按在线处理（fail-safe，不误判为可归档）
        return StorageTier::Hot;
    }
    if age_days < policy.online_days {
        StorageTier::Hot
    } else if age_days < policy.analyze_days {
        StorageTier::Warm
    } else if age_days < policy.archive_days {
        StorageTier::Cold
    } else {
        StorageTier::Expired
    }
}

/// 策略合规校验。
///
/// 规则：
/// - 所有天数为正
/// - 层级严格递增 online < analyze < archive
/// - analyze_days ≥ 180（等保下限）
pub fn validate_policy(policy: &RetentionPolicy) -> Result<(), String> {
    if policy.online_days <= 0 || policy.analyze_days <= 0 || policy.archive_days <= 0 {
        return Err("留存天数必须为正整数".to_owned());
    }
    if policy.online_days >= policy.analyze_days {
        return Err("onlineDays 必须小于 analyzeDays".to_owned());
    }
    if policy.analyze_days >= policy.archive_days {
        return Err("analyzeDays 必须小于 archiveDays".to_owned());
    }
    if policy.analyze_days < COMPLIANCE_MIN_DAYS {
        return Err(format!(
            "analyzeDays {} 低于等保下限 {}",
            policy.analyze_days, COMPLIANCE_MIN_DAYS
        ));
    }
    Ok(())
}

/// 合规报告。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComplianceReport {
    pub online_days: i64,
    pub analyze_days: i64,
    pub archive_days: i64,
    pub compliance_min_days: i64,
    pub compliant: bool,
    pub reason: String,
}

pub fn compliance_report(policy: &RetentionPolicy) -> ComplianceReport {
    match validate_policy(policy) {
        Ok(()) => ComplianceReport {
            online_days: policy.online_days,
            analyze_days: policy.analyze_days,
            archive_days: policy.archive_days,
            compliance_min_days: COMPLIANCE_MIN_DAYS,
            compliant: true,
            reason: "合规".to_owned(),
        },
        Err(e) => ComplianceReport {
            online_days: policy.online_days,
            analyze_days: policy.analyze_days,
            archive_days: policy.archive_days,
            compliance_min_days: COMPLIANCE_MIN_DAYS,
            compliant: false,
            reason: e,
        },
    }
}

/// 可归档截止线：返回 epoch 天数的分界（occurred_at 早于该天数的事件可归档）。
/// 用"天数偏移"表示，避免依赖具体时钟实现（调用方用 now - online_days 换算）。
pub fn archive_cutoff_day_offset(policy: &RetentionPolicy) -> i64 {
    -policy.online_days
}

/// 清单中的一条归档批次描述。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ArchiveBatch {
    pub batch_id: String,
    pub tenant_id: i64,
    /// 批次内事件数。
    pub event_count: usize,
    /// event_id 范围（用于审计追溯）。
    pub from_event_id: String,
    pub to_event_id: String,
    /// 批次内容确定性哈希（hex）。
    pub content_sha256: String,
    /// 目标层级。
    pub tier: StorageTier,
    /// 对象存储键模板（worker 填充具体桶）。
    pub object_key: String,
    /// 幂等键。
    pub idempotency_key: String,
}

/// 单条事件的清单输入。
#[derive(Debug, Clone)]
pub struct ManifestEvent {
    pub event_id: String,
    pub age_days: i64,
}

/// 生成归档清单（纯函数）。
///
/// - 只纳入 age_days ≥ online_days 的事件（在线期不归档）
/// - EXPIRED 层不纳入（待合规审批处置）
/// - content_sha256 = SHA256(所有入选 event_id 拼接，'\n' 分隔) 的 hex
/// - 幂等键 = (tenant_id, batch_id)
pub fn build_manifest(
    events: &[ManifestEvent],
    policy: &RetentionPolicy,
    tenant_id: i64,
    batch_id: &str,
) -> Result<ArchiveBatch, String> {
    if batch_id.trim().is_empty() {
        return Err("batchId 不能为空".to_owned());
    }
    let selected: Vec<&ManifestEvent> = events
        .iter()
        .filter(|e| {
            let tier = classify_tier(e.age_days, policy);
            matches!(tier, StorageTier::Warm | StorageTier::Cold)
        })
        .collect();
    if selected.is_empty() {
        return Err("无可归档事件（均在在线期或已到期）".to_owned());
    }

    let mut joined = String::new();
    for (i, e) in selected.iter().enumerate() {
        if i > 0 {
            joined.push('\n');
        }
        joined.push_str(&e.event_id);
    }
    let digest = sha256_hex(joined.as_bytes());
    // 目标层级取入选事件的"最冷"层（Cold 优先于 Warm）
    let tier = if selected
        .iter()
        .any(|e| classify_tier(e.age_days, policy) == StorageTier::Cold)
    {
        StorageTier::Cold
    } else {
        StorageTier::Warm
    };
    let object_key = format!(
        "archive/tenant/{}/tier/{:?}/batch/{}.json",
        tenant_id, tier, batch_id
    );

    Ok(ArchiveBatch {
        batch_id: batch_id.to_owned(),
        tenant_id,
        event_count: selected.len(),
        from_event_id: selected.first().map(|e| e.event_id.clone()).unwrap_or_default(),
        to_event_id: selected.last().map(|e| e.event_id.clone()).unwrap_or_default(),
        content_sha256: digest,
        tier,
        object_key,
        idempotency_key: format!("{}:{}", tenant_id, batch_id),
    })
}

/// 最小 SHA-256（纯 Rust，零依赖：实现 FIPS 180-4 压缩函数）。
fn sha256_hex(data: &[u8]) -> String {
    use std::convert::TryInto;

    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d) = (h[0], h[1], h[2], h[3]);
        let (mut e, mut f, mut g, mut hh) = (h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{:08x}", word));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_boundaries() {
        let p = RetentionPolicy::default();
        assert_eq!(classify_tier(0, &p), StorageTier::Hot);
        assert_eq!(classify_tier(89, &p), StorageTier::Hot);
        assert_eq!(classify_tier(90, &p), StorageTier::Warm);
        assert_eq!(classify_tier(729, &p), StorageTier::Warm);
        assert_eq!(classify_tier(730, &p), StorageTier::Cold);
        assert_eq!(classify_tier(4379, &p), StorageTier::Cold);
        assert_eq!(classify_tier(4380, &p), StorageTier::Expired);
    }

    #[test]
    fn negative_age_is_hot() {
        assert_eq!(classify_tier(-1, &RetentionPolicy::default()), StorageTier::Hot);
    }

    #[test]
    fn validate_default_policy_passes() {
        assert!(validate_policy(&RetentionPolicy::default()).is_ok());
        assert!(compliance_report(&RetentionPolicy::default()).compliant);
    }

    #[test]
    fn validate_rejects_non_increasing() {
        let mut p = RetentionPolicy::default();
        p.analyze_days = 90;
        assert!(validate_policy(&p).is_err());
        let mut p2 = RetentionPolicy::default();
        p2.archive_days = 730;
        assert!(validate_policy(&p2).is_err());
    }

    #[test]
    fn validate_rejects_below_compliance_min() {
        let mut p = RetentionPolicy::default();
        p.analyze_days = 100; // 低于等保 180
        p.archive_days = 1000;
        assert!(validate_policy(&p).is_err());
        assert!(!compliance_report(&p).compliant);
    }

    #[test]
    fn validate_rejects_non_positive() {
        let mut p = RetentionPolicy::default();
        p.online_days = 0;
        assert!(validate_policy(&p).is_err());
    }

    #[test]
    fn archive_cutoff_is_negative_offset() {
        assert_eq!(archive_cutoff_day_offset(&RetentionPolicy::default()), -90);
    }

    #[test]
    fn manifest_selects_warm_and_cold_only() {
        let events = vec![
            ManifestEvent {
                event_id: "hot".into(),
                age_days: 10,
            },
            ManifestEvent {
                event_id: "warm".into(),
                age_days: 100,
            },
            ManifestEvent {
                event_id: "cold".into(),
                age_days: 1000,
            },
            ManifestEvent {
                event_id: "expired".into(),
                age_days: 5000,
            },
        ];
        let b = build_manifest(&events, &RetentionPolicy::default(), 1, "batch1").unwrap();
        assert_eq!(b.event_count, 2);
        assert_eq!(b.from_event_id, "warm");
        assert_eq!(b.to_event_id, "cold");
        assert_eq!(b.tier, StorageTier::Cold);
        assert_eq!(b.idempotency_key, "1:batch1");
        assert!(b.object_key.contains("batch1"));
    }

    #[test]
    fn manifest_is_deterministic() {
        let events = vec![
            ManifestEvent {
                event_id: "a".into(),
                age_days: 100,
            },
            ManifestEvent {
                event_id: "b".into(),
                age_days: 200,
            },
        ];
        let b1 = build_manifest(&events, &RetentionPolicy::default(), 1, "x").unwrap();
        let b2 = build_manifest(&events, &RetentionPolicy::default(), 1, "x").unwrap();
        assert_eq!(b1, b2);
        assert_eq!(b1.content_sha256.len(), 64);
    }

    #[test]
    fn manifest_empty_rejected() {
        let events = vec![ManifestEvent {
            event_id: "hot".into(),
            age_days: 10,
        }];
        assert!(build_manifest(&events, &RetentionPolicy::default(), 1, "x").is_err());
    }

    #[test]
    fn sha256_matches_known_vector() {
        // SHA256("abc") 标准测试向量
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
