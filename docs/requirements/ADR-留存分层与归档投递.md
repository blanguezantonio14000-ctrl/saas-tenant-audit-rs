# ADR：合规留存 / 冷热分层 / 归档投递 —— 对标 Azure 不可变 Blob / GCP 日志桶 / 等保

| 项目 | 内容 |
| --- | --- |
| 编号 | ADR-RET-001 |
| 状态 | 已接受（Accepted） |
| 日期 | 2026-12-16 |
| 决策者 | 店长 + 毛毛 |
| 关联 | RES-BENCH-001 差距 G-5；RES-SRS-001 新增 FR-RET-* |

## 1. 背景

垣衡审计查询硬限 90 天（`MAX_RANGE_DAYS=90`），但无归档、无留存策略：`sta_audit_event` 永不自动清理或外投，`sta_audit_export` 只有任务骨架无文件生成 Worker（README 已知限制）。对标在线 90 天→对象存储→数据湖、Azure 分析 2 年 + 长期 12 年、等保 ≥180 天，属代码缺失 G-5。

用户诉求：**补齐对应代码功能开发**。

## 2. 关键约束（必须先讲清）

**与 V6 WORM 的冲突**：V6 给 `sta_audit_event` 加了 `BEFORE DELETE` 触发器（append-only 不可删）。因此**不能物理删除在线审计行**——删除会被触发器拒绝，且违反不可篡改承诺。

**决策**：归档 = **逻辑分层 + 外投副本 + 查询路由**，不是物理清理：
- 在线表永远保留全部事件（WORM 不变）。
- 通过"分层标记 + 归档清单"把超过在线期的事件导出到对象存储/数据湖。
- 查询路由：在线查询仍限 90 天；超期查询由调用方按归档清单去对象存储取（底座提供清单，不实现对象存储读取）。
- 这样同时满足"不可篡改"和"留存分层"，两者不打架。

## 3. 决策

### 3.1 分层模型

| 层 | 触发 | 保留期 | 对标 |
| --- | --- | --- | --- |
| HOT 在线 | age < onlineDays（默认 90） | 在线库 | 在线 90 天 |
| WARM 温 | onlineDays ≤ age < analyzeDays（默认 730=2年） | 对象存储标准层 | Azure 分析 2 年 |
| COLD 冷 | age ≥ analyzeDays，< archiveDays（默认 4380=12年） | 对象存储归档层/数据湖 | Azure 长期 12 年 |
| EXPIRED 到期 | age ≥ archiveDays | 仅清单记录，待合规审批处置 | 等保下限 180 天校验 |

策略 `sta_retention_policy` 可配置（tenant 级覆盖默认）；合规下限：onlineDays≥1、analyzeDays≥180（等保）、archiveDays≥analyzeDays。

### 3.2 纯函数引擎（`common/src/retention.rs`）

- `classify_tier(age_days, policy)` → HOT/WARM/COLD/EXPIRED
- `archive_cutoff(now, policy)` → 可归档的最大 occurred_at（online 期之前）
- `build_manifest(events, policy, batch_id)` → 归档清单（含每批 event_id 范围、sha256、tier），幂等键 = (tenant, batch_id)
- `validate_policy(policy)` → 合规校验（等保 ≥180、层级递增、天数正数）
- `compliance_report(policy)` → 各层保留期 + 是否达标

### 3.3 归档投递（复用 Outbox 模式）

- `sta_audit_archive_manifest`：归档清单（append-only，V6 同款触发器），状态 PENDING→PUBLISHED→DEAD_LETTER。
- 生成清单时不真正写对象存储；由部署层的对象存储 worker 消费清单（与kafka relay 同构），写入后回标 PUBLISHED。
- 清单自带 sha256（对批次内容哈希）+ object_key 模板，供 worker 定位目标。
- `sta_audit_export` 既有表继续承载"单次导出任务"，本 ADR 的 manifest 是"周期性归档清单"，二者独立。

### 3.4 查询路由边界

90 天硬限保持（在线安全）；超期查询不在本仓库实现对象存储读取——底座只提供清单与 object_key，调用方（网关/数据平台）按清单取。明确标注为对接边界。

## 4. 后果

正面：补齐 G-5；与 WORM 共存不冲突；分层规则纯函数可穷举单测；复用 Outbox 状态机零新基建。

负面/风险：
- 在线库不物理清理，存储随时间增长——靠归档外投 + 后续冷热分离部署缓解（明确风险）。
- 归档 worker 在部署层，本仓库只产出清单（与 kafka relay 默认关闭同 philosophy）。
- 保留期是配置默认，等保实际合规需结合部署层不可变存储（V6 L4 + 本 ADR 清单）。

## 5. 备选方案（已否决）

| 方案 | 否决原因 |
| --- | --- |
| 物理 DELETE 超期事件 | 违反 V6 WORM 触发器与不可篡改承诺 |
| 直接引入 S3/Azure Blob SDK | 重依赖 + 凭证面，与"薄"哲学冲突；复用 outbox 更一致 |
| 在线库分区 DROP | 同样破坏 WORM，且 MySQL 分区管理复杂 |

## 6. 验收

- 引擎单测：分层边界（90/180/730/4380）、合规校验（等保180/层级递增）、manifest 幂等、归档截止线、违规策略拒绝。
- workspace 编译 + 全量单测通过；RTM 覆盖 FR-RET-* 且差集为空。
