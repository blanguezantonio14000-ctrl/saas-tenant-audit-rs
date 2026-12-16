# ADR：实时告警工程化 + SIEM 出口 —— 对标腾讯云 CLS / Sentinel / Pub-Sub / EventBridge

| 项目 | 内容 |
| --- | --- |
| 编号 | ADR-ALERT-001 |
| 状态 | 已接受（Accepted） |
| 日期 | 2026-12-16 |
| 决策者 | 店长 + 毛毛 |
| 关联 | RES-BENCH-001 差距 G-6；RES-SRS-001 新增 FR-ALERT-* |

## 1. 背景

垣衡已有告警骨架：4 类白名单事件（ADMIN_CREATED / PERMISSION_CHANGED / AUDIT_CONFIG_CHANGED / AUDIT_EXPORTED）经 `alert_type_of()` 映射，`maybe_raise_alert()` 写入 `sta_security_alert`（固定 severity=WARN）。但无规则引擎、无阈值、无通知通道、无 SIEM 出口（Kafka publisher 默认关闭），属"部分实现"。对标腾讯云 CLS 定时 SQL/动态阈值/多通道、Azure Sentinel / GCP Pub-Sub / AWS EventBridge，G-6 代码缺失。

用户诉求：**补齐工程能力，把代码补充完整**。

## 2. 边界声明

本仓库是两个轻量服务底座。CLS/Sentinel/EventBridge 是托管云服务，深度集成需具体 SDK + 凭证 + 云账号配置。本决策补齐**工程能力与对接契约**：

| 能力 | 覆盖 | 不覆盖 |
| --- | --- | --- |
| 规则引擎 | 静态阈值 + 动态阈值（滑动基线）+ 定时聚合语义 | 云厂商私有查询语法 |
| 动态阈值 | 滑动窗口均值 + k×标准差（纯函数） | ML 异常检测 |
| 多通道通知 | Webhook/Slack/Email 结构化 payload + 通道抽象 | 具体 Provider SDK（钉钉/企微/SES 等）发送 |
| SIEM 出口 | 标准化事件 schema + SHA256 + 复用 EventPublisher | 云 SIEM 侧接入配置 |

## 3. 决策

### 3.1 规则引擎（`common/src/alerting.rs` 纯函数）

规则 `AlertRule { alertType, mode, thresholdCount, windowMinutes, baselineMultiplier, minBaseline, severity }`：
- **静态阈值**（StaticCount）：窗口内同类事件数 ≥ thresholdCount → 触发。
- **动态阈值**（DynamicBaseline）：给定历史窗口计数序列，算 `mean + k×stddev`，当前值超过则触发；历史样本不足或 mean 过小用 minBaseline 兜底（防误报）。
- severity 提升：可配置命中后的等级（INFO/WARN/CRITICAL）。

### 3.2 多通道通知

`NotificationChannel { channelType, endpoint, events }`，通道类型 WEBHOOK/SLACK/EMAIL。
纯函数 `build_notification(channel, alert)` 生成结构化 payload（不含凭证，不实际发送）；发送由部署层 sink 实现（与 EventPublisher 同构）。

### 3.3 SIEM 出口

`build_siem_event(alert, schema_version)` → 标准化事件（统一字段 + 事件 ID + SHA256 内容哈希），写 `sta_siem_export`（append-only，PENDING→PUBLISHED→DEAD_LETTER）。**投递模式与 V9 归档清单同构**：本仓库只产出 PENDING 清单，实际外投由部署层 worker 承接（可接现有 EventPublisher：Kafka 默认关闭 / Noop）；`POST .../siem/exports/{id}/publish` 供 worker 回标。不谎称已直接投递。

### 3.4 与现有告警链路集成

`maybe_raise_alert()` 保持"白名单映射"不变，但在写告警前/后：1) 加载该租户 alertType 的启用规则；2) 用纯函数评估阈值（计数由 DB 查询提供）；3) 命中则按规则 severity 写告警；4) 生成 SIEM 出口清单 + 通知 payload 清单。无规则时保持原行为（WARN 直接写），向后兼容。

## 4. 后果

正面：补齐 G-6；规则/阈值/SIEM 标准化纯函数可穷举单测；复用 EventPublisher 与 outbox 状态机，零新基建。

负面/风险：
- 动态阈值依赖历史窗口计数质量；样本不足时走 minBaseline 兜底，需调参。
- 通知/SIEM 实际发送在部署层（默认关闭），与本仓库"薄"哲学一致。
- 滑动窗口计数需 DB 聚合，高频事件有查询开销（窗口索引缓解）。

## 5. 备选方案（已否决）

| 方案 | 否决原因 |
| --- | --- |
| 集成腾讯云 CLS SDK | 重依赖 + 凭证面，超出底座 |
| 引入规则引擎库（如 drools） | 与纯函数哲学冲突，过度工程 |
| 只做静态阈值不做动态 | 达不到对标"动态阈值"要求 |

## 6. 验收

- 引擎单测：静态阈值命中/不命中、动态基线 mean+stddev、样本不足兜底、severity 提升、SIEM schema + SHA256、三类通知 payload。
- workspace 编译 + 全量单测通过；RTM 覆盖 FR-ALERT-* 且差集为空。
