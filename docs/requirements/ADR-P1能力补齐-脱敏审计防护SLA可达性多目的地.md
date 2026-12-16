# ADR：P1-01~05 能力补齐 —— 数据脱敏 / 审计自身被审计 / 权限生效 SLA / 策略可达性 / 多目的地投递

| 项目 | 内容 |
| --- | --- |
| 编号 | ADR-P1-001 |
| 状态 | 已接受（Accepted） |
| 日期 | 2026-12-16 |
| 决策者 | 店长 + 毛毛 |
| 关联 | RES-BENCH-001 P1-01~05；RES-SRS-001 新增 FR-P1-* |

## 1. 背景与现状（源码核实）

| 项 | 现状 | 缺口 |
| --- | --- | --- |
| P1-01 数据脱敏 | README 写"禁止放敏感信息"靠自觉，写入前无脱敏 | 无规则引擎、无字段路径脱敏 |
| P1-02 审计自身被审计 | 4 类白名单含 `AUDIT_CONFIG_CHANGED` 映射 | 无 StopLogging 类专门防护/高敏告警/不可绕过 |
| P1-03 权限生效延迟 | 全局 revision + 轮询端点存在 | 无 SLA 明示、无延迟统计/分位数/达标率 |
| P1-04 策略可达性 | governance.rs 有静态 finding | 无"永不可达策略"专门判定（矛盾条件/Deny 全覆盖） |
| P1-05 多目的地投递 | 单 `Arc<dyn EventPublisher>` | 无 fan-out、无每目的地独立状态/重试 |

## 2. 决策（五项统一：纯函数引擎 + DB 配置 + 薄适配层）

### 2.1 P1-01 写入前脱敏（`common/src/redaction.rs`）

`RedactionRule { fieldPath, action, keepPrefix, keepSuffix }`，动作 MASK/DELETE/HASH/PARTIAL。纯函数 `redact_payload(value, rules)` 递归按 JSON 路径匹配并脱敏；HASH 用确定性 SHA-256 前 16 位（可关联不泄露原文）。ingest 写 MySQL/ES 前调用，脱敏后落库——**原始敏感值不落库**。fail-closed：规则配置了但字段类型异常时删除该字段。

### 2.2 P1-02 审计自身被审计（`audit-service`）

新增高敏告警类型 `AUDIT_PROTECTION`（审计配置变更/删除/停用/日志停止类操作），扩展白名单映射。专用防护：`AUDIT_PROTECTION` 告警 severity 固定 CRITICAL，且**不可被规则降级**（规则引擎对它只能升级不能降级）；DB 层 `sta_security_alert` 该类型写后不可改状态以外字段（复用现有表，加触发器）。对标 AWS CloudTrail StopLogging 检测。

### 2.3 P1-03 权限生效延迟可视化（`common/src/propagation.rs` + tenant-service）

`PropagationTracker` 记录每次 revision bump 的时间与各节点 ACK 时间，纯函数算：延迟分位数（p50/p95/p99）、SLA 达标率、超阈值节点。SLA 默认 30s（可配置，明示）。新增端点 `GET /internal/v1/authorization/propagation/sla`。节点通过 `POST .../propagation/ack` 上报 ACK。

### 2.4 P1-04 策略可达性（`common/src/reachability.rs`）

纯函数 `analyze_reachability(policies)`：检测三类不可达——(a) 条件矛盾（同一 key 要求两个不兼容值）；(b) Allow 被 Deny 全覆盖（该 Allow 永不会生效）；(c) 资源/主体通配被更具体 Deny 吞没且无条件例外。输出 `UnreachableFinding { policyId, reason, kind }`。与 governance.rs 的 finding 互补（后者管过度授权，前者管无效策略）。

### 2.5 P1-05 多目的地投递（`audit-service`）

`MultiDestinationPublisher` 包装多个 `EventPublisher`，fan-out 投递，每目的地独立成功/失败/重试（复用 outbox 状态机字段）。配置 `destinations: [{name, publisher}]`，空 = 无投递（保持现状）。某目的地失败不影响其他目的地。

## 3. 不做的边界

- 不引入任何脱敏/通知/SIEM 云 SDK（凭证面 + 重依赖）。
- 不实现真正的 Java 节点 agent（ACK 由调用方上报，底座只记录与统计）。
- 不做条件求解器（可达性用结构化规则，非 SMT）。

## 4. 后果

正面：五项均纯函数核心可穷举单测；脱敏真正在写入前执行（从"靠自觉"到"代码强制"）；SLA 从隐性变可观测。

负面/风险：
- 脱敏规则配置错误可能过度脱敏（fail-closed 删字段），需审计规则本身。
- 传播 ACK 依赖节点上报，未上报节点不计入达标率（需明示口径）。
- 多目的地 fan-out 增加写放大，每目的地独立重试。

## 5. 验收

- 三引擎单测：脱敏 4 动作 + 递归路径 + fail-closed；分位数/SLA 算法；可达性三类不可达。
- workspace 编译 + 全量单测通过；RTM 覆盖 FR-P1-* 且差集为空。
