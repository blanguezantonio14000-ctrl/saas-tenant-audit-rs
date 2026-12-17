# ADR-2026-12-17-01：Agent 与确定性执行层 Crate 拆分与依赖方向

- 状态：Accepted
- 日期：2026-12-17
- 关联：SRS V1.0 §5.2 §10 §10.1，架构图第三/四层

## 背景

SRS 要求在现有 `tenant-service`/`audit-service`/`tenant-audit-common` 基础上新增 Agent Runtime、3 个专业 Agent、Policy Engine 与流量/数据/日志/资源四类确定性执行引擎。现有 workspace 仅 3 个 crate，无这些模块。需在保持现有业务稳定的前提下增量新增，且防止循环依赖与 Agent 侵入核心安全路径。

## 决策

按职责新增以下 crate，全部为**纯函数/内存逻辑引擎**（不直接耦合业务数据库表，DB 适配由服务层调用）：

```
crates/
├── telemetry-collector   可观测性契约（Trace/Tenant 关联、降级丢弃指标）  [Wave1]
├── traffic-engine        流量控制（TokenBucket/GCRA/并发/有界队列）      [Wave2]
├── resource-guard        资源保护（内存预算/任务超时/有界队列/并发预算） [Wave2]
├── data-security         数据安全（租户绑定校验/导出风险/密钥句柄）       [Wave2]
├── policy-engine         策略引擎（风险分级/校验/仲裁/审批/回滚）         [Wave2+4]
├── agent-runtime         任务状态机/工具注册/权限/超时/幂等/预算         [Wave3]
├── agent-scheduler       调度与容量分析 Agent                          [Wave3]
├── agent-log-analyzer    日志分析与检索 Agent                          [Wave3]
├── agent-security        安全治理 Agent                               [Wave3]
├── task-executor         执行器（幂等/超时/结果验证/回滚）              [Wave4]
```

### 依赖方向（单向，无环）

```
agents (scheduler/log/security) ──▶ agent-runtime ──▶ policy-engine ──▶ traffic/resource/data/guard
                │                        │                    │
                └────────────────────────┴────────────────────┴──▶ telemetry-collector
                                                                        │
                tenant-audit-common ◀──────────────────────────────────┘
                     （仅提供 TenantContext/EventEnvelope/错误码契约，不依赖任何 Agent）
```

铁律（对齐 SRS §10.1）：
- `tenant-audit-common` **不**依赖任何 Agent；
- `policy-engine` **不**依赖 LLM、不依赖 Agent Runtime（只吃结构化建议）；
- `traffic-engine` / `resource-guard` **不**依赖 Agent Runtime、不依赖外部模型；
- `task-executor` 只执行通过策略校验的结构化动作；
- 各 Agent 只通过 `agent-runtime` 的 Tool 接口访问能力。

### 关键设计约束

1. **确定性路径零 LLM**：`traffic-engine`/`resource-guard`/`policy-engine` 为纯 Rust 函数，无 async 模型调用。本地限流 P99 < 2ms（SRS §13.1）为设计目标。
2. **可插拔模型层**：`agent-runtime` 定义 `ModelAdapter` trait，默认 `OfflineStubAdapter`（返回结构化"无法判断"），真实供应商通过实现 trait 注入，凭证走环境变量，不落盘。
3. **故障隔离**：Agent 引擎与核心 tenant/audit 服务无编译期强依赖；核心服务不 await Agent。
4. **证据可追溯**：每个决策结构含 `task_id/tenant_id/agent_type/risk_level/evidence_refs/policy_version`（SRS §8.2 契约）。
5. **附录 B 已知限制不擅自变更**：Outbox 非原子、Nonce 进程内去重在文档中显式标注，本期用幂等键与状态记录缓解，不改现有事务语义。

## 备选方案

| 方案 | 描述 | 未采纳原因 |
| --- | --- | --- |
| 全塞进 `tenant-audit-common` | 所有引擎作为 common 子模块 | 违反 SRS §10.1「common 不得依赖 Agent」，且 common 会膨胀为上帝 crate |
| 每个 Agent 独立微服务 | 3 Agent + Runtime 各自二进制 | SRS §5.2 明确第一阶段同进程模块即可，过早拆分增加运维成本（技术克制） |
| Agent 直连 LLM 并执行动作 | 跳过 Policy Engine | 违反 §2.3 确定性执行与 §7 风险分级，安全不可接受 |

## 后果

- 新增 10 个 crate 到 workspace，编译时间增加，但各引擎可独立单测；
- 需新增 Cargo workspace members 与少量内部依赖声明（无新第三方依赖）；
- 数据库迁移新增 V12+（sta_ 前缀 12 表）；
- 现有服务零改动即可编译（Agent 层通过新 crate 接入，可选挂载）。
