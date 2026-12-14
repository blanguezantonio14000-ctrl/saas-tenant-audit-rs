# 事务边界与原子性声明（Transaction Boundary & Atomicity）

> 本文纠正一个容易被误读的架构结论：**垣衡具备审计服务内部的事件持久化与 Outbox 投递能力，但不等于已经实现「上游业务数据 + 审计事件」的跨服务事务原子提交。**
>
> 中文为主，English summary at the end.

## 一、必须区分的两件事

| 概念 | 含义 | 垣衡是否具备 |
| --- | --- | --- |
| **数据库原子性** | 业务数据提交成功 → 事件记录也成功；业务事务回滚 → 两者一起回滚。要求两者在**同一个数据库本地事务**内写入。 | ❌ 跨服务场景不具备（见 §2） |
| **消息投递可靠性** | 事务提交后，由后台 Relay 把已持久化事件投递到 Kafka 等系统；投递失败重试、死信。 | ⚠️ 具备 Relay 读取/投递/重试能力；但 `sta_event_outbox` 的生产方（INSERT）不在本仓库，需上游或外部写入 |

Outbox 模式解决的是「**数据库提交成功之后，如何可靠地把消息发出去**」，它不能让 MySQL 和 Kafka 自动变成一个分布式事务。同理，一个独立 Audit Service 里的 Outbox，也不能让「上游业务库的事务」和「审计库的写入」变成同一个事务。

## 二、当前架构的真实事务边界

垣衡的两个服务通过 HTTP 接收上游请求，各自连接同一个 MySQL 实例上的 `sta_*` 表，**上游应用禁止直接写 `sta_*`**。因此一次「业务变更 + 审计」的真实链路是：

```text
上游业务服务
  ├─ 本地事务：修改业务数据 → COMMIT          ← 业务已落库
  └─ HTTP POST /internal/v1/audit/events       ← 网络调用，可能失败
        └─ 审计服务本地事务：写 sta_audit_event + 写 sta_event_outbox → COMMIT
后台 Relay
  └─ 读 sta_event_outbox → 投递 Kafka（可选）→ 消费者按 event_id 幂等
```

这里有两个独立事务、一次跨网络调用。**若业务数据已提交、进程在 HTTP 调用审计服务之前崩溃，则业务数据存在而审计事件缺失**。这是客观存在的不一致窗口，不能把它描述成「业务数据与审计事件原子一致」。

审计服务**内部**的实现现状也需要如实说明（核对于 `audit-service/src/ingest.rs`）：`ingest()` 按顺序执行三条独立语句——写 `sta_audit_event` → 可选写 ES → 写消费幂等标记 `sta_event_consume`，**并没有用显式数据库事务把三条包起来**。而 `sta_event_outbox` 在本仓库中只有 `SELECT` 与状态 `UPDATE`（`relay.rs`），**没有 INSERT 代码**：Outbox 的生产方不在本仓库内，表结构只是随迁移脚本提供。

因此更准确的表述是：本仓库提供「审计事件的幂等落库 + 可选 ES 副本 + Outbox relay 的读取投递能力」，不提供「审计事件与业务数据同事务」，也不应把「服务内有 outbox 表」理解为「服务内已完成 outbox 原子写入」。

## 三、方案 A（推荐）：业务服务本地 Outbox

要真正保证业务数据与事件的原子性，事件必须在**业务服务自己的本地事务**中写入，与业务数据同提交、同回滚：

```sql
START TRANSACTION;
UPDATE recruitment_candidate SET status = 'interviewed' WHERE id = 1001;
INSERT INTO event_outbox
  (event_id, event_type, aggregate_id, payload, status)
VALUES
  (UUID(), 'candidate.interviewed.v1', '1001',
   '{"candidate_id":1001}', 'PENDING');
COMMIT;
```

要点：

- **同一个 Connection / 同一个事务管理器**：事件写入必须使用执行业务写入的那条数据库连接，否则仍是两个事务。
- **稳定 event_id**：用「聚合类型 + 聚合 ID + 事件类型」派生，配合唯一键实现幂等；同一动作重试不产生重复事件。
- **Relay 独立投递**：事务提交后由 Relay 读 outbox → 投递到 Audit Service 的 `/internal/v1/audit/events` 或 Kafka；消费端按 event_id 幂等。
- **每个业务库各有 outbox 表**：不同业务库之间无法用单库本地事务原子，跨库需要各自的 outbox 与多库 Relay。
- **审计服务定位为接收方**：负责校验、持久化、查询与告警，不参与业务事务。

垣衡如何配合方案 A：上游把自己的 outbox 事件通过 `POST /internal/v1/audit/events` 投递即可；Envelope 的 `id` 字段直接用业务侧稳定 event_id，审计侧按 id 幂等落库，Relay 按 id 分发。垣衡不需要知道业务表结构。

## 四、方案 B：保留独立 Audit Service + 补偿

若坚持「业务服务直接 HTTP 调 Audit Service」（当前默认形态），就**必须承认不一致窗口存在**，并用以下机制降低风险——它们不能替代方案 A 的本地事务原子性：

1. **重试 + 退避**：HTTP 失败按指数退避重试，避免瞬时抖动丢事件。
2. **幂等键**：投递携带稳定 event_id，审计侧按 `sta_audit_event` 唯一键去重。
3. **失败补偿**：重试耗尽后写本地补偿表/日志，人工或定时任务补投。
4. **定期对账**：周期性比对业务侧关键动作与审计侧事件，发现缺口补录并告警。
5. **可观测性**：记录投递成功率、延迟、补偿队列长度，作为 SLO 指标。

## 五、结论 / 声明更正

- ✅ 垣衡具备：审计事件的**幂等落库**、可选 ES 副本、Outbox relay 的**读取与投递**能力。
- ⚠️ 垣衡未闭环：`ingest()` 三条语句无显式本地事务；`sta_event_outbox` 的 INSERT 不在本仓库，Outbox 生产方由上游/外部实现。
- ❌ 垣衡不具备：**上游业务数据与审计事件的跨服务事务原子提交**。
- 需要强原子性时采用**方案 A**；当前默认形态属于**方案 B**，需配套补偿与对账。
- 任何对外描述（README、方案文档、答辩材料）都应使用上述精确措辞，不得简化为「业务数据与审计事件同事务原子提交」。

---

## English Summary

The Outbox pattern guarantees reliable delivery **after** a database commit; it does not turn MySQL + Kafka into one distributed transaction.

- Inside audit-service, `ingest()` runs three separate statements (write `sta_audit_event` → optional ES → write `sta_event_consume` marker) with **no explicit local transaction**. `sta_event_outbox` is only `SELECT`/`UPDATE`d here (`relay.rs`) — there is **no INSERT**; the outbox producer lives outside this repository.
- YuanHeng does **not** provide atomicity between an upstream business service's data and the audit event: they are separated by a business `COMMIT` plus an HTTP call to `POST /internal/v1/audit/events`. A crash in between leaves business data without an audit event.
- **Plan A (recommended)**: the business service writes its own outbox row inside the same local transaction as the business change, then a relay publishes by stable `event_id`. This is the only way to get true atomicity.
- **Plan B (current default)**: keep the independent Audit Service and accept a short inconsistency window; mitigate with retries, idempotency keys, compensation, reconciliation, and monitoring. These reduce risk but do not replace Plan A.
- Do not describe the current design as "business data and audit events are atomically committed in one transaction".
