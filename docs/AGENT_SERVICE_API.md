# Agent Service API（SRS V1.0 §11.1 / V1.1 闭环修复）

Agent 服务独立部署于 `:18093`，全部 `/internal/*` 端点要求 `X-Internal-Token` 头（与 tenant/logging 共用 `INTERNAL_SERVICE_TOKEN`）。浏览器不直连，经 Java 网关转发。

## 端点清单

| 方法 | 路径 | 用途 | SRS |
| --- | --- | --- | --- |
| GET | `/health` `/ready` | 健康检查（无认证） | — |
| POST | `/internal/agent/tasks` | 创建 Agent 任务 | §11.1 |
| GET | `/internal/agent/tasks/{id}` | 查询任务状态 | §11.1 |
| POST | `/internal/agent/tasks/{id}/cancel` | 取消任务 | §11.1 |
| GET | `/internal/agent/findings` | 查询分析发现 | §11.1 |
| POST | `/internal/policies/evaluate` | 策略评估（仲裁） | FR-POL-001~004 |
| POST | `/internal/policies/approvals` | 提交 L3+ 审批并复评 | FR-SEC-004 |
| POST | `/internal/actions/{id}/execute` | 执行已批准动作 | FR-POL-005 |
| GET | `/internal/actions/{id}` | 查询执行结果 | §11.1 |
| POST | `/internal/actions/{id}/rollback` | 请求回滚 | FR-POL-006 |

路径参数 `{id}` 在动作相关端点既接受 `taskId` 也接受执行后返回的 `actionId`。

## 请求/响应示例

### 创建任务
```json
POST /internal/agent/tasks
{ "agentType": "log_analyzer", "tenantId": 1, "idempotencyKey": "job-20261217-001",
  "findingType": "abnormal_error_rate", "summary": "错误率升高", "evidenceRefs": ["trace_abc"] }
```
响应 `data`: `{ "taskId": "task_...", "agentType": "log_analyzer", "state": "QUEUED", "attempts": 0, "tenantId": 1 }`

V1.1 起 `findingType` / `summary` / `evidenceRefs` 不再被丢弃，会作为初始决策快照落库，`GET /findings` 立即可见。

### 策略评估
```json
POST /internal/policies/evaluate
{ "taskId": "task_...", "agentId": "agent_sec", "requestedTool": "suspend_tenant",
  "targetTenant": 1, "actionType": "suspend_tenant", "riskLevel": "L3",
  "evidenceRefs": ["evt_1"], "summary": "跨租户访问", "approved": false,
  "expiresAt": "1893456000", "findingType": "cross_tenant_access" }
```
响应 `data`: `{ "taskId": "...", "verdict": "REQUIRE_APPROVAL", "riskLevel": "L3",
  "requiresApproval": true, "reason": "L3 动作需人工审批" }`

`verdict` 三态：`ALLOW` / `REQUIRE_APPROVAL` / `DENY`。

默认 `ModelAdapter` 为离线桩（`confident=false`），因此**任何自动执行请求在接入真实模型前都会被 DENY**（FR-AGL-006，不伪造结论）。接入真实模型需实现 `agent_runtime::ModelAdapter` trait，并通过 `AppState::with_model()` 替换；生产默认不提供便捷入口，接入必须经代码审查。

### 审批（V1.1 核心修复）
```json
POST /internal/policies/approvals
{ "taskId": "task_...", "approver": "hr_admin", "approved": true, "reason": "证据充分" }
```
响应 `data`: `{ "taskId": "...", "approver": "hr_admin", "approved": true,
  "verdict": "ALLOW", "requiresApproval": false, "reason": "允许" }`

V1.0 只把审批写进内存 HashMap，执行端点根本不读，L3 动作实际上**永远无法放行**。V1.1 的行为：

1. 校验 `taskId` 存在已评估决策与评估上下文；
2. 只有 `REQUIRE_APPROVAL` 状态可审批，`ALLOW` / `DENY` 返回 409；
3. 审批记录落 `sta_policy_approval`；
4. 审批通过后用**同一份评估上下文快照**重新调用 `policy_engine::evaluate`；
5. 复评结果写回 verdict。复评仍走全部确定性门禁（L4 黑名单、版本、租户、降级风险），不是手工改成 Allow。

### 执行与动作状态
```json
POST /internal/actions/{taskId}/execute
```
响应 `data`:
```json
{ "actionId": "act_...", "taskId": "task_...", "state": "ACCEPTED",
  "verdict": "ALLOW", "riskLevel": "L3", "approver": "hr_admin",
  "verificationResult": "PENDING", "rollbackStatus": "NONE", "duplicate": false }
```

- 仅 `ALLOW` 可执行；`DENY` → 403，`REQUIRE_APPROVAL`（未审批）→ 403；
- 任务已取消 → 409；重复执行同一任务返回同一 `actionId`，`duplicate=true`；
- 动作状态机：`ACCEPTED → SUCCEEDED / FAILED / ROLLED_BACK`，`SUCCEEDED → ROLLED_BACK`，终态不可回退；
- `GET /internal/actions/{actionId}` 返回真实状态，不再是硬编码 `PENDING`；
- `POST /internal/actions/{actionId}/rollback` 推进状态机，重复回滚幂等。

**HTTP 状态约定**：`200` 成功，`400` 参数/状态不合法，`401` 内部 token 失败，`403` 策略拒绝，`404` 对象不存在，`409` 状态冲突。

## 风险等级与自动化权限（SRS §7）

| 等级 | 示例 | 默认处理 |
| --- | --- | --- |
| L0 | 查询监控/检索日志/生成报告 | 可自动执行* |
| L1 | 调整非关键后台任务优先级 | 规则授权后执行* |
| L2 | 临时调整限流阈值/降并发 | 限定范围+有效期+回滚后执行 |
| L3 | 暂停租户/封禁账号/改权限 | 人工审批 |
| L4 | 删数据/改审计策略/密钥操作 | Agent 禁止自主执行 |

\* 前提：决策 `confident=true`（有真实证据/模型结论）。离线桩下均为 DENY。

## 安全约束

- 工具白名单：每个 Agent 仅可调用注册时授权的工具（最小权限）；
- **工具/动作一致性（V1.1）**：`requestedTool` 必须与 `actionType` 一致，防止用只读工具授权提交高危动作；
- 租户隔离：非平台作用域 Agent 不得跨租户；策略引擎独立校验；
- 风险降级防御：声明 riskLevel 低于动作实际风险一律 DENY；
- 策略版本：决策 policyVersion 必须匹配当前版本；
- 幂等：任务与动作均有 idempotencyKey，重复请求被拒；
- 执行门禁：执行器只接受 `Verdict::Allow`，未评估/未审批动作拒绝。

## 存储后端

| 环境变量 | 取值 | 行为 |
| --- | --- | --- |
| `INTERNAL_SERVICE_TOKEN` | 必填 | 内部服务间认证 |
| `AGENT_SERVICE_ADDR` | 默认 `0.0.0.0:18093` | 监听地址 |
| `AGENT_STORE_DSN` | 空 | `InMemoryStore`，重启丢失闭环状态（仅开发/演示） |
| `AGENT_STORE_DSN` | `mysql://...` | `MySqlStore`，写 V12/V14 `sta_*` 表 |

MySQL 实现使用 sqlx **运行期查询**（无 `query!` 宏），不需要编译期活库。写入表：

- V12：`sta_agent_task`、`sta_agent_decision`、`sta_policy_approval`、`sta_agent_action_log`
- V14：`sta_agent_eval_context`（评估上下文 + verdict + 决策 JSON 快照，支撑审批复评与重启恢复）、`sta_agent_action_meta`（动作运行期元数据，避开 V12 append-only 触发器）

敏感明文不落库：`evidenceRefs` 只存 ID，`decision_json` 只存结构化结论。

## 验证

`cargo test --workspace --offline`：254 测试全过 / 0 失败。
其中 `crates/agent-service/tests/closed_loop_v11.rs` 为 HTTP 级端到端集成测试，覆盖 L3 未审批拒绝 → 审批放行 → 幂等执行 → 状态查询 → 回滚，以及工具错配、L4、取消任务、缺失 token 等负面路径。
