# Agent Service API（SRS V1.0 §11.1）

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
| POST | `/internal/policies/approvals` | 提交 L3+ 审批 | FR-SEC-004 |
| POST | `/internal/actions/{id}/execute` | 执行已批准动作 | FR-POL-005 |
| GET | `/internal/actions/{id}` | 查询执行结果 | §11.1 |
| POST | `/internal/actions/{id}/rollback` | 请求回滚 | FR-POL-006 |

## 请求/响应示例

### 创建任务
```json
POST /internal/agent/tasks
{ "agentType": "log_analyzer", "tenantId": 1, "idempotencyKey": "job-20261217-001",
  "findingType": "abnormal_error_rate", "summary": "错误率升高", "evidenceRefs": ["trace_abc"] }
```
响应 `data`: `{ "taskId": "task_...", "agentType": "log_analyzer", "state": "QUEUED", "attempts": 0, "tenantId": 1 }`

### 策略评估
```json
POST /internal/policies/evaluate
{ "taskId": "task_...", "agentId": "agent_sec", "requestedTool": "suspend_tenant",
  "targetTenant": 1, "actionType": "suspend_tenant", "riskLevel": "L3",
  "evidenceRefs": ["evt_1"], "summary": "跨租户访问", "approved": false,
  "expiresAt": "1893456000" }
```
响应 `data`: `{ "taskId": "...", "verdict": "REQUIRE_APPROVAL", "riskLevel": "L3",
  "requiresApproval": true, "reason": "L3 动作需人工审批" }`

`verdict` 三态：`ALLOW` / `REQUIRE_APPROVAL` / `DENY`。
默认 `ModelAdapter` 为离线桩（`confident=false`），因此**任何自动执行请求在接入真实模型前都会被 DENY**（FR-AGL-006，不伪造结论）。接入真实模型需实现 `agent_runtime::ModelAdapter` trait 并替换 `AppState.model`。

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

- 工具白名单：每个 Agent 仅可调用注册时授权的工具（最小权限）。
- 租户隔离：非平台作用域 Agent 不得跨租户；策略引擎独立校验。
- 风险降级防御：声明 riskLevel 低于动作实际风险一律 DENY。
- 策略版本：决策 policyVersion 必须匹配当前版本。
- 幂等：任务与动作均有 idempotencyKey，重复请求被拒。
- 执行门禁：执行器只接受 `Verdict::Allow`，未评估/未审批动作拒绝。
