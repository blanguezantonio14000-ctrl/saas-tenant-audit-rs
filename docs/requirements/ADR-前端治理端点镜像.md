# ADR：治理端点 /api/v1 镜像 —— 配套前端控制台

| 项目 | 内容 |
| --- | --- |
| 编号 | ADR-WEB-001 |
| 状态 | 已接受（Accepted） |
| 日期 | 2026-12-16 |
| 决策者 | 店长 + 毛毛 |
| 关联 | saas-tenant-audit-web 治理与合规域（M08） |

## 1. 背景

独立前端项目 `saas-tenant-audit-web` 只经网关访问 `/api/v1`，浏览器不持有内部服务令牌（既有安全基线）。但后端新增的治理能力存在两类端点分布：

- audit-service：留存/告警/脱敏/投递共 20 个端点只在 `/internal/v1`。
- tenant-service：策略可达性、权限生效 SLA（ACK/报告）共 3 个端点只在 internal/service router。

前端若直连这些路径会被网关拦截或 404，形成"后端有能力、前端调不通"的断层。

## 2. 决策

给这 23 个治理端点补 `/api/v1` 镜像路由：

- **共用同一 handler**：镜像与 internal 路由指向同一个函数，零行为差异。
- **共用同一鉴权中间件**：都在 `protected` router 内，走 `internal_auth`（由网关注入 `X-Internal-Token`）。
- **安全基线不变**：浏览器仍只见 `/api/v1`，令牌由网关注入，前端项目不引入任何 internal 调用。

## 3. 否决方案

| 方案 | 否决原因 |
| --- | --- |
| 前端直连 `/internal/v1` | 破坏令牌不落浏览器的安全基线 |
| 网关按路径做 internal→api 重写 | 后端路由不自洽，排障困难 |
| 复制一份 handler 实现 | 双份逻辑必然漂移 |

## 4. 验证

- 脚本比对：前端 28 个治理端点与两服务 router 100% 匹配（先发现 3 个真实缺失，补齐后全绿）。
- 后端 workspace 153 单测全绿；前端 typecheck 0 错误、12 单测通过、build 成功。
