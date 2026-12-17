# 垣衡（YuanHeng）· Rust 多租户安全治理与智能运维平台

> 从招聘平台基础设施层剥离的通用 SaaS 组件。**垣**指租户边界，**衡**指权限制衡与审计留痕。
>
> GitHub 仓库名保持 `saas-tenant-audit-rs`；备选中文名为「多租户审计基座」。英文说明见 [`README.en.md`](README.en.md)。

三个 Rust 服务（tenant / audit / agent），一套共享契约库。不含业务代码、不含前端界面、不绑定任何身份认证厂商。上游应用通过 HTTP 集成，**不直接读写** `sta_*` 表。

---

## 一、这套东西到底能干什么

一句话：**给任何多租户 SaaS 补上「谁能看什么」和「谁做了什么」这两块底座**。前者是 tenant-service，后者是 audit-service。

### 1.1 tenant-service：租户与权限底座（默认 :8081）

| 能力 | 具体接口 / 实现 | 解决的实际问题 |
| --- | --- | --- |
| 租户生命周期 | 创建、查询、暂停、激活 tenants | SaaS 租户上下线、停用后一键阻断访问 |
| 成员与部门 | members / departments 增删改查 | 组织树、人员归属，跨租户成员自动隔离 |
| 角色与权限 | roles CRUD、角色-权限绑定、成员-角色绑定、权限矩阵导出 | RBAC 全套，权限码必须在字典表内，未知码直接拒绝 |
| 授权上下文 | `POST /internal/v1/authorization/tenant-context` | 由服务端依据成员关系构造上下文，Handler 不接受客户端自报身份 |
| 权限判定 | `GET /internal/v1/authorization/check`、`GET /permissions/me` | 上游业务只问「这个用户能不能做这件事」 |
| 缓存失效广播 | `GET /internal/v1/authorization/revision` + 全局 revision 表 | 权限变更后，各业务节点轮询 revision 主动清本地缓存 |
| **ABAC 策略条件** | 五要素策略（effect/action/resource/principal/condition）+ 主体/资源标签，显式 Deny 优先 | 对标 AWS ABAC / 阿里云 RAM / 腾讯云 CAM，在 RBAC 之上叠加属性条件与显式拒绝 |
| **权限边界 + 治理分析** | 权限上限（交集语义）+ 过度授权静态分析（7 类 finding） | 对标 AWS Permission Boundary / SCP / Access Analyzer，边界只限制不授予，治理出候选风险清单 |
| **组织层级治理** | OU 树（邻接表+物化路径+环检测）+ 账号工厂（幂等）+ 委派管理员（scope 子树） | 对标 AWS Organizations+OU / 阿里云资源目录 / 腾讯云 Landing Zone 的数据模型与治理语义 |

**关键约束**：系统内置角色（`is_system=1`）禁止删除和改权限，避免产生「没有管理员的孤儿租户」；跨租户资源一律返回 404，不泄露他租户资源是否存在。

### 1.2 audit-service：审计与留痕底座（默认 :8082）

| 能力 | 具体接口 / 实现 | 解决的实际问题 |
| --- | --- | --- |
| CloudEvents 风格事件接入 | `POST /internal/v1/audit/events` | 任何业务事件按统一 Envelope 上报 |
| MySQL 权威存储 | `sta_audit_event` 为权威源 | 审计数据先落库，不依赖外部组件 |
| Elasticsearch 可选副本 | 字段白名单生成受控 DSL | 需要检索时加速，ES 挂了不影响写入 |
| Outbox + Kafka 中转 | `sta_event_outbox` + `--features kafka` | 事件可靠投递；失败重试、不可恢复进死信 |
| 严格查询校验 | 分页 1–200、时间跨度 ≤ 90 天、字段白名单 + 正则 | 防止拉取全表、防止 DSL 注入 |
| 操作日志 / 安全日志 | `/operation/logs`、`/security/logs` | 运维排障与安全事件分开查 |
| 导出任务 | `POST /audit/exports`、`GET /audit/exports/{id}` | 审计结果导出可追踪（文件生成 Worker 需自行实现） |
| 安全告警 | `/audit/alerts`、告警处理接口 | 异常行为聚合成告警并流转 |
| **防篡改 / WORM** | SHA-256 哈希链 + RSA-PSS 签名摘要 + MySQL 只读触发器 | 对标 AWS 日志完整性验证，篡改可检出、摘要可离线验签、DB 层拒绝改删 |
| **留存分层 / 归档** | 可配置留存策略（90天/2年/12年）+ 冷热分层 + 归档清单外投 | 对标 Azure 分析2年+长期12年、等保≥180天；不物理删审计行，产出幂等清单交部署层外投 |
| **告警工程 + SIEM 出口** | 静态/动态阈值规则 + 多通道通知 payload + SIEM 标准化清单 | 对标腾讯云 CLS/Sentinel/EventBridge，4 类白名单事件接规则评估与标准化出口（外投由部署层承接） |
| **写入前脱敏 + 审计防护** | 字段路径规则（掩码/删除/哈希/部分保留）+ StopLogging 类 CRITICAL 防护 | 从 README"靠自觉"升级为代码强制：ingest/告警 detail 写入前脱敏，审计配置停用/删除触发不可降级告警 |
| **权限生效 SLA + 可达性 + 多目的地** | revision ACK 延迟分位数/达标率 + 不可达策略分析 + 多目的地 fan-out | 对标大厂 SLA 明示/策略治理/多通道投递，把隐性 revision 变成可观测指标 |

### 1.3 tenant-audit-common：共享契约库

统一响应包 `ApiEnvelope`（code / message / data / timestamp / requestId / traceId）、错误码注册表、租户上下文 `TenantContext`、事件 Envelope、请求链 ID、Nonce 防重放、跨租户归属校验工具。两个服务共用同一套类型，**避免两端实现漂移**。

### 1.4 V1.0 新增：Agent 智能调度层 + 确定性安全执行层

在上述租户/审计底座之上，V1.0 增加两大层，**核心理念：AI 负责分析建议，确定性程序负责安全执行**。

| 层 | crate | 能力 |
| --- | --- | --- |
| 可观测性 | `telemetry-collector` | 敏感值剥离、Trace/Tenant 关联、有界缓冲与丢弃指标（后端不可用时降级不阻塞业务） |
| 确定性执行 | `traffic-engine` | TokenBucket / GCRA 限流、并发闸门、有界队列、Redis 不可用保守降级、策略版本回滚 |
| 确定性执行 | `resource-guard` | 内存/连接池/模型/后台分别预算、任务超时与取消、有界优先队列、高负载保护核心请求 |
| 确定性执行 | `data-security` | 租户上下文绑定校验、默认拒绝权限、导出风险分级、密钥句柄（不落盘） |
| 确定性执行 | `policy-engine` | L0–L4 风险分级、统一仲裁、工具白名单、跨租户校验、审批要求、回滚计划。安全拒绝优先于性能建议 |
| Agent Runtime | `agent-runtime` | 任务状态机、工具注册与最小权限、幂等键、超时/重试/退避、可插拔 `ModelAdapter`（默认离线桩，不伪造结论） |
| 三个 Agent | `agent-scheduler` / `agent-log-analyzer` / `agent-security` | 容量分析、日志证据分析、安全风险发现的纯函数引擎 |
| 自动闭环 | `task-executor` | 只执行通过策略仲裁的结构化动作，幂等/验证/回滚全记录 |
| 服务 | `agent-service` | 独立进程（:18093），SRS §11.1 九个内部 API，`X-Internal-Token` 认证 |

**安全铁律**：确定性路径（限流/鉴权/隔离）不调用 LLM；Agent 工具白名单最小权限；L3 必须人工审批；L4 即使审批也禁止 Agent 自主执行；任何决策保留证据引用与策略版本。默认离线模型桩返回 `confident=false`，接入真实模型前所有自动执行请求都会被拒绝。

详见 [`docs/AGENT_SERVICE_API.md`](docs/AGENT_SERVICE_API.md)、[`docs/architecture/ADR-2026-12-17-01-...md`](docs/architecture/)、需求跟踪矩阵。

---

## 二、架构与数据归属

![垣衡 V1.0 架构图](docs/diagrams/垣衡_架构图_V1.0.png)

> 图中「流量治理层 / Agent 调度层 / 策略执行层 / 可观测性」已在 V1.0（2026-12-17）全部实现；早期版本的「规划中」状态已更新。高清源图与可编辑 HTML 见 `docs/diagrams/`。

```mermaid
flowchart TB
  C[受信任客户端 / 网关] -->|X-Internal-Token + 签名头| T[tenant-service :8081]
  C -->|X-Internal-Token + 签名头| A[audit-service :8082]
  T --> M[(MySQL<br/>sta_* 表)]
  A --> M
  A -.可选.-> E[(Elasticsearch<br/>可重建副本)]
  A -.可选 kafka feature.-> K[(Kafka Outbox 中转)]

  subgraph AG["V1.0 智能调度层（独立进程）"]
    AGENT[agent-service :18093] --> RT[agent-runtime]
    RT --> S[调度 Agent]
    RT --> L[日志分析 Agent]
    RT --> SEC[安全治理 Agent]
  end
  S --> PE[policy-engine 统一仲裁]
  L --> PE
  SEC --> PE
  PE --> G[traffic / resource / data guard 确定性执行]
  T -.指标/审计证据.-> AGENT
  A -.指标/审计证据.-> AGENT
```

| 数据域 | 权威存储 | 说明 |
| --- | --- | --- |
| 租户 / 成员 / 部门 / RBAC | MySQL `sta_*` 表 | 只有 tenant-service 写入 |
| 审计事件 | MySQL `sta_audit_event` | Elasticsearch 是可重建副本，不是权威源 |
| Outbox | MySQL `sta_event_outbox` | Kafka relay 可选，默认关闭 |
| 授权 revision | MySQL `sta_auth_revision` | 客户端轮询 `/internal/v1/authorization/revision` |

一次请求的流转：网关带 `X-Internal-Token` 进来 → 中间件剥离不可信的 `X-User-Id` / `X-Tenant-Id` → tenant-service 依据服务端身份和成员关系构造 `TenantContext` → Handler 使用强类型上下文 → 跨租户归属由共享中间件统一校验 → 审计侧按白名单校验查询参数。

---

## 三、对比 Java Spring 生态：优势、区别与取舍

这套东西对标的是 Spring Boot + Spring Security + Spring Data JPA / MyBatis 的常见组合。先说清楚立场：**这不是要替代 Spring，而是在「租户隔离与审计」这个具体切面提供更薄、更硬、更省资源的实现**。如果你整套系统已经是 Spring，本仓库可以作为独立侧车服务通过 HTTP 集成。

### 3.1 相比 Spring 的优势

| 维度 | 本仓库（Rust / axum / sqlx） | 常见 Spring 实现 | 实际收益 |
| --- | --- | --- | --- |
| 内存占用 | 单服务常驻通常几十 MB 量级 | JVM 单应用通常数百 MB 起 | 边缘节点、小规格容器里能多实例部署 |
| 冷启动 | 编译为原生二进制，启动到可服务是秒级 | JVM 预热 + Bean 装配，冷启动更慢 | 扩缩容、Serverless 场景更跟手 |
| 类型安全 | `TenantContext` / `ValidatedAuditQuery` 是编译期强类型； Handler 拿不到未校验的原始输入 | Java 里常用 `Map<String,Object>` 或 DTO + 运行时校验 | 少一整类「忘记校验导致越权」的缺陷 |
| 边界一致性 | 跨租户校验放在共享 crate 的中间件层，两个服务强制调用；新增接口天然继承 | 常在 Controller 里逐点埋点，容易漏 | 降低「某个新接口忘了加租户判断」的风险 |
| 查询安全 | 不接受客户端原始 ES DSL，字段白名单 + 正则校验后由服务端生成 DSL | 直接透传查询条件或拼 DSL 的组合不少见 | 堵住 DSL 注入与全表拉取 |
| 失败模式 | `INTERNAL_SERVICE_TOKEN` 缺失直接拒绝启动；平台级查询未配置令牌 fail-closed | 依赖配置默认值或运行期判断的情况更常见 | 配置错误在启动期暴露，不在运行期放行 |
| 依赖体积 | 无 JVM、无 Spring 容器、无注解处理器 | 完整依赖树较大 | 供应链面更小，镜像更薄 |

### 3.2 与 Spring 的差异（需要你接受的部分）

- **生态成熟度**：Spring Security 的 OAuth2 / OIDC / SAML 生态远大于本仓库。本仓库的 `oidc` 模式只做基础对接完整认证仍需你在网关侧完成。
- **开发体验**：Java 生态的 IDE 补全、调试、热部署更成熟；Rust 编译期检查严格，前期上手成本更高。
- **ORM 能力**：本仓库用 sqlx 写显式 SQL，没有 JPA 那种自动生成与变更追踪；换来的是 SQL 可见、无隐式 N+1。
- **动态配置**：Spring Cloud Config / Nacos 那套热更新开箱即用；本仓库配置以环境变量为主，运行期改动需要重启或自行接入配置中心。
- **团队技能栈**：如果你的团队主力是 Java，引入 Rust 服务意味着新的运维与排障技能要求。

### 3.3 什么时候该用 / 不该用

**推荐用**：已有异构系统（Go/Node/Java 混合）、需要统一租户与审计底座；容器资源受限；对越权与审计完整性要求高；希望边界逻辑集中在一处而非散落在各业务仓库。

**不建议用**：单体 Spring 应用且租户模型很简单；需要完整 OAuth2 认证服务器；团队没有 Rust 维护能力；强依赖 Spring 生态的注解式扩展。

---

## 四、创新点（不是堆名词，是具体设计）

1. **跨租户归属校验下沉到共享中间件**，`requested_tenant_id()` 是纯函数，统一解析路径段和 `tenantId` / `tenant_id` 查询参数；身份只认网关注入的 `X-Auth-Login-Id`，经映射表得到 `user_id`。查不到映射或归属不成立一律 403，**不 fail-open**。这样新增接口不会因忘记埋点而越权。

2. **鉴权缓存失效用全局 revision 广播**，任何成员/角色/部门/租户的成功写操作由一层中间件递增 revision，多节点轮询发现变化即清本地缓存。既省掉每次业务请求的跨服务 RTT，又保证权限变更在轮询周期内生效；revision 递增失败只告警不阻断业务，缓存会在 TTL 内自然过期。

3. **审计查询的「受控 DSL」**：客户端只提交白名单字段和受正则/枚举约束的值，ES 查询体完全由服务端 `build_es_dsl()` 生成。同时 `tenantId` 一旦出现就强制按租户过滤，即使请求伪造 `X-Platform-Scope: true` 也无效；平台级查询必须额外持有 `PLATFORM_SCOPE_TOKEN` 并产生审计事件，未配置令牌直接拒绝（fail-closed）。

4. **服务间签名 + Nonce 防重放**：HMAC-SHA256 覆盖 METHOD / PATH / 时间戳 / nonce 的规范化消息，常量时间比较避免时序侧信道；进程内 `NonceGuard` 带 TTL 去重，窗口内重放直接拒绝。三个签名头缺失时走原有 token 校验，齐全时严格执行签名校验。

5. **审计存储分层**：MySQL 是权威源、ES 是可重建副本、Outbox 保证投递、Kafka 是可选中转；投递失败重试，不可恢复消息进死信并告警。默认不开 Kafka，小团队也能只用 MySQL 跑起来。

6. **双模式挂载**：同一批 handler 同时挂在 `/internal/v1`（服务间）和 `/api/v1`（受信任网关），避免为两种调用方维护两套逻辑。

7. **ABAC 条件引擎下沉为纯函数**（ADR-ABAC-001）：在 RBAC 之上叠加五要素策略（effect/action/resource/principal/condition）与主体/资源标签，显式 Deny 优先、隐式拒绝兜底。条件算子对标 AWS IAM（String/Numeric/Bool/IP-CIDR/Date/Null/集合量词），覆盖阿里云 RAM 五要素与腾讯云 CAM condition 语义。引擎是无 IO 纯函数，逐算子单测；不引入 CEL 重依赖，GCP 的任意表达式能力明确不覆盖（取舍见 `docs/requirements/ADR-ABAC-对标授权模型.md`）。既有 RBAC 行为保持兼容：无策略时判定为 NOT_APPLICABLE，由调用方沿用原 RBAC 结论。

8. **审计防篡改三层防护**（ADR-WORM-001）：哈希链（每条 `event_hash = SHA256(canonical ‖ prev_hash)`，篡改一处后续全断）+ RSA-PSS 确定性签名摘要（私钥签名、公钥离线验签，同一区间签名固定便于对账）+ MySQL `BEFORE UPDATE/DELETE` 触发器（直连 DB 也拒绝改删）。引擎纯函数 14 单测。对标 AWS 日志完整性验证；对象存储级不可变（Azure 400 年 / GCP `--locked`）需部署层配置，已在 ADR 明示边界。

9. **权限边界 + 治理分析**（ADR-GOV-001）：权限边界是「上限」不是授权——Allow 命中后仍须落在所有 applicable 边界内（多边界交集，对齐 AWS），超出返回 `BOUNDARY_EXCEEDED`。复用 ABAC 的通配符与主体匹配，零新语义漂移。治理分析是纯函数静态检查，输出 7 类过度授权 finding（裸通配、字典外权限码、无条件下敏感动作、冲突/冗余策略等）与 0-100 评分。对标 AWS Permission Boundary + Access Analyzer；不做运行时行为学习（需长期遥测，超出底座范围）。

10. **组织层级作为新增覆盖层**（ADR-ORG-001）：在 flat 的 tenant 之上加 OU 树（邻接表 + 物化路径，纯函数环检测/祖先/后代/scope 判定）、账号工厂（模板 + 参数幂等展开成子账号）、委派管理员（scope 子树内授权判定）。现有 flat 数据 org_id 为空即顶层账号，行为完全不变，可逐步迁移。对标 AWS Organizations+OU / 阿里云资源目录 / 腾讯云 Landing Zone 的数据模型与治理语义；真实云资源供给、SCP 继承、跨地域复制不在底座范围。

11. **归档与 WORM 共存的逻辑分层**（ADR-RET-001）：WORM 触发器禁止删除审计行，所以留存做的是"分层标记 + 幂等归档清单 + 外投状态机"，不是物理清理——两者不打架。分层规则纯函数（含自实现 SHA-256，标准向量验证），清单 append-only，复用 outbox 的 PENDING→PUBLISHED→DEAD_LETTER 状态机。对标 Azure 2 年+12 年、等保 ≥180 天；对象存储写入与超期读路由交部署层，底座只产出清单。

12. **告警工程化**（ADR-ALERT-001）：4 类白名单事件告警骨架之上补规则引擎——静态阈值（窗口计数）+ 动态阈值（滑动基线 mean + k×stddev，minBaseline 兜底防误报），命中后 severity 提升并产出 SIEM 标准化事件（SHA-256 + append-only 清单）+ 多通道通知 payload（Webhook/Slack/Email）。对标腾讯云 CLS / Sentinel / EventBridge；规则/阈值/SIEM 标准化纯函数，实际外投由部署层 sink 承接（薄核心，与 kafka relay 默认关闭同 philosophy）。

13. **P1 五项能力补齐**（ADR-P1-001）：① 写入前脱敏——字段路径规则（MASK/DELETE/HASH/PARTIAL）在 ingest 与告警 detail 写入前强制应用，原始敏感值不落库（从"README 靠自觉"到"代码强制"）；② 审计自身被审计——StopLogging 类事件映射 `AUDIT_PROTECTION`，固定 CRITICAL 且 DB 触发器禁止降级；③ 权限生效 SLA——revision bump 记时 + 节点 ACK，纯函数算 p50/p95/p99 与达标率，默认 30s 明示；④ 策略可达性——条件矛盾/Deny 全覆盖/通配吞没三类不可达判定；⑤ 多目的地投递——fan-out 每目的地独立 outbox 状态与重试，一地失败不影响其他。三项核心引擎全为纯函数+单测。

### ⚠️ 事务边界声明（必读）

Outbox 保证的是「数据库提交后如何可靠投递」，**不保证跨服务原子性**。垣衡提供的是审计事件的幂等落库、可选 ES 副本与 Outbox relay 的读取投递能力；`ingest()` 的落库、ES、消费标记是三条独立语句，没有显式本地事务包裹，且 `sta_event_outbox` 在本仓库内只有读取/更新、**没有 INSERT**（Outbox 生产方不在本仓库）。**上游业务数据与审计事件之间隔着一次业务 COMMIT 和一次 HTTP 调用**，进程在两者之间崩溃会造成审计事件缺失。

- 需要业务数据与事件**真正原子**：采用方案 A——上游业务服务在自己的本地事务内同时写业务表和自己的 outbox 表，再由 Relay 按稳定 `event_id` 投递到审计服务或 Kafka。
- 当前默认形态属于方案 B——独立审计服务 + HTTP 接入，存在短暂不一致窗口，需配合重试、幂等、补偿与对账。

详见 [`docs/TRANSACTION_BOUNDARY.md`](docs/TRANSACTION_BOUNDARY.md)（含方案 A 的 SQL 示例与方案 B 的补偿清单）。不要把当前设计描述成「业务数据与审计事件同事务原子提交」。

---

## 五、快速启动

```bash
cp .env.example .env
# 把 .env 里所有 change-me 占位符替换成自己的值
make up
make smoke
```

启动后地址：

- 租户服务：`http://127.0.0.1:8081`
- 审计服务：`http://127.0.0.1:8082`
- Agent 服务（V1.0）：`http://127.0.0.1:18093`（需设置 `INTERNAL_SERVICE_TOKEN`）
- MySQL：`127.0.0.1:3307`

`db/migrations/*.sql`（含 V12 Agent 与护栏 12 表）会在 MySQL 首次初始化时自动执行。生产环境请使用自己的迁移工具管理。

启动 Agent 服务：

```bash
INTERNAL_SERVICE_TOKEN='change-me-internal-token' \
cargo run -p agent-service
# 默认离线模型桩：所有自动执行请求会被 DENY（不伪造结论），符合故障隔离设计
```

## 六、本地开发

```bash
cargo fmt --all -- --check
cargo check --workspace
cargo test --workspace

AUTH_MODE=dev DEV_ALLOW_UNAUTHENTICATED=true \
DATABASE_URL='mysql://sta_app:change-me@127.0.0.1:3307/sta_db' \
INTERNAL_SERVICE_TOKEN='change-me-internal-token' \
cargo run -p tenant-service

# 另开终端
DATABASE_URL='mysql://sta_app:change-me@127.0.0.1:3307/sta_db' \
INTERNAL_SERVICE_TOKEN='change-me-internal-token' \
SERVICE_MODE=all \
cargo run -p audit-service
```

环境要求：Rust 1.85+（edition 2024）、MySQL 8+、Docker Compose v2。

## 七、配置说明

| 变量 | 必填 | 用途 |
| --- | --- | --- |
| `DATABASE_URL` | 是 | MySQL 连接串，凭据由环境变量或密钥管理注入 |
| `INTERNAL_SERVICE_TOKEN` | 是 | 服务间认证令牌，缺失直接拒绝启动 |
| `PLATFORM_SCOPE_TOKEN` | 否 | 平台级审计查询的独立令牌，未配置则平台级查询一律拒绝 |
| `AUTH_MODE` | 否 | `dev` / `oidc` / `trusted-header`，生产用 `trusted-header` |
| `DEV_ALLOW_UNAUTHENTICATED` | 否 | 仅本地开发的匿名兜底，生产必须为 false |
| `TENANT_BOUNDARY_ENABLED` | 否 | 是否强制租户归属校验，默认 true |
| `TENANT_SERVICE_ADDR` | 否 | 默认 `0.0.0.0:8081` |
| `AUDIT_SERVICE_ADDR` | 否 | 默认 `0.0.0.0:8082` |
| `ELASTICSEARCH_URL` | 否 | 留空表示审计数据只落 MySQL |
| `ES_INDEX_AUDIT` | 否 | 默认 `sta-audit-v1` |
| `SERVICE_MODE` | 否 | `http` / `relay` / `consumer` / `all` |

完整变量见 `.env.example`。接口清单见 `docs/API.md`，错误码注册表在 `docs/error-codes.yaml`，架构决策见 `docs/ARCHITECTURE.md`。

## 八、安全须知

- `/internal/v1` 严禁暴露到公网。
- `DEV_ALLOW_UNAUTHENTICATED=true` 本身就是不安全配置，只能用于本地开发。
- 生产环境使用 `trusted-header`，且必须部署在会注入身份头的受信任网关之后，并配合网络隔离或 mTLS。
- 审计事件 data 中禁止放明文密钥、证件号、完整凭据等敏感信息。
- 漏洞请通过 GitHub Security Advisories 私下报告。

## 九、已知限制

- 仓库内没有 mTLS 实现，也没有完整 OIDC 认证服务器。
- 不含登录界面与身份认证服务。
- 导出任务表已存在，但对象存储文件生成 Worker 未包含；V9 归档清单同样只产出 PENDING 清单，实际对象存储写入由部署层 worker 承接。
- Kafka relay / consumer 源码就绪，需 `--features kafka` 启用，默认关闭。
- Compose 的 SQL 初始化只在 MySQL 数据卷为空时执行。已有数据的库需手动执行 V5（ABAC）/ V6（WORM）/ V7（权限边界）/ V8（组织层级）/ V9（留存归档）迁移。
- 归档不物理删除审计行（WORM 约束），在线库随时间增长；实际冷热分离依赖部署层对象存储 + 超期查询路由。
- 服务间 nonce 去重是进程内实现，多实例部署时如需全局去重请替换为共享存储。
- 对象存储级 WORM（Azure 不可变 Blob / GCP `--locked`）需部署层配置 retention/legalHold；本仓库只提供哈希链、签名摘要与数据库只读触发器（见 ADR-WORM-001）。
- 完整性摘要签名需注入 `AUDIT_SIGNING_KEY_PEM` / `AUDIT_PUBLIC_KEY_PEM`（PEM 格式 RSA 密钥，禁止用仓库内 `tests/fixtures` 的测试密钥）。私钥丢失后无法再生成新摘要，但历史摘要仍可用公钥离线验证。

---

## 十、欢迎一起把它改得更贴合你的业务 🐾

这个仓库是**从真实业务里剥离出来的底座**，不是玩具项目。它的边界刻意收得很紧：只做租户、权限、审计，不碰具体业务。但真实业务的需求千差万别，所以**非常欢迎你带着具体业务场景来提修改需求**。

我们特别希望收到这几类反馈：

- **租户模型不匹配**：你需要组织树 + 项目组 + 外部协作者等多层结构？现在的 tenants / members / departments 三层不够用？
- **权限模型要扩展**：需要 ABAC、数据行级权限、字段级权限，或者和现有权限系统对接？
- **审计合规要求**：等保、GDPR、行业监管要求的字段、留存周期、导出格式、脱敏规则？
- **集成方式**：上游不是 HTTP 调用，而是想直接嵌为 SDK？需要和某个网关 / 认证厂商对接？
- **性能与部署**：多实例下的 nonce 去重、跨地域部署、审计冷热分层、更长的查询跨度？
- **你踩到的坑**：任何让你觉得「这里设计得不合理」的地方，都值得开一个 Issue。

**参与方式**：

1. 提 Issue：写清楚你的业务场景、当前行为、期望行为，最好带一个最小复现。功能需求请标注 `enhancement`，安全问题请用 Security Advisories 私下报告。
2. 提 PR：Fork → 建分支 → 改动 + 单测 → `cargo fmt --all` 与 `cargo test --workspace` 通过 → 发起 Pull Request。改动较大时建议先开 Issue 讨论设计再动手，避免白做。
3. 讨论设计取舍：架构层面的分歧（比如「为什么不放开原始 ES DSL」）欢迎直接开 Discussion，把理由讲透比合代码更有价值。

贡献前请先读 `SECURITY.md`：不要把真实凭据、生产数据、内部网络信息写进 Issue、PR 或示例配置。

## 十点五、更新日志（2026-12-16 ~ 12-17）

![垣衡 V1.0 今日迭代](docs/diagrams/垣衡_今日迭代宣传图_V1.0.png)

### 2026-12-17 · V1.1 受控闭环补齐（同日二次迭代）
业务对齐审计发现 V1.0 有三处「接口存在、行为不成立」：审批写了但执行不读、动作查询与回滚是硬编码占位、V12 表零写入方。V1.1 补齐：

- **审批真实放行**：`AppState::reevaluate()` 用持久化的评估上下文重跑策略引擎，L3 审批后 verdict 真正变为 `ALLOW`；不是手工改状态，L4 / 版本 / 租户 / 降级风险门禁全部保留。
- **动作状态机**：`GET /actions/{id}` 与 `POST /actions/{id}/rollback` 改为真实状态，终态不可回退、重复执行幂等；已取消任务禁止执行。
- **工具/动作一致性**：新增门禁，防止用只读工具授权提交高危动作。
- **持久化**：新增 `agent-store` crate（`InMemoryStore` + `MySqlStore`），V12 表终于有写入方；新增 V14 `sta_agent_eval_context` / `sta_agent_action_meta`，支撑重启后复评与恢复。
- **模型接入点**：`AppState.model` 改为可插拔的 `Arc<dyn ModelAdapter>`，默认离线桩不伪造结论；真实模型接入必须经过显式代码审查，不能靠环境变量打开自动执行。

配置：设置 `AGENT_STORE_DSN=mysql://...` 启用 MySQL 落库；留空为内存模式（仅开发演示）。详见 [`docs/AGENT_SERVICE_API.md`](docs/AGENT_SERVICE_API.md) 与 [ADR-2026-12-17-02](docs/architecture/ADR-2026-12-17-02-Agent闭环持久化与审批复评.md)。

验证：`cargo test --workspace --offline` **254 测试全过 / 0 失败**（较 V1.0 +15）；本次新增与改动的核心文件已按 rustfmt 格式化，未对仓库存量文件做全局重排；HTTP 级集成测试覆盖 L3 未审批拒绝 → 审批放行 → 幂等执行 → 状态查询 → 回滚全链路。

### 2026-12-17 · V1.0 智能调度与安全治理平台（标签 `v1.0.0`）
基于 `YuanHeng_Enterprise_SRS_V1.0.md` 完成 5 阶段全部建设，从「审计基座」升级为「智能运维平台」：

- **可观测性底座**：`telemetry-collector`（敏感值剥离 / Trace·Tenant 关联 / 有界缓冲与丢弃指标）
- **确定性安全执行**：`traffic-engine`（TokenBucket/GCRA/降级）、`resource-guard`（预算/优先队列/超时）、`data-security`（租户绑定/导出分级/密钥句柄）、`policy-engine`（L0–L4 风险仲裁/审批/回滚）
- **Agent 智能调度**：`agent-runtime`（状态机/工具白名单/幂等/可插拔 `ModelAdapter`）+ 调度/日志分析/安全治理三个纯函数 Agent
- **受控自动化闭环**：`task-executor`（只执行已仲裁动作，幂等/验证/回滚）
- **接入与文档**：`agent-service`（独立进程 :18093，9 个内部 API）、V12 迁移（12 表）、架构 ADR、需求跟踪矩阵、中英文 README、架构图与迭代宣传图

安全铁律：确定性路径不调 LLM；L3 人工审批；L4 禁止 Agent 自主执行；离线模型桩 `confident=false`，接入真实模型前所有自动执行被拒绝。

验证：`cargo test --workspace --offline` **239 测试全过 / 0 失败**，原 153 单测无回归；端到端集成测试覆盖 L0/L3/L4 全流程；负面测试抓到并修复 6 个真实缺陷。

### 2026-12-16 · 企业级审计治理能力补齐（提交 `7a60ca3`）
- G-1~G-6 对标缺口清零：ABAC 显式 Deny、WORM 防篡改、权限边界+治理分析、组织层级、留存归档、告警工程+SIEM
- P1-01~05：写入前脱敏、审计防护（StopLogging 类）、权限生效 SLA、策略可达性、多目的地投递
- 配套前端治理 6 页（独立项目 saas-tenant-audit-web）、V5–V11 迁移；单测从 66 增至 153
- 同日将能力归一化移植到两个 HireMind 本地目录（`sta_`→`hm_`）

---

## 十一、许可证

MIT，见 `LICENSE`。英文版文档见 `README.en.md`。
