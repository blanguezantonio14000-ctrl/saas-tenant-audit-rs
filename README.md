# 垣衡（YuanHeng）· Rust 多租户与审计双服务

> 从招聘平台基础设施层剥离的通用 SaaS 组件。**垣**指租户边界，**衡**指权限制衡与审计留痕。
>
> GitHub 仓库名保持 `saas-tenant-audit-rs`；备选中文名为「多租户审计基座」。英文说明见 [`README.en.md`](README.en.md)。

两个 Rust 服务，一套共享契约库。不含业务代码、不含前端界面、不绑定任何身份认证厂商。上游应用通过 HTTP 集成，**不直接读写** `sta_*` 表。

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

### 1.3 tenant-audit-common：共享契约库

统一响应包 `ApiEnvelope`（code / message / data / timestamp / requestId / traceId）、错误码注册表、租户上下文 `TenantContext`、事件 Envelope、请求链 ID、Nonce 防重放、跨租户归属校验工具。两个服务共用同一套类型，**避免两端实现漂移**。

---

## 二、架构与数据归属

```mermaid
flowchart LR
  C[受信任客户端 / 网关] -->|X-Internal-Token + 签名头| T[tenant-service :8081]
  C -->|X-Internal-Token + 签名头| A[audit-service :8082]
  T --> M[(MySQL<br/>sta_* 表)]
  A --> M
  A -.可选.-> E[(Elasticsearch<br/>可重建副本)]
  A -.可选 kafka feature.-> K[(Kafka Outbox 中转)]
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
- MySQL：`127.0.0.1:3307`

`db/migrations/*.sql` 会在 MySQL 首次初始化时自动执行。生产环境请使用自己的迁移工具管理。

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
- 导出任务表已存在，但对象存储文件生成 Worker 未包含。
- Kafka relay / consumer 源码就绪，需 `--features kafka` 启用，默认关闭。
- Compose 的 SQL 初始化只在 MySQL 数据卷为空时执行。
- 服务间 nonce 去重是进程内实现，多实例部署时如需全局去重请替换为共享存储。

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

## 十一、许可证

MIT，见 `LICENSE`。英文版文档见 `README.en.md`。
