# 需求规格说明书（SRS）：垣衡（YuanHeng）· Rust 多租户与审计双服务

| 项目 | 内容 |
| --- | --- |
| 文档编号 | RES-SRS-001 |
| 版本 | v1.0 |
| 编制日期 | 2026-12-16 |
| 依据标准 | GB/T 9385《计算机软件需求规格说明规范》 |
| 需求来源 | `RES-UR-001` 用户需求说明书、`RES-RESEARCH-001` 调研记录 |
| 性质 | **逆向规格说明**：基于 v0.1.0 源码反推，描述「当前实现」与「启用条件」，非未来愿景 |

---

## 1. 引言

### 1.1 编写目的

本文档把垣衡的业务期望转化为形式化、可验证的需求基线，作为设计、开发、测试与验收的契约。读者为后端开发、测试、架构评审与运维。每条需求带唯一 ID、优先级与可验收判据，并与 `RES-RTM-001` 需求跟踪矩阵一一对应。

### 1.2 背景

- 系统名称：垣衡（YuanHeng），仓库 `saas-tenant-audit-rs`，版本 0.1.0，MIT 许可。
- 组成：`tenant-service`（默认 :8081）、`audit-service`（默认 :8082）、`tenant-audit-common`（共享契约库）。
- 关系：从招聘平台剥离的通用 SaaS 底座；上游业务系统通过 HTTP 集成，不直接读写 `sta_*` 表。
- 技术栈：Rust（edition 2024，rust-version 1.85）+ axum 0.8 + tokio 1 + sqlx 0.8 + MySQL 8。

### 1.3 术语定义与缩略语

| 术语 | 定义 |
| --- | --- |
| 租户（Tenant） | SaaS 中的数据与权限隔离单元，对应 `sta_tenant` |
| 成员（Member） | 租户与用户的关联关系，对应 `sta_tenant_member` |
| RBAC | 基于角色的访问控制（Role-Based Access Control） |
| TenantContext | 由服务端构造的强类型授权上下文，含 tenantId / userId / roles / permissions / dataScope |
| Principal | 已验证的请求主体，只由认证中间件创建 |
| Envelope | 遵循 CloudEvents 风格的审计事件结构 |
| 权威源 | MySQL `sta_audit_event`，ES 仅为可重建副本 |
| Outbox | 事务后可靠投递模式；本仓库仅含 Relay（读取/投递），生产方在上游 |
| Fail-closed | 配置缺失或校验失败时拒绝请求，不降级放行 |
| revision | 全局鉴权版本号，写操作递增，客户端轮询以失效本地缓存 |

### 1.4 参考资料

1. `RES-UR-001`《用户需求说明书》v1.0
2. `RES-RESEARCH-001`《调研记录》v1.0
3. GB/T 9385《计算机软件需求规格说明规范》
4. 仓库内：`README.md`、`docs/API.md`、`docs/ARCHITECTURE.md`、`docs/TRANSACTION_BOUNDARY.md`、`docs/error-codes.yaml`
5. 源码：27 个 `.rs` 文件、4 个 SQL 迁移（`db/migrations/V1~V4`）

---

## 2. 总体描述

### 2.1 产品前景

为多租户 SaaS 提供可独立部署的「租户权限底座 + 审计留痕底座」。定位为侧车服务，不与业务系统争抢领域模型。收益：减少重复建设、统一越权防护、降低资源占用。

### 2.2 用户特征

| 用户 | 技术水平 | 使用频度 | 说明 |
| --- | --- | --- | --- |
| 上游服务开发者 | 熟悉 HTTP/JSON | 高频（每次鉴权） | 通过 HTTP 集成，需理解 Envelope 与 ApiEnvelope 契约 |
| 租户管理员 | 普通业务人员 | 中频 | 通过上游界面间接调用，不直接接触本服务 |
| 安全审计员 | 专业 | 低频但关键 | 使用查询、导出、告警接口 |
| 运维/SRE | 熟悉容器 | 持续 | 负责配置注入、进程模式与健康检查 |

### 2.3 运行环境

| 项 | 要求 |
| --- | --- |
| 语言/工具链 | Rust 1.85+（实测本机 1.93.0），edition 2024 |
| 数据库 | MySQL 8+（compose 使用 `mysql:8.4`） |
| 容器 | Docker Compose v2；构建阶段 `rust:1.93-slim`，运行阶段 `debian:trixie-slim` |
| 端口 | tenant-service 8081、audit-service 8082、MySQL 宿主机 3307（均仅绑 127.0.0.1） |
| 可选依赖 | Elasticsearch（副本）、Kafka（需 `--features kafka`，依赖 rdkafka/librdkafka） |
| 迁移 | DDL 唯一入口 Flyway 风格脚本 `db/migrations/V*.sql`，服务启动只做只读校验 |

### 2.4 设计与实现约束

1. **不越权**：身份只来自网关注入头或已验证 JWT；Handler 不得从请求体构造 Principal。
2. **DDL 唯一入口**：Rust 不执行任何建表语句，只校验必需表存在。
3. **共享契约**：跨服务类型必须放 `tenant-audit-common`，避免两端漂移。
4. **fail-closed**：`INTERNAL_SERVICE_TOKEN` 缺失拒绝启动；平台级查询无独立令牌拒绝。
5. **双模式挂载**：同一批 handler 同时挂 `/internal/v1` 与 `/api/v1`（审计服务仅查询侧挂 `/api/v1`）。

### 2.5 假设与依赖

1. 上游网关会剥离客户端伪造的 `X-Auth-Login-Id` 并注入真实身份；网络隔离或 mTLS 由部署层保证。
2. 上游业务系统负责自身认证与本仓库之外的业务数据。
3. 需强原子性的场景采用「业务服务本地 Outbox + Relay 投递」方案 A（见 `TRANSACTION_BOUNDARY.md`）。
4. **已识别限制**：编译验证因本机网络/缓存问题未完成，需在通畅环境重跑（见 RES-RESEARCH-001 R-07）。

---

## 3. 功能需求

> 优先级：Must（必须）/ Should（应）/ Could（可）。「状态」栏指源码实现状态，`启用条件`说明默认是否开启。

### 3.1 租户与组织（FR-TEN）

#### FR-TEN-01 创建租户并初始化所有者 — Must — 已实现/默认启用

- **简要说明**：创建租户时在同一事务内建租户、建 TENANT_OWNER 系统角色、绑定权限字典全量权限、把创建者设为 ACTIVE 成员并绑定该角色。
- **输入**：`POST /internal/v1/tenants`，body `{ tenantCode, tenantName, tenantType?, planCode? }`，Header 携带已验证 Principal。
- **处理**：事务内 4 步写入；`tenantCode` 校验 1–64 字符且仅 `[A-Za-z0-9_-]`；重复编码返回 409 `TENANT_CODE_DUPLICATED`。
- **输出**：`TenantVo`。
- **业务规则**：创建者来自 Principal，不接受请求体指定；系统角色 `is_system=1`，绑定 `sta_permission` 全量权限。
- **验收判据**：源码 `api.rs::create_tenant()` 使用单一 `tx` 并在末尾 `tx.commit()`；重复 tenantCode 返回唯一约束错误码。

#### FR-TEN-02 租户查询与列表 — Must — 已实现/默认启用

- **简要说明**：按 ID 查单个租户，或分页列表（上限 200）。
- **输入**：`GET /internal/v1/tenants`、`GET /internal/v1/tenants/{tenantId}`。
- **输出**：`QueryResult<TenantListItem>` / `TenantVo`，字段 camelCase，列表形状 `{ items, size, limit }`。
- **验收判据**：`api.rs::list_tenants()` 使用 `LIMIT 200`；`get_tenant()` 不存在时返回 404。

#### FR-TEN-03 租户暂停与激活 — Must — 已实现/默认启用

- **简要说明**：把租户状态设为 SUSPENDED / ACTIVE。
- **业务规则**：暂停后 `build_context()` 对该租户返回 403 `TENANT_SUSPENDED`；到期状态返回 403 `TENANT_EXPIRED`。
- **验收判据**：`api.rs::suspend_tenant()` / `activate_tenant()`；`state.rs::build_context()` 状态分支含 SUSPENDED / EXPIRED。

#### FR-TEN-04 成员增删查 — Must — 已实现/默认启用

- **简要说明**：列出、添加、移除租户成员；添加时可绑定角色。
- **业务规则**：角色必须属于同一租户且 ACTIVE，否则 404 `ROLE_NOT_FOUND`；重复成员返回冲突。
- **验收判据**：`api.rs::add_member()` 在同事务内校验 `sta_role.tenant_id = ?`；`remove_member()` 先删 `sta_member_role` 再删成员。

#### FR-TEN-05 部门增删查 — Must — 已实现/默认启用

- **简要说明**：列出、创建部门；子部门的 parent 必须属于同租户。
- **业务规则**：当前 API 无 move 接口，故不形成环；部门编码在租户内唯一。
- **验收判据**：`api.rs::create_department()` 校验 `parent_id` 的 tenant_id；`api.rs:687` 注释登记未来 move 接口的环检测要求。

#### FR-TEN-06 角色 CRUD — Must — 已实现/默认启用

- **简要说明**：列出、创建、更新、删除租户内角色。
- **业务规则**：`is_system=1` 的角色禁止更新与删除（返回 403）；`roleCode` 1–64 字符且仅 `[A-Za-z0-9_-]`；状态仅 ACTIVE / SUSPENDED。
- **验收判据**：`roles.rs::update_role()` / `delete_role()` 读 `is_system` 并拒绝；删除在同事务内先清 `sta_member_role`、`sta_role_permission`。

#### FR-TEN-07 权限码字典校验 — Must — 已实现/默认启用

- **简要说明**：绑定给角色的权限码必须先存在于 `sta_permission` 字典。
- **输入**：`PUT /internal/v1/tenants/{tenantId}/roles/{roleId}/permissions`，body `{ permissionCodes: [] }`。
- **业务规则**：未知权限码返回 400；权限码来自全局字典，非租户内定义。
- **验收判据**：`roles.rs::resolve_permission_ids()` 逐码查字典，缺失即 `ApiError::bad_request`。

#### FR-TEN-08 成员角色绑定 — Must — 已实现/默认启用

- **简要说明**：给指定成员绑定一个本租户 ACTIVE 角色（幂等）。
- **验收判据**：`roles.rs::bind_member_role()` 使用 `INSERT IGNORE INTO sta_member_role`。

#### FR-TEN-09 权限矩阵导出 — Should — 已实现/默认启用

- **简要说明**：一次聚合查询导出成员×权限的 Y/N 矩阵。
- **输入**：`GET .../permissions/matrix?format=csv`（仅支持 `format=csv`）。
- **输出**：`{ tenantId, format, filename, content }`，content 为 CSV 文本。
- **业务规则**：只统计 ACTIVE 成员；每个单元格取该成员所有角色的权限并集。
- **验收判据**：`roles.rs::export_matrix()` 使用 `GROUP_CONCAT` 单条 SQL，避免 N+1。

#### FR-TEN-10 授权上下文构建 — Must — 已实现/默认启用

- **简要说明**：由服务端依据成员关系与数据库角色/权限构造 `TenantContext`。
- **输入**：`POST /internal/v1/authorization/tenant-context`，body `{ tenantId }`。
- **业务规则**：绝不采用请求体或普通头里的 roles / permissions / tenant 声明；租户不存在 404、暂停 403、非成员 403、成员停用 403。
- **dataScope 规则**：含 PLATFORM_ADMIN → PLATFORM；含 TENANT_OWNER/TENANT_ADMIN/AUDITOR → TENANT；含 DEPARTMENT_MANAGER → DEPARTMENT；否则 SELF。
- **验收判据**：`state.rs::build_context()` 从 `sta_tenant`/`sta_tenant_member`/`sta_member_role` 读取；单测 `context.rs::tests` 校验权限精确匹配与跨租户拒绝。

#### FR-TEN-11 权限判定 — Must — 已实现/默认启用

- **简要说明**：`GET /authorization/check?tenantId=&permission=` 返回 `allowed`；`GET /permissions/me` 返回当前上下文。
- **业务规则**：`has_permission()` 精确匹配或拥有 `*`；拒绝时记 info 日志（含 tenantId/userId/permission）。
- **验收判据**：`api.rs::check_permission()`；单测 `context.rs::permission_check_is_exact`。

#### FR-TEN-12 鉴权缓存失效广播 — Must — 已实现/默认启用

- **简要说明**：任何成功写操作后递增全局 revision 并追加一条失效日志；客户端轮询发现变化即清本地缓存。
- **输入**：`GET /internal/v1/authorization/revision`（服务级认证，仅校验 Token + 签名）。
- **业务规则**：revision 只存 `tenant_id=0` 全局行；递增失败只告警、不阻断业务，缓存按 TTL 自然过期；GET 不触发自增。
- **验收判据**：`invalidate.rs::bump_on_write()` 仅对非 GET/HEAD/OPTIONS 且响应成功时调用 `bump()`；`bump()` 在同一事务内 `UPDATE revision + 1` 且 `INSERT sta_auth_invalidate`。

### 3.2 审计与合规（FR-AUD）

#### FR-AUD-01 审计事件接入 — Must — 已实现/默认启用

- **简要说明**：接收 CloudEvents 风格 Envelope。
- **输入**：`POST /internal/v1/audit/events`。
- **校验**：`specversion == "1.0"`；`id` 非空且 ≤ 64；`type`/`source` 非空；`time` 为 RFC3339 UTC。
- **输出**：`{ eventId, outcome, alerted }`，outcome ∈ INDEXED / DUPLICATE / DEFERRED。
- **验收判据**：`envelope.rs::validate()`；单测 `invalid_time_is_rejected`、`envelope_roundtrip_keeps_stable_id`。

#### FR-AUD-02 权威落库与幂等 — Must — 已实现/默认启用

- **简要说明**：MySQL `sta_audit_event` 为权威源，按 `event_id` 唯一键幂等。
- **输出**：`INSERT IGNORE`；重复事件返回 DUPLICATE 不报错。
- **验收判据**：`ingest.rs::ingest()` 使用 `INSERT IGNORE`；`V2__audit_core.sql` 含 `uk_audit_event_id (event_id)`。

#### FR-AUD-03 可选 ES 副本写入 — Should — 已实现/默认关闭

- **简要说明**：配置 `ELASTICSEARCH_URL` 时，以 `_id = event_id` 覆盖写 ES。
- **业务规则**：ES 写入失败返回 DEFERRED 且**不写幂等标记**，允许安全重放；ES 不可达时启动只告警。
- **验收判据**：`ingest.rs` 第 89–113 行；`es.rs::index_event()`；`state.rs` ping 告警分支。
- **启用条件**：需设置 `ELASTICSEARCH_URL`；compose 默认为空。
- **重要限制**：ES 当前**只写不查**，`es.rs::search_audit()` 标注 `#[allow(dead_code)]`，查询主路径走 MySQL。

#### FR-AUD-04 审计查询参数校验 — Must — 已实现/默认启用

- **简要说明**：把不可信查询参数收敛为强类型 `ValidatedAuditQuery`。
- **约束**：`size` 默认 20，范围 1–200；时间跨度 ≤ 90 天；`to > from`；bad token 排除 `* ? " ' \ { } [ ] ( ) | & < > % ; 空白 $ \` #` 及控制字符；eventType 仅 `[A-Za-z0-9._-]`；result 仅大写字母/数字/下划线。
- **验收判据**：单测 `query.rs::tests`（`dsl_injection_characters_are_rejected`、`limits_are_enforced` 等 5 项）。

#### FR-AUD-05 受控 ES DSL 构造 — Must — 已实现/默认关闭（随 ES）

- **简要说明**：ES 查询体只由 `build_es_dsl()` 从已校验字段生成，不接受客户端原始 JSON；只生成 term / prefix / range filter。
- **验收判据**：单测 `es_dsl_always_carries_tenant_filter_for_tenant_scope`。

#### FR-AUD-06 租户过滤不可绕过 + 平台级独立授权 — Must — 已实现/默认启用

- **简要说明**：有 `tenantId` 一律强制按租户过滤；无 `tenantId` 且声明平台级时必须提供 `X-Platform-Scope: true` 与 `X-Platform-Token`（匹配服务端 `PLATFORM_SCOPE_TOKEN`）。
- **业务规则**：平台令牌未配置时平台级查询一律 403（fail-closed）；伪造平台头无法绕过 tenantFilter；平台级查询产生审计事件 `security.platform_audit_query.v1`。
- **验收判据**：单测 `forged_platform_header_cannot_bypass_tenant_filter`、`platform_scope_requires_independent_token`；`api.rs::record_platform_query()`。

#### FR-AUD-07 操作 / 安全 / 资源轨迹日志查询 — Must — 已实现/默认启用

- **简要说明**：`GET /api/v1/operation/logs`（eventType 前缀 `operation.`）、`GET /api/v1/security/logs`（前缀 `security.`）、`GET /api/v1/audit/resources/{type}/{id}`（资源轨迹）、`GET /api/v1/audit/events`、`GET /api/v1/audit/events/{eventId}`。
- **验收判据**：`api.rs::operation_logs()` / `security_logs()` 向 `run_query()` 传 type_prefix；`SELECT_COLS` 与 `row_to_json()` 字段一致。

#### FR-AUD-08 导出任务 — Should — 部分实现/默认启用

- **简要说明**：`POST /api/v1/audit/exports` 创建 PENDING 任务并写审计留痕；`GET /api/v1/audit/exports/{id}` 查状态、objectKey、sha256。
- **业务规则**：时间范围校验与查询共用 90 天上限；导出动作本身产生 `audit.export.requested.v1` 事件。
- **验收判据**：`api.rs::create_export()` / `get_export()`；表 `sta_audit_export`。
- **明确缺口**：**无文件生成 Worker**，`from`/`to` 当前不参与导出过滤（源码注释 `api.rs:42`）。

#### FR-AUD-09 消费幂等标记 — Must — 已实现/默认启用

- **简要说明**：按 `consumer_group + event_id` 写 `sta_event_consume`，重复消费返回 DUPLICATE。
- **验收判据**：`ingest.rs` 第 115–126 行；`V2__audit_core.sql` 的 `uk_consumer_event`。

### 3.3 安全（FR-SEC）

#### FR-SEC-01 可信身份解析 — Must — 已实现/需配置启用

- **简要说明**：`trusted-header` 模式下，从 `X-Auth-Login-Id` 查 `sta_login_identity` 映射真实 user_id。
- **业务规则**：映射缺失 / 状态非 ACTIVE / 头缺失一律 401，绝不退化成 uid=0 匿名。
- **验收判据**：`auth.rs::resolve_trusted_principal()`；`V4__security_alert.sql` 含 `sta_login_identity` 表。
- **启用条件**：`AUTH_MODE=trusted-header`（compose 默认 dev）。

#### FR-SEC-02 跨租户归属校验 — Must — 已实现/需配置启用

- **简要说明**：从路径 `tenants/{id}` 或查询串 `tenantId`/`tenant_id` 提取目标租户，校验真实 user_id 是否为该租户 ACTIVE 成员。
- **业务规则**：PLATFORM_ADMIN（任一租户 ACTIVE 角色）放行；其余必须命中 `sta_tenant_member.member_status='ACTIVE'`；失败 403 `CROSS_TENANT_ACCESS_DENIED`；路径优先于查询串。
- **验收判据**：单测 `tenant_boundary.rs::tests`（path/query 提取、优先级）；`enforce_tenant_membership()` SQL。
- **启用条件**：tenant-service 要求 `AUTH_MODE=trusted-header`；audit-service 对 `/api/v1/**` 只要 `TENANT_BOUNDARY_ENABLED=true`（默认 true）。

#### FR-SEC-03 服务间 Token + 签名 + 防重放 — Must — 已实现（签名默认灰度）

- **简要说明**：`X-Internal-Token` 静态令牌 + HMAC-SHA256 签名（覆盖 METHOD / PATH / TS / NONCE）+ 进程内 nonce 去重。
- **业务规则**：三签名头齐全时严格校验；缺失时按 `INTERNAL_SIG_REQUIRED` 决定拒绝或灰度放行；时间窗默认 ±60s；常量时间比较。
- **验收判据**：`service_sig.rs` 单测（固定向量对齐 Java/Python、重放拒绝、篡改拒绝、过期拒绝）。
- **启用条件**：`INTERNAL_SIG_REQUIRED=true` 才强制签名（当前默认 false）。

#### FR-SEC-04 安全告警生成 — Must — 已实现/默认启用

- **简要说明**：4 类事件映射告警：`security.admin.created.v1`→ADMIN_CREATED、`security.permission.changed.v1`→PERMISSION_CHANGED、`security.audit_config.changed.v1`→AUDIT_CONFIG_CHANGED、`audit.export.requested.v1`→AUDIT_EXPORTED。
- **业务规则**：tenantId ≤ 0 的平台级事件不落租户告警，避免孤立告警；告警写失败记 warn，不阻断审计主流程。
- **验收判据**：单测 `alert.rs::critical_events_map_to_alerts`、`ordinary_events_do_not_raise_alerts`。

#### FR-SEC-05 告警查询与处置留痕 — Must — 已实现/默认启用

- **简要说明**：`GET /api/v1/audit/alerts`、`GET /api/v1/audit/alerts/{id}`、`POST /api/v1/audit/alerts/{id}/handle`。
- **业务规则**：处置动作 ACK/RESOLVE/IGNORE 追加写 `sta_alert_handle`（不修改历史），同时更新告警状态；处置本身产生 `security.alert_handled.v1` 审计事件。
- **验收判据**：`alert.rs::handle_alert()` 在同事务内 INSERT handle + UPDATE status，之后调用 `ingest()`。

#### FR-SEC-06 不可信身份头剥离 — Must — 已实现/默认启用

- **简要说明**：入口中间件显式删除 `X-User-Id`、`X-Tenant-Id`；只透传 `X-Request-Id` / `X-Trace-Id`（限长 128）。
- **验收判据**：`ids.rs::request_context_middleware()`；`ids.rs::tests`。

### 3.4 运行与运维（FR-OPS）

#### FR-OPS-01 进程角色拆分 — Should — 已实现/默认 all

- **简要说明**：`SERVICE_MODE` ∈ http / relay / consumer / all；consumer 需 `--features kafka`。
- **业务规则**：relay / consumer 进程只暴露健康检查，不开放业务 API；consumer 缺 `KAFKA_BROKERS` 显式失败。
- **验收判据**：`main.rs::ServiceMode` 与各分支；`api.rs::health_router()`。

#### FR-OPS-02 启动期 fail-fast — Must — 已实现/默认启用

- **简要说明**：缺 `DATABASE_URL` / `INTERNAL_SERVICE_TOKEN` 拒绝启动；缺必需表拒绝启动并提示 Flyway 迁移。
- **业务规则**：`AUTH_MODE=oidc` 未配 issuer/jwks 拒绝；`trusted-header` 与 dev 匿名冲突拒绝。
- **验收判据**：`config.rs::from_env()` 各 `bail!`；`state.rs::verify_schema()` / `schema.rs::verify_schema()`。

#### FR-OPS-03 健康检查 — Must — 已实现/默认启用

- **简要说明**：`/health` 返回文本 OK；`/ready` 查 DB 并报告 publisher 名称与 esEnabled。
- **验收判据**：`tenant-service/api.rs::ready()`、`audit-service/api.rs::ready()`。

#### FR-OPS-04 链路追踪 — Must — 已实现/默认启用

- **简要说明**：统一 `ApiEnvelope` 含 requestId / traceId / timestamp（UTC ISO 8601 毫秒 + Z），并回写响应头。
- **验收判据**：单测 `response.rs::envelope_uses_string_code_camel_case_ids_and_utc_timestamp`。

#### FR-OPS-05 Outbox Relay 投递与死信 — Should — 已实现/默认关闭

- **简要说明**：`SELECT ... FOR UPDATE SKIP LOCKED` 领取 PENDING；成功标 PUBLISHED，失败按指数退避（上限 60s）重试，达 `RELAY_MAX_RETRY`（默认 5）进 DEAD_LETTER。
- **业务规则**：稳定 event_id + partition_key 保证重试 ID 不变；Kafka 已确认但 Relay 崩溃会重复发送，消费端按 event_id 幂等。
- **验收判据**：`relay.rs::relay_once()`；`V2__audit_core.sql` 的 `idx_outbox_status_next`。
- **启用条件**：需 `--features kafka` + `KAFKA_BROKERS`；默认 `PendingPublisher` 保持 PENDING 不静默丢事件。
- **明确缺口**：本仓库**无 `sta_event_outbox` 的 INSERT**，生产方在上游。

### 3.5 ABAC 策略条件（FR-ABAC，v1.1 新增，ADR-ABAC-001）

#### FR-ABAC-01 五要素策略模型 — Must — 已实现/默认启用

- **简要说明**：在 RBAC 之上提供策略 `[effect, action, resource, principal, condition]`，对标阿里云 RAM 五要素。
- **输入/输出**：`GET|POST /internal/v1/tenants/{tenantId}/policies`、`DELETE .../policies/{policyId}`；字段 policyId/effect/actions/resources/principals/conditions/priority/status。
- **业务规则**：effect 仅 ALLOW/DENY；actions/resources 非空且支持 `*` `?` 通配；status ACTIVE/INACTIVE；策略 ID 租户内唯一。
- **验收判据**：`policy_api.rs::save_policy/list_policies/delete_policy`；`policy_api.rs::validate_effect` 单测。

#### FR-ABAC-02 条件算子集 — Must — 已实现/默认启用

- **简要说明**：结构化条件 `{ key, operator, values, ifExists }`，对标 AWS IAM condition operators。
- **算子**：StringEquals/NotEquals/EqualsIgnoreCase/Like/NotLike；Numeric Equals/NotEquals/LessThan/LessThanEquals/GreaterThan/GreaterThanEquals；Bool；IpAddress/NotIpAddress（CIDR，IPv4+IPv6）；DateEquals/LessThan/GreaterThan；Null；ForAllValuesStringEquals/ForAnyValueStringEquals。
- **业务规则**：属性路径大小写不敏感，支持 `principal.*`/`resource.*`/`environment.*` 与 `principal.tag.<key>`/`resource.tag.<key>`；values 间 OR（集合量词除外）；属性缺失时普通算子不匹配、`Null` 单独处理、`ifExists=true` 视为匹配。
- **验收判据**：`common/src/abac/operator.rs` 与 `value.rs` 共 9 个单测（字符串/通配边界/数值/布尔/IP-CIDR/日期/Null/IfExists/集合量词）。

#### FR-ABAC-03 Deny-over-Allow 判定 — Must — 已实现/默认启用

- **简要说明**：判定顺序「显式 Deny 命中 → DENY；否则 Allow 命中 → ALLOW；否则 → NOT_APPLICABLE」。
- **业务规则**： tenants/action/resource/principal/conditions 全部匹配才 applicable；显式 Deny 优先于 Allow 且与评估顺序无关；无适用策略返回 NOT_APPLICABLE，由调用方沿用原 RBAC 结论（向后兼容）。
- **验收判据**：`abac/policy.rs::evaluate()`；单测 `explicit_deny_overrides_allow`、`implicit_deny_when_no_match`、`disabled_policy_is_skipped`。

#### FR-ABAC-04 主体与资源属性标签 — Must — 已实现/默认启用

- **简要说明**：`sta_principal_tag` 提供 `principal.tag.<key>`，`sta_resource_tag` 提供 `resource.tag.<key>`（对标 AWS PrincipalTag/ResourceTag）。
- **验收判据**：`tenant-service/src/abac.rs::load_principal_tags/load_resource_tags`；V5 迁移含唯一键与查询索引；`value.rs::resolves_tags_and_sets` 单测。

#### FR-ABAC-05 判定轨迹（explain）与兼容边界 — Should — 已实现

- **简要说明**：`explain()` 输出每条策略 applicable 与 reason（action_mismatch/condition_mismatch 等），供调试「为何放行/拒绝」。
- **兼容边界**：无 ABAC 策略时行为与原 RBAC 一致；GCP CEL 任意表达式与函数调用**不覆盖**（结构化 DSL 仅覆盖属性比较+布尔组合子集）。
- **验收判据**：单测 `explain_reports_reason`；ADR-ABAC-001 §2.2 取舍说明。

### 3.6 审计完整性与 WORM（FR-INT，v1.2 新增，ADR-WORM-001）

#### FR-INT-01 SHA-256 哈希链 — Must — 已实现/默认启用

- **简要说明**：每条审计事件携带 `seq_no`、`prev_hash`、`event_hash`，`event_hash = SHA256(canonical(event ‖ seqNo) ‖ prev_hash)`，创世 prev 为全零。
- **业务规则**：序号由 `sta_audit_seq` 行锁（`SELECT FOR UPDATE`）在事务内分配，保证并发连续无重复；写验共用 `AuditEventCanonical` 定义杜绝漂移；重复 event_id 幂等短路不分配序号。
- **验收判据**：`common/src/integrity/chain.rs` 单测 `hash_is_deterministic_and_chains_prev`、`verify_valid_chain`、`verify_detects_tampered_event`、`verify_detects_seq_gap`。

#### FR-INT-02 哈希链校验 API — Must — 已实现/默认启用

- **简要说明**：`GET /api/v1/audit/integrity/verify?fromSeq=&toSeq=` 逐条重算校验。
- **业务规则**：链断裂返回 409 `INTEGRITY_BROKEN`，附 seqNo 与 reason；不静默通过。
- **验收判据**：`audit-service/src/integrity.rs::verify_chain_range`；错误码 `INTEGRITY_BROKEN`。

#### FR-INT-03 RSA-PSS 签名摘要 — Must — 已实现/需私钥配置

- **简要说明**：`POST /api/v1/audit/integrity/digest { toSeq }` 对区间链头用 RSA-PSS/SHA-256 签名，落 `sta_audit_digest`（append-only）。
- **业务规则**：确定性 PSS（盐由摘要内容派生），同一区间签名固定便于对账；私钥 `AUDIT_SIGNING_KEY_PEM` 缺失则签名不可用（告警但不阻断哈希链）；公钥指纹 = SHA256(SPKI DER)[:16]。
- **验收判据**：`common/src/integrity/digest.rs` 单测 `sign_then_verify_succeeds`、`signature_is_deterministic`、`tampered_digest_fails_verification`、`fingerprint_is_stable_32_hex_chars`。

#### FR-INT-04 离线验签与公钥分发 — Must — 已实现/需公钥配置

- **简要说明**：`GET /api/v1/audit/integrity/digest/{id}/verify` 离线验签；`GET /api/v1/audit/integrity/public-key` 分发公钥+指纹。
- **业务规则**：验签只需公钥；签名不符返回 409 `INTEGRITY_BROKEN`；公钥缺失返回错误（fail-closed）。
- **验收判据**：`integrity.rs::verify_digest_by_id`、`api.rs::public_key_info`；单测 `tampered_signature_fails_verification`。

#### FR-INT-05 数据库只读 WORM — Must — 已实现/默认启用

- **简要说明**：V6 迁移为 `sta_audit_event` 与 `sta_audit_digest` 加 `BEFORE UPDATE/DELETE` 触发器，直连 DB 也拒绝改删。
- **业务规则**：触发器 SIGNAL SQLSTATE 45000；审计表 append-only。
- **验收判据**：`db/migrations/V6__audit_integrity.sql` 4 个触发器；剩余风险：DDL 权限泄露可 DROP 触发器，需部署层 DDL 审计。

#### FR-INT-06 对象存储级 WORM 对接边界 — Should — 部分实现（元数据+指引）

- **简要说明**：Azure 不可变 Blob（最长 400 年）/ GCP 锁定桶（`--locked`）是对象存储能力，代码层无法在 MySQL 内实现。
- **业务规则**：本仓库提供签名摘要与公钥分发；导出到对象存储时由部署层配置 retention/legalHold（对接指引见 ADR-WORM-001 §2.1 L4）。
- **验收判据**：ADR §2.1 分层表与 §2.2 取舍说明；标注为明示边界，不宣称代码层已实现对象锁。

### 3.7 权限边界与治理分析（FR-GOV，v1.3 新增，ADR-GOV-001）

#### FR-GOV-01 权限边界模型 — Must — 已实现/默认启用

- **简要说明**：边界是「权限上限」，只限制不授予；结构 `PermissionBoundary { boundaryId, tenantId, principals, maximumActions, maximumResources, status }`。
- **业务规则**：显式 Deny 仍最高；Allow 命中后须落在所有 applicable 边界内；多边界取**交集**（对齐 AWS）；超出返回 `BOUNDARY_EXCEEDED`（调用方按 Deny 处理并告警）；无边界时行为与 v1.2 一致。
- **验收判据**：`common/src/abac/boundary.rs` 单测 `allow_within_boundary_is_allowed`、`allow_beyond_boundary_is_boundary_exceeded`、`explicit_deny_beats_boundary`、`multiple_boundaries_are_intersection`、`boundary_scoped_to_role`、`no_boundary_keeps_original_behavior`。

#### FR-GOV-02 边界 CRUD — Must — 已实现/默认启用

- **简要说明**：`GET|POST .../boundaries`、`POST .../boundaries/{id}/deactivate`。
- **业务规则**：append-only——新建 ACTIVE，停用仅允许 ACTIVE→INACTIVE 单列变更（V7 触发器白名单），禁止 UPDATE 其他列与 DELETE；boundaryId 重复返回 409。
- **验收判据**：`governance_api.rs::save/list/deactivate_boundary`；`V7__permission_boundary.sql` 两触发器。

#### FR-GOV-03 过度授权静态分析 — Must — 已实现/默认启用

- **简要说明**：`GET .../governance/analyze` 对策略集 + 权限字典做纯函数分析，输出 finding + 汇总。
- **Finding 类型**：WILDCARD_ACTION / WILDCARD_RESOURCE / PRINCIPAL_ANY（裸通配）；UNKNOWN_PERMISSION（字典外码）；CONDITIONLESS_SENSITIVE（敏感动作无条件，CRITICAL）；REDUNDANT_DENY / CONFLICT_PAIR。
- **业务规则**：每条 finding 带 severity（CRITICAL/HIGH/MEDIUM/LOW）+ recommendation；按 severity 降序；汇总含 overPrivilegedScore（0-100 启发式）；finding 是候选风险需人工确认。
- **验收判据**：`common/src/governance.rs` 单测 10 项（含 7 类 finding 命中/不命中、clean policy、汇总评分）。

#### FR-GOV-04 治理分析边界 — Should — 明示边界

- **简要说明**：不做基于实际调用日志的「未使用权限」精确判定（需长期审计遥测，超出底座范围）。
- **业务规则**：仅提供静态可判定的过度授权信号；未来可基于 `sta_audit_event` 做真实未使用权限分析，列为增强项。
- **验收判据**：ADR-GOV-001 §2.2 能力边界说明。

### 3.8 组织层级与多租户治理（FR-ORG，v1.4 新增，ADR-ORG-001）

#### FR-ORG-01 OU 组织树 — Must — 已实现/默认启用

- **简要说明**：`sta_org_node` 邻接表（parent_org_id）+ 物化路径（path）+ 深度（depth），节点类型 ROOT/OU/ACCOUNT。
- **业务规则**：创建节点前纯函数校验环/断链/跨组织引用（fail-closed）；物化 path 与 depth 由引擎计算；不提供 move 接口（避免环与级联更新）。
- **验收判据**：`common/src/org/tree.rs` 单测 `acyclic_tree_passes`/`detects_cycle`/`detects_missing_parent`/`detects_cross_organization`/`materialize_path_and_depth`/`ancestors_and_descendants`/`scope_inclusion_includes_self_and_descendants`/`validate_tree_*`。

#### FR-ORG-02 账号工厂 — Must — 已实现/默认启用

- **简要说明**：`sta_account_factory_template` 模板（默认角色/边界/标签/命名前缀）+ `expand_account()` 纯函数展开成待创建子账号。
- **业务规则**：幂等键 = (templateId, accountCode)；账号编码后缀限字母/数字/下划线/连字符；标签 override 覆盖默认；批量展开跳过非法项并记录索引。
- **验收判据**：`common/src/org/factory.rs` 单测 `expand_produces_planned_account`/`tags_override_wins`/`idempotency_key_is_stable`/`rejects_invalid_inputs`/`batch_skips_invalid_items`；`org_api.rs::create_account_from_template`。

#### FR-ORG-03 委派管理员 — Must — 已实现/默认启用

- **简要说明**：`sta_org_delegation` 记录 delegatee + scope OU + actions；`is_delegated()` 判定 user+action+target 是否授权。
- **业务规则**：target 须在 scope 子树内（含自身）；action 支持通配；用户/范围/动作不匹配或停用即拒绝；委派是候选授权，仍受权限边界 + 显式 Deny 约束（不绕过）。
- **验收判据**：`common/src/org/delegation.rs` 单测 `grants_within_scope`/`denies_out_of_scope`/`denies_wrong_user`/`denies_action_not_allowed`/`disabled_delegation_denies`/`no_delegation_denies`/`explain_reports_decisions`。

#### FR-ORG-04 向后兼容与能力边界 — Should — 明示边界

- **简要说明**：组织层是新增覆盖层，不改现有 flat tenant/member/department/role 语义；`sta_tenant.org_id` 为空 = 顶层账号，行为不变。
- **业务规则**：不做真实云资源供给、SCP 继承引擎、跨地域复制（平台层能力）。
- **验收判据**：V8 迁移列可空设计；ADR-ORG-001 §2 边界表。

### 3.9 合规留存与归档投递（FR-RET，v1.5 新增，ADR-RET-001）

#### FR-RET-01 留存策略与合规校验 — Must — 已实现/默认启用

- **简要说明**：`sta_retention_policy` 可配置分层天数（默认在线 90 / 分析 730 / 归档 4380）；`validate_policy()` 纯函数校验合规。
- **业务规则**：所有天数为正、online<analyze<archive 严格递增、analyze ≥ 180（等保下限）；`GET|POST .../retention/policies` 保存前校验；租户级覆盖全局默认（tenant_id=0）。
- **验收判据**：`common/src/retention.rs` 单测 `validate_default_policy_passes`/`validate_rejects_non_increasing`/`validate_rejects_below_compliance_min`/`validate_rejects_non_positive`/`compliance_report`。

#### FR-RET-02 冷热分层 — Must — 已实现/默认启用

- **简要说明**：`classify_tier(age_days, policy)` 判定 HOT/WARM/COLD/EXPIRED；`GET .../retention/tiers/{tenantId}` 输出各层计数。
- **业务规则**：分层边界 `age < online` = HOT；`online ≤ age < analyze` = WARM；`analyze ≤ age < archive` = COLD；`age ≥ archive` = EXPIRED；负 age（未来时间）按 HOT（fail-safe）。
- **验收判据**：单测 `classify_boundaries`（90/730/4380 边界）/ `negative_age_is_hot`。

#### FR-RET-03 归档清单生成与投递 — Must — 已实现/默认启用

- **简要说明**：`build_manifest()` 纯函数生成清单（WARM/COLD 事件，含 event_id 范围、确定性 SHA-256、object_key、幂等键）；落 `sta_audit_archive_manifest`（append-only，PENDING）。
- **业务规则**：幂等键 = (tenant_id, batch_id)；清单内容字段不可变（触发器），仅状态机字段可流转 PENDING→PUBLISHED；worker 回标 `POST .../manifest/{tenantId}/{batchId}/publish`；复用 outbox 状态机语义。
- **验收判据**：单测 `manifest_selects_warm_and_cold_only`/`manifest_is_deterministic`/`manifest_empty_rejected`/`sha256_matches_known_vector`（SHA256("abc") 标准向量）；V9 两触发器。

#### FR-RET-04 WORM 兼容与对接边界 — Must — 明示边界

- **简要说明**：归档**不物理删除**审计行（V6 WORM 触发器禁 DELETE），是逻辑分层 + 外投副本；在线库保留全部事件。
- **业务规则**：90 天在线查询硬限保持；超期查询由调用方按 object_key 到对象存储读取；对象存储写入由部署层 worker 承接（本仓库不引入 SDK）。
- **验收判据**：ADR-RET-001 §2 约束与 §3.4 查询路由边界；V9 迁移说明。

### 3.10 告警工程化与 SIEM 出口（FR-ALERT，v1.6 新增，ADR-ALERT-001）

#### FR-ALERT-01 告警规则引擎 — Must — 已实现/默认启用

- **简要说明**：`sta_alert_rule` 配置规则，`AlertRule` 支持静态阈值（窗口计数 ≥ thresholdCount）与动态阈值（mean + k×stddev，minBaseline 兜底）。
- **业务规则**：windowMinutes > 0；静态 thresholdCount > 0；动态 multiplier ≥ 0；命中后 severity 提升（INFO/WARN/CRITICAL）；无规则时保持原 WARN 告警行为（向后兼容）。
- **验收判据**：`common/src/alerting.rs` 单测 `static_threshold_hit_and_miss`/`mean_and_stddev`/`dynamic_threshold_uses_mean_plus_k_stddev`/`dynamic_threshold_min_baseline_guard`/`disabled_rule_never_triggers`/`validate_rule_catches_invalid`。

#### FR-ALERT-02 四白名单告警集成 — Must — 已实现/默认启用

- **简要说明**：`maybe_raise_alert()` 在 4 类白名单事件落告警后，fire-and-forget 调用 `evaluate_and_emit()` 评估规则。
- **业务规则**：规则评估失败只记日志、不阻断主告警落库；动态阈值历史取最近窗口的告警计数字段。
- **验收判据**：`alert.rs::maybe_raise_alert` 集成代码；`alerting_api.rs::evaluate_and_emit`。

#### FR-ALERT-03 多通道通知 — Must — 已实现/默认启用

- **简要说明**：`sta_alert_channel` 配置 WEBHOOK/SLACK/EMAIL 通道；`build_notification()` 生成结构化 payload。
- **业务规则**：通道订阅为空 = 全部；payload 不含凭证；列表 API 掩码 endpoint；实际发送由部署层 sink 承接（不引入 Provider SDK）。
- **验收判据**：单测 `notification_payloads_by_channel`/`notification_respects_subscription`；`mask_endpoint` 单测。

#### FR-ALERT-04 SIEM 标准化出口 — Must — 已实现/默认启用

- **简要说明**：`build_siem_event()` 生成统一 schema 事件（SHA-256 内容哈希），落 `sta_siem_export`（append-only，PENDING→PUBLISHED→DEAD_LETTER）。
- **业务规则**：内容与哈希不可变（V10 触发器），仅状态机字段可流转；worker 回标 `POST .../publish`；复用 outbox 状态机，实际外投由部署层承接。
- **验收判据**：单测 `siem_event_is_deterministic_with_sha256`（含 SHA256 标准向量）；V10 两触发器。

### 3.11 P1 能力补齐（FR-P1，v1.7 新增，ADR-P1-001）

#### FR-P1-01 写入前脱敏 — Must — 已实现/默认启用

- **简要说明**：`sta_redaction_rule` 配置字段路径规则，`redact_payload()` 递归脱敏；ingest 写 MySQL/ES/哈希链前与告警 detail 写入前强制应用。
- **业务规则**：动作 MASK/DELETE/HASH（SHA256 前16位）/PARTIAL；路径支持点分 + `*` 单层通配；PARTIAL 遇非字符串 fail-closed 转字符串；无规则时保持原行为（fail-open，需监控）；原始敏感值不落库。
- **验收判据**：`common/src/redaction.rs` 单测 `mask_and_delete`/`partial_keeps_prefix_and_suffix`/`hash_is_deterministic_and_truncated`/`recursive_path_with_array_wildcard`/`non_string_partial_is_fail_closed`/`sha256_standard_vector`；ingest.rs 与 alert.rs 接入点。

#### FR-P1-02 审计自身被审计 — Must — 已实现/默认启用

- **简要说明**：新增白名单事件 `security.audit.stopped.v1` / `security.audit.deleted.v1` → `AUDIT_PROTECTION`，固定 CRITICAL。
- **业务规则**：V11 触发器拒绝把 `AUDIT_PROTECTION` 告警 severity 改为非 CRITICAL；告警 detail 同样脱敏；对标 AWS CloudTrail StopLogging 检测。
- **验收判据**：`alert.rs::alert_type_of` 映射；V11 `trg_alert_protection_severity` 触发器。

#### FR-P1-03 权限生效延迟可视化 — Must — 已实现/默认启用

- **简要说明**：`sta_auth_revision_event` 记 bump 时间，`sta_auth_propagation` 记节点 ACK；`sla_report()` 算 p50/p95/p99、达标率、超阈值节点。
- **业务规则**：SLA 默认 30s（可配置）；未 ACK 或 ACK revision 落后视为未生效、不计达标；汇总按节点数加权；节点经 `POST .../propagation/ack` 上报。
- **验收判据**：`common/src/propagation.rs` 单测 `node_latencies_computed`/`percentile_interpolates`/`sla_report_counts_and_violations`/`empty_report_rate_zero`/`aggregate_compliance_weighted_by_nodes`；终点 `GET .../propagation/sla`。

#### FR-P1-04 策略可达性分析 — Should — 已实现/默认启用

- **简要说明**：`analyze_reachability()` 判定三类不可达：条件矛盾 / Allow 被无条件 Deny 全覆盖 / 通配 Allow 被吞没。
- **业务规则**：与 governance 的过度授权 finding 互补；停用策略不参与；不做 SMT 求解（结构化规则判定）。
- **验收判据**：`common/src/reachability.rs` 单测 `clean_policy_is_reachable`/`allow_covered_by_unconditional_deny`/`conditional_deny_does_not_cover`/`contradictory_condition_detected`/`wildcard_swallowed_when_allow_has_conditions`；`GET .../policies/reachability`。

#### FR-P1-05 多目的地投递 — Must — 已实现/默认启用

- **简要说明**：`sta_delivery_destination` 配置目的地；`fanout()` 为每目的地生成独立 `sta_delivery_outbox` 行（PENDING→PUBLISHED→DEAD_LETTER）。
- **业务规则**：一目的地失败不影响其他；每目的地独立重试；可指定目的地子集，空 = 租户 + 全局全部启用；真实外投由部署层 worker 承接。
- **验收判据**：`delivery_api.rs::fanout/list_outbox/publish_outbox`；单测 `request_deserializes_camel_case`；V11 两表。

---

## 4. 外部接口需求

### 4.1 用户接口

本仓库**无 UI**。上游系统通过 HTTP 集成；接口清单见 `docs/API.md`。

### 4.2 软件接口

| 接口 | 协议 | 认证 | 说明 |
| --- | --- | --- | --- |
| tenant-service `/internal/v1/**` | HTTP/JSON | X-Internal-Token + 签名（可选强制）+ Principal | 服务间直连 |
| tenant-service `/api/v1/**` | HTTP/JSON | 同上（网关转发） | 与 internal 复用 handler |
| tenant-service `/internal/v1/authorization/revision` | HTTP/JSON | 仅服务 Token + 签名 | 服务级轮询，无用户身份 |
| audit-service `POST /internal/v1/audit/events` | HTTP/JSON | X-Internal-Token + 签名 | 事件接入 |
| audit-service `GET /api/v1/**` | HTTP/JSON | 服务 Token + 跨租户校验 | 查询与告警 |
| MySQL | sqlx 0.8 (rustls) | 连接串由环境变量注入 | DDL 由 Flyway 管理 |
| Elasticsearch | HTTP（reqwest 纯客户端） | Basic Auth 可选 | 可选副本，只写不查 |
| Kafka | rdkafka 0.37 | 依赖部署层 | 可选，`--features kafka` |

### 4.3 数据格式约定

- 所有响应：`ApiEnvelope { code, message, data, timestamp, requestId, traceId }`。
- 代码风格：字符串 code；字段 camelCase；时间 UTC ISO 8601 带毫秒与 Z。
- 错误码注册表：`docs/error-codes.yaml`（v1.0），新增码先改注册表再改代码。

---

## 5. 非功能需求

| 编号 | 类别 | 需求 | 可验收判据 | 优先级 |
| --- | --- | --- | --- | --- |
| NFR-PERF-01 | 性能 | 查询默认 size=20，硬上限 200；时间跨度 ≤ 90 天 | `query::MAX_PAGE_SIZE=200`、`MAX_RANGE_DAYS=90`，单测覆盖 | Must |
| NFR-PERF-02 | 性能 | 权限矩阵导出避免 N+1 | 单条 GROUP_CONCAT SQL | Should |
| NFR-PERF-03 | 性能 | 数据库连接池上限 10，获取超时 10s | 两个 `state.rs` 的 `MySqlPoolOptions` | Must |
| NFR-SEC-01 | 安全 | `INTERNAL_SERVICE_TOKEN` 缺失拒绝启动 | `config.rs` 两个 `bail!` | Must |
| NFR-SEC-02 | 安全 | 签名比较常量时间，长度不等也走完整循环 | `service_sig::constant_time_eq()` | Must |
| NFR-SEC-03 | 安全 | nonce 窗口内重放拒绝 | `NonceGuard::check_and_insert()` 单测 | Must |
| NFR-SEC-04 | 安全 | 平台级查询 fail-closed + 审计留痕 | `resolve_scope()` 与 `record_platform_query()` | Must |
| NFR-REL-01 | 可靠性 | ES 失败不丢数据、不写幂等标记，可安全重放 | `ingest()` 返回 Deferred 分支 | Must |
| NFR-REL-02 | 可靠性 | 告警写失败不阻断审计接入 | `api.rs::ingest_event()` catch 分支 | Must |
| NFR-REL-03 | 可靠性 | revision 递增失败不阻断业务 | `invalidate.rs::bump_on_write()` 只 warn | Must |
| NFR-REL-04 | 可靠性 | 进程优雅关闭 | `axum::serve().with_graceful_shutdown()` | Should |
| NFR-MNT-01 | 可维护 | 统一响应/错误/上下文类型跨服务共享 | `tenant-audit-common` crate | Must |
| NFR-MNT-02 | 可维护 | Rust 不执行 DDL，Flyway 唯一入口 | `verify_schema()` 只读校验 | Must |
| NFR-DEP-01 | 可移植 | 容器非 root 运行 | `Dockerfile` `USER 65532:65532` | Must |
| NFR-DEP-02 | 可移植 | 所有端口仅绑 127.0.0.1 | `docker-compose.yml` ports 映射 | Must |
| NFR-OBS-01 | 可观测 | 结构化 JSON 日志 + requestId/traceId span | `tracing_subscriber().json()` | Should |

---

## 6. 数据需求

### 6.1 数据实体

| 实体 | 表 | 权威写入方 | 来源 |
| --- | --- | --- | --- |
| 租户 | `sta_tenant` | tenant-service | V1 |
| 成员 | `sta_tenant_member` | tenant-service | V1 |
| 部门 | `sta_tenant_department` | tenant-service | V1 |
| 角色 | `sta_role` | tenant-service | V1 |
| 权限字典 | `sta_permission` | Flyway 种子 | V1 |
| 角色权限 | `sta_role_permission` | tenant-service | V1 |
| 成员角色 | `sta_member_role` | tenant-service | V1 |
| 审计事件 | `sta_audit_event` | audit-service | V2 |
| Outbox | `sta_event_outbox` | **上游/外部（本仓库无 INSERT）** | V2 |
| 消费幂等 | `sta_event_consume` | audit-service | V2 |
| 导出任务 | `sta_audit_export` | audit-service | V2 |
| 鉴权失效日志 | `sta_auth_invalidate` | tenant-service | V3 |
| 鉴权 revision | `sta_auth_revision` | tenant-service | V3 |
| 安全告警 | `sta_security_alert` | audit-service | V4 |
| 告警处置 | `sta_alert_handle` | audit-service | V4 |
| 身份映射 | `sta_login_identity` | 上游认证系统 | V4 |

### 6.2 数据规则

1. `sta_permission` 种子含 12 个示例权限码；TENANT_OWNER 初始化时绑定全量字典。
2. `sta_auth_revision` 初始化 `tenant_id=0`（全局）与 `tenant_id=1`（默认租户）两行。
3. 默认租户 `id=1, tenant_code='DEFAULT'`；示例身份映射 `example-user-1`→`user_id=1`，生产前必须替换。
4. 审计事件 `data` 禁止放明文密钥、证件号、完整凭据（README §8 / SECURITY.md）。
5. 留存与备份：**本仓库未定义**，需在部署层明确（见待定问题 O-03）。

---

## 7. 其他需求

- **国际化**：响应 message 目前中文为主，错误码为英文固定字符串；无多语言切换。
- **合规**：查询跨度上限 90 天；导出可追溯；敏感信息禁入 data；`SECURITY.md` 要求漏洞私下报告。
- **双模式挂载**：tenant-service 的 handler 同时挂 `/internal/v1` 与 `/api/v1`；同一逻辑两种调用方。

---

## 8. 待定问题列表

| 编号 | 问题 | 影响 | 状态 |
| --- | --- | --- | --- |
| O-01 | 生产 `AUTH_MODE` 实际取值 | 决定是否 dev 匿名管理员高危态 | 待部署方确认 |
| O-02 | ES 检索主路径是否切换 | 当前 ES 只写不查，检索能力未兑现 | 待产品决策 |
| O-03 | 审计数据留存周期与冷热分层 | 合规与存储成本 | 待合规确认 |
| O-04 | 导出文件 Worker 归属 | 导出功能闭环 | 待分工确认 |
| O-05 | 全局 nonce 去重（Redis） | 多实例重放防护 | 待部署确认 |
| O-06 | 编译/单测验证环境 | 交付质量证据 | 待网络环境确认 |

---

## 附录 A：需求—源码对照索引

| 需求域 | 主要源码位置 |
| --- | --- |
| FR-TEN-01~12 | `crates/tenant-service/src/api.rs`、`roles.rs`、`invalidate.rs`、`state.rs` |
| FR-AUD-01~09 | `crates/audit-service/src/api.rs`、`ingest.rs`、`query.rs`、`es.rs` |
| FR-SEC-01~06 | `crates/common/src/{service_sig,tenant_boundary,ids}.rs`、`tenant-service/src/auth.rs` |
| FR-OPS-01~05 | `audit-service/src/{main,relay,publisher,kafka}.rs`、`Dockerfile` |
| NFR-* | 各 `config.rs`、`state.rs`、`schema.rs`、单测模块 |

## 附录 B：反向文档边界声明

本 SRS 从 v0.1.0 源码反推，用于把「已实现内容」转成可验收基线。**它不构成对新功能的承诺**。凡源码未实现的期望，已在待定问题或「明确缺口」中标注，不得据本 SRS 对外宣称已交付。
