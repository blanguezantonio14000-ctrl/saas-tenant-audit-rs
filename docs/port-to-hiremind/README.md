# 垣衡 → HireMind 能力移植包（2026-12-16）

> 用户决策：保留服务器 HireMind 架构与 `hm_` 表，把今天做的 6 大能力逐个移植适配。
> 本目录是**已离线编译验证**的移植产物，`离线 cargo check` 通过（Finished，0 错误）。

## 1. 本包内容

| 文件 | 作用 |
| --- | --- |
| `rust-common/src/{abac/,integrity/,org/}` + `*.rs` | 9 个纯函数引擎（ABAC/边界/治理/组织/留存/告警/脱敏/可达性/SLA），已自包含 |
| `rust-common/lib.rs` | HireMind lib.rs 的修改版：在原有 7 个模块后追加 9 个 `pub mod` |
| `Cargo.toml.workspace.patch` | HireMind workspace Cargo.toml 的修改版：新增 ipnet/rsa/rand_core 三个依赖 |
| `migration/V13__yuanheng_capabilities.sql` | 18 张 `hm_` 前缀新表（Flyway V13；只 CREATE IF NOT EXISTS） |

## 2. 部署步骤（在服务器 `/opt/ai-platform/rust-services` 执行）

### Step 1 — 备份（强制）
```bash
cd /opt/ai-platform
tar czf /opt/ai-platform/rust-services.bak.$(date +%s).tar.gz rust-services
cp db/migration/V12__p0_hardening.sql db/migration/V12.bak.sql
```

### Step 2 — 依赖（两处 Cargo.toml）
1. **workspace 根** `rust-services/Cargo.toml` 的 `[workspace.dependencies]` 追加（见 `Cargo.toml.workspace.patch`）：
```toml
ipnet = "2.12"
rsa = { version = "0.9", features = ["std", "pem"] }
rand_core = { version = "0.6", default-features = false }
```
2. **子 crate** `rust-services/rust-common/Cargo.toml` 的 `[dependencies]` 追加：
```toml
ipnet.workspace = true
rsa.workspace = true
rand_core.workspace = true
```

### Step 3 — 引擎源码
把本包 `rust-common/src/` 下的 `abac/`、`integrity/`、`org/` 目录和 6 个 `*.rs`（alerting/governance/propagation/reachability/redaction/retention）复制到服务器 `rust-services/rust-common/src/`。
用本包 `rust-common/lib.rs` 替换服务器同名文件（已含原 7 模块 + 新 9 模块）。

### Step 4 — 迁移
把 `migration/V13__yuanheng_capabilities.sql` 放到服务器 `/opt/ai-platform/db/migration/`。
Flyway 下次 `migrate` 会执行（当前最高 V12，V13 递增正确）。

### Step 5 — 编译验证（不部署）
```bash
cd /opt/ai-platform/rust-services
cargo check --workspace 2>&1 | tail -20
```
预期：0 error。若报依赖解析失败，检查 Step 2 两处 Cargo.toml。

### Step 6 — 重建镜像并重启（确认编译通过后才做）
```bash
cd /opt/ai-platform
docker compose -f deploy/infra-hiremind/docker-compose.yml up -d --build tenant-service logging-http
docker ps --format '{{.Names}} {{.Status}}' | grep ai-platform
```

## 3. 验证（Step 6 后）

- 两个容器 Up + healthy
- `flyway_schema_history` 最高版本 = 13
- `curl http://127.0.0.1:18091/health`、`18092/health` 返回 UP

## 4. 尚未包含（重要，明示边界）

- **V1.1 闭环能力未移植**：`agent-store` crate、审批复评、动作状态机与 `db/migrations/V14__agent_closed_loop_runtime.sql` 两表未纳入本包。垣衡本仓库 V14 特意跳过 V13 版本号，就是为了与本包 Flyway V13 共存；若后续移植，需新增 `hm_` 版本的两张表并单独适配。
- **API 层**：今日的 10 个 API 模块（`*_api.rs`）尚未移植。仅有引擎+表，前端调不到功能。API 层需按 HireMind 的 `AppState`/错误码/`ApiEnvelope`/表名逐模块适配，工作量大。
- **前端 6 个治理页面**：服务器 `/opt/ai-platform/web/console/` 只有构建产物，**未发现前端源码仓库**，无法"移植源码再构建"。需先定位 HireMind 前端源码位置。
- **Java 网关路由**：治理端点 `/api/v1/...` 需经 Java 网关:8080 转发到 Rust（18091/18092），网关是否放行新路径待确认。

## 5. 风险提示

- 服务器磁盘 39G 用 34G（88%，剩 5G），`docker build` 需空间，先清理无用镜像。
- 本包只做**增量新增**（新模块+新表），不改现有 `hm_tenant`/`hm_audit_event` 等业务表，风险可控。
- 任何一步失败，按 Step 1 备份回滚。
