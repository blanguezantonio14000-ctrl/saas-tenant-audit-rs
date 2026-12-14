# 垣衡（YuanHeng）· Rust 多租户与审计双服务

> 从招聘平台基础设施层剥离的通用 SaaS 组件。**垣**指租户边界，**衡**指权限制衡与审计留痕。
>
> GitHub 仓库名保持 `saas-tenant-audit-rs`；备选中文名为「多租户审计基座」。

两个 Rust 服务，一套共享契约库。不含业务代码、不含前端界面、不绑定任何身份认证厂商。

## 一、项目包含什么

- **tenant-service（租户服务）**：租户生命周期、成员、部门、角色与权限、权限矩阵、授权上下文、基于版本号的鉴权缓存失效。
- **audit-service（审计服务）**：CloudEvents 风格审计事件接入、MySQL 权威存储、可选 Elasticsearch 检索副本、Outbox、严格查询校验、导出任务、安全告警。
- **tenant-audit-common（共享契约库）**：统一响应结构、错误码、租户上下文、事件 Envelope、请求链 ID、Nonce 防重放、租户边界工具。

## 二、架构

```mermaid
flowchart LR
  C[受信任客户端 / 网关] -->|X-Internal-Token| T[tenant-service :8081]
  C -->|X-Internal-Token| A[audit-service :8082]
  T --> M[(MySQL<br/>sta_* 表)]
  A --> M
  A -.可选.-> E[(Elasticsearch)]
  A -.可选 kafka feature.-> K[(Kafka Outbox 中转)]
```

设计边界：本仓库是基础设施，不是业务系统。上游应用通过 HTTP 集成，禁止直接写 `sta_*` 表。

## 三、快速启动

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

## 四、本地开发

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

## 五、配置说明

| 变量 | 必填 | 用途 |
| --- | --- | --- |
| `DATABASE_URL` | 是 | MySQL 连接串，凭据由环境变量或密钥管理注入 |
| `INTERNAL_SERVICE_TOKEN` | 是 | 服务间认证令牌，缺失直接拒绝启动 |
| `PLATFORM_SCOPE_TOKEN` | 否 | 平台级审计查询的独立令牌 |
| `AUTH_MODE` | 否 | `dev` / `oidc` / `trusted-header`，生产用 `trusted-header` |
| `DEV_ALLOW_UNAUTHENTICATED` | 否 | 仅本地开发的匿名兜底，生产必须为 false |
| `TENANT_BOUNDARY_ENABLED` | 否 | 是否强制租户归属校验，默认 true |
| `TENANT_SERVICE_ADDR` | 否 | 默认 `0.0.0.0:8081` |
| `AUDIT_SERVICE_ADDR` | 否 | 默认 `0.0.0.0:8082` |
| `ELASTICSEARCH_URL` | 否 | 留空表示审计数据只落 MySQL |
| `ES_INDEX_AUDIT` | 否 | 默认 `sta-audit-v1` |
| `SERVICE_MODE` | 否 | `http` / `relay` / `consumer` / `all` |

完整变量见 `.env.example`。

## 六、接口文档

详见 `docs/API.md`，错误码注册表在 `docs/error-codes.yaml`，架构决策见 `docs/ARCHITECTURE.md`。

## 七、安全须知

- `/internal/v1` 严禁暴露到公网。
- `DEV_ALLOW_UNAUTHENTICATED=true` 本身就是不安全配置，只能用于本地开发。
- 生产环境使用 `trusted-header`，且必须部署在会注入身份头的受信任网关之后，并配合网络隔离或 mTLS。
- 审计事件 data 中禁止放明文密钥、证件号、完整凭据等敏感信息。
- 漏洞请通过 GitHub Security Advisories 私下报告。

## 八、已知限制

- 仓库内没有 mTLS 实现。
- 不含登录界面与身份认证服务。
- 导出任务表已存在，但对象存储文件生成 Worker 未包含。
- Kafka relay / consumer 源码就绪，需 `--features kafka` 启用，默认关闭。
- Compose 的 SQL 初始化只在 MySQL 数据卷为空时执行。

## 九、许可证

MIT，见 `LICENSE`。英文版文档见 `README.en.md`。
