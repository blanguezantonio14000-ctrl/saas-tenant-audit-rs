# 需求锁定卡 — 垣衡企业级平台 V1.0 功能开发

- session-id: 20261217-1710
- 日期: 2026-12-17
- 需求来源: `D:\资料\考试系统的提示词工程\YuanHeng_Enterprise_SRS_V1.0.md`（958 行，V1.0）+ 架构图 gemini-mermaid.png
- 用户输入: 「完成对应其功能的开发」
- 锁定状态: **LOCKED**（用户已就三项关键决策作答）

## 六槽位

| 槽位 | 值 | 来源 |
| --- | --- | --- |
| S1 目标 | 实现 SRS 规划的 5 阶段新增能力：可观测性/确定性安全执行/Agent Runtime+3Agent/受控自动化闭环/企业级可靠性 | SRS §3.1 §15 + 用户选「全部5阶段」 |
| S2 边界 | **In**: 新增 crate（telemetry/traffic/resource/data-security/policy-engine/agent-runtime/3agent/task-executor）、DB迁移、内部API、集成测试、ADR与配置文档。**Out**: 前端治理页、真实多实例部署执行、真实模型密钥联调、K8s集群编排（SRS 明确暂不纳入与部署层承接项） | SRS §3.2 §10 + 用户选「当前仓库」 |
| S3 验收 | ① 全 workspace `cargo test --offline` 通过且 0 failed；② 每个新引擎有单测且含负面测试（越权/超限/未审批拒绝）；③ SRS §14.1/14.2 关键项有对应测试用例；④ 模块通过集成测试 | SRS §14 + 用户选「可插拔+离线桩」 |
| S4 约束 | Edition2024/rust1.85；仅用现有依赖(ipnet/rsa/rand_core/serde/tokio/chrono 等)不新增第三方；Crate依赖方向遵循 SRS §10.1；密钥经环境变量注入不落盘；确定性路径不调 LLM；Agent 不成为核心同步依赖 | SRS §2.3 §10.1 §13.3 |
| S5 数据状态 | 新增 `sta_` 前缀 12 张表迁移(V12+，只 CREATE IF NOT EXISTS)；复用现有审计链；Agent决策记录禁存敏感明文(SRS §9.2) | SRS §9 |
| S6 风险与回滚 | 全在项目内增量新增 crate/文件，不覆盖既有代码；每 Wave 结束跑 cargo test；失败回退该 Wave；无生产/数据库写入操作 | 用户选「当前仓库」+ 安全闸门 |

## 用户三项决策（AskUserQuestion 记录）

1. 交付范围：**全部5阶段**
2. 代码位置：**当前垣衡仓库**（D:/llm/open-source/saas-tenant-audit-rs）
3. 模型层：**可插拔适配层+离线桩**（ModelAdapter trait + 规则桩，凭证环境变量注入）

## 附录 B 代码级核查结论（开发前必须确认项）

| # | SRS 待确认项 | 代码级结论 | 依据 |
| --- | --- | --- | --- |
| B1 | Outbox 是否业务写入同事务 | **否**，当前审计落库与 ES/消费标记事务外；文档已诚实声明非原子 | TRANSACTION_BOUNDARY.md + ingest.rs 审计 |
| B2 | Nonce 去重是否支持多实例 | **否**，NonceGuard 是进程内 `Mutex<HashMap>`，多实例需 Redis 共享 | service_sig.rs:115-143 |
| B3 | 租户上下文是否全查询路径强制 | **部分**，tenant-service build_context 强制；audit 侧靠 query::resolve_scope，非所有路径 | state.rs / query.rs |
| B4 | 审计权威源与检索副本边界 | **已明确**，MySQL 权威、ES 仅检索副本(WORM 已实现) | ingest.rs + integrity/* |
| B5 | 是否已有统一配置/密钥/服务身份 | **部分**，有 Config+service_sig，密钥仅签名 PEM 环境变量，无统一 KMS | config.rs / service_sig.rs |
| B6 | 容器 CPU/内存限制 | **有** docker-compose 资源约束（部署层，代码侧不改） | docker-compose.yml |
| B7 | 日志是否含敏感数据 | **已处理**，redaction.rs 写入前脱敏 + 告警 detail 脱敏 | redaction.rs / alert.rs |
| B8 | 新 crate 是否与现有规范一致 | **是**，沿用 edition2024 workspace + Flyway 迁移 + 纯函数引擎+单测范式 | Cargo.toml + crates/* |

结论：B1/B2 是已知限制，在本期以「IOExecution 明确记录非原子 + 幂等键」缓解，不擅自改变现有事务语义；B3 由 data-security crate 提供强制校验工具供调用方使用。

## TDD + 审查链决策

✓ TDD+审查链: **同时联动 test-generation + code-review**（跨 10+ 模块、数据持久化、安全敏感、代码 >200 行）

## 假设清单（均已由用户决策或 SRS 明确，无【未确认】项）

- 阶段5「企业级可靠性」中多实例/HA/灾备/渗透测试属部署与运维验证，本期交付**配置模板、故障注入测试用例与文档**，真实集群执行留给部署环境（SRS §15 阶段五本身是 P2 且依赖基础设施）。
- ModelAdapter 离线桩返回结构化"无法判断"（SRS FR-AGL-006），不伪造模型结论。
