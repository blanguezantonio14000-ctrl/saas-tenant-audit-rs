# ADR：审计防篡改与 WORM —— 对标 AWS 日志完整性验证 / Azure 不可变 Blob / GCP 锁定桶

| 项目 | 内容 |
| --- | --- |
| 编号 | ADR-WORM-001 |
| 状态 | 已接受（Accepted） |
| 日期 | 2026-12-16 |
| 决策者 | 店长 + 毛毛 |
| 关联 | RES-BENCH-001 差距 G-2；RES-SRS-001 新增 FR-INT-* |

## 1. 背景

垣衡当前审计事件存于 MySQL `sta_audit_event`，是普通 InnoDB 行：任何有 DB 写权限的主体可直接 UPDATE/DELETE，无哈希链、无签名摘要、无只读存储。对标 AWS CloudTrail（SHA-256 哈希 + RSA 签名的 digest file 做完整性验证）、Azure 不可变 Blob（WORM，保留最长 400 年）、GCP Cloud Logging 锁定桶（`--locked`），这是明确的 P0 代码缺失（RES-BENCH-001 G-2）。

用户诉求：**补齐「审计不可篡改 / WORM」对应的代码开发**。

## 2. 决策

采用**三层防护**：哈希链（篡改可见）+ RSA 签名摘要（可离线验证、不可伪造）+ MySQL 触发器只读（数据库层直接拒绝改动）。对象存储级 WORM 以导出元数据 + 对接指引覆盖，明确边界。

### 2.1 三层设计

| 层 | 机制 | 对标 | 覆盖度 |
| --- | --- | --- | --- |
| L1 哈希链 | 每条事件 `event_hash = SHA256(canonical(event) ‖ prev_hash)`，`prev_hash` 指向前一条；创世 hash 固定 | AWS 日志文件哈希链 | ✅ 等价 |
| L2 签名摘要 | 对链头（最新 event_hash + 序号 + 时间）用 RSA-PSS/SHA256 签名生成 Digest，附公钥指纹与签名；离线可验 | AWS signed digest file | ✅ 等价 |
| L3 只读存储 | MySQL `BEFORE UPDATE/DELETE` 触发器对审计表与 digest 表抛错，直接拒绝改动；提供最小权限只读账号 SQL | Azure/GCP 对象锁的**数据库层等价**（拒绝修改） | ✅ 数据库层等价 |
| L4 对象存储 WORM | 导出对象携带 `retention`/`legalHold` 元数据，提供对象存储锁定桶对接指引 | Azure 400 年不可变 Blob / GCP bucket `--locked` | ⚠️ 元数据 + 指引，锁定由对象存储执行 |

### 2.2 关键取舍

1. **为什么哈希链而非仅签名**：签名只覆盖「签名时刻的快照」，哈希链让任意历史条目的改动都能被逐条重算发现。两者结合 = AWS 模型。
2. **为什么 RSA-PSS 而非 HMAC**：HMAC 密钥与验签方共享，无法证明「签名方之外没被改」；RSA 私钥仅签名方持有，公钥可公开分发做离线验证（对标 AWS 用客户私钥签名、客户公钥自验）。
3. **为什么用 MySQL 触发器做只读**：比「应用约定不改」更硬——即使有人绕过应用直连 DB，触发器也会拒绝；这是代码层能在 MySQL 内做到的最强不可变（真正的 WORM 仍需对象锁）。
4. **为什么触发器不用外键级联**：审计表是 append-only，无删除路径，触发器只做拒绝，不改变业务语义。
5. **GCP CEL 式的对象锁不在代码层实现**：`--locked` / Azure 400 年 retention 是对象存储服务的能力，代码只能在导出时写入保留配置并给出对接文档。诚实标注为「需部署层配合」。

### 2.3 失败模式（fail-closed）

- 哈希链计算失败 / 签名失败 → 拒绝写入或进入 Deferred 重放，不写一条「无哈希」的事件。
- 校验发现链断裂 / 签名不符 → 返回 `INTEGRITY_BROKEN`，不静默通过。
- 触发器被 DROP（有 DDL 权限的攻击者）→ 超出本层防护，需 DDL 审计（列为剩余风险）。

## 3. 数据结构

- `sta_audit_event` 增列：`seq_no BIGINT`、`prev_hash CHAR(64)`、`event_hash CHAR(64)`，唯一键 `uk_audit_seq`。
- `sta_audit_digest`：新表，存 `digest_id`、`from_seq`、`to_seq`、`head_hash`、`algorithm`、`signature`、`public_key_fp`、`signed_at`。
- 触发器：`trg_audit_event_no_update` / `trg_audit_event_no_delete` / `trg_audit_digest_no_update` / `trg_audit_digest_no_delete`。

## 4. 后果

### 正面
- 补齐 G-2 P0 缺口；审计事件具备密码学可验证的完整性。
- 纯函数引擎（canonical + hash + sign + verify）可穷举单测。
- 复用已有依赖（rsa/sha2/base64 已在 lock），零新增下载。

### 负面 / 风险
- 哈希链写入需串行化 `seq_no`（用 DB 行锁或事务内 SELECT MAX），高并发写入有轻微串行开销。
- 私钥需安全注入（环境变量/密钥管理），私钥丢失 = 无法再产出有效摘要（历史事件仍可验证）。
- DDL 权限泄露可绕过触发器（剩余风险，需部署层 DDL 审计）。
- 对象存储级不可变需部署层配置。

## 5. 备选方案（已否决）

| 方案 | 否决原因 |
| --- | --- |
| 仅用 HMAC 签名 | 密钥共享，不能证明第三方未改，达不到 AWS 模型 |
| Merkle 树 | 复杂度高，链状结构已满足「任意改动可见」需求，过度工程 |
| 只写「禁止修改」文档约定 | 无强制力，直连 DB 即可绕过 |
| 区块链式共识 | 完全超出本仓库定位 |

## 6. 验收

- 引擎单测：canonical 确定性、链变更检测、签名验签成功/篡改失败、公钥指纹稳定。
- SQL 迁移：触发器存在性、UPDATE/DELETE 被拒的验证语句。
- 文档：SRS 新增 FR-INT-*，RTM 覆盖且 ID 差集为空。
