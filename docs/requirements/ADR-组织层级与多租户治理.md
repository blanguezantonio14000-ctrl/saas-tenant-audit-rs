# ADR：组织层级与多租户治理 —— 对标 AWS Organizations+OU / 阿里云资源目录 / 腾讯云 Landing Zone

| 项目 | 内容 |
| --- | --- |
| 编号 | ADR-ORG-001 |
| 状态 | 已接受（Accepted） |
| 日期 | 2026-12-16 |
| 决策者 | 店长 + 毛毛 |
| 关联 | RES-BENCH-001 差距 G-4；RES-SRS-001 新增 FR-ORG-* |

## 1. 背景

垣衡当前组织模型是 flat：`sta_tenant`（无层级）→ `sta_tenant_member` → `sta_tenant_department`（有可选 parent_id，简单树）→ `sta_role`。对标 AWS Organizations + OU（组织单元树、账号工厂、委派管理员）、阿里云资源目录（RD）+ 委派管理员、腾讯云集团组织 + Landing Zone，缺「组织单元层级 / 账号工厂 / 委派管理」三项（RES-BENCH-001 G-4，代码缺失）。

用户诉求：**补齐对应的代码功能开发**。

## 2. 边界声明（先讲清不做什么）

本仓库是两个轻量服务的底座，不是云平台控制台。AWS Organizations 是横跨几十个服务的平台级系统（SCP 继承、账号迁移、跨区复制、计费整合、CloudFormation StackSets）。本 ADR 补齐其**数据模型 + 核心治理语义**：

| 能力 | 本决策覆盖 | 不覆盖 |
| --- | --- | --- |
| 组织单元（OU）树 | ✅ 树构造/祖先链/环检测/后代枚举/物化路径 | 跨地域复制 |
| 账号工厂 | ✅ 模板 + 从模板批量生成子账号记录 + 幂等 | 真实云资源供给（VM/网络/计费） |
| 委派管理员 | ✅ 在指定 OU scope 内授予管理权限的判定 | 完整 SCP 策略继承引擎 |
| 与 ABAC/PB 集成 | ✅ scope OU 作为边界/策略的 resource 匹配来源 | — |

## 3. 决策

### 3.1 组织树（OU tree）

- `sta_org_unit`：邻接表（`org_id`, `parent_org_id`, `type`: ROOT/OU/ACCOUNT）+ 物化路径 `path`（如 `/root/ou_a/ou_b`）+ `depth`。
- 纯函数引擎 `common/src/org/tree.rs`：
  - `build_index()`：从扁平节点构造索引
  - `ancestors()` / `descendants()`：祖先链 / 后代集合
  - `detect_cycle()`：环检测（create/move 前调用）
  - `materialize_path()`：计算并校验物化路径
  - `is_within_scope()`：判断节点是否在某 OU scope 内（含自身/后代）
- **fail-closed**：环、断链、跨组织引用一律拒绝。

### 3.2 账号工厂（account factory）

- `sta_account_factory_template`：模板（默认角色集、默认权限边界、默认标签、命名规则）。
- 纯函数 `expand_account()`：模板 + 参数 → 待创建账号描述（含默认角色/边界/标签），**幂等键** = (template_id, account_code)。
- tenant-service 提供创建组织账号 API：从一个模板批量创建 `sta_tenant` 子账号（带 `org_id` 归属 + `parent_tenant_id`），落库用事务 + 幂等。

### 3.3 委派管理员（delegated administration）

- `sta_org_delegation`：`delegator_org_id`, `delegatee_user_id`, `scope_org_id`, `actions`（可管理操作）, `status`。
- 纯函数 `is_delegated()`：给定 user + action + target org，判定是否有委派授权（delegatee 匹配 + action 匹配 + target 在 scope 后代内）。
- 复用 ABAC 的通配符匹配与 `is_within_scope`，避免第二套语义。
- **拒绝优先**：与显式 Deny 一致，scope 外一律拒绝。

### 3.4 与现有模型兼容

- 组织层是**新增覆盖层**，不改现有 `sta_tenant` / `sta_tenant_department` 的字段语义。
- `sta_tenant` 增列 `org_id`（可空）与 `parent_tenant_id`（可空）：空 = 顶层账号（现状行为不变）。
- 现有 flat 数据可逐步迁移到组织树，非破坏性。

## 4. 后果

正面：补齐 G-4；树操作与委派判定纯函数可穷举单测；与 ABAC/边界共用匹配语义。

负面/风险：
- 物化路径在 move 时需级联更新后代路径（本 ADR 不提供 move API，与现有部门一致，避免环与级联复杂度）。
- 委派是「候选授权」，最终仍受权限边界 + 显式 Deny 约束（叠加，不绕过）。
- 真实云资源供给属部署/云平台层，不在本仓库。

## 5. 备选方案（已否决）

| 方案 | 否决原因 |
| --- | --- |
| 只加 parent_tenant_id 字段 | 无法表达 OU 层级、scope、委派，达不到对标 |
| 引入图数据库 | 重依赖，与「薄」哲学冲突 |
| 闭包表全量物化 | 写放大，本场景树深度有限，邻接表+路径足够 |

## 6. 验收

- 引擎单测：环检测、祖先/后代、scope 包含（含边界）、账号模板幂等展开、委派 scope 内外 + action 匹配。
- workspace 编译 + 全量单测通过；RTM 覆盖 FR-ORG-* 且差集为空。
