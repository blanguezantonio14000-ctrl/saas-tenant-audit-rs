# ADR：ABAC 策略条件引擎——对标四云厂商的授权模型补齐

| 项目 | 内容 |
| --- | --- |
| 编号 | ADR-ABAC-001 |
| 状态 | 已接受（Accepted） |
| 日期 | 2026-12-16 |
| 决策者 | 店长 + 毛毛 |
| 关联 | RES-BENCH-001 差距 G-1、RES-SRS-001 新增 FR-ABAC-* |

## 1. 背景

垣衡当前授权是纯 RBAC：`has_permission()` 只做 `permission == p || p == "*"` 的字符串相等，加上由角色名静态推导的 4 档 `dataScope`（SELF/DEPARTMENT/TENANT/PLATFORM）。对标 AWS ABAC 标签条件 / GCP CEL 条件 / 阿里云 RAM 五要素策略 / 腾讯云 CAM condition，这是明确的代码缺失（RES-BENCH-001 G-1，P0 级）。

用户诉求：**补齐到「和他们功能一致」**。

## 2. 决策

采用**结构化条件 DSL + 五要素策略 + Deny-over-Allow 判定**，对标四家的能力交集，不引入图灵完备表达式语言。

### 2.1 能力对标与取舍

| 厂商能力 | 本决策是否覆盖 | 实现方式 |
| --- | --- | --- |
| AWS ABAC 标签条件 `aws:ResourceTag/*` | ✅ | 属性上下文 `resource.tags.<key>` + StringEquals/Like 算子 |
| AWS condition operators（String/Numeric/Date/IpAddress/Null/集合） | ✅ | 结构化 `Operator` 枚举，逐算子纯函数实现 |
| AWS 显式 Deny 优先 + 隐式 Deny | ✅ | `evaluate()` 三段式判定 |
| 阿里云 RAM 五要素 `[effect, action, resource, principal, condition]` | ✅ | `AbacPolicy` 结构一一对应 |
| 腾讯云 CAM condition（key + operator + value） | ✅ | `Condition { key, operator, values }` |
| GCP CEL 条件（图灵完备表达式语言、函数调用） | ⚠️ **部分覆盖** | 用结构化 DSL 覆盖其**属性比较 + 布尔组合**子集；不支持任意表达式/自定义函数 |
| 策略条件嵌套布尔表达式（AND/OR/NOT 树） | ✅ | `Condition` 内 values 为 OR，多 Condition 为 AND，NotEquals/NotLike/NotIpAddress 提供取反 |

### 2.2 为什么不引入 CEL crate

1. **设计哲学冲突**：本仓库定位「薄、硬、省」，默认零外部中间件。CEL 引擎（cel-cxx / cel-interpreter）体积大、带 C++ 或重依赖链。
2. **编译环境**：本机离线编译受 `form_urlencoded` 版本不一致阻塞，引入新依赖会扩大不可验证面。
3. **能力够用**：SaaS 租户/审计场景的条件 99% 是「属性 比较 值」，结构化 DSL 完全覆盖；图灵完备表达式带来的是攻击面（表达式注入、DoS），不是业务价值。
4. **安全**：结构化 DSL 可穷举校验；任意表达式需要沙箱，否则等同于把 RCE 面暴露给策略配置方。

**结论**：覆盖四家「条件授权」的**语义等价子集**，GCP CEL 的高级表达式能力明确列为未覆盖并在文档标注。这是取舍，不是遗漏。

### 2.3 判定顺序（对齐四家共识）

```
1. 收集 applicable 策略（effect/action/resource/principal 匹配 + status=ACTIVE）
2. 任一 Deny 策略的 conditions 命中        → DENY（显式拒绝，最高优先级）
3. 否则 任一 Allow 策略的 conditions 命中  → ALLOW
4. 否则                                   → DENY（隐式拒绝，fail-closed）
```

- RBAC 作为「属性来源之一」注入：成员角色/权限/部门写入 `principal` 属性，策略可引用 `principal.roles`、`principal.permissions`。
- 保持向后兼容：无 ABAC 策略时，行为退化为原 RBAC（由调用方决定旧路径）。

## 3. 后果

### 正面
- 补齐 P0 差距 G-1，达到四家「条件授权」语义等价。
- 纯函数 + 显式规则 + 单测，符合 D8/D9 工程纪律。
- 零新运行时依赖（ipnet 已在 lock），镜像不变胖。

### 负面 / 风险
- GCP CEL 的任意表达式、函数调用未覆盖（已在文档标注）。
- 策略配置错误可能导致意外拒绝（fail-closed 安全但需可通过 `explain()` 调试）。
- 属性上下文需上游正确注入；注入缺失时条件不命中，走 Deny（安全默认）。

## 4. 备选方案（已否决）

| 方案 | 否决原因 |
| --- | --- |
| 引入 `cel-interpreter` 实现完整 CEL | 重依赖、编译不可验证、攻击面大、与「薄」哲学冲突 |
| 只加标签等值（最小 ABAC） | 达不到「和四家功能一致」，Numeric/Date/IpAddress/集合缺失 |
| 在 SQL 层拼条件字符串 | 注入风险，违背现有参数化查询纪律 |

## 5. 验收

- 引擎纯函数单测覆盖每个算子 + Deny 优先 + 隐式 Deny + 五要素匹配 + 属性路径解析。
- 隔离 crate 离线编译通过并跑通全部单测（绕开 workspace 的 form_urlencoded 阻塞）。
- RTM 新增 FR-ABAC-* 与 SRS 一致，差集为空。
