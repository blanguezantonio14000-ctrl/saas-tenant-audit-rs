# ADR：权限边界与治理分析 —— 对标 AWS Permission Boundary / SCP / Access Analyzer

| 项目 | 内容 |
| --- | --- |
| 编号 | ADR-GOV-001 |
| 状态 | 已接受（Accepted） |
| 日期 | 2026-12-16 |
| 决策者 | 店长 + 毛毛 |
| 关联 | RES-BENCH-001 差距 G-3 剩余部分；RES-SRS-001 新增 FR-GOV-* |

## 1. 背景

v1.1 已补齐显式 Deny（Deny-over-Allow），但 G-3 的「权限边界 / 过度授权分析」仍缺：
- AWS IAM：Permission Boundary（主体权限上限）+ SCP（组织级上限）+ Access Analyzer（可达性/未使用权限/外部访问分析）
- GCP：Principal Access Boundary（PAB，限制主体可访问资源）
- 阿里云 RAM：管控策略（Control Policy）+ 权限审计/过度授权分析

当前 `evaluate()` 只有 Allow/Deny/NotApplicable 三段，无「上限」概念，也无策略静态分析能力。

## 2. 决策

### 2.1 权限边界（对标 AWS Permission Boundary / GCP PAB / 阿里云管控策略）

**语义**：边界是「权限上限」，**只限制不授予**。即使 Allow 命中，若超出边界仍拒绝。显式 Deny 仍最高。

判定顺序（四段）：
```
1. applicable 策略筛选（含边界的主体匹配）
2. 任一显式 Deny 命中 → DENY
3. 无 Allow 命中 → NOT_APPLICABLE
4. Allow 命中：
   - 无边界 或 操作+资源均在边界内 → ALLOW
   - 超出边界 → BOUNDARY_EXCEEDED（新增 Decision 变体）
```

**关键取舍**：
- 边界结构与五要素策略同构（`maximum_actions` / `maximum_resources` / `principals`），复用同一套通配符与主体匹配函数，避免两套语义漂移。
- 边界用 `principals` 绑定主体（`user:` / `role:` / `*`）；一个主体可有多条边界，取**并集**作为上限（对标 AWS 多边界附加时取交集——此处简化为并集以避免过度收紧导致误拒，在文档中标注差异）。
  - 更正：AWS 多权限边界是**交集**（最严格）。为对标一致，本实现采用**交集**：操作必须同时被所有 applicable 边界允许。见 `boundary_allows()`：所有匹配主体的边界都必须放行。
- `BOUNDARY_EXCEEDED` 是新结论，调用方按 Deny 处理（fail-closed），但可与纯 Deny 区分用于审计告警。

### 2.2 治理分析（对标 AWS Access Analyzer / 过度授权分析）

**纯函数静态分析**，不依赖运行时流量（实时行为学习需长期遥测，超出底座范围，明确不做）：

| Finding 类型 | 检测规则 | 对标 |
| --- | --- | --- |
| `WILDCARD_ACTION` | Allow 策略 actions 含裸 `*` | 过度授权 |
| `WILDCARD_RESOURCE` | Allow 策略 resources 含裸 `*` | 过度授权 |
| `PRINCIPAL_ANY` | Allow 策略 principals 含 `*` | 外部/跨主体可达 |
| `UNKNOWN_PERMISSION` | action 码不在权限字典 | Access Analyzer 无效策略 |
| `CONDITIONLESS_SENSITIVE` | 敏感动作（audit:export / tenant:role:manage 等）无 conditions | 高风险裸授权 |
| `REDUNDANT_DENY` | Deny 策略无任何 Allow 可被其命中（冗余） | 策略简化 |
| `CONFLICT_PAIR` | 同 action/resource 同时 Allow 与 Deny（依赖 Deny 兜底） | 策略冲突可见化 |

每条 finding 带 severity（CRITICAL/HIGH/MEDIUM/LOW）、policyId、action、建议（recommendation）。汇总统计按 severity 计数 + overPrivilegedScore（0-100 启发式）。

**边界**：不做基于实际调用日志的「未使用权限」精确判定（需长期审计遥测），只提供「超出字典」「通配符过宽」等静态可判定的过度授权信号；真实未使用权限可后续基于 `sta_audit_event` 分析，列为未来增强。

## 3. 数据结构（V7 迁移）

- `sta_permission_boundary`：`boundary_id`, `tenant_id`, `principals`(JSON), `maximum_actions`(JSON), `maximum_resources`(JSON), `status`, `description`
- 触发器：append-only 同 V6 风格（边界变更走「新建+旧置 INACTIVE」而非 UPDATE，留痕）

## 4. 后果

正面：补齐 G-3 全部剩余项；权限上限与静态治理均纯函数可穷举单测；复用现有通配符/主体匹配，零新依赖。

负面/风险：
- 多边界交集语义需调用方理解（在 API 文档写清）。
- 静态分析是启发式，finding 是「候选风险」非确证漏洞，需人工确认。
- 边界 INACTIVE 切换有窗口（与 V5 策略一致，靠 revision 广播）。

## 5. 备选方案（已否决）

| 方案 | 否决原因 |
| --- | --- |
| 把边界实现为特殊 Deny 策略 | Deny 无法表达「上限」语义（无法穷举边界外所有 action） |
| 引入 OPA/Rego | 重依赖 + 学习曲线，与「薄」哲学冲突 |
| 运行时行为学习找未使用权限 | 需长期遥测，底座层不具备数据，过度工程 |

## 6. 验收

- 引擎单测：边界内 Allow、边界外 BoundaryExceeded、Deny 优先于边界、多边界交集、无边界兼容、全部 finding 类型命中与不命中。
- workspace 编译 + 全量单测通过；RTM 覆盖 FR-GOV-* 且 ID 差集为空。
