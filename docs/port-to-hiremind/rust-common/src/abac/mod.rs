//! ABAC 策略条件引擎（ADR-ABAC-001）。
//!
//! 对标 AWS IAM condition / 阿里云 RAM 五要素 / 腾讯云 CAM condition /
//! GCP CEL 属性比较子集。核心为**无 IO 的纯函数**，便于穷举单测与安全审计。
//!
//! 能力边界：
//! - 五要素策略 `[effect, action, resource, principal, condition]`（阿里云 RAM 语义）
//! - 显式 Deny 优先 + 隐式 Deny（AWS / GCP / 腾讯云共识）
//! - 结构化条件算子（字符串/数值/布尔/IP-CIDR/日期/Null/集合量词）
//! - 不实现 GCP CEL 的任意表达式与函数调用（见 ADR-ABAC-001 §2.2）
//!
//! 设计红线：
//! - 拒绝即拒绝（fail-closed）：属性缺失时普通算子返回不匹配，整条策略不生效；
//!   若所有 Allow 均未命中，判定为 `NotApplicable`，由调用方按最小权限处理。
//! - 不拼字符串执行：所有匹配均为显式纯函数，无 eval / 正则注入面。

mod boundary;
mod operator;
mod policy;
mod value;

pub use boundary::{
    BoundaryTrace, PermissionBoundary, evaluate_with_boundary, explain_boundaries, within_all_boundaries,
};
pub use operator::{Condition, Operator, condition_matches};
pub use policy::{AbacContext, AbacPolicy, Decision, Effect, TraceEntry, evaluate, explain, wildcard_match};
pub use value::{AttributeValue, Environment, Principal, Resource, resolve_attribute};
