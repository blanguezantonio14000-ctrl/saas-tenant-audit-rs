//! 组织层级与多租户治理引擎（ADR-ORG-001）。
//!
//! 对标 AWS Organizations + OU / 阿里云资源目录 / 腾讯云 Landing Zone 的
//! 数据模型与核心治理语义。核心为**无 IO 纯函数**，便于穷举单测。
//!
//! - `tree`：OU 树构造、祖先/后代、环检测、物化路径、scope 判定
//! - `factory`：账号工厂模板展开（幂等）
//! - `delegation`：委派管理员授权判定
//!
//! 边界：不做真实云资源供给、不做 SCP 继承引擎、不做跨地域复制（见 ADR §2）。

pub mod delegation;
pub mod factory;
pub mod tree;

pub use delegation::{Delegation, DelegationDecision, explain_delegation, is_delegated};
pub use factory::{
    AccountCreateParams, AccountFactoryTemplate, PlannedAccount, expand_account, expand_batch,
};
pub use tree::{
    CycleCheck, OrgNode, OrgNodeType, TreeIndex, ancestors, build_index, descendants, detect_cycle,
    is_within_scope, materialize_path, validate_tree,
};
