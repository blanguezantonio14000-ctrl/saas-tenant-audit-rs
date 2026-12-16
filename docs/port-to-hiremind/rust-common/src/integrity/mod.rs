//! 审计完整性引擎（ADR-WORM-001）。
//!
//! 三层防篡改：哈希链（篡改可见）+ RSA 签名摘要（可离线验证）+ 数据库只读触发器（改动被拒）。
//! 核心均为**无 IO 纯函数**，便于穷举单测与安全审计。
//!
//! - `chain`：canonical 序列化 + SHA-256 哈希链计算/校验
//! - `digest`：RSA-PSS/SHA-256 签名与验签、公钥指纹
//!
//! 能力边界：对象存储级 WORM（Azure 400 年不可变 Blob / GCP `--locked`）
//! 需部署层配置，本模块只提供导出元数据，见 ADR-WORM-001 §2.1 L4。

pub mod chain;
pub mod digest;

pub use chain::{
    AuditEventCanonical, ChainEntry, ChainValidity, GENESIS_HASH, canonical_event, compute_event_hash,
    verify_chain,
};
pub use digest::{
    DigestData, PublicKeyFingerprint, SigningKeyMaterial, VerifyingKeyMaterial, fingerprint,
    parse_private_key_pem, parse_public_key_pem, sign_digest, signing_key_from_pem, verify_digest,
    verifying_key_from_pem,
};
