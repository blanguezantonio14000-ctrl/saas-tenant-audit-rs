//! RSA-PSS/SHA-256 签名摘要（对标 AWS CloudTrail signed digest file）。
//!
//! 私钥签名、公钥离线验签：签名方持有私钥，验签方只需公钥，
//! 因此能证明"摘要未被签名方之外的高权限者伪造"。
//!
//! **确定性 PSS**：盐由摘要自身的 SHA-256 经 counter-mode 派生（见 `DeterministicRng`），
//! 同一摘要产生相同签名 —— 与 AWS "同一 digest file 签名固定" 语义一致，
//! 且零 OS RNG 依赖，可被隔离单测完整验证。

use rand_core::{CryptoRng, Error as RngError, RngCore};
use rsa::pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey};
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePublicKey};
use rsa::pss::{Signature, SigningKey, VerifyingKey};
use rsa::signature::{RandomizedSigner, SignatureEncoding, Verifier};
use rsa::{RsaPrivateKey, RsaPublicKey};
use sha2::{Digest as ShaDigest, Sha256};

/// 被签名的摘要内容（确定性规范串）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigestData {
    pub from_seq: i64,
    pub to_seq: i64,
    /// 该区间末条事件的 event_hash。
    pub head_hash: String,
    /// 签名时间（RFC3339 UTC）。
    pub signed_at: String,
}

impl DigestData {
    /// 规范化为固定字节串：`<from>|<to>|<head>|<signed_at>`。
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        format!(
            "{}|{}|{}|{}",
            self.from_seq, self.to_seq, self.head_hash, self.signed_at
        )
        .into_bytes()
    }
}

/// 确定性 CSPRNG：SHA256(seed ‖ counter) 生成字节流，供 PSS 盐使用。
///
/// 安全性说明：盐由摘要内容派生，非 OS 随机；这是 "deterministic PSS"，
/// 签名不可伪造性仍由 RSA 私钥保证，代价是失去 probabilistic PSS 的额外随机化证明。
/// 审计摘要场景签名需可复现（同一区间签名固定便于对账），此取舍可接受。
struct DeterministicRng {
    seed: [u8; 32],
    counter: u64,
    buffer: Vec<u8>,
    pos: usize,
}

impl DeterministicRng {
    fn new(seed: [u8; 32]) -> Self {
        Self {
            seed,
            counter: 0,
            buffer: Vec::new(),
            pos: 0,
        }
    }

    fn refill(&mut self) {
        let mut hasher = Sha256::new();
        hasher.update(&self.seed);
        hasher.update(&self.counter.to_be_bytes());
        self.buffer = hasher.finalize().to_vec();
        self.counter = self.counter.wrapping_add(1);
        self.pos = 0;
    }
}

impl RngCore for DeterministicRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_be_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_be_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for byte in dest.iter_mut() {
            if self.pos >= self.buffer.len() {
                self.refill();
            }
            *byte = self.buffer[self.pos];
            self.pos += 1;
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for DeterministicRng {}

/// 签名密钥（持有 RSA 私钥）。从 PEM 注入，不落库不落盘。
pub struct SigningKeyMaterial {
    key: SigningKey<Sha256>,
}

/// 验签密钥（只需 RSA 公钥，可公开分发）。
pub struct VerifyingKeyMaterial {
    key: VerifyingKey<Sha256>,
}

/// 公钥指纹别名。
pub type PublicKeyFingerprint = String;

/// 从 PKCS#1 或 PKCS#8 PEM 解析私钥。
pub fn parse_private_key_pem(pem: &str) -> Result<SigningKeyMaterial, String> {
    let private = RsaPrivateKey::from_pkcs1_pem(pem)
        .or_else(|_| RsaPrivateKey::from_pkcs8_pem(pem))
        .map_err(|e| format!("RSA 私钥 PEM 解析失败: {}", e))?;
    Ok(SigningKeyMaterial {
        key: SigningKey::<Sha256>::new(private),
    })
}

/// 从 SPKI（PKCS#8 public）或 PKCS#1 PEM 解析公钥。
pub fn parse_public_key_pem(pem: &str) -> Result<VerifyingKeyMaterial, String> {
    let public = RsaPublicKey::from_public_key_pem(pem)
        .or_else(|_| RsaPublicKey::from_pkcs1_pem(pem))
        .map_err(|e| format!("RSA 公钥 PEM 解析失败: {}", e))?;
    Ok(VerifyingKeyMaterial {
        key: VerifyingKey::<Sha256>::new(public),
    })
}

/// 用私钥对摘要签名，返回 hex 编码的确定性 PSS 签名。
pub fn sign_digest(key: &SigningKeyMaterial, data: &DigestData) -> Result<String, String> {
    let canonical = data.to_canonical_bytes();
    let seed: [u8; 32] = Sha256::digest(&canonical).into();
    let mut rng = DeterministicRng::new(seed);
    let sig = key.key.sign_with_rng(&mut rng, &canonical);
    Ok(hex_encode(&sig.to_bytes()))
}

/// 用公钥验签。任一字节不符返回 Err（fail-closed）。
pub fn verify_digest(
    key: &VerifyingKeyMaterial,
    data: &DigestData,
    signature_hex: &str,
) -> Result<(), String> {
    let sig_bytes = hex_decode(signature_hex).map_err(|e| format!("签名字节非法: {}", e))?;
    let sig = Signature::try_from(sig_bytes.as_slice()).map_err(|e| format!("签名格式非法: {}", e))?;
    key.key
        .verify(&data.to_canonical_bytes(), &sig)
        .map_err(|_| "签名验证失败".to_owned())
}

/// 公钥指纹：SHA-256(SPKI DER) 的前 16 字节 hex（32 十六进制字符）。
pub fn fingerprint(public_pem: &str) -> Result<String, String> {
    let public = RsaPublicKey::from_public_key_pem(public_pem)
        .or_else(|_| RsaPublicKey::from_pkcs1_pem(public_pem))
        .map_err(|e| format!("RSA 公钥 PEM 解析失败: {}", e))?;
    let spki = public
        .to_public_key_der()
        .map_err(|e| format!("SPKI DER 编码失败: {}", e))?;
    let digest = Sha256::digest(spki.as_bytes());
    Ok(hex_encode(&digest[..16]))
}

/// 兼容别名。
pub fn signing_key_from_pem(pem: &str) -> Result<SigningKeyMaterial, String> {
    parse_private_key_pem(pem)
}

/// 兼容别名。
pub fn verifying_key_from_pem(pem: &str) -> Result<VerifyingKeyMaterial, String> {
    parse_public_key_pem(pem)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err("hex 长度必须为偶数".to_owned());
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char).to_digit(16).ok_or("非法 hex 字符")?;
        let lo = (pair[1] as char).to_digit(16).ok_or("非法 hex 字符")?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_PRIV_PEM: &str = include_str!("../../tests/fixtures/test_rsa_private.pem");
    const TEST_PUB_PEM: &str = include_str!("../../tests/fixtures/test_rsa_public.pem");

    fn sample() -> DigestData {
        DigestData {
            from_seq: 1,
            to_seq: 100,
            head_hash: "ab".repeat(32),
            signed_at: "2026-12-16T09:00:00.000Z".into(),
        }
    }

    #[test]
    fn canonical_bytes_are_stable() {
        let d = sample();
        assert_eq!(
            String::from_utf8(d.to_canonical_bytes()).unwrap(),
            "1|100|abababababababababababababababababababababababababababababababab|2026-12-16T09:00:00.000Z"
        );
    }

    #[test]
    fn sign_then_verify_succeeds() {
        let signing = parse_private_key_pem(TEST_PRIV_PEM).unwrap();
        let verifying = parse_public_key_pem(TEST_PUB_PEM).unwrap();
        let d = sample();
        let sig = sign_digest(&signing, &d).unwrap();
        assert!(verify_digest(&verifying, &d, &sig).is_ok());
    }

    #[test]
    fn signature_is_deterministic() {
        let signing = parse_private_key_pem(TEST_PRIV_PEM).unwrap();
        let d = sample();
        assert_eq!(
            sign_digest(&signing, &d).unwrap(),
            sign_digest(&signing, &d).unwrap()
        );
    }

    #[test]
    fn tampered_digest_fails_verification() {
        let signing = parse_private_key_pem(TEST_PRIV_PEM).unwrap();
        let verifying = parse_public_key_pem(TEST_PUB_PEM).unwrap();
        let d = sample();
        let sig = sign_digest(&signing, &d).unwrap();
        let mut tampered = d.clone();
        tampered.to_seq = 999;
        assert!(verify_digest(&verifying, &tampered, &sig).is_err());
    }

    #[test]
    fn tampered_signature_fails_verification() {
        let signing = parse_private_key_pem(TEST_PRIV_PEM).unwrap();
        let verifying = parse_public_key_pem(TEST_PUB_PEM).unwrap();
        let d = sample();
        let sig = sign_digest(&signing, &d).unwrap();
        let mut bad = sig.clone();
        let last = bad.pop().unwrap();
        bad.push(if last == 'a' { 'b' } else { 'a' });
        assert!(verify_digest(&verifying, &d, &bad).is_err());
    }

    #[test]
    fn fingerprint_is_stable_32_hex_chars() {
        let fp = fingerprint(TEST_PUB_PEM).unwrap();
        assert_eq!(fp.len(), 32);
        assert_eq!(fp, fingerprint(TEST_PUB_PEM).unwrap());
    }

    #[test]
    fn invalid_pem_is_rejected() {
        assert!(parse_private_key_pem("not a pem").is_err());
        assert!(parse_public_key_pem("not a pem").is_err());
    }
}
