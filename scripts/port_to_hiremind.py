#!/usr/bin/env python3
"""把垣衡今天(commit 7a60ca3)的更新移植到本地 HireMind Rust 目录。

用法: python3 port_to_hiremind.py <目标目录>  (如 D:/llm/ai-platform-rust)

归一化规则: tenant_audit_common -> rust_common, sta_ -> hm_,
            audit-service -> logging-service (仅注释/日志文案)。

策略:
  A 类 - 全新文件: 归一化后直接写入
  B 类 - 依赖/Cargo/lib/error: 幂等增量追加(缺则加)
  C 类 - 接入锚点(main mod / api router / state schema config): 锚点插入
"""
import os, sys, shutil

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # 垣衡项目根
DST = sys.argv[1] if len(sys.argv) > 1 else None
if not DST or not os.path.isdir(DST):
    sys.exit("用法: python3 port_to_hiremind.py <目标目录>")

def norm(s):
    return (s.replace('tenant_audit_common', 'rust_common')
             .replace('sta_', 'hm_')
             .replace('SaaS Tenant Audit', 'HireMind Rust')
             .replace('Upstream callers integrate', 'Java 侧通过 hire-mind-common 集成'))

def read(p):
    with open(p, encoding='utf-8') as f: return f.read()

def write(p, s):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, 'w', encoding='utf-8', newline='\n') as f: f.write(s)

def copy_norm(src_rel, dst_rel):
    s = norm(read(os.path.join(SRC, src_rel)))
    dp = os.path.join(DST, dst_rel)
    write(dp, s)
    print(f'  [A] {src_rel} -> {dst_rel}')

log = []
def add_once(path, anchor, addition, label):
    """若 addition 不在文件里, 则在 anchor 后插入(幂等)。"""
    p = os.path.join(DST, path)
    s = read(p)
    if addition.strip() in s:
        print(f'  [B] {path}: 已存在, 跳过 ({label})'); return
    if anchor not in s:
        print(f'  [!] {path}: 锚点未找到, 跳过 ({label})'); log.append((path, label, 'ANCHOR_MISS')); return
    s = s.replace(anchor, anchor + addition, 1)
    write(p, s)
    print(f'  [B] {path}: 已插入 ({label})')

print(f'=== 移植源: {SRC}')
print(f'=== 目标:   {DST}')

# ---------------------------------------------------------------- A 类: 全新引擎模块
print('\n[A1] 移植 common 引擎模块 (9 个纯函数模块)')
engine_dirs = ['abac', 'integrity', 'org']
engine_files = ['alerting.rs','governance.rs','propagation.rs','reachability.rs',
                'redaction.rs','retention.rs']
for d in engine_dirs:
    src_dir = os.path.join(SRC, 'crates/common/src', d)
    for fn in sorted(os.listdir(src_dir)):
        if fn.endswith('.rs'):
            copy_norm(f'crates/common/src/{d}/{fn}', f'rust-common/src/{d}/{fn}')
for fn in engine_files:
    copy_norm(f'crates/common/src/{fn}', f'rust-common/src/{fn}')

# 测试 fixtures
print('\n[A2] 移植 RSA 测试密钥 fixtures')
for fn in ['test_rsa_private.pem','test_rsa_public.pem']:
    sp = os.path.join(SRC, 'crates/common/tests/fixtures', fn)
    dp = os.path.join(DST, 'rust-common/tests/fixtures', fn)
    os.makedirs(os.path.dirname(dp), exist_ok=True)
    shutil.copy(sp, dp)
    print(f'  [A] fixtures/{fn}')

# ---------------------------------------------------------------- A 类: 新 API 模块
print('\n[A3] 移植 tenant-service 新 API 模块')
for fn in ['abac.rs','policy_api.rs','governance_api.rs','org_api.rs','sla_api.rs']:
    copy_norm(f'crates/tenant-service/src/{fn}', f'tenant-service/src/{fn}')

print('\n[A4] 移植 logging-service 新 API 模块')
for fn in ['integrity.rs','retention_api.rs','alerting_api.rs','redaction_api.rs','delivery_api.rs']:
    copy_norm(f'crates/audit-service/src/{fn}', f'logging-service/src/{fn}')

# ---------------------------------------------------------------- A 类: 迁移
print('\n[A5] 移植 DB 迁移 (sta_ -> hm_)')
for fn in ['V5__abac_policy.sql','V6__audit_integrity.sql','V7__permission_boundary.sql',
           'V8__org_hierarchy.sql','V9__retention_archive.sql','V10__alert_engineering.sql',
           'V11__p1_capabilities.sql']:
    copy_norm(f'db/migrations/{fn}', f'db/migration/{fn}')

# 特殊: V6 迁移里可能有 sta_audit_event 的 ALTER, 需确认 hm_ 表存在(目标已有)

# ---------------------------------------------------------------- B 类: lib.rs
print('\n[B1] rust-common/src/lib.rs 追加模块声明')
lib_mods = '''pub mod abac;
pub mod alerting;
pub mod governance;
pub mod integrity;
pub mod org;
pub mod propagation;
pub mod reachability;
pub mod redaction;
pub mod retention;
'''
add_once('rust-common/src/lib.rs', '//! **不要**把业务逻辑堆进这个 crate（见技术设计文档 §3.3）。\n',
         '\n' + lib_mods, 'lib.rs 模块声明')

# ---------------------------------------------------------------- B 类: error.rs
print('\n[B2] rust-common/src/error.rs 追加错误码')
err_codes = '''    // 审计完整性 / WORM（ADR-WORM-001）
    pub const INTEGRITY_BROKEN: &str = "INTEGRITY_BROKEN";
    pub const AUDIT_DIGEST_FAILED: &str = "AUDIT_DIGEST_FAILED";
'''
add_once('rust-common/src/error.rs', '    pub const ES_UNAVAILABLE: &str = "ES_UNAVAILABLE";\n',
         err_codes, 'error.rs 错误码')

# ---------------------------------------------------------------- B 类: Cargo.toml
print('\n[B3] Cargo.toml 依赖')
ws_dep = '''ipnet = "2.12"
# WORM 签名摘要：确定性 PSS（盐由摘要派生），仅需 rand_core trait，零 OS RNG 依赖
rsa = { version = "0.9", features = ["std", "pem"] }
rand_core = { version = "0.6", default-features = false }
'''
add_once('Cargo.toml', 'async-trait = "0.1"\n', ws_dep, 'workspace 依赖')
rc_dep = '''ipnet.workspace = true
rsa.workspace = true
rand_core.workspace = true
'''
# rust-common/Cargo.toml 的锚点: 最后一行依赖后; 用 hmac/sha2 或 tracing
p = os.path.join(DST, 'rust-common/Cargo.toml')
s = read(p)
if 'rsa.workspace' not in s:
    # 插到 sha2 之后(若有) 否则 tracing 之后
    anchor = 'sha2.workspace = true\n' if 'sha2.workspace = true' in s else 'tracing.workspace = true\n'
    s = s.replace(anchor, anchor + rc_dep, 1)
    write(p, s)
    print('  [B] rust-common/Cargo.toml: 已插入依赖')
else:
    print('  [B] rust-common/Cargo.toml: 已存在, 跳过')

print('\n=== 阶段1(A/B类)完成 ===')
if log:
    print('需人工处理:', log)
