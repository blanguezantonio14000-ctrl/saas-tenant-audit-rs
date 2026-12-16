//! 启动期 schema 校验清单。
//!
//! DDL 唯一入口是 Flyway（`db/migration/V*.sql`）。本文件历史上存放
//! `CREATE TABLE IF NOT EXISTS` 幂等引导 DDL，与 Tenant Service 的
//! `sqlx::migrate!` 构成两套 DDL；现已统一废弃，**Rust 不再执行任何建表语句**，
//! 只在启动时只读校验必需表是否存在。

use sqlx::mysql::MySqlPool;

pub const REQUIRED_TABLES: &[&str] = &[
    "sta_audit_event",
    "sta_event_outbox",
    "sta_event_consume",
    "sta_audit_export",
    // P0-5：安全告警与处置留痕（Flyway V11）
    "sta_security_alert",
    "sta_alert_handle",
    // V6：审计完整性 / WORM（ADR-WORM-001）
    "sta_audit_seq",
    "sta_audit_digest",
    // V9：留存分层 / 归档投递（ADR-RET-001）
    "sta_retention_policy",
    "sta_audit_archive_manifest",
    // V10：告警工程化 / SIEM 出口（ADR-ALERT-001）
    "sta_alert_rule",
    "sta_alert_channel",
    "sta_siem_export",
    // V11：脱敏 / 多目的地（ADR-P1-001）
    "sta_redaction_rule",
    "sta_delivery_destination",
    "sta_delivery_outbox",
];

/// 连到未执行迁移的库时 fail-fast，给出可操作的错误信息。
pub async fn verify_schema(db: &MySqlPool, tables: &[&str]) -> anyhow::Result<()> {
    for table in tables {
        let exists: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM information_schema.TABLES \
             WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? LIMIT 1",
        )
        .bind(*table)
        .fetch_optional(db)
        .await?;
        if exists.is_none() {
            anyhow::bail!(
                "缺少表 `{}`：请先执行 Flyway 迁移（db/migration/V*.sql）。\
                 Audit Service 不建表。",
                table
            );
        }
    }
    tracing::info!(tables = tables.len(), "schema verified (Flyway owns DDL)");
    Ok(())
}
