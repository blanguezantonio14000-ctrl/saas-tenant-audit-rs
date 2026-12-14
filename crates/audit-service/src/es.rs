//! Elasticsearch 索引与查询（纯 HTTP，无重客户端依赖）。
//!
//! ES 是**可重建的检索副本**，MySQL 才是权威审计记录。
//! 写入使用稳定 `_id = event_id` 实现覆盖式幂等（设计文档 §6.8）。

use crate::query::ValidatedAuditQuery;
use anyhow::Result;
use serde_json::Value;

#[derive(Clone)]
pub struct EsClient {
    url: String,
    username: Option<String>,
    password: Option<String>,
    http: reqwest::Client,
}

/// 注：当前查询主路径走 MySQL 权威表；`search_audit` 是**唯一** ES 检索入口，
/// 已强制走「校验后 DSL」。ES 为可重建副本，索引模板落地后可安全切换主路径。
#[allow(dead_code)]
impl EsClient {
    pub fn new(url: String, username: Option<String>, password: Option<String>) -> Self {
        Self {
            url: url.trim_end_matches('/').to_owned(),
            username,
            password,
            http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(10))
                .build()
                .expect("reqwest client"),
        }
    }

    fn with_auth(&self, mut req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if let (Some(u), Some(p)) = (&self.username, &self.password) {
            req = req.basic_auth(u, Some(p));
        }
        req
    }

    pub async fn ping(&self) -> bool {
        let req = self.with_auth(self.http.get(format!("{}/_cluster/health", self.url)));
        req.send().await.map(|r| r.status().is_success()).unwrap_or(false)
    }

    /// 覆盖式写入：重复消费同一 event_id 不会产生重复文档。
    pub async fn index_event(&self, index: &str, event_id: &str, doc: &Value) -> Result<()> {
        let url = format!("{}/{}/_doc/{}", self.url, index, urlencode(event_id));
        let resp = self
            .with_auth(self.http.put(&url).json(doc))
            .send()
            .await?
            .error_for_status()?;
        let _ = resp.bytes().await?;
        Ok(())
    }

    /// 唯一对外检索入口：DSL 只能由 `ValidatedAuditQuery::build_es_dsl()` 生成，
    /// 调用方**无法**传入任意 ES DSL / 原始 JSON，也无法绕过 tenant_id filter。
    pub async fn search_audit(&self, index: &str, q: &ValidatedAuditQuery) -> Result<Value> {
        let dsl = q.build_es_dsl();
        self.search(index, &dsl).await
    }

    /// 私有：禁止外部直接提交查询体。
    async fn search(&self, index: &str, query: &Value) -> Result<Value> {
        let url = format!("{}/{}/_search", self.url, index);
        Ok(self
            .with_auth(self.http.post(&url).json(query))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?)
    }
}

fn urlencode(s: &str) -> String {
    // event_id 受 validate() 限制为安全字符；这里仍做保守编码。
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c.to_string()
            } else {
                format!("%{:02X}", c as u32)
            }
        })
        .collect()
}
