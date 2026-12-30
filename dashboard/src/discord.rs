//! Minimal Discord REST client: one request at a time, honouring rate limits.

use anyhow::{Context, Result, bail};
use reqwest::{Client, StatusCode};
use serde_json::Value;
use std::time::Duration;
use tokio::time::sleep;

pub struct Discord {
    http: Client,
    pub api: String,
    token: String,
}

/// Creation time (ms since the Unix epoch) encoded in every Discord ID.
pub fn timestamp(id: u64) -> u64 {
    (id >> 22) + 1_420_070_400_000
}

/// Discord sends IDs and permission bits as strings.
pub fn id(v: &Value) -> u64 {
    v.as_str().and_then(|s| s.parse().ok()).unwrap_or(0)
}

impl Discord {
    pub fn new(http: Client, api: String, token: String) -> Self {
        Self { http, api, token }
    }

    /// `None` when the bot may not see the resource (403) or it is gone (404).
    pub async fn try_get(&self, path: &str) -> Result<Option<Value>> {
        let mut attempt = 0;
        loop {
            let sent = self.http.get(format!("{}{path}", self.api))
                .header("Authorization", format!("Bot {}", self.token))
                .header("User-Agent", "DiscordBot (https://github.com/largelanguagemeowing/matrix-installer, 1)")
                .send().await;
            let resp = match sent {
                Ok(r) if !r.status().is_server_error() => r,
                failed => {
                    attempt += 1;
                    if attempt > 6 {
                        failed?.error_for_status()?;
                    }
                    sleep(Duration::from_secs(1 << attempt)).await;
                    continue;
                }
            };
            let header = |name: &str| resp.headers().get(name)?.to_str().ok()?.parse::<f64>().ok();
            let spent = header("x-ratelimit-remaining") == Some(0.0);
            let reset = header("x-ratelimit-reset-after").unwrap_or(1.0);
            match resp.status() {
                StatusCode::TOO_MANY_REQUESTS => {
                    sleep(Duration::from_secs_f64(header("retry-after").unwrap_or(reset) + 0.1)).await;
                }
                StatusCode::FORBIDDEN | StatusCode::NOT_FOUND => return Ok(None),
                StatusCode::UNAUTHORIZED => bail!("Discord rejected the bot token"),
                status if !status.is_success() => bail!("Discord GET {path}: {status} {}", resp.text().await?),
                _ => {
                    let body = resp.json().await?;
                    if spent {
                        sleep(Duration::from_secs_f64(reset)).await;
                    }
                    return Ok(Some(body));
                }
            }
        }
    }

    pub async fn get(&self, path: &str) -> Result<Value> {
        self.try_get(path).await?.with_context(|| format!("the bot has no access to {path}"))
    }

    pub async fn list(&self, path: &str) -> Result<Vec<Value>> {
        Ok(self.get(path).await?.as_array().cloned().unwrap_or_default())
    }

    pub async fn members(&self, guild: u64) -> Result<Vec<Value>> {
        let (mut all, mut after) = (Vec::new(), 0);
        loop {
            let page = self.list(&format!("/guilds/{guild}/members?limit=1000&after={after}")).await?;
            after = page.iter().map(|m| id(&m["user"]["id"])).max().unwrap_or(after);
            let last = page.len() < 1000;
            all.extend(page);
            if last {
                return Ok(all);
            }
        }
    }

    /// Up to 100 messages after `after`, oldest first. `None` without access.
    pub async fn messages(&self, channel: u64, after: u64) -> Result<Option<Vec<Value>>> {
        let page = self.try_get(&format!("/channels/{channel}/messages?limit=100&after={after}")).await?;
        Ok(page.map(|p| {
            let mut list = p.as_array().cloned().unwrap_or_default();
            list.sort_by_key(|m| id(&m["id"]));
            list
        }))
    }

    /// Every archived public thread of a channel.
    pub async fn archived_threads(&self, channel: u64) -> Result<Vec<Value>> {
        let (mut all, mut before) = (Vec::new(), String::new());
        loop {
            let path = format!("/channels/{channel}/threads/archived/public?limit=100{before}");
            let Some(page) = self.try_get(&path).await? else { return Ok(all) };
            let threads = page["threads"].as_array().cloned().unwrap_or_default();
            let oldest = threads.last().and_then(|t| t["thread_metadata"]["archive_timestamp"].as_str());
            before = oldest.map(|t| format!("&before={}", t.replace('+', "%2B"))).unwrap_or_default();
            all.extend(threads);
            if page["has_more"] != true || before.is_empty() {
                return Ok(all);
            }
        }
    }
}
