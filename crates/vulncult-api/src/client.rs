//! HTTP client for the VulnCult backend.

use crate::auth::AccountInfo;
use anyhow::{bail, Context, Result};
use reqwest::Client;
use serde::Deserialize;

/// Default backend endpoint. Overridable via `api.endpoint` config.
pub const DEFAULT_ENDPOINT: &str = "https://vulncult.fly.dev";

/// Unauthenticated error body returned by the backend.
#[derive(Debug, Deserialize)]
struct ErrorBody {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

/// HTTP client carrying the API key in a bearer token header.
pub struct ApiClient {
    http: Client,
    endpoint: String,
    api_key: String,
}

impl ApiClient {
    /// Build a client for `endpoint` authenticated with `api_key`.
    pub fn new(api_key: &str, endpoint: &str) -> Self {
        Self {
            http: Client::new(),
            endpoint: endpoint.trim_end_matches('/').to_string(),
            api_key: api_key.to_string(),
        }
    }

    /// Build a client using the default endpoint.
    pub fn with_default_endpoint(api_key: &str) -> Self {
        Self::new(api_key, DEFAULT_ENDPOINT)
    }

    fn request(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        self.http
            .request(method, format!("{}{}", self.endpoint, path))
            .bearer_auth(&self.api_key)
    }

    /// Validate the API key against `POST /api/auth/verify`.
    pub async fn verify_key(&self) -> Result<()> {
        let resp = self
            .request(reqwest::Method::POST, "/api/auth/verify")
            .send()
            .await
            .context("contact VulnCult API")?;
        if !resp.status().is_success() {
            bail!("API key rejected ({})", resp.status());
        }
        Ok(())
    }

    /// Fetch account details from `GET /api/account`.
    pub async fn account(&self) -> Result<AccountInfo> {
        let resp = self
            .request(reqwest::Method::GET, "/api/account")
            .send()
            .await
            .context("contact VulnCult API")?;
        let status = resp.status();
        if !status.is_success() {
            let body: Option<ErrorBody> = resp.json().await.ok();
            let detail = body
                .and_then(|b| b.error.or(b.message))
                .unwrap_or_else(|| status.to_string());
            bail!("failed to fetch account: {detail}");
        }
        resp.json::<AccountInfo>()
            .await
            .context("parse account response")
    }
}
