//! Blocking client for the VulnCult API, plus where the CLI keeps its key.
//!
//! Key lookup order: `VULNCULT_API_KEY`, the OS keyring, then a 0600 file in
//! the user's config directory (for machines without a keyring service).

use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::path::PathBuf;
use std::time::Duration;

pub struct Api {
    http: reqwest::blocking::Client,
    pub endpoint: String,
    key: Option<String>,
}

/// An API error with the server's own message and HTTP status.
#[derive(Debug)]
pub struct ApiError {
    pub status: u16,
    pub message: String,
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let hint = match self.status {
            401 => " (run `vulncult login`)",
            402 => " (this needs a paid plan: https://vulncult.fly.dev/pricing)",
            403 => " (the API key lacks a scope for this; create one with assess + reports)",
            429 => " (rate limited; try again shortly)",
            _ => "",
        };
        write!(f, "{}{}", self.message, hint)
    }
}

impl std::error::Error for ApiError {}

impl Api {
    pub fn new(endpoint: &str, key: Option<String>) -> Result<Self> {
        let http = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(300))
            .user_agent(concat!("vulncult-cli/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self { http, endpoint: endpoint.trim_end_matches('/').to_string(), key })
    }

    pub fn has_key(&self) -> bool {
        self.key.is_some()
    }

    pub fn url(&self, path: &str) -> String {
        format!("{}{}", self.endpoint, path)
    }

    fn send(&self, method: reqwest::Method, path: &str, body: Option<&Value>, auth: bool) -> Result<Value> {
        let mut req = self.http.request(method, self.url(path)).header("Accept", "application/json");
        if auth {
            let Some(key) = &self.key else {
                bail!("Not signed in. Run `vulncult login` or set VULNCULT_API_KEY.");
            };
            req = req.bearer_auth(key);
        }
        if let Some(body) = body {
            req = req.json(body);
        }
        let resp = req.send().with_context(|| format!("could not reach VulnCult at {}", self.endpoint))?;
        let status = resp.status();
        let text = resp.text().unwrap_or_default();
        let parsed: Value = if text.trim().is_empty() { Value::Null } else { serde_json::from_str(&text).unwrap_or(Value::Null) };
        if !status.is_success() {
            let message = parsed
                .get("error")
                .or_else(|| parsed.get("message"))
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| format!("HTTP {status}"));
            return Err(ApiError { status: status.as_u16(), message }.into());
        }
        Ok(parsed)
    }

    pub fn get(&self, path: &str) -> Result<Value> {
        self.send(reqwest::Method::GET, path, None, true)
    }

    pub fn get_public(&self, path: &str) -> Result<Value> {
        self.send(reqwest::Method::GET, path, None, false)
    }

    pub fn post(&self, path: &str, body: &Value) -> Result<Value> {
        self.send(reqwest::Method::POST, path, Some(body), true)
    }
}

// ---- credentials ---------------------------------------------------------

const SERVICE: &str = "vulncult";

fn config_dir() -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("XDG_CONFIG_HOME") {
        if !dir.is_empty() {
            return Some(PathBuf::from(dir).join("vulncult"));
        }
    }
    std::env::var("HOME").ok().map(|h| PathBuf::from(h).join(".config").join("vulncult"))
}

fn key_file() -> Option<PathBuf> {
    config_dir().map(|d| d.join("credentials"))
}

/// Where the key came from, for `whoami` and `doctor`.
pub fn key_source() -> Option<(&'static str, String)> {
    if let Ok(k) = std::env::var("VULNCULT_API_KEY") {
        if !k.trim().is_empty() {
            return Some(("VULNCULT_API_KEY", k.trim().to_string()));
        }
    }
    {
        let entry = keyring::Entry::new(SERVICE, "api_key");
        if let Ok(k) = entry.get_password() {
            if !k.trim().is_empty() {
                return Some(("OS keyring", k.trim().to_string()));
            }
        }
    }
    if let Some(path) = key_file() {
        if let Ok(k) = std::fs::read_to_string(&path) {
            if !k.trim().is_empty() {
                return Some(("credentials file", k.trim().to_string()));
            }
        }
    }
    None
}

pub fn load_key() -> Option<String> {
    key_source().map(|(_, k)| k)
}

/// Save a key; returns where it went.
pub fn save_key(key: &str) -> Result<String> {
    {
        let entry = keyring::Entry::new(SERVICE, "api_key");
        if entry.set_password(key).is_ok() && entry.get_password().ok().as_deref() == Some(key) {
            return Ok("your OS keyring".into());
        }
    }
    let path = key_file().context("no home directory to store the key in")?;
    std::fs::create_dir_all(path.parent().unwrap())?;
    write_private(&path, key)?;
    Ok(path.display().to_string())
}

#[cfg(unix)]
fn write_private(path: &std::path::Path, text: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
    f.write_all(text.as_bytes())?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private(path: &std::path::Path, text: &str) -> Result<()> {
    std::fs::write(path, text)?;
    Ok(())
}

pub fn delete_key() {
    let _ = keyring::Entry::new(SERVICE, "api_key").delete_password();
    if let Some(path) = key_file() {
        let _ = std::fs::remove_file(path);
    }
}

pub fn mask(key: &str) -> String {
    let visible: String = key.chars().take(12).collect();
    format!("{visible}…")
}
