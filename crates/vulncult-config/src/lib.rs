//! Configuration for the VulnCult CLI.
//!
//! Precedence (lowest to highest):
//! 1. Built-in defaults
//! 2. `.vulncult.toml` discovered from the working directory (or a file named
//!    explicitly via [`CliOverrides::config_file`])
//! 3. Environment variables with the `VULNCULT_` prefix
//! 4. CLI flag overrides
//!
//! `max_file_size` is a [`ByteSize`] newtype. TOML and env values accept a
//! plain byte count or a suffix (`1MB`, `512kb`, `1 MiB`).

use anyhow::{Context, Result};
use config::{Config as ConfigBuilder, Environment, File, FileFormat};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Maximum file size, stored as a byte count.
///
/// Construct with [`ByteSize::mb`] / [`ByteSize::kb`] or parse a suffixed
/// string with [`ByteSize::parse`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteSize(pub u64);

impl ByteSize {
    pub const fn bytes(n: u64) -> Self {
        Self(n)
    }

    pub const fn kb(n: u64) -> Self {
        Self(n.saturating_mul(1024))
    }

    pub const fn mb(n: u64) -> Self {
        Self(n.saturating_mul(1024 * 1024))
    }

    pub const fn as_u64(self) -> u64 {
        self.0
    }

    /// Parse `1048576`, `1MB`, `512kb`, `1 MiB`, `2gb`.
    ///
    /// Units are powers of 1024 (`k`/`kb`/`m`/`mb`/`g`/`gb`). A bare number is
    /// a byte count.
    pub fn parse(input: &str) -> Result<Self> {
        let s = input.trim();
        if s.is_empty() {
            anyhow::bail!("empty byte size");
        }
        let split = s
            .find(|c: char| c.is_ascii_alphabetic())
            .unwrap_or(s.len());
        let (num, unit) = s.split_at(split);
        let num = num.trim();
        let unit = unit.trim().to_ascii_lowercase();
        let n: u64 = num
            .parse()
            .with_context(|| format!("invalid byte size number in `{s}`"))?;
        let mul: u64 = match unit.as_str() {
            "" | "b" => 1,
            "k" | "kb" | "kib" => 1024,
            "m" | "mb" | "mib" => 1024 * 1024,
            "g" | "gb" | "gib" => 1024 * 1024 * 1024,
            other => anyhow::bail!("unknown byte size unit `{other}` in `{s}`"),
        };
        Ok(Self(n.saturating_mul(mul)))
    }
}

impl Serialize for ByteSize {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_u64(self.0)
    }
}

impl<'de> Deserialize<'de> for ByteSize {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = ByteSize;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a byte count or a size string such as \"1MB\"")
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<ByteSize, E> {
                Ok(ByteSize(v))
            }

            fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<ByteSize, E> {
                u64::try_from(v)
                    .map(ByteSize)
                    .map_err(|_| E::custom("byte size must be non-negative"))
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<ByteSize, E> {
                ByteSize::parse(v).map_err(E::custom)
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    Quick,
    #[default]
    Full,
    Crypto,
    Auth,
    Secrets,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutputFormat {
    Human,
    Json,
    Sarif,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    Rust,
    JavaScript,
    TypeScript,
    Python,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ColorChoice {
    Auto,
    Always,
    Never,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupBy {
    File,
    Rule,
    Severity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanConfig {
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    pub profile: Profile,
    pub follow_symlinks: bool,
    pub max_file_size: ByteSize,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            include: vec![
                "**/*.rs".into(),
                "**/*.js".into(),
                "**/*.ts".into(),
                "**/*.py".into(),
            ],
            exclude: vec![],
            profile: Profile::Full,
            follow_symlinks: false,
            max_file_size: ByteSize::mb(1),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesConfig {
    pub disable: Vec<String>,
    #[serde(default)]
    pub severity_overrides: HashMap<String, Severity>,
}

impl Default for RulesConfig {
    fn default() -> Self {
        Self {
            disable: vec![],
            severity_overrides: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputConfig {
    pub format: OutputFormat,
    pub color: ColorChoice,
    pub group_by: GroupBy,
}

impl Default for OutputConfig {
    fn default() -> Self {
        Self {
            format: OutputFormat::Human,
            color: ColorChoice::Auto,
            group_by: GroupBy::File,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiConfig {
    pub endpoint: String,
    pub push_on_scan: bool,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            endpoint: "https://vulncult.fly.dev".into(),
            push_on_scan: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    pub scan: ScanConfig,
    pub rules: RulesConfig,
    pub output: OutputConfig,
    pub api: ApiConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            scan: ScanConfig::default(),
            rules: RulesConfig::default(),
            output: OutputConfig::default(),
            api: ApiConfig::default(),
        }
    }
}

/// CLI flag values that sit above file and environment configuration.
///
/// `None` means "not set on the command line"; the lower layer wins.
#[derive(Debug, Clone, Default)]
pub struct CliOverrides {
    pub format: Option<OutputFormat>,
    pub config_file: Option<PathBuf>,
    pub profile: Option<Profile>,
    pub endpoint: Option<String>,
    pub color: Option<ColorChoice>,
    pub follow_symlinks: Option<bool>,
    pub max_file_size: Option<ByteSize>,
}

const CONFIG_FILE_NAME: &str = ".vulncult.toml";

impl Config {
    /// Load configuration.
    ///
    /// Layers, lowest precedence first:
    /// defaults, then `.vulncult.toml` (explicit path, else walked up from the
    /// current directory), then `VULNCULT_*` environment variables, then
    /// `overrides`.
    pub fn load(overrides: CliOverrides) -> Result<Self> {
        let mut builder = ConfigBuilder::builder().add_source(config::Config::try_from(&Config::default())?);

        match &overrides.config_file {
            Some(path) => {
                builder = builder.add_source(
                    File::from(path.as_path())
                        .format(FileFormat::Toml)
                        .required(true),
                );
            }
            None => {
                if let Some(path) = find_config_file() {
                    builder = builder.add_source(
                        File::from(path)
                            .format(FileFormat::Toml)
                            .required(false),
                    );
                }
            }
        }

        // VULNCULT_SCAN__PROFILE, VULNCULT_API__ENDPOINT, ...
        // `__` separates nested keys so single-underscore names stay intact.
        builder = builder.add_source(
            Environment::with_prefix("VULNCULT")
                .prefix_separator("_")
                .separator("__")
                .try_parsing(true),
        );

        if let Some(format) = overrides.format {
            builder = builder
                .set_override("output.format", serde_plain(format)?)
                .context("apply CLI format override")?;
        }
        if let Some(profile) = overrides.profile {
            builder = builder
                .set_override("scan.profile", serde_plain(profile)?)
                .context("apply CLI profile override")?;
        }
        if let Some(endpoint) = overrides.endpoint.clone() {
            builder = builder
                .set_override("api.endpoint", endpoint)
                .context("apply CLI endpoint override")?;
        }
        if let Some(color) = overrides.color {
            builder = builder
                .set_override("output.color", serde_plain(color)?)
                .context("apply CLI color override")?;
        }
        if let Some(follow) = overrides.follow_symlinks {
            builder = builder
                .set_override("scan.follow_symlinks", follow)
                .context("apply CLI follow_symlinks override")?;
        }
        if let Some(size) = overrides.max_file_size {
            builder = builder
                .set_override("scan.max_file_size", size.as_u64().to_string())
                .context("apply CLI max_file_size override")?;
        }

        builder
            .build()
            .context("build config")?
            .try_deserialize()
            .context("deserialize config")
    }
}

/// Serialize a serde value to the string config-rs stores for an override.
fn serde_plain<T: Serialize>(value: T) -> Result<String> {
    let json = serde_json::to_value(value).context("serialize override")?;
    match json {
        serde_json::Value::String(s) => Ok(s),
        other => Ok(other.to_string()),
    }
}

/// Walk from the current directory toward the filesystem root looking for
/// `.vulncult.toml`. Returns the first hit.
fn find_config_file() -> Option<PathBuf> {
    let start = std::env::current_dir().ok()?;
    find_config_file_from(&start)
}

fn find_config_file_from(start: &Path) -> Option<PathBuf> {
    let mut dir = start.to_path_buf();
    loop {
        let candidate = dir.join(CONFIG_FILE_NAME);
        if candidate.is_file() {
            return Some(candidate);
        }
        if !dir.pop() {
            return None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_size_parses_suffixes() {
        assert_eq!(ByteSize::parse("1048576").unwrap(), ByteSize::mb(1));
        assert_eq!(ByteSize::parse("1MB").unwrap(), ByteSize::mb(1));
        assert_eq!(ByteSize::parse("1 MiB").unwrap(), ByteSize::mb(1));
        assert_eq!(ByteSize::parse("512kb").unwrap(), ByteSize::kb(512));
        assert_eq!(ByteSize::parse("2").unwrap(), ByteSize::bytes(2));
    }

    #[test]
    fn defaults_match_spec() {
        let config = Config::default();
        assert_eq!(config.scan.profile, Profile::Full);
        assert_eq!(config.scan.max_file_size, ByteSize::mb(1));
        assert_eq!(config.output.format, OutputFormat::Human);
        assert_eq!(config.api.endpoint, "https://vulncult.fly.dev");
        assert!(!config.api.push_on_scan);
        assert!(!config.scan.follow_symlinks);
    }
}
