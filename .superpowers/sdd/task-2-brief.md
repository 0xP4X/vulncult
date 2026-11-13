# Task 2: Config System (`.vulncult.toml` + env + CLI precedence)

## Context
Second task of the VulnCult CLI SAST scanner. Implements the configuration system with layered precedence: defaults → file (`.vulncult.toml`) → env vars (VULNCULT_*) → CLI overrides.

## Requirements (verbatim from plan)

### Files to Create:
- `crates/vulncult-config/Cargo.toml` (already exists, may need updates)
- `crates/vulncult-config/src/lib.rs` (replace stub with full implementation)
- `crates/vulncult-config/tests/config.rs`

### Interfaces to Produce:
- `Config::load(cli_overrides: CliOverrides) -> Result<Config>`
- `Config` struct with all fields from spec (scan, rules, output, api)
- `CliOverrides` struct for CLI flag overrides

### Exact Code from Plan:

**Config Model (verbatim):**
```rust
// crates/vulncult-config/src/model.rs (or inline in lib.rs)
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Config {
    pub scan: ScanConfig,
    pub rules: RulesConfig,
    pub output: OutputConfig,
    pub api: ApiConfig,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ScanConfig {
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    pub profile: Profile,
    pub follow_symlinks: bool,
    pub max_file_size: ByteSize,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RulesConfig {
    pub disable: Vec<String>,
    pub severity_overrides: std::collections::HashMap<String, Severity>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct OutputConfig {
    pub format: OutputFormat,
    pub color: ColorChoice,
    pub group_by: GroupBy,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ApiConfig {
    pub endpoint: String,
    pub push_on_scan: bool,
}
```

**Config::load() Implementation:**
```rust
// crates/vulncult-config/src/lib.rs
use config::{Config as ConfigBuilder, Environment, File};
use std::path::PathBuf;

pub struct CliOverrides {
    pub format: Option<OutputFormat>,
    pub config_file: Option<PathBuf>,
    // ... other CLI flags that override config
}

impl Config {
    pub fn load(overrides: CliOverrides) -> Result<Self> {
        let mut builder = ConfigBuilder::default();
        // 1. Defaults (via Default impl)
        // 2. File: .vulncult.toml in cwd or parent dirs
        // 3. Env: VULNCULT_ prefix
        // 4. CLI overrides
        Ok(builder.try_deserialize()?)
    }
}
```

### Test (verbatim from plan):
```rust
// crates/vulncult-config/tests/config.rs
use vulncult_config::{Config, CliOverrides};
use std::path::PathBuf;

#[test]
fn config_loads_defaults_when_no_file() {
    let config = Config::load(CliOverrides::default()).unwrap();
    assert_eq!(config.scan.profile, Profile::Full);
    assert_eq!(config.scan.max_file_size, ByteSize::mb(1));
}
```

**Note:** You'll need to add `bytesize` crate for `ByteSize` type, or use `u64` with manual parsing. The plan uses `ByteSize` - decide and be consistent.

## Global Constraints (from plan)
- Rust MSRV: 1.75+
- No external runtime dependencies (single binary via `cargo install`)
- All config via `.vulncult.toml` + env vars + CLI flags (config-rs precedence)
- API endpoint: `https://vulncult.fly.dev` (configurable)
- Exit codes: 0 = clean, 1 = findings, 2 = error
- Output formats: human (default), JSON, SARIF 2.1.0
- Profile presets: `quick`, `full`, `crypto`, `auth`, `secrets`

## Report File
Write your full report to: `.superpowers/sdd/task-2-report.md`

## Deliverables
1. All files created/updated per the brief
2. Test passes: `cargo test -p vulncult-config config_loads_defaults_when_no_file`
3. Commit with message: `feat: config system with file/env/CLI precedence`
4. Report file with: status, commits, test summary, any concerns
