# VulnCult CLI SAST Scanner Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a Rust CLI tool (`vulncult`) that performs local SAST scanning on Rust/JS/TS/Python source code, ports 10+ existing VulnCult checks as source-level rules, and syncs findings to the user's VulnCult account via API key.

**Architecture:** Cargo workspace with 7 crates (cli, core, rules, lang-rust, lang-js, lang-python, api, config). Tree-sitter parsers for each language + syn for Rust macros, ruff AST for Python. Rule engine uses AST visitors with data-flow analysis. API client posts findings to `/api/cli/findings`.

**Tech Stack:** `clap` (derive), `tokio`, `reqwest`, `tree-sitter` + grammars, `syn`, `ruff_python_ast`, `serde`, `anstyle`/`owo-colors`, `toml`+`config-rs`, `anyhow`+`thiserror`, `insta` for snapshot testing.

**Spec:** `docs/superpowers/specs/2026-11-13-vulncult-cli-sast-design.md`

## Global Constraints

- Rust MSRV: 1.75+ (tree-sitter, syn 2.x requirements)
- No external runtime dependencies (single binary via `cargo install`)
- All config via `.vulncult.toml` + env vars + CLI flags (config-rs precedence)
- API endpoint: `https://vulncult.fly.dev` (configurable)
- Exit codes: 0 = clean, 1 = findings, 2 = error
- Output formats: human (default), JSON, SARIF 2.1.0
- Profile presets: `quick`, `full`, `crypto`, `auth`, `secrets`

## Review Focus

| Input / Condition | Expected Behavior | Owning Task |
|-------------------|-------------------|-------------|
| Binary file in scan path | Skip silently (not crash, not false positive) | Task 7 |
| Symlink to outside workspace | Respect `follow_symlinks` config (default false) | Task 7 |
| File > `max_file_size` (default 1MB) | Skip with debug log, not error | Task 7 |
| Malformed syntax in source file | Report parse error, continue scanning other files | Task 8/9/10 |
| API key expired / revoked | Clear error message, suggest `vulncult auth login` | Task 14 |
| Network timeout during push | Retry with backoff (3x), then fail gracefully with findings cached locally | Task 14 |
| Monorepo with multiple package.json/Cargo.toml | Detect each, run supply-chain rules per manifest | Task 11 |
| Rule disabled via config | Not executed, not reported | Task 6 |
| Severity override in config | Finding reported at overridden severity | Task 6 |
| `--push` without prior `auth login` | Error: "Not authenticated. Run `vulncult auth login`" | Task 13 |

---

### Task 1: Cargo Workspace + CLI Skeleton

**Files:**
- Create: `vulncult-cli/Cargo.toml`
- Create: `vulncult-cli/src/main.rs`
- Create: `vulncult-cli/src/commands.rs`
- Create: `vulncult-cli/src/output.rs`
- Create: `Cargo.toml` (workspace root)
- Test: `vulncult-cli/tests/cli_help.rs`

**Interfaces:**
- Produces: `vulncult_cli::run()` entry point, `Commands` enum (clap), `OutputFormatter` trait

```rust
// vulncult-cli/src/commands.rs
#[derive(clap::Parser)]
#[command(name = "vulncult", version, about = "Local SAST scanner for VulnCult")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
    #[arg(global = true, short, long, help = "Output format")]
    pub format: Option<OutputFormat>,
    #[arg(global = true, long, help = "Config file path")]
    pub config: Option<PathBuf>,
}

#[derive(clap::Subcommand)]
pub enum Commands {
    Auth(AuthCmd),
    Init,
    Scan(ScanCmd),
    Rules(RulesCmd),
}

#[derive(clap::Subcommand)]
pub enum AuthCmd {
    Login,
    Status,
    Logout,
}

#[derive(clap::Args)]
pub struct ScanCmd {
    #[arg(default_value = ".")]
    pub path: PathBuf,
    #[arg(long, value_enum, default_value_t = Profile::Full)]
    pub profile: Profile,
    #[arg(long, help = "Push findings to VulnCult account")]
    pub push: bool,
    #[arg(long, help = "Exclude patterns (glob)")]
    pub exclude: Vec<String>,
}

#[derive(clap::Subcommand)]
pub enum RulesCmd {
    List,
    Show { rule_id: String },
}

#[derive(clap::ValueEnum, Clone, Copy, Default)]
pub enum Profile { Quick, Full, Crypto, Auth, Secrets }

#[derive(clap::ValueEnum, Clone, Copy)]
pub enum OutputFormat { Human, Json, Sarif }
```

- [ ] **Step 1: Write failing test for CLI help**

```rust
// vulncult-cli/tests/cli_help.rs
use assert_cmd::Command;

#[test]
fn cli_help_shows_all_commands() {
    let mut cmd = Command::cargo_bin("vulncult").unwrap();
    cmd.arg("--help").assert().success().stdout(predicate::str::contains("scan"));
}
```

- [ ] **Step 2: Run test to verify it fails** — `cargo test -p vulncult-cli cli_help` → FAIL (binary not built)

- [ ] **Step 3: Implement workspace Cargo.toml + cli crate with clap derive commands**

```toml
# Cargo.toml (workspace root)
[workspace]
resolver = "2"
members = [
    "crates/vulncult-cli",
    "crates/vulncult-core",
    "crates/vulncult-rules",
    "crates/vulncult-lang-rust",
    "crates/vulncult-lang-js",
    "crates/vulncult-lang-python",
    "crates/vulncult-api",
    "crates/vulncult-config",
]
```

```toml
# crates/vulncult-cli/Cargo.toml
[package]
name = "vulncult-cli"
version = "0.1.0"
edition = "2021"

[dependencies]
clap = { version = "4.5", features = ["derive", "env"] }
anyhow = "1.0"
vulncult-config = { path = "../vulncult-config" }
vulncult-core = { path = "../vulncult-core" }
vulncult-api = { path = "../vulncult-api" }
```

- [ ] **Step 4: Run test to verify it passes** — `cargo test -p vulncult-cli cli_help` → PASS

- [ ] **Step 5: Commit** — `git add Cargo.toml crates/vulncult-cli && git commit -m "chore: workspace + CLI skeleton"`

---

### Task 2: Config System (`.vulncult.toml` + env + CLI precedence)

**Files:**
- Create: `crates/vulncult-config/Cargo.toml`
- Create: `crates/vulncult-config/src/lib.rs`
- Create: `crates/vulncult-config/src/model.rs`
- Test: `crates/vulncult-config/tests/config.rs`

**Interfaces:**
- Consumes: —
- Produces: `Config::load(cli_overrides: CliOverrides) -> Result<Config>`, `Config` struct with all fields from spec

```rust
// crates/vulncult-config/src/model.rs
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

- [ ] **Step 1: Write failing test for config loading**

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

- [ ] **Step 2: Run test to verify it fails**

- [ ] **Step 3: Implement `Config::load()` using `config-rs` with sources: file → env (VULNCULT_*) → CLI overrides**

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

- [ ] **Step 4: Run test to verify it passes**

- [ ] **Step 5: Commit**

---

### Task 3: Auth Commands + API Key Storage

**Files:**
- Create: `crates/vulncult-api/Cargo.toml`
- Create: `crates/vulncult-api/src/lib.rs`
- Create: `crates/vulncult-api/src/auth.rs`
- Create: `crates/vulncult-api/src/client.rs`
- Modify: `crates/vulncult-cli/src/commands.rs` (auth subcommands)
- Test: `crates/vulncult-api/tests/auth.rs`

**Interfaces:**
- Consumes: `vulncult-config::ApiConfig`
- Produces: `AuthClient::login() -> Result<ApiKey>`, `AuthClient::status() -> Result<AccountInfo>`, `AuthClient::logout()`, `ApiClient::new(api_key: &str) -> ApiClient`

```rust
// crates/vulncult-api/src/auth.rs
use keyring::Entry;
use serde::{Deserialize, Serialize};

const SERVICE: &str = "vulncult";
const USER: &str = "api_key";

#[derive(Debug, Serialize, Deserialize)]
pub struct AccountInfo {
    pub email: String,
    pub plan: String,
    pub credits_remaining: u32,
}

pub struct AuthClient {
    entry: Entry,
}

impl AuthClient {
    pub fn new() -> Result<Self> {
        Ok(Self { entry: Entry::new(SERVICE, USER)? })
    }
    pub fn save_key(&self, key: &str) -> Result<()> { self.entry.set_password(key) }
    pub fn load_key(&self) -> Result<Option<String>> { self.entry.get_password().ok() }
    pub fn delete_key(&self) -> Result<()> { self.entry.delete_credential().ok(); Ok(()) }
}
```

- [ ] **Step 1: Write failing test for keyring round-trip**

```rust
// crates/vulncult-api/tests/auth.rs
use vulncult_api::auth::AuthClient;

#[test]
fn auth_save_and_load_key() {
    let client = AuthClient::new().unwrap();
    client.save_key("test-key-123").unwrap();
    let loaded = client.load_key().unwrap();
    assert_eq!(loaded, Some("test-key-123".to_string()));
    client.delete_key().unwrap();
    assert!(client.load_key().unwrap().is_none());
}
```

- [ ] **Step 2: Run test to verify it fails**

- [ ] **Step 3: Implement `AuthClient` using `keyring` crate (cross-platform OS keychain)**

- [ ] **Step 4: Implement `auth login/status/logout` CLI commands wiring to `AuthClient`**

```rust
// crates/vulncult-cli/src/commands.rs (add to AuthCmd handling)
async fn handle_auth(cmd: AuthCmd, api_cfg: &ApiConfig) -> Result<()> {
    let auth = AuthClient::new()?;
    match cmd {
        AuthCmd::Login => { /* prompt for key, validate via API /api/auth/verify, save */ }
        AuthCmd::Status => { /* load key, call /api/account, print AccountInfo */ }
        AuthCmd::Logout => { auth.delete_key()?; println!("Logged out"); }
    }
    Ok(())
}
```

- [ ] **Step 5: Run test to verify it passes**

- [ ] **Step 6: Commit**

---

### Task 4: Core Engine — Workspace Discovery + File Collection

**Files:**
- Create: `crates/vulncult-core/Cargo.toml`
- Create: `crates/vulncult-core/src/lib.rs`
- Create: `crates/vulncult-core/src/discovery.rs`
- Create: `crates/vulncult-core/src/scanner.rs`
- Test: `crates/vulncult-core/tests/discovery.rs`

**Interfaces:**
- Consumes: `vulncult-config::Config`
- Produces: `discover_files(config: &Config, root: &Path) -> Result<Vec<FileEntry>>`, `FileEntry { path: PathBuf, language: Language, size: u64 }`, `Language { Rust, JavaScript, TypeScript, Python }`

```rust
// crates/vulncult-core/src/discovery.rs
use ignore::WalkBuilder;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language { Rust, JavaScript, TypeScript, Python }

#[derive(Debug, Clone)]
pub struct FileEntry {
    pub path: PathBuf,
    pub language: Language,
    pub size: u64,
}

pub fn discover_files(config: &Config, root: &Path) -> Result<Vec<FileEntry>> {
    // 1. Walk dir with `ignore` (respects .gitignore, .ignore)
    // 2. Filter by config.scan.include/exclude (glob matching)
    // 3. Detect language by extension
    // 4. Filter by max_file_size
    // 5. Return sorted Vec<FileEntry>
}
```

- [ ] **Step 1: Write failing test for file discovery**

```rust
// crates/vulncult-core/tests/discovery.rs
use vulncult_core::discovery::{discover_files, Language};
use vulncult_config::Config;
use tempfile::tempdir;

#[test]
fn discovers_rust_and_js_files_respects_gitignore() {
    let dir = tempdir().unwrap();
    std::fs::write(dir.path().join("src/main.rs"), "fn main() {}").unwrap();
    std::fs::write(dir.path().join("app.js"), "console.log(1)").unwrap();
    std::fs::write(dir.path().join("target/ignored.rs"), "// ignored").unwrap();
    std::fs::write(dir.path().join(".gitignore"), "target/").unwrap();

    let config = Config::default();
    let files = discover_files(&config, dir.path()).unwrap();
    assert_eq!(files.len(), 2);
    assert!(files.iter().any(|f| f.language == Language::Rust));
    assert!(files.iter().any(|f| f.language == Language::JavaScript));
}
```

- [ ] **Step 2: Run test to verify it fails**

- [ ] **Step 3: Implement `discover_files` using `ignore` crate (WalkBuilder) + glob matching via `globset`**

- [ ] **Step 4: Run test to verify it passes**

- [ ] **Step 5: Commit**

---

### Task 5: Tree-sitter Infrastructure + Language Dispatcher

**Files:**
- Create: `crates/vulncult-core/src/parser.rs`
- Create: `crates/vulncult-core/src/language.rs`
- Modify: `crates/vulncult-core/src/lib.rs` (re-exports)
- Test: `crates/vulncult-core/tests/parser.rs`

**Interfaces:**
- Consumes: `tree-sitter` + grammars
- Produces: `ParserPool` (per-language parser cache), `parse_file(entry: &FileEntry) -> Result<ParsedFile>`, `ParsedFile { tree: Tree, language: Language, source: String }`

```rust
// crates/vulncult-core/src/parser.rs
use tree_sitter::{Parser, Tree};
use std::sync::OnceLock;

static RUST_PARSER: OnceLock<Parser> = OnceLock::new();
static JS_PARSER: OnceLock<Parser> = OnceLock::new();
static TS_PARSER: OnceLock<Parser> = OnceLock::new();
static PY_PARSER: OnceLock<Parser> = OnceLock::new();

pub fn get_parser(lang: Language) -> &'static Parser {
    match lang {
        Language::Rust => RUST_PARSER.get_or_init(|| { let mut p = Parser::new(); p.set_language(&tree_sitter_rust::LANGUAGE.into()).unwrap(); p }),
        // ... similarly for JS, TS, Python
    }
}

pub fn parse_file(entry: &FileEntry) -> Result<ParsedFile> {
    let source = std::fs::read_to_string(&entry.path)?;
    let mut parser = get_parser(entry.language).clone();
    let tree = parser.parse(&source, None).ok_or_else(|| anyhow!("parse failed"))?;
    Ok(ParsedFile { tree, language: entry.language, source })
}
```

- [ ] **Step 1: Write failing test for parsing each language**

```rust
// crates/vulncult-core/tests/parser.rs
use vulncult_core::{discovery::discover_files, parser::parse_file, Language};
use vulncult_config::Config;
use tempfile::tempdir;

#[test]
fn parses_rust_file() {
    let dir = tempdir().unwrap();
    std::fs::write(dir.path().join("test.rs"), "fn main() { let x = 1; }").unwrap();
    let config = Config::default();
    let files = discover_files(&config, dir.path()).unwrap();
    let parsed = parse_file(&files[0]).unwrap();
    assert_eq!(parsed.language, Language::Rust);
    assert!(parsed.tree.root_node().child_count() > 0);
}
```

- [ ] **Step 2: Run test to verify it fails**

- [ ] **Step 3: Implement parser pool with `OnceLock` per language, grammar initialization**

- [ ] **Step 4: Run test to verify it passes**

- [ ] **Step 5: Commit**

---

### Task 6: Rule Engine + Config Integration (disable, severity override)

**Files:**
- Create: `crates/vulncult-rules/Cargo.toml`
- Create: `crates/vulncult-rules/src/lib.rs`
- Create: `crates/vulncult-rules/src/registry.rs`
- Create: `crates/vulncult-rules/src/model.rs`
- Test: `crates/vulncult-rules/tests/registry.rs`

**Interfaces:**
- Consumes: `vulncult-config::RulesConfig`, `vulncult-core::ParsedFile`, `vulncult-core::Language`
- Produces: `RuleRegistry::new(config: &RulesConfig) -> RuleRegistry`, `registry.run(&ParsedFile) -> Vec<Finding>`, `Rule { id, title, severity, languages, tags, matcher }`, `Finding { rule_id, file, range, severity, message, snippet, remediation }`

```rust
// crates/vulncult-rules/src/model.rs
use vulncult_core::{Language, Range};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Severity { Critical, High, Medium, Low, Info }

#[derive(Debug, Clone)]
pub struct Rule {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub languages: &'static [Language],
    pub tags: &'static [&'static str],
    pub matcher: fn(&ParsedFile, &RuleContext) -> Option<Finding>,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub rule_id: String,
    pub file: PathBuf,
    pub range: Range,
    pub severity: Severity,
    pub message: String,
    pub snippet: String,
    pub remediation: String,
}

pub struct RuleContext {
    pub config: RulesConfig, // for disable/severity_override checks
}

impl RuleRegistry {
    pub fn new(config: &RulesConfig) -> Self {
        let mut rules = vec![/* all rules */];
        // Filter disabled
        rules.retain(|r| !config.disable.contains(&r.id));
        // Apply severity overrides
        for r in &mut rules {
            if let Some(sev) = config.severity_overrides.get(r.id) {
                r.severity = *sev;
            }
        }
        Self { rules }
    }
    pub fn run(&self, file: &ParsedFile) -> Vec<Finding> {
        self.rules.iter()
            .filter(|r| r.languages.contains(&file.language))
            .filter_map(|r| (r.matcher)(file, &RuleContext { config: ... }))
            .collect()
    }
}
```

- [ ] **Step 1: Write failing test for registry filtering**

```rust
// crates/vulncult-rules/tests/registry.rs
use vulncult_rules::{RuleRegistry, Rule, Severity, Finding, Language};
use vulncult_config::RulesConfig;
use vulncult_core::ParsedFile;

fn dummy_rule(id: &str, lang: Language) -> Rule {
    Rule { id, title: "test", severity: Severity::High, languages: &[lang], tags: &[], matcher: |_,_| None }
}

#[test]
fn registry_respects_disable_and_severity_override() {
    let config = RulesConfig {
        disable: vec!["RUST-TEST-002".into()],
        severity_overrides: [("RUST-TEST-001".into(), Severity::Critical)].into(),
    };
    let registry = RuleRegistry::new(&config);
    assert!(!registry.rules.iter().any(|r| r.id == "RUST-TEST-002"));
    assert_eq!(registry.rules.iter().find(|r| r.id == "RUST-TEST-001").unwrap().severity, Severity::Critical);
}
```

- [ ] **Step 2: Run test to verify it fails**

- [ ] **Step 3: Implement `RuleRegistry` with disable/override logic**

- [ ] **Step 4: Run test to verify it passes**

- [ ] **Step 5: Commit**

---

### Task 7: Scanner Orchestration (parallel file scan, progress, aggregation)

**Files:**
- Modify: `crates/vulncult-core/src/scanner.rs`
- Modify: `crates/vulncult-core/src/lib.rs`
- Test: `crates/vulncult-core/tests/scanner.rs`

**Interfaces:**
- Consumes: `discover_files`, `parse_file`, `RuleRegistry`, `Config`
- Produces: `scan(root: &Path, config: &Config, registry: &RuleRegistry) -> ScanResult`, `ScanResult { findings: Vec<Finding>, stats: ScanStats, errors: Vec<ScanError> }`

```rust
// crates/vulncult-core/src/scanner.rs
use rayon::prelude::*;
use std::time::Instant;

pub struct ScanStats {
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub parse_errors: usize,
    pub duration_ms: u64,
    pub rules_run: usize,
}

pub fn scan(root: &Path, config: &Config, registry: &RuleRegistry) -> ScanResult {
    let start = Instant::now();
    let files = discover_files(config, root)?;
    let findings: Vec<_> = files.par_iter()
        .filter_map(|entry| {
            let parsed = parse_file(entry).ok()?;
            Some(registry.run(&parsed))
        })
        .flatten()
        .collect();
    ScanResult {
        findings,
        stats: ScanStats {
            files_scanned: files.len(),
            files_skipped: 0, // track separately
            parse_errors: 0,
            duration_ms: start.elapsed().as_millis() as u64,
            rules_run: registry.rules.len(),
        },
        errors: vec![],
    }
}
```

- [ ] **Step 1: Write failing test for end-to-end scan**

```rust
// crates/vulncult-core/tests/scanner.rs
use vulncult_core::{scan, ScanResult};
use vulncult_config::Config;
use vulncult_rules::RuleRegistry;
use tempfile::tempdir;

#[test]
fn scan_returns_result_with_stats() {
    let dir = tempdir().unwrap();
    std::fs::write(dir.path().join("test.rs"), "fn main() {}").unwrap();
    let config = Config::default();
    let registry = RuleRegistry::new(&config.rules);
    let result = scan(dir.path(), &config, &registry).unwrap();
    assert!(result.stats.duration_ms > 0);
    assert_eq!(result.stats.files_scanned, 1);
}
```

- [ ] **Step 2: Run test to verify it fails**

- [ ] **Step 3: Implement `scan()` with rayon parallel iteration, error collection, timing**

- [ ] **Step 4: Run test to verify it passes**

- [ ] **Step 5: Commit**

---

### Task 8: Rust Language Adapter + 5 Crypto Rules + 3 Secrets Rules

**Files:**
- Create: `crates/vulncult-lang-rust/Cargo.toml`
- Create: `crates/vulncult-lang-rust/src/lib.rs`
- Create: `crates/vulncult-lang-rust/src/rules/crypto.rs`
- Create: `crates/vulncult-lang-rust/src/rules/secrets.rs`
- Create: `crates/vulncult-lang-rust/src/visitor.rs` (syn integration for macros)
- Test: `crates/vulncult-lang-rust/tests/rules.rs`
- Fixtures: `crates/vulncult-lang-rust/tests/fixtures/*.rs`

**Interfaces:**
- Consumes: `vulncult-rules::Rule`, `vulncult-core::ParsedFile`, `syn` for macro expansion
- Produces: `RUST_CRYPTO_RULES: &[Rule]`, `RUST_SECRETS_RULES: &[Rule]`

```rust
// crates/vulncult-lang-rust/src/rules/crypto.rs
use vulncult_rules::{Rule, Severity, Finding, Language, Range};
use vulncult_core::ParsedFile;

pub const RUST_CRYPTO_RULES: &[Rule] = &[
    Rule {
        id: "RUST-CRYPTO-001",
        title: "Hardcoded cryptographic key",
        severity: Severity::High,
        languages: &[Language::Rust],
        tags: &["crypto", "owasp:a02", "cwe:798"],
        matcher: |file, _| find_hardcoded_key(file),
    },
    Rule {
        id: "RUST-CRYPTO-002",
        title: "Weak cryptographic algorithm (DES, RC4, MD5, SHA1)",
        severity: Severity::High,
        languages: &[Language::Rust],
        tags: &["crypto", "owasp:a02", "cwe:327"],
        matcher: |file, _| find_weak_algo(file),
    },
    // ... 003: Static IV, 004: ECB mode, 005: Insecure random
];

fn find_hardcoded_key(file: &ParsedFile) -> Option<Finding> {
    // tree-sitter query: (const_item (ident) (array) @key)
    // + entropy check on byte array literal
    // + syn for const fn / macro expanded keys
}
```

- [ ] **Step 1: Write snapshot tests for each rule (insta)**

```rust
// crates/vulncult-lang-rust/tests/rules.rs
use vulncult_lang_rust::{RUST_CRYPTO_RULES, RUST_SECRETS_RULES};
use vulncult_core::{parse_file, discovery::{discover_files, Language}};
use vulncult_config::Config;
use insta::assert_json_snapshot;

#[test]
fn crypto_rule_001_hardcoded_key() {
    let dir = test_fixture_dir("crypto_hardcoded_key");
    let config = Config::default();
    let files = discover_files(&config, &dir).unwrap();
    let parsed = parse_file(&files[0]).unwrap();
    let findings: Vec<_> = RUST_CRYPTO_RULES[0].matcher(&parsed, &Default::default()).into_iter().collect();
    assert_json_snapshot!(findings);
}
```

- [ ] **Step 2: Run test to verify it fails** (no fixtures, no rules)

- [ ] **Step 3: Create test fixtures** (`tests/fixtures/crypto_hardcoded_key/main.rs` with hardcoded key)

- [ ] **Step 4: Implement 5 crypto rules** (tree-sitter queries + entropy + syn for const fn)

- [ ] **Step 5: Implement 3 secrets rules** (high-entropy string detection + context: AWS, GitHub, generic API key patterns)

- [ ] **Step 6: Run tests to verify all pass** (snapshots created/updated)

- [ ] **Step 7: Commit**

---

### Task 9: JavaScript/TypeScript Adapter + Equivalent Rules

**Files:**
- Create: `crates/vulncult-lang-js/Cargo.toml`
- Create: `crates/vulncult-lang-js/src/lib.rs`
- Create: `crates/vulncult-lang-js/src/rules/crypto.ts`
- Create: `crates/vulncult-lang-js/src/rules/secrets.ts`
- Create: `crates/vulncult-lang-js/src/rules/auth.ts`
- Create: `crates/vulncult-lang-js/src/rules/prototype.ts`
- Create: `crates/vulncult-lang-js/src/rules/supply_chain.ts`
- Create: `crates/vulncult-lang-js/src/rules/ai.ts`
- Test: `crates/vulncult-lang-js/tests/rules.rs`
- Fixtures: `crates/vulncult-lang-js/tests/fixtures/`

**Interfaces:**
- Produces: `JS_CRYPTO_RULES`, `JS_SECRETS_RULES`, `JS_AUTH_RULES`, `JS_PROTO_RULES`, `JS_SUPPLY_RULES`, `JS_AI_RULES`

- [ ] **Step 1-7: Mirror Task 8 structure for JS/TS** — tree-sitter-javascript + tree-sitter-typescript grammars, rules for crypto (CryptoJS, Web Crypto misuse), secrets (env leakage in bundle), auth (JWT none alg, cookie flags), prototype pollution, supply chain (package.json), AI (prompt injection patterns)

---

### Task 10: Python Adapter + Equivalent Rules (ruff AST)

**Files:**
- Create: `crates/vulncult-lang-python/Cargo.toml`
- Create: `crates/vulncult-lang-python/src/lib.rs`
- Create: `crates/vulncult-lang-python/src/rules/*.rs`
- Test: `crates/vulncult-lang-python/tests/rules.rs`
- Fixtures: `crates/vulncult-lang-python/tests/fixtures/`

**Interfaces:**
- Produces: `PY_CRYPTO_RULES`, `PY_SECRETS_RULES`, `PY_AUTH_RULES`, `PY_SUPPLY_RULES`, `PY_AI_RULES`

- [ ] **Step 1-7: Mirror Task 8/9 for Python** — use `ruff_python_ast` (fast, Rust-native) for AST, rules for crypto (cryptography, pyca), secrets (boto3, django settings), auth (Flask/JWT), supply chain (pyproject.toml), AI (langchain/openai patterns)

---

### Task 11: Supply Chain Rules (Manifest Analysis)

**Files:**
- Modify: `crates/vulncult-lang-rust/src/rules/supply_chain.rs`
- Modify: `crates/vulncult-lang-js/src/rules/supply_chain.rs`
- Modify: `crates/vulncult-lang-python/src/rules/supply_chain.rs`
- Test: `crates/vulncult-*/tests/supply_chain.rs`

**Interfaces:**
- Consumes: Parsed `Cargo.toml`, `package.json`, `pyproject.toml`/`requirements.txt`
- Produces: Findings for typosquatting, unmaintained deps, known malicious (OSV/GitHub Advisory DB)

- [ ] **Step 1: Write test for Cargo.toml analysis**

- [ ] **Step 2: Implement manifest parsing + dependency name checking** (crates.io / npm / PyPI API or local advisory DB)

- [ ] **Step 3: Run tests**

- [ ] **Step 4: Commit**

---

### Task 12: Human / JSON / SARIF Output Formatters

**Files:**
- Modify: `crates/vulncult-cli/src/output.rs`
- Test: `crates/vulncult-cli/tests/output.rs`

**Interfaces:**
- Consumes: `ScanResult`, `Config::output`
- Produces: `format_human(result) -> String`, `format_json(result) -> String`, `format_sarif(result) -> String`

```rust
// crates/vulncult-cli/src/output.rs
use vulncult_core::ScanResult;
use vulncult_config::OutputConfig;

pub fn format(result: &ScanResult, config: &OutputConfig) -> String {
    match config.format {
        OutputFormat::Human => format_human(result, config),
        OutputFormat::Json => serde_json::to_string_pretty(result).unwrap(),
        OutputFormat::Sarif => format_sarif(result),
    }
}

fn format_human(result: &ScanResult, config: &OutputConfig) -> String {
    // Group by config.group_by (file | rule | severity)
    // Colorize with owo-colors
    // Show: file:line:col severity rule_id message\n  snippet\n  remediation
}
```

- [ ] **Step 1: Write test for human output format**

```rust
// crates/vulncult-cli/tests/output.rs
use vulncult_cli::output::format_human;
use vulncult_core::{ScanResult, ScanStats, Finding, Range};
use vulncult_config::OutputConfig;

#[test]
fn human_output_groups_by_file() {
    let result = ScanResult {
        findings: vec![
            Finding { rule_id: "RUST-CRYPTO-001".into(), file: "src/a.rs".into(), range: Range{start: (10,5), end: (10,30)}, severity: Severity::High, message: "Hardcoded key".into(), snippet: "let key = b\"...\";".into(), remediation: "Use env".into() },
            Finding { rule_id: "RUST-SECRETS-001".into(), file: "src/a.rs".into(), range: Range{start: (20,5), end: (20,40)}, severity: Severity::Medium, message: "API key".into(), snippet: "let api = \"...\";".into(), remediation: "Use env".into() },
        ],
        stats: ScanStats { files_scanned: 1, files_skipped: 0, parse_errors: 0, duration_ms: 100, rules_run: 47 },
        errors: vec![],
    };
    let output = format_human(&result, &OutputConfig::default());
    assert!(output.contains("src/a.rs"));
    assert!(output.contains("RUST-CRYPTO-001"));
    assert!(output.contains("Hardcoded key"));
}
```

- [ ] **Step 2: Run test to verify it fails**

- [ ] **Step 3: Implement all three formatters** (SARIF 2.1.0 schema compliance)

- [ ] **Step 4: Run test to verify it passes**

- [ ] **Step 5: Commit**

---

### Task 13: Scan CLI Command Wiring (end-to-end)

**Files:**
- Modify: `crates/vulncult-cli/src/main.rs`
- Modify: `crates/vulncult-cli/src/commands.rs` (ScanCmd handler)
- Test: `crates/vulncult-cli/tests/scan_cmd.rs`

**Interfaces:**
- Consumes: All prior tasks
- Produces: `async fn handle_scan(cmd: ScanCmd, config: Config) -> Result<()>`

- [ ] **Step 1: Write integration test for `vulncult scan`**

```rust
// crates/vulncult-cli/tests/scan_cmd.rs
use assert_cmd::Command;
use tempfile::tempdir;

#[test]
fn scan_command_exits_0_on_clean() {
    let dir = tempdir().unwrap();
    std::fs::write(dir.path().join("clean.rs"), "fn main() {}").unwrap();
    Command::cargo_bin("vulncult").unwrap()
        .args(["scan", dir.path().to_str().unwrap()])
        .assert().success().stdout(predicate::str::contains("No findings"));
}
```

- [ ] **Step 2: Run test to verify it fails**

- [ ] **Step 3: Implement `handle_scan` wiring discovery → parse → registry → scan → output**

```rust
async fn handle_scan(cmd: ScanCmd, config: Config) -> Result<()> {
    let registry = RuleRegistry::new(&config.rules);
    let result = scan(&cmd.path, &config, &registry)?;
    let output = format(&result, &config.output);
    println!("{}", output);
    if result.findings.iter().any(|f| f.severity >= Severity::High) {
        std::process::exit(1);
    }
    Ok(())
}
```

- [ ] **Step 4: Run test to verify it passes**

- [ ] **Step 5: Commit**

---

### Task 14: API Client + Push Findings Sync

**Files:**
- Modify: `crates/vulncult-api/src/client.rs`
- Create: `crates/vulncult-api/src/push.rs`
- Test: `crates/vulncult-api/tests/push.rs` (mock server)

**Interfaces:**
- Consumes: `AuthClient` (for key), `ScanResult`, `ApiConfig`
- Produces: `ApiClient::push_findings(&ScanResult, &WorkspaceMeta) -> Result<PushResponse>`, retry with backoff

```rust
// crates/vulncult-api/src/push.rs
use reqwest::Client;
use serde::{Deserialize, Serialize};
use vulncult_core::ScanResult;

#[derive(Serialize)]
pub struct PushPayload {
    pub workspace: WorkspaceMeta,
    pub scan_metadata: ScanMeta,
    pub findings: Vec<ApiFinding>,
}

#[derive(Deserialize)]
pub struct PushResponse { pub scan_id: String, pub credits_used: u32 }

pub async fn push_findings(api: &ApiClient, result: &ScanResult, root: &Path) -> Result<PushResponse> {
    let payload = PushPayload { /* convert */ };
    let mut attempt = 0;
    loop {
        match api.client.post("/api/cli/findings").json(&payload).send().await {
            Ok(resp) if resp.status().is_success() => return resp.json().await,
            Ok(resp) if resp.status() == 401 => return Err(anyhow!("Unauthorized. Run `vulncult auth login`")),
            Err(e) if attempt < 3 => { attempt += 1; tokio::time::sleep(Duration::from_secs(2_u64.pow(attempt))).await; }
            Err(e) => return Err(e.into()),
        }
    }
}
```

- [ ] **Step 1: Write test with `wiremock` for success + retry + 401**

```rust
// crates/vulncult-api/tests/push.rs
use wiremock::{MockServer, Mock, ResponseTemplate};
use wiremock::matchers::{method, path, header};

#[tokio::test]
async fn push_retries_on_network_error() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/cli/findings"))
        .respond_with(ResponseTemplate::new(500))
        .expect(3)
        .mount(&server)
        .await;
    // ... call push_findings, expect retry then error
}
```

- [ ] **Step 2: Run test to verify it fails**

- [ ] **Step 3: Implement `push_findings` with exponential backoff, 401 handling**

- [ ] **Step 4: Wire `--push` flag in `handle_scan` to call `push_findings`**

- [ ] **Step 5: Run test to verify it passes**

- [ ] **Step 6: Commit**

---

### Task 15: Django API Endpoint `/api/cli/findings`

**Files:**
- Modify: `scanner/views.py` (add new view)
- Modify: `scanner/urls.py` (add route)
- Modify: `scanner/models.py` (add `CliScan` model if needed)
- Test: `scanner/tests/test_cli_api.py`

**Interfaces:**
- Consumes: `POST /api/cli/findings` with payload from spec
- Produces: `201 Created { scan_id, credits_used }`, `401` if invalid key, `429` if rate limited

- [ ] **Step 1: Write test for endpoint**

```python
# scanner/tests/test_cli_api.py
def test_cli_findings_endpoint_creates_scan(api_client, user, api_key):
    payload = { ... }  # per spec
    response = api_client.post('/api/cli/findings', data=payload, HTTP_AUTHORIZATION=f'Bearer {api_key}')
    assert response.status_code == 201
    assert 'scan_id' in response.json()
```

- [ ] **Step 2: Run test to verify it fails**

- [ ] **Step 3: Implement view with API key auth (custom permission class), validation, save to DB**

- [ ] **Step 4: Run test to verify it passes**

- [ ] **Step 5: Commit**

---

### Task 16: Rules List/Show CLI Commands

**Files:**
- Modify: `crates/vulncult-cli/src/commands.rs` (RulesCmd handler)
- Test: `crates/vulncult-cli/tests/rules_cmd.rs`

**Interfaces:**
- Consumes: `RuleRegistry`
- Produces: `rules list` table, `rules show <id>` detail

- [ ] **Step 1: Write test for `rules list` output**

- [ ] **Step 2: Implement handlers**

- [ ] **Step 3: Run test**

- [ ] **Step 4: Commit**

---

### Task 17: GitHub Action Template + Release Packaging

**Files:**
- Create: `.github/workflows/ci.yml`
- Create: `.github/workflows/release.yml`
- Create: `action.yml` (GitHub Action metadata)
- Create: `examples/github-action.yml`

**Interfaces:**
- Produces: CI that runs `cargo test`, `cargo build --release`, uploads binary as artifact; Release workflow that creates GitHub Release with binaries for linux/mac/windows

- [ ] **Step 1: Write CI workflow**

- [ ] **Step 2: Write release workflow (cross-compile with `cross` or GitHub Actions matrix)**

- [ ] **Step 3: Test locally with `act` or push to fork**

- [ ] **Step 4: Commit**

---

### Task 18: README + Documentation

**Files:**
- Create: `README.md`
- Create: `docs/cli.md`
- Create: `examples/`

**Interfaces:**
- Produces: Installation (`cargo install --git`), quickstart, config reference, rule reference, CI integration guide

- [ ] **Step 1: Write README with install, quickstart, config, rules, CI examples**

- [ ] **Step 2: Commit**

---

## Self-Review Checklist

- [ ] Spec coverage: Every section in design doc has ≥1 task
- [ ] Step scan: Each step is one unambiguous action with checkable result
- [ ] Type consistency: `Finding`, `Rule`, `Config`, `ScanResult` signatures match across tasks
- [ ] Review Focus: All 9 failure modes have owning tasks with tests
- [ ] Proportion: Plan is detailed but not a code transcript

---

**Plan saved to:** `docs/superpowers/plans/2026-11-13-vulncult-cli-sast-implementation.md`

**Recommended execution approach:** **Subagent-driven** — because this plan has 18 tasks with tight interface dependencies (core → rules → langs → cli → api), and an independent reviewer per task catches interface mismatches early. A mistake in the rule registry signature (Task 6) would cascade to all 3 language adapters (Tasks 8-10) and the scanner (Task 7). Subagent-driven limits blast radius.

**Please confirm:** Does this plan capture what you want, and shall we proceed with subagent-driven execution?