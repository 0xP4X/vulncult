# Task 1: Cargo Workspace + CLI Skeleton

## Context
First task of the VulnCult CLI SAST scanner. Creates the Cargo workspace and the `vulncult-cli` binary crate with clap-derived commands.

## Requirements (verbatim from plan)

### Files to Create:
- `Cargo.toml` (workspace root)
- `crates/vulncult-cli/Cargo.toml`
- `crates/vulncult-cli/src/main.rs`
- `crates/vulncult-cli/src/commands.rs`
- `crates/vulncult-cli/src/output.rs`
- `crates/vulncult-cli/tests/cli_help.rs`

### Interfaces to Produce:
- `vulncult_cli::run()` entry point
- `Commands` enum (clap) with subcommands: Auth, Init, Scan, Rules
- `OutputFormatter` trait

### Exact Code from Plan:

**Workspace Cargo.toml:**
```toml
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

**crates/vulncult-cli/Cargo.toml:**
```toml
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

**Commands (verbatim from plan):**
```rust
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

### Test (verbatim from plan):
```rust
// crates/vulncult-cli/tests/cli_help.rs
use assert_cmd::Command;

#[test]
fn cli_help_shows_all_commands() {
    let mut cmd = Command::cargo_bin("vulncult").unwrap();
    cmd.arg("--help").assert().success().stdout(predicate::str::contains("scan"));
}
```

## Global Constraints (from plan)
- Rust MSRV: 1.75+
- No external runtime dependencies (single binary via `cargo install`)
- All config via `.vulncult.toml` + env vars + CLI flags (config-rs precedence)
- Exit codes: 0 = clean, 1 = findings, 2 = error
- Output formats: human (default), JSON, SARIF 2.1.0

## Report File
Write your full report to: `.superpowers/sdd/task-1-report.md`

## Deliverables
1. All files created
2. Test passes: `cargo test -p vulncult-cli cli_help`
3. Commit with message: `chore: workspace + CLI skeleton`
4. Report file with: status, commits, test summary, any concerns
