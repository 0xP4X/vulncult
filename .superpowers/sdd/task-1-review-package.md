# Task 1 Review Package

## Brief: .superpowers/sdd/task-1-brief.md
## Report: .superpowers/sdd/task-1-report.md
## Diff: git diff 9530879f1d1d7c85ced28d37fe1220415cbd0da9..HEAD -- crates/vulncult-cli crates/vulncult-config crates/vulncult-core crates/vulncult-rules crates/vulncult-lang-rust crates/vulncult-lang-js crates/vulncult-lang-python crates/vulncult-api Cargo.toml

## Global Constraints (binding):
- Rust MSRV: 1.75+
- No external runtime dependencies (single binary via `cargo install`)
- All config via `.vulncult.toml` + env vars + CLI flags (config-rs precedence)
- Exit codes: 0 = clean, 1 = findings, 2 = error
- Output formats: human (default), JSON, SARIF 2.1.0

## Spec Requirements from Plan:
- Workspace Cargo.toml with 8 members
- vulncult-cli crate with clap derive commands
- Commands enum: Auth, Init, Scan, Rules
- AuthCmd: Login, Status, Logout
- ScanCmd: path, profile, push, exclude
- RulesCmd: List, Show
- Profile enum: Quick, Full (default), Crypto, Auth, Secrets
- OutputFormat enum: Human, Json, Sarif
- Test: cli_help_shows_all_commands passes

## Test Evidence:
```
running 1 test
test cli_help_shows_all_commands ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```