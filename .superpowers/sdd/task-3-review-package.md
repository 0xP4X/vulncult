# Task 3 Review Package

## Brief: .superpowers/sdd/task-3-brief.md
## Report: .superpowers/sdd/task-3-report.md
## Diff: git diff 0c0e5e7..61a58f4 -- crates/vulncult-api crates/vulncult-cli Cargo.toml Cargo.lock

## Global Constraints (binding):
- Rust MSRV: 1.75+
- No external runtime dependencies (single binary via `cargo install`)
- All config via `.vulncult.toml` + env vars + CLI flags (config-rs precedence)
- API endpoint: `https://vulncult.fly.dev` (configurable)
- Exit codes: 0 = clean, 1 = findings, 2 = error

## Spec Requirements from Plan:
- `AuthClient::new() -> Result<Self>` - uses OS keyring
- `AuthClient::save_key(&self, key: &str) -> Result<()>`
- `AuthClient::load_key(&self) -> Result<Option<String>>`
- `AuthClient::delete_key(&self) -> Result<()>`
- `ApiClient::new(api_key: &str) -> ApiClient` - HTTP client with auth
- CLI commands: `vulncult auth login`, `vulncult auth status`, `vulncult auth logout`
- `AccountInfo` struct with email, plan, credits_remaining

## Test Evidence:
```
running 1 test
test auth_save_and_load_key ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.34s
```