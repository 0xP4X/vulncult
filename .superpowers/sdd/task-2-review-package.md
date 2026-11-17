# Task 2 Review Package

## Brief: .superpowers/sdd/task-2-brief.md
## Report: .superpowers/sdd/task-2-report.md
## Diff: git diff a7eb7fb..0c0e5e7 -- crates/vulncult-config crates/vulncult-cli Cargo.toml

## Global Constraints (binding):
- Rust MSRV: 1.75+
- No external runtime dependencies (single binary via `cargo install`)
- All config via `.vulncult.toml` + env vars + CLI flags (config-rs precedence)
- API endpoint: `https://vulncult.fly.dev` (configurable)
- Exit codes: 0 = clean, 1 = findings, 2 = error
- Output formats: human (default), JSON, SARIF 2.1.0
- Profile presets: `quick`, `full`, `crypto`, `auth`, `secrets`

## Spec Requirements from Plan:
- `Config::load(cli_overrides: CliOverrides) -> Result<Config>`
- `Config` struct with all fields from spec (scan, rules, output, api)
- `CliOverrides` struct for CLI flag overrides
- `ByteSize` type for max_file_size with suffix parsing
- 4-layer precedence: defaults → file → env → CLI

## Test Evidence:
```
running 4 tests
test config_env_overrides_defaults ... ok
test config_overrides_apply_above_env ... ok
test config_loads_defaults_when_no_file ... ok
test config_file_overrides_defaults ... ok

test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```