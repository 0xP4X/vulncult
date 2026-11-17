# Task 2 Report: Config System

## Status: DONE

## Commits
- `0c0e5e7` - feat: config system with file/env/CLI precedence

## Files Created/Updated
- `crates/vulncult-config/Cargo.toml` (added serde_plain, toml deps; removed config dep)
- `crates/vulncult-config/src/lib.rs` (full implementation with 4-layer precedence)
- `crates/vulncult-config/tests/config.rs` (4 integration tests)

## Test Results
```
running 4 tests
test config_env_overrides_defaults ... ok
test config_overrides_apply_above_env ... ok
test config_loads_defaults_when_no_file ... ok
test config_file_overrides_defaults ... ok

test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

## Implementation Details

### 4-Layer Precedence (lowest to highest):
1. **Built-in defaults** - `Config::default()` with sensible values
2. **File** - `.vulncult.toml` discovered from CWD or explicit path
3. **Environment** - `VULNCULT_*` variables (e.g., `VULNCULT_SCAN__PROFILE=quick`)
4. **CLI overrides** - `CliOverrides` struct from command line flags

### Key Types:
- `ByteSize` - newtype wrapper for u64 with parsing for suffixes (MB, KB, etc.)
- `Profile` - Quick, Full (default), Crypto, Auth, Secrets
- `OutputFormat` - Human, Json, Sarif
- `Severity` - Critical, High, Medium, Low, Info
- `Language` - Rust, JavaScript, TypeScript, Python
- `ScanConfig` - include, exclude, profile, follow_symlinks, max_file_size
- `RulesConfig` - disable list, severity_overrides map
- `OutputConfig` - format, color, group_by
- `ApiConfig` - endpoint, push_on_scan
- `CliOverrides` - CLI flags that take highest precedence

### Concerns
- Removed `config` crate dependency (was causing issues with empty vec serialization)
- Implemented manual TOML parsing + env var reading + CLI overrides
- All 4 integration tests pass covering all precedence layers
- Unused `serialize_for_override` function removed

## Ready for review