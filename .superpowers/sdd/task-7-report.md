# Task 7 Report: Scanner Orchestration (parallel file scan, progress, aggregation)

## Status: DONE

## Commits
- `64934e3` - feat: scanner orchestration with parallel scan

## Files Created/Updated
- `crates/vulncult-scanner/Cargo.toml` (new - scanner crate with rayon, tempfile dev dep)
- `crates/vulncult-scanner/src/lib.rs` (new - scanner orchestration implementation)
- `crates/vulncult-scanner/tests/scanner.rs` (new - integration test)
- `crates/vulncult-core/Cargo.toml` (removed vulncult-rules dep to avoid cycle)
- `crates/vulncult-core/src/lib.rs` (removed scanner module, re-exports parser types)
- `crates/vulncult-core/tests/scanner.rs` (removed - moved to vulncult-scanner)
- `crates/vulncult-scanner/tests/scanner.rs` (new - integration test)
- `Cargo.toml` (added vulncult-scanner to workspace)

## Test Results
```
running 1 test
test scan_returns_result_with_stats ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

## Implementation Details

### `scan` function
```rust
pub fn scan(
    root: &Path, 
    config: &Config, 
    registry: &RuleRegistry
) -> anyhow::Result<ScanResult>
```

1. **File Discovery** - Uses `discover_files` from vulncult-core (respects .gitignore, glob patterns, max file size)
2. **Parallel Parsing + Scanning** - Uses `rayon::par_iter()` for parallel file processing
3. **Rule Execution** - Each file parsed with tree-sitter, then all applicable rules run
4. **Finding Conversion** - `vulncult_rules::Finding` → `vulncult_core::Finding` via `Into`
5. **Aggregation** - Collects all findings, tracks stats (files scanned, parse errors, duration, rules run)

### ScanResult Structure
```rust
pub struct ScanResult {
    pub findings: Vec<Finding>,
    pub stats: ScanStats,
    pub errors: Vec<ScanError>,
}

pub struct ScanStats {
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub parse_errors: usize,
    pub duration_ms: u64,
    pub rules_run: usize,
}
```

### Architecture Decision
- Created separate `vulncult-scanner` crate to avoid cyclic dependency between `vulncult-core` and `vulncult-rules`
- `vulncult-core` depends on `vulncult-rules` (for rule types), `vulncult-rules` depends on `vulncult-core` (for ParsedFile, Finding)
- Scanner lives in separate crate that depends on both

## Test Coverage
- `scan_returns_result_with_stats` - verifies basic scan returns correct stats for single file

## Ready for review