# Task 7: Scanner Orchestration (parallel file scan, progress, aggregation)

## Context
Seventh task of the VulnCult CLI SAST scanner. Implements the scanner orchestration that ties together file discovery, parsing, and rule engine to produce scan results.

## Requirements (verbatim from plan)

### Files to Create/Update:
- `crates/vulncult-core/Cargo.toml` (add rayon for parallelism)
- `crates/vulncult-core/src/scanner.rs` (replace stub with full implementation)
- `crates/vulncult-core/src/lib.rs` (re-export scanner functions)
- `crates/vulncult-core/tests/scanner.rs`

### Interfaces to Produce:
- `scan(root: &Path, config: &Config, registry: &RuleRegistry) -> ScanResult`
- `ScanResult { findings: Vec<Finding>, stats: ScanStats, errors: Vec<ScanError> }`
- `ScanStats { files_scanned: usize, files_skipped: usize, parse_errors: usize, duration_ms: u64, rules_run: usize }`

### Exact Code from Plan:

**Scanner Orchestration (verbatim):**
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

### Test (verbatim from plan):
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

## Global Constraints (from plan)
- Rust MSRV: 1.75+
- No external runtime dependencies (single binary via `cargo install`)
- All config via `.vulncult.toml` + env vars + CLI flags (config-rs precedence)

## Report File
Write your full report to: `.superpowers/sdd/task-7-report.md`

## Deliverables
1. All files created/updated per the brief
2. Test passes: `cargo test -p vulncult-core scan_returns_result_with_stats`
3. Commit with message: `feat: scanner orchestration with parallel scan`
4. Report file with: status, commits, test summary, any concerns
